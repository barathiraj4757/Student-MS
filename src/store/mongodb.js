// MongoDB storage for Student MS (uses the official "mongodb" package: npm install).
// Security against NoSQL injection (A03): values are forced to plain strings or numbers before they
// reach a query, free-text search is regex-escaped, and only allow-listed fields are ever written,
// so a request can't smuggle in operators such as {"$ne": null} or {"$set": ...}.
import { USER_FIELDS, STUDENT_FIELDS, COURSE_FIELDS, pick, escapeRegex } from './fields.js';

const P = { projection: { _id: 0, _enrolled: 0 } }; // never return MongoDB internals

export async function create(cfg) {
  let mod;
  try { mod = await import('mongodb'); }
  catch (e) {
    if (e.code === 'ERR_MODULE_NOT_FOUND') throw new Error('The "mongodb" package is missing. Run: npm install');
    throw e;
  }
  const MongoClient = mod.MongoClient ?? mod.default?.MongoClient;
  const { uri, dbName } = cfg.mongodb;
  const client = new MongoClient(uri, { serverSelectionTimeoutMS: 8000, appName: 'student-ms' });
  let C;

  // Auto-incrementing numeric ids (so records have simple ids like student-5 in the URLs).
  async function nextId(kind) {
    const r = await C.counters.findOneAndUpdate({ _id: kind }, { $inc: { seq: 1 } }, { upsert: true, returnDocument: 'after' });
    const doc = r && 'seq' in r ? r : r?.value;
    return doc.seq;
  }
  const one = (coll, id) => C[coll].findOne({ id: Number(id) }, P);
  const all = (coll, filter = {}) => C[coll].find(filter, P).sort({ id: 1 }).toArray();

  async function insert(coll, fields, obj) {
    const doc = { id: await nextId(coll === 'users' ? 'user' : coll === 'students' ? 'student' : 'course'), ...pick(obj, fields) };
    await C[coll].insertOne({ ...doc });
    return doc;
  }
  async function update(coll, fields, id, patch) {
    const set = pick(patch, fields);
    if (Object.keys(set).length) await C[coll].updateOne({ id: Number(id) }, { $set: set });
    return one(coll, id);
  }
  const taken = async (coll, field, value, exceptId) => {
    const f = { [field]: String(value) };
    if (exceptId) f.id = { $ne: Number(exceptId) };
    return (await C[coll].countDocuments(f, { limit: 1 })) > 0;
  };

  return {
    label: `MongoDB (database "${dbName}")`,

    async init() {
      await client.connect();
      const d = client.db(dbName);
      C = { users: d.collection('users'), students: d.collection('students'), courses: d.collection('courses'), settings: d.collection('settings'), counters: d.collection('counters'), audit: d.collection('audit_log') };
      await Promise.all([
        C.users.createIndex({ id: 1 }, { unique: true }), C.users.createIndex({ email: 1 }, { unique: true }),
        C.students.createIndex({ id: 1 }, { unique: true }), C.students.createIndex({ email: 1 }, { unique: true }),
        C.students.createIndex({ roll: 1 }, { unique: true }), C.students.createIndex({ courseId: 1 }), C.students.createIndex({ status: 1 }),
        C.courses.createIndex({ id: 1 }, { unique: true }), C.courses.createIndex({ code: 1 }, { unique: true }),
        C.audit.createIndex({ ts: -1 })
      ]);
      const counts = await C.students.aggregate([{ $group: { _id: '$courseId', n: { $sum: 1 } } }]).toArray();
      const byCourse = new Map(counts.map(r => [r._id, r.n]));
      await C.courses.updateMany({}, { $set: { _enrolled: 0 } });
      const courses = await C.courses.find({}, { projection: { id: 1 } }).toArray();
      if (courses.length) await C.courses.bulkWrite(courses.map(c => ({
        updateOne: { filter: { id: c.id }, update: { $set: { _enrolled: byCourse.get(c.id) || 0 } } }
      })));
    },
    async close() { await client.close(); },
    async isEmpty() { return (await C.users.countDocuments({}, { limit: 1 })) === 0; },
    async seed(s) {
      await C.courses.insertMany(s.courses.map(x => ({ ...x, _enrolled: s.students.filter(st => st.courseId === x.id).length })));
      await C.students.insertMany(s.students.map(x => ({ ...x })));
      await C.users.insertMany(s.users.map(x => ({ ...x })));
      await this.settings.set(s.settings);
      for (const [kind, rows] of [['user', s.users], ['student', s.students], ['course', s.courses]])
        await C.counters.updateOne({ _id: kind }, { $set: { seq: Math.max(0, ...rows.map(r => r.id)) } }, { upsert: true });
    },

    users: {
      byEmail: email => C.users.findOne({ email: String(email) }, P),
      byId: id => one('users', id),
      all: () => all('users'),
      create: u => insert('users', USER_FIELDS, u),
      update: (id, patch) => update('users', USER_FIELDS, id, patch),
      activeAdminCount: () => C.users.countDocuments({ role: 'admin', active: true })
    },

    students: {
      search: ({ q = '', courseId = null, status = '' } = {}) => {
        const f = {};
        if (q) { const rx = new RegExp(escapeRegex(String(q)), 'i'); f.$or = [{ name: rx }, { roll: rx }, { email: rx }]; }
        if (courseId) f.courseId = Number(courseId);
        if (status) f.status = String(status);
        return all('students', f);
      },
      all: () => all('students'),
      count: () => C.students.countDocuments({}),
      byId: id => one('students', id),
      byCourse: courseId => all('students', { courseId: Number(courseId) }),
      countsByCourse: async () => Object.fromEntries((await C.students.aggregate([{ $group: { _id: '$courseId', n: { $sum: 1 } } }]).toArray()).map(r => [r._id, r.n])),
      emailTaken: (email, exceptId = null) => taken('students', 'email', email, exceptId),
      rollTaken: (roll, exceptId = null) => taken('students', 'roll', roll, exceptId),
      create: async s => {
        const courseId = Number(s.courseId);
        const reserved = await C.courses.findOneAndUpdate(
          { id: courseId, $expr: { $lt: [{ $ifNull: ['$_enrolled', 0] }, '$seats'] } },
          { $inc: { _enrolled: 1 } },
          { returnDocument: 'after' }
        );
        if (!reserved) {
          const e = new Error('Course is full'); e.code = 'COURSE_FULL'; throw e;
        }
        try { return await insert('students', STUDENT_FIELDS, s); }
        catch (e) { await C.courses.updateOne({ id: courseId }, { $inc: { _enrolled: -1 } }); throw e; }
      },
      update: async (id, patch) => {
        const existing = await one('students', id);
        const set = pick(patch, STUDENT_FIELDS);
        const newCourseId = set.courseId === undefined ? existing.courseId : Number(set.courseId);
        if (existing && Number(existing.courseId) !== newCourseId) {
          const reserved = await C.courses.findOneAndUpdate(
            { id: newCourseId, $expr: { $lt: [{ $ifNull: ['$_enrolled', 0] }, '$seats'] } },
            { $inc: { _enrolled: 1 } },
            { returnDocument: 'after' }
          );
          if (!reserved) {
            const e = new Error('Course is full'); e.code = 'COURSE_FULL'; throw e;
          }
          try {
            await C.students.updateOne({ id: Number(id) }, { $set: set });
            await C.courses.updateOne({ id: Number(existing.courseId) }, { $inc: { _enrolled: -1 } });
          } catch (e) {
            await C.courses.updateOne({ id: newCourseId }, { $inc: { _enrolled: -1 } });
            throw e;
          }
          return one('students', id);
        }
        return update('students', STUDENT_FIELDS, id, patch);
      },
      remove: async id => {
        const student = await one('students', id);
        if (student) await C.courses.updateOne({ id: Number(student.courseId) }, { $inc: { _enrolled: -1 } });
        await C.students.deleteOne({ id: Number(id) });
      }
    },

    courses: {
      all: () => all('courses'),
      byId: id => one('courses', id),
      codeTaken: (code, exceptId = null) => taken('courses', 'code', code, exceptId),
      create: c => insert('courses', COURSE_FIELDS, c),
      update: (id, patch) => update('courses', COURSE_FIELDS, id, patch),
      remove: async id => { await C.courses.deleteOne({ id: Number(id) }); }
    },

    settings: {
      get: async () => { const s = await C.settings.findOne({ _id: 'main' }, P); return { college: s?.college ?? '', academicYear: s?.academicYear ?? '' }; },
      set: async s => {
        const doc = { college: String(s.college), academicYear: String(s.academicYear) };
        await C.settings.replaceOne({ _id: 'main' }, { _id: 'main', ...doc }, { upsert: true });
        return doc;
      }
    },

    audit: {
      add: async e => { await C.audit.insertOne({ ...e }); },
      recent: async (limit = 200) => C.audit.find({}, P).sort({ ts: -1 }).limit(Math.max(1, Math.min(1000, Math.trunc(Number(limit)) || 200))).toArray()
    }
  };
}
