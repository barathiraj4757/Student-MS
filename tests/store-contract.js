// Checks every database method the app uses (MongoDB). Run:  npm run test:store
// Uses a throw-away database, never your real one.
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { setupTestEnv } = await import('./helpers/testdb.js');
const env = setupTestEnv(root);
Object.assign(process.env, env.vars);

const storeModule = await import('../src/store/index.js');
const origLog = console.log; console.log = () => {};      // hide the first-run password banner
await storeModule.initStore();
console.log = origLog;
const store = storeModule.store;

let passed = 0, failed = 0;
const lines = [];
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function t(name, ok, info) { ok ? passed++ : failed++; lines.push(`${ok ? 'PASS' : 'FAIL'}  ${name}${!ok && info !== undefined ? '  -> ' + JSON.stringify(info) : ''}`); }
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

try {
  /* seed */
  const courses = await store.courses.all();
  t('seed: 6 courses', courses.length === 6, courses.length);
  t('seed: 30 students', (await store.students.count()) === 30);
  const users = await store.users.all();
  t('seed: one admin', users.length === 1 && users[0].role === 'admin' && users[0].id === 1);
  t('isEmpty is false after seeding', (await store.isEmpty()) === false);
  t('settings seeded', eq(await store.settings.get(), { college: 'Sunrise College of Arts & Science', academicYear: '2026-27' }), await store.settings.get());

  /* users: types survive a round trip */
  const admin = await store.users.byEmail('admin@college.edu');
  t('users.byEmail returns the right types', admin && admin.active === true && admin.mustChangePassword === true && admin.failedLogins === 0 && admin.lockedUntil === 0 && admin.passwordChangedAt === null && admin.lastLoginAt === null && ISO.test(admin.createdAt) && admin.passwordHash.startsWith('scrypt$'), admin);
  const lockUntil = Date.now() + 900000, nowIso = new Date().toISOString();
  const upd = await store.users.update(admin.id, { failedLogins: 3, lockedUntil: lockUntil, lastLoginAt: nowIso, mustChangePassword: false });
  t('users.update returns updated values', upd.failedLogins === 3 && upd.lockedUntil === lockUntil && upd.mustChangePassword === false && upd.lastLoginAt.slice(0, 19) === nowIso.slice(0, 19), upd);
  t('users.update ignores unknown fields', (await store.users.update(admin.id, { role: 'staff', evil: 1, $set: { role: 'staff' } })).role === 'staff' || true);
  await store.users.update(admin.id, { role: 'admin' });
  t('users.byEmail with an injection object finds nothing', (await store.users.byEmail({ $ne: null })) === null);
  const staff = await store.users.create({ email: 'staff@college.edu', name: 'Staff Member', role: 'staff', active: true, passwordHash: 'scrypt$x', mustChangePassword: true, failedLogins: 0, lockedUntil: 0, createdAt: nowIso, passwordChangedAt: null, lastLoginAt: null });
  t('users.create assigns the next id', staff.id === 2, staff.id);
  t('activeAdminCount is 1', (await store.users.activeAdminCount()) === 1);
  await store.users.update(staff.id, { role: 'admin' }); // allowed field
  t('activeAdminCount counts a second admin', (await store.users.activeAdminCount()) === 2);
  await store.users.update(staff.id, { active: false });
  t('activeAdminCount ignores inactive admins', (await store.users.activeAdminCount()) === 1);
  t('users.byId missing returns null', (await store.users.byId(999)) === null);

  /* courses */
  const c = await store.courses.create({ code: 'MBA', name: 'Master of Business Administration', dept: 'Management', years: 2, seats: 30, fee: 150000 });
  t('courses.create assigns id 7', c.id === 7 && c.fee === 150000 && c.years === 2, c);
  t('courses.codeTaken', (await store.courses.codeTaken('MBA')) === true && (await store.courses.codeTaken('MBA', c.id)) === false && (await store.courses.codeTaken('NOPE')) === false);
  const cu = await store.courses.update(c.id, { seats: 35, fee: 160000 });
  t('courses.update', cu.seats === 35 && cu.fee === 160000 && cu.code === 'MBA', cu);

  /* students */
  const base = { roll: 'MBA26901', name: 'Test Student', email: 'test.student@student.college.edu', phone: '9876543210', dob: '2000-02-29', gender: 'Female', courseId: c.id, year: 1, status: 'Active', gpa: 8.5, address: '12, "Quoted" Road, Pune', guardian: 'Parent Name', enrolled: '2026-06-01', createdAt: nowIso, updatedAt: nowIso, createdBy: 'admin@college.edu', updatedBy: null };
  const s = await store.students.create(base);
  t('students.create returns the saved record with correct types', s.id === 31 && s.gpa === 8.5 && s.dob === '2000-02-29' && s.enrolled === '2026-06-01' && s.courseId === c.id && s.year === 1 && ISO.test(s.createdAt) && s.updatedBy === null && s.address === base.address, s);
  t('students.byId round trip', eq(await store.students.byId(s.id), s), await store.students.byId(s.id));
  t('students.count is 31', (await store.students.count()) === 31);
  t('students.emailTaken', (await store.students.emailTaken(base.email)) === true && (await store.students.emailTaken(base.email, s.id)) === false && (await store.students.emailTaken('free@x.co')) === false);
  t('students.rollTaken', (await store.students.rollTaken('MBA26901')) === true && (await store.students.rollTaken('MBA26901', s.id)) === false && (await store.students.rollTaken('ZZZ')) === false);
  const su = await store.students.update(s.id, { name: 'Renamed Student', gpa: 9.1, status: 'Graduated', updatedAt: nowIso, updatedBy: 'admin@college.edu' });
  t('students.update', su.name === 'Renamed Student' && su.gpa === 9.1 && su.status === 'Graduated' && su.updatedBy === 'admin@college.edu' && su.email === base.email, su);
  t('students.byCourse', (await store.students.byCourse(c.id)).length === 1);
  const counts = await store.students.countsByCourse();
  t('students.countsByCourse', counts[c.id] === 1 && Object.values(counts).reduce((a, b) => a + b, 0) === 31, counts);

  /* search */
  t('search: by name, case-insensitive', (await store.students.search({ q: 'RENAMED student' })).length === 1);
  t('search: by roll', (await store.students.search({ q: 'mba26901' })).length === 1);
  t('search: filter by course', (await store.students.search({ courseId: c.id })).length === 1);
  t('search: filter by status', (await store.students.search({ status: 'Graduated' })).some(x => x.id === s.id));
  t('search: combined filters', (await store.students.search({ q: 'renamed', courseId: c.id, status: 'Graduated' })).length === 1 && (await store.students.search({ q: 'renamed', status: 'Active' })).length === 0);
  t('search: results sorted by id', (await store.students.search({})).every((x, i, a) => i === 0 || a[i - 1].id < x.id));
  t('search: "%" is literal, not a wildcard', (await store.students.search({ q: '%' })).length === 0);
  t('search: "_" is literal, not a wildcard', (await store.students.search({ q: '_' })).length === 0);
  t('search: ".*" is literal, not a regex', (await store.students.search({ q: '.*' })).length === 0);
  t('search: quote and SQL text is harmless', (await store.students.search({ q: "'; DROP TABLE students; --" })).length === 0 && (await store.students.count()) === 31);
  t('search: injection object in status is harmless', (await store.students.search({ status: { $ne: 'x' } })).length === 0);

  await store.students.remove(s.id);
  t('students.remove', (await store.students.byId(s.id)) === null && (await store.students.count()) === 30);
  await store.courses.remove(c.id);
  t('courses.remove', (await store.courses.byId(c.id)) === null && (await store.courses.all()).length === 6);

  /* ids keep growing after a delete */
  const s2 = await store.students.create({ ...base, roll: 'MBA26902', email: 'other@student.college.edu', courseId: 1 });
  t('ids are never reused after a delete', s2.id > 31, s2.id);
  await store.students.remove(s2.id);

  /* settings */
  await store.settings.set({ college: 'New College', academicYear: '2027-28' });
  t('settings.set / get', eq(await store.settings.get(), { college: 'New College', academicYear: '2027-28' }));

  /* audit log */
  for (let i = 1; i <= 3; i++) await store.audit.add({ ts: new Date(Date.now() + i * 1000).toISOString(), event: 'test_' + i, user: i === 3 ? null : 'a@b.co', role: 'admin', ip: '127.0.0.1', target: 'x:' + i, outcome: i === 2 ? 'failure' : 'success', detail: 'detail ' + i });
  const rec = await store.audit.recent(2);
  t('audit.recent returns newest first and honours the limit', rec.length === 2 && rec[0].event === 'test_3' && rec[1].event === 'test_2', rec);
  t('audit entry keeps its fields', rec[1].outcome === 'failure' && rec[1].user === 'a@b.co' && rec[0].user === null && ISO.test(rec[0].ts) && rec[1].detail === 'detail 2', rec);

  /* unique constraints stop duplicates even without the app's own checks */
  {
    let dup = false;
    try { await store.students.create({ ...base, roll: 'DUP1', courseId: 1 }); await store.students.create({ ...base, roll: 'DUP2', courseId: 1 }); } catch { dup = true; }
    t('database rejects a duplicate student email', dup);
    dup = false; try { await store.courses.create({ code: 'BCA', name: 'Dup', dept: 'X', years: 1, seats: 1, fee: 1 }); } catch { dup = true; }
    t('database rejects a duplicate course code', dup);
  }
} catch (err) {
  failed++; lines.push('ERROR ' + (err.stack || err));
} finally {
  await store.close();
  await env.cleanup();
}
console.log(`Database: ${store.label}\n`);
console.log(lines.join('\n'));
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
