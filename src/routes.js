// API routes. Every route declares who may call it (deny by default) (A01 Broken Access Control).
// All data access goes through `store`, which talks to MongoDB.
import { store } from './store/index.js';
import { config } from './config.js';
import { validate, schemas, parseId } from './validate.js';
import { audit, readAudit } from './audit.js';
import {
  hashPassword, verifyPassword, DUMMY_HASH, checkPasswordPolicy, generateTempPassword, RateLimiter
} from './security.js';
import { createSession, destroySession, destroyUserSessions, sessionCookie } from './sessions.js';

export class HttpError extends Error {
  constructor(status, message, extra = {}) { super(message); this.status = status; this.extra = extra; }
}

const ROLES = { ANY: ['admin', 'staff'], ADMIN: ['admin'] };
const loginIpLimiter = new RateLimiter(config.login.ipWindowMs, config.login.ipMaxAttempts);
setInterval(() => loginIpLimiter.sweep(), 60_000).unref();

/* ---------- helpers ---------- */
const publicUser = u => ({ id: u.id, email: u.email, name: u.name, role: u.role, mustChangePassword: !!u.mustChangePassword });

function check(body, schema, opts) {
  const r = validate(body, schema, opts);
  if (r.errors) throw new HttpError(422, 'Some fields need fixing.', { fields: r.errors });
  return r.value;
}

const found = (item, what) => { if (!item) throw new HttpError(404, `${what} not found.`); return item; };
const fieldError = fields => new HttpError(422, 'Some fields need fixing.', { fields });

// Only expose the fields a list view needs (data minimisation, A01/A02).
const studentSummary = s => ({
  id: s.id, roll: s.roll, name: s.name, email: s.email, courseId: s.courseId,
  year: s.year, gpa: s.gpa, status: s.status, enrolled: s.enrolled
});

async function generateRoll(c) {
  const yy = String(new Date().getFullYear()).slice(2);
  let n = (await store.students.count()) + 101, roll;
  do { roll = `${c.code.split('-')[0]}${yy}${n++}`; } while (await store.students.rollTaken(roll));
  return roll;
}

// Prevent CSV/formula injection when the export is opened in Excel (OWASP CSV Injection).
function csvCell(v) {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

/* ---------- route table ---------- */
export const routes = [];
const route = (method, path, roles, handler, opts = {}) => {
  const keys = [];
  const re = new RegExp('^' + path.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
  routes.push({ method, re, keys, roles, handler, ...opts });
};

/* ===== Authentication ===== */
route('POST', '/api/auth/login', null, async ({ body, ip, res }) => {
  const limit = loginIpLimiter.hit(ip);
  if (!limit.allowed) {
    audit('login', { ip, outcome: 'blocked', detail: 'IP rate limit' });
    res.setHeader('Retry-After', String(limit.retryAfterSec));
    throw new HttpError(429, 'Too many sign-in attempts from this network. Try again in a few minutes.');
  }
  const { email, password } = check(body, schemas.login);
  const user = await store.users.byEmail(email);
  const now = Date.now();

  if (user && user.lockedUntil > now) {
    verifyPassword(password, DUMMY_HASH); // keep timing consistent
    audit('login', { user, ip, outcome: 'blocked', detail: 'account locked' });
    throw new HttpError(423, 'This account is temporarily locked after too many failed attempts. Try again later or ask an administrator.');
  }

  const ok = verifyPassword(password, user ? user.passwordHash : DUMMY_HASH);
  if (!user || !ok || !user.active) {
    if (user && !ok) {
      const failed = (user.failedLogins || 0) + 1;
      if (failed >= config.login.maxFailures) {
        await store.users.update(user.id, { failedLogins: 0, lockedUntil: now + config.login.lockoutMs });
        audit('account_locked', { user, ip, outcome: 'failure', detail: `${config.login.maxFailures} failed attempts` });
      } else {
        await store.users.update(user.id, { failedLogins: failed });
      }
    }
    audit('login', { user: user || { email, role: 'unknown' }, ip, outcome: 'failure', detail: !user ? 'unknown email' : !ok ? 'wrong password' : 'inactive account' });
    // Same message for every case so attackers can't tell which emails exist (A07).
    throw new HttpError(401, 'Email or password is incorrect.');
  }

  await store.users.update(user.id, { failedLogins: 0, lockedUntil: 0, lastLoginAt: new Date().toISOString() });
  loginIpLimiter.reset(ip);
  // New session ID on every login prevents session fixation (A07).
  const sid = createSession(user.id);
  res.setHeader('Set-Cookie', sessionCookie(sid, Math.floor(config.session.absoluteMs / 1000)));
  audit('login', { user, ip });
  return { user: publicUser(user), csrfToken: null, _sid: sid };
}, { public: true });

route('POST', '/api/auth/logout', ROLES.ANY, ({ sid, user, ip, res }) => {
  destroySession(sid);
  res.setHeader('Set-Cookie', sessionCookie('', 0));
  audit('logout', { user, ip });
  return { ok: true };
}, { allowWhenMustChange: true });

route('GET', '/api/auth/me', ROLES.ANY, async ({ user, session }) => ({
  user: publicUser(user), csrfToken: session.csrf, settings: await store.settings.get()
}), { allowWhenMustChange: true });

route('POST', '/api/auth/change-password', ROLES.ANY, async ({ body, user, ip, res }) => {
  const { currentPassword, newPassword } = check(body, schemas.changePassword);
  if (!verifyPassword(currentPassword, user.passwordHash)) {
    audit('password_change', { user, ip, outcome: 'failure', detail: 'wrong current password' });
    throw fieldError({ currentPassword: 'Current password is incorrect.' });
  }
  const problems = checkPasswordPolicy(newPassword, user.email);
  if (verifyPassword(newPassword, user.passwordHash)) problems.push('Choose a password you haven’t used here before.');
  if (problems.length) throw fieldError({ newPassword: problems.join(' ') });

  await store.users.update(user.id, { passwordHash: hashPassword(newPassword), mustChangePassword: false, passwordChangedAt: new Date().toISOString() });
  // Sign out every other session and issue a fresh session ID for this one.
  destroyUserSessions(user.id);
  const newSid = createSession(user.id);
  res.setHeader('Set-Cookie', sessionCookie(newSid, Math.floor(config.session.absoluteMs / 1000)));
  audit('password_change', { user, ip });
  return { ok: true, _sid: newSid };
}, { allowWhenMustChange: true });

/* ===== Students ===== */
route('GET', '/api/students', ROLES.ANY, async ({ query }) => {
  const [students, total] = await Promise.all([
    store.students.search({
      q: String(query.get('q') || '').slice(0, 80),
      courseId: parseId(query.get('course') || ''),
      status: String(query.get('status') || '').slice(0, 20)
    }),
    store.students.count()
  ]);
  return { students: students.map(studentSummary), total };
});

route('GET', '/api/students/:id', ROLES.ANY, async ({ params }) => ({ student: found(await store.students.byId(parseId(params.id)), 'Student') }));

async function validateStudent(input, existing) {
  const c = await store.courses.byId(input.courseId);
  const fields = {};
  if (!c) fields.courseId = 'Choose a course from the list.';
  else {
    if (input.year > c.years) fields.year = `${c.code} runs for ${c.years} years.`;
    const enrolled = await store.students.byCourse(c.id);
    const occupied = enrolled.filter(s => s.id !== existing?.id).length;
    if (occupied >= c.seats) fields.courseId = `${c.code} has no seats available (${c.seats} ${c.seats === 1 ? 'seat' : 'seats'}).`;
  }
  if (await store.students.emailTaken(input.email, existing?.id)) fields.email = 'Another student already uses this email.';
  if (input.roll && await store.students.rollTaken(input.roll, existing?.id)) fields.roll = 'This roll number is taken.';
  if (Object.keys(fields).length) throw fieldError(fields);
  if (!input.roll) input.roll = existing?.roll || await generateRoll(c);
  return input;
}

route('POST', '/api/students', ROLES.ANY, async ({ body, user, ip }) => {
  const input = await validateStudent(check(body, schemas.student));
  const now = new Date().toISOString();
  let student;
  try {
    student = await store.students.create({ ...input, createdAt: now, updatedAt: now, createdBy: user.email, updatedBy: null });
  } catch (e) {
    if (e.code === 'COURSE_FULL') throw fieldError({ courseId: 'This course has no seats available.' });
    throw e;
  }
  audit('student_create', { user, ip, target: `student:${student.id} ${student.roll}` });
  return { student };
}, { status: 201 });

route('PUT', '/api/students/:id', ROLES.ANY, async ({ body, params, user, ip }) => {
  const s = found(await store.students.byId(parseId(params.id)), 'Student');
  const input = await validateStudent(check(body, schemas.student), s);
  let student;
  try {
    student = await store.students.update(s.id, { ...input, updatedAt: new Date().toISOString(), updatedBy: user.email });
  } catch (e) {
    if (e.code === 'COURSE_FULL') throw fieldError({ courseId: 'This course has no seats available.' });
    throw e;
  }
  audit('student_update', { user, ip, target: `student:${s.id} ${student.roll}` });
  return { student };
});

route('DELETE', '/api/students/:id', ROLES.ADMIN, async ({ params, user, ip }) => {
  const s = found(await store.students.byId(parseId(params.id)), 'Student');
  await store.students.remove(s.id);
  audit('student_delete', { user, ip, target: `student:${s.id} ${s.roll}` });
  return { ok: true };
});

/* ===== Courses ===== */
route('GET', '/api/courses', ROLES.ANY, async () => {
  const [courses, counts] = await Promise.all([store.courses.all(), store.students.countsByCourse()]);
  return { courses: courses.map(c => ({ ...c, enrolled: counts[c.id] || 0 })) };
});

route('GET', '/api/courses/:id', ROLES.ANY, async ({ params }) => ({ course: found(await store.courses.byId(parseId(params.id)), 'Course') }));

route('POST', '/api/courses', ROLES.ADMIN, async ({ body, user, ip }) => {
  const input = check(body, schemas.course);
  if (await store.courses.codeTaken(input.code)) throw fieldError({ code: 'This course code already exists.' });
  const c = await store.courses.create(input);
  audit('course_create', { user, ip, target: `course:${c.id} ${c.code}` });
  return { course: c };
}, { status: 201 });

route('PUT', '/api/courses/:id', ROLES.ADMIN, async ({ body, params, user, ip }) => {
  const c = found(await store.courses.byId(parseId(params.id)), 'Course');
  const input = check(body, schemas.course);
  const fields = {};
  if (await store.courses.codeTaken(input.code, c.id)) fields.code = 'This course code already exists.';
  const enrolled = await store.students.byCourse(c.id);
  if (input.seats < enrolled.length) fields.seats = `${enrolled.length} students are already enrolled.`;
  if (enrolled.some(s => s.year > input.years)) fields.years = 'Some enrolled students are in a later year than this duration.';
  if (Object.keys(fields).length) throw fieldError(fields);
  const course = await store.courses.update(c.id, input);
  audit('course_update', { user, ip, target: `course:${c.id} ${course.code}` });
  return { course };
});

route('DELETE', '/api/courses/:id', ROLES.ADMIN, async ({ params, user, ip }) => {
  const c = found(await store.courses.byId(parseId(params.id)), 'Course');
  const n = (await store.students.byCourse(c.id)).length;
  if (n) throw new HttpError(409, `${n} students are enrolled in ${c.code}. Move or delete them first.`);
  await store.courses.remove(c.id);
  audit('course_delete', { user, ip, target: `course:${c.id} ${c.code}` });
  return { ok: true };
});

/* ===== Reports ===== */
route('GET', '/api/reports/summary', ROLES.ANY, async () => {
  const [S, courses] = await Promise.all([store.students.all(), store.courses.all()]);
  const byId = new Map(courses.map(c => [c.id, c]));
  const count = (fn, keys) => keys.map(k => ({ key: k, count: S.filter(s => fn(s) === k).length }));
  const depts = [...new Set(courses.map(c => c.dept))];
  return {
    total: S.length,
    byStatus: count(s => s.status, ['Active', 'Inactive', 'Graduated', 'Suspended']),
    byYear: count(s => s.year, [1, 2, 3, 4, 5]).filter(x => x.key <= 4 || x.count),
    byDept: count(s => byId.get(s.courseId)?.dept, depts),
    courses: courses.map(c => {
      const st = S.filter(s => s.courseId === c.id), act = st.filter(s => s.status === 'Active').length;
      return { id: c.id, code: c.code, name: c.name, seats: c.seats, enrolled: st.length, active: act,
        avgGpa: st.length ? Number((st.reduce((a, s) => a + s.gpa, 0) / st.length).toFixed(2)) : null, revenue: act * c.fee };
    })
  };
});

route('GET', '/api/reports/students.csv', ROLES.ADMIN, async ({ user, ip, res }) => {
  const [students, courses] = await Promise.all([store.students.all(), store.courses.all()]);
  const code = new Map(courses.map(c => [c.id, c.code]));
  const head = ['Roll No', 'Name', 'Email', 'Phone', 'Course', 'Year', 'CGPA', 'Status', 'Admitted'];
  const rows = students.map(s => [s.roll, s.name, s.email, s.phone, code.get(s.courseId), s.year, s.gpa, s.status, s.enrolled].map(csvCell).join(','));
  audit('export_students_csv', { user, ip, detail: `${rows.length} rows` });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="students.csv"');
  return { raw: '﻿' + [head.map(csvCell).join(','), ...rows].join('\r\n') };
});

/* ===== Settings ===== */
route('PUT', '/api/settings', ROLES.ADMIN, async ({ body, user, ip }) => {
  const settings = await store.settings.set(check(body, schemas.settings));
  audit('settings_update', { user, ip });
  return { settings };
});

/* ===== User management (admin only) ===== */
const userRow = u => ({ ...publicUser(u), active: u.active, lastLoginAt: u.lastLoginAt || null, locked: (u.lockedUntil || 0) > Date.now() });

route('GET', '/api/users', ROLES.ADMIN, async () => ({ users: (await store.users.all()).map(userRow) }));

route('POST', '/api/users', ROLES.ADMIN, async ({ body, user, ip }) => {
  const input = check(body, schemas.newUser);
  if (await store.users.byEmail(input.email)) throw fieldError({ email: 'A user with this email already exists.' });
  const temp = generateTempPassword();
  const u = await store.users.create({ ...input, active: true, passwordHash: hashPassword(temp), mustChangePassword: true,
    failedLogins: 0, lockedUntil: 0, createdAt: new Date().toISOString(), passwordChangedAt: null, lastLoginAt: null });
  audit('user_create', { user, ip, target: `user:${u.id} ${u.email} (${u.role})` });
  // The one-time password is returned once so the admin can hand it over; it is never stored in plain text.
  return { user: userRow(u), tempPassword: temp };
}, { status: 201 });

route('PATCH', '/api/users/:id', ROLES.ADMIN, async ({ body, params, user, ip }) => {
  const u = found(await store.users.byId(parseId(params.id)), 'User');
  const { active } = check(body, schemas.userUpdate);
  if (u.id === user.id) throw new HttpError(409, 'You can’t deactivate your own account.');
  if (!active && u.role === 'admin' && u.active && (await store.users.activeAdminCount()) <= 1)
    throw new HttpError(409, 'At least one active administrator is required.');
  const updated = await store.users.update(u.id, { active });
  if (!active) destroyUserSessions(u.id);
  audit(active ? 'user_activate' : 'user_deactivate', { user, ip, target: `user:${u.id} ${u.email}` });
  return { user: userRow(updated) };
});

route('POST', '/api/users/:id/reset-password', ROLES.ADMIN, async ({ params, user, ip }) => {
  const u = found(await store.users.byId(parseId(params.id)), 'User');
  const temp = generateTempPassword();
  const updated = await store.users.update(u.id, { passwordHash: hashPassword(temp), mustChangePassword: true, failedLogins: 0, lockedUntil: 0 });
  destroyUserSessions(u.id);
  audit('user_password_reset', { user, ip, target: `user:${u.id} ${u.email}` });
  return { user: userRow(updated), tempPassword: temp };
});

/* ===== Audit log (admin only) ===== */
route('GET', '/api/audit', ROLES.ADMIN, async () => ({ entries: await readAudit(300) }));
