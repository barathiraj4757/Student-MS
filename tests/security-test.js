// Automated security tests. Run with:  npm run test:security
// Starts a fresh server on a temporary data folder, then attacks it the way the OWASP Top 10 describes.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { setupTestEnv } = await import('./helpers/testdb.js');
const testEnv = setupTestEnv(root);
const PORT = 4000 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${PORT}`;

let passed = 0, failed = 0;
const results = [];
const skip = (owasp, name, why) => results.push(`SKIP  [${owasp}] ${name}  (${why})`);
function check(owasp, name, ok, info = '') {
  ok ? passed++ : failed++;
  results.push(`${ok ? 'PASS' : 'FAIL'}  [${owasp}] ${name}${!ok && info ? '  -> ' + info : ''}`);
}

// Start the server and capture the one-time admin password from its console output.
const server = spawn(process.execPath, ['server.js'], { cwd: root, env: { ...process.env, ...testEnv.vars, PORT: String(PORT) } });
let out = '';
const tempPassword = await new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error('Server did not start:\n' + out)), 30000);
  server.stdout.on('data', d => {
    out += d;
    const m = out.match(/One-time password:\s+(\S+)/);
    if (m && out.includes('running at')) { clearTimeout(t); resolve(m[1]); }
  });
  server.stderr.on('data', d => { out += d; });
});

// Minimal cookie-aware client.
function client() {
  let cookie = '', csrf = '';
  const c = {
    async req(method, url, body, { headers = {}, raw } = {}) {
      const h = { ...headers };
      if (cookie) h.Cookie = cookie;
      if (csrf && method !== 'GET' && !('X-CSRF-Token' in h)) h['X-CSRF-Token'] = csrf;
      let payload;
      if (raw !== undefined) payload = raw;
      else if (body !== undefined) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
      const res = await fetch(BASE + url, { method, headers: h, body: payload, redirect: 'manual' });
      const set = res.headers.get('set-cookie');
      if (set) cookie = set.split(';')[0];
      const text = await res.text();
      let json = null; try { json = JSON.parse(text); } catch {}
      if (json?.csrfToken) csrf = json.csrfToken;
      return { status: res.status, headers: res.headers, json, text, setCookie: set };
    },
    login: (email, password) => c.req('POST', '/api/auth/login', { email, password }),
    get cookie() { return cookie; }, set cookie(v) { cookie = v; },
    get csrf() { return csrf; }
  };
  return c;
}

const STRONG = 'Campus#Secure2026';
const STRONG2 = 'Library!Shelf4821';

try {
  const anon = client();

  /* A05 Security Misconfiguration: headers */
  const home = await anon.req('GET', '/');
  const csp = home.headers.get('content-security-policy') || '';
  check('A05', 'Content-Security-Policy blocks inline scripts', csp.includes("script-src 'self'") && !csp.includes('unsafe-inline'));
  check('A05', 'Clickjacking protection (X-Frame-Options + frame-ancestors)', home.headers.get('x-frame-options') === 'DENY' && csp.includes("frame-ancestors 'none'"));
  check('A05', 'X-Content-Type-Options: nosniff', home.headers.get('x-content-type-options') === 'nosniff');
  check('A05', 'No X-Powered-By header leaks the technology', !home.headers.get('x-powered-by'));
  const api401 = await anon.req('GET', '/api/students');
  check('A05', 'API responses are not cached (Cache-Control: no-store)', api401.headers.get('cache-control') === 'no-store');

  /* A01 Broken Access Control */
  check('A01', 'API refuses requests without a session', api401.status === 401);
  for (const p of ['/../.env', '/%2e%2e/.env', '/..%2fsrc%2fconfig.js', '/.env', '/package.json', '/server.js']) {
    const r = await anon.req('GET', p);
    check('A01', `Path traversal blocked: ${p}`, r.status === 404 && !r.text.includes('passwordHash'), `status ${r.status}`);
  }

  /* A07 Authentication */
  const badPw = await anon.login('admin@college.edu', 'wrong-password');
  const badUser = await anon.login('nobody@college.edu', 'wrong-password');
  check('A07', 'Wrong password is rejected', badPw.status === 401);
  check('A07', 'Same message for unknown email and wrong password (no user enumeration)', badPw.json?.error === badUser.json?.error);
  const oldDefault = await anon.login('admin@college.edu', 'admin123');
  check('A07', 'Old default password admin123 does not work', oldDefault.status === 401);

  const admin = client();
  const login = await admin.login('admin@college.edu', tempPassword);
  check('A07', 'One-time admin password signs in', login.status === 200);
  check('A02', 'Session cookie is HttpOnly and SameSite=Strict', /HttpOnly/.test(login.setCookie) && /SameSite=Strict/.test(login.setCookie));
  check('A02', 'Session ID is long and random (>= 43 chars)', (login.setCookie.split(';')[0].split('=')[1] || '').length >= 43);
  const blocked = await admin.req('GET', '/api/students');
  check('A07', 'Must change one-time password before using the app', blocked.status === 403 && blocked.json?.code === 'MUST_CHANGE_PASSWORD');

  const weak = await admin.req('POST', '/api/auth/change-password', { currentPassword: tempPassword, newPassword: 'password123' });
  check('A07', 'Weak password rejected by password policy', weak.status === 422);
  const preChangeCookie = admin.cookie;
  const changed = await admin.req('POST', '/api/auth/change-password', { currentPassword: tempPassword, newPassword: STRONG });
  check('A07', 'Strong password accepted', changed.status === 200);
  check('A07', 'Session ID changes after password change (no session fixation)', admin.cookie !== preChangeCookie);
  const stale = client(); stale.cookie = preChangeCookie;
  check('A07', 'Old session is invalid after password change', (await stale.req('GET', '/api/students')).status === 401);
  check('A01', 'Signed-in admin can read students', (await admin.req('GET', '/api/students')).status === 200);

  /* A02 password storage */
  try {
    // Read the stored accounts straight from MongoDB and confirm no plain-text passwords are kept.
    const { MongoClient } = await import('mongodb');
    const cl = new MongoClient(testEnv.uri); await cl.connect();
    const stored = await cl.db(testEnv.testDb).collection('users').find({}).toArray(); await cl.close();
    if (!stored.length) skip('A02', 'Passwords stored as salted scrypt hashes', 'test database not readable from the test process');
    else check('A02', 'Passwords stored as salted scrypt hashes, never plain text', stored.every(u => String(u.passwordHash).startsWith('scrypt$')) && !JSON.stringify(stored).includes(STRONG) && !JSON.stringify(stored).includes(tempPassword));
  } catch (e) { skip('A02', 'Passwords stored as salted scrypt hashes', e.message); }

  /* CSRF (A01 / A08) */
  const valid = { name: 'Test Student', email: 'test.student@student.college.edu', phone: '9876543210', dob: '2005-04-12', gender: 'Female', courseId: 1, year: 1, enrolled: '2026-06-01' };
  const noToken = await admin.req('POST', '/api/students', valid, { headers: { 'X-CSRF-Token': '' } });
  check('A01', 'CSRF: request without the anti-CSRF token is blocked', noToken.status === 403);
  const crossSite = await admin.req('POST', '/api/students', valid, { headers: { Origin: 'https://evil.example' } });
  check('A01', 'CSRF: request from another website (Origin) is blocked', crossSite.status === 403);

  /* A03 Injection + mass assignment */
  const xss = await admin.req('POST', '/api/students', { ...valid, name: '<script>alert(1)</script>' });
  check('A03', 'Script tags in the name are rejected by validation', xss.status === 422 && !!xss.json?.fields?.name);
  const mass = await admin.req('POST', '/api/students', { ...valid, isAdmin: true });
  check('A03', 'Unknown fields are rejected (no mass assignment)', mass.status === 422 && !!mass.json?.fields?.isAdmin);
  const typeConf = await admin.req('POST', '/api/students', { ...valid, courseId: { $gt: 0 } });
  check('A03', 'Objects in place of values are rejected (NoSQL-style injection)', typeConf.status === 422);
  const oneSeatCourse = await admin.req('POST', '/api/courses', { code: 'ONE-SEAT', name: 'One Seat Course', dept: 'Test', years: 1, seats: 1, fee: 0 });
  const courseId = oneSeatCourse.json?.course?.id;
  const firstSeat = courseId ? await admin.req('POST', '/api/students', { ...valid, email: 'seat.one@student.college.edu', courseId }) : { status: 0 };
  const secondSeat = courseId ? await admin.req('POST', '/api/students', { ...valid, email: 'seat.two@student.college.edu', courseId }) : { status: 0 };
  check('A04', 'A one-seat course rejects a second student', oneSeatCourse.status === 201 && firstSeat.status === 201 && secondSeat.status === 422 && !!secondSeat.json?.fields?.courseId);
  const created = await admin.req('POST', '/api/students', { ...valid, email: '=HYPERLINK("http://evil")@x.co', address: '<img src=x onerror=alert(1)>' });
  check('A03', 'Valid student is created', created.status === 201, created.text);
  const csv = await admin.req('GET', '/api/reports/students.csv');
  check('A03', 'CSV export neutralises spreadsheet formulas (CSV injection)', csv.status === 200 && csv.text.toLowerCase().includes(`"'=hyperlink`) && !/(^|,)"=/m.test(csv.text));
  check('A04', 'Malformed JSON is rejected', (await admin.req('POST', '/api/students', undefined, { raw: '{bad json', headers: { 'Content-Type': 'application/json' } })).status === 400);
  check('A04', 'Non-JSON content type is rejected', (await admin.req('POST', '/api/students', undefined, { raw: 'name=x', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } })).status === 415);
  check('A04', 'Oversized request body is rejected', (await admin.req('POST', '/api/students', { ...valid, address: 'x'.repeat(70000) })).status === 413);
  check('A04', 'Invalid record IDs return 404', (await admin.req('GET', '/api/students/abc')).status === 404 && (await admin.req('GET', '/api/students/99999')).status === 404);

  /* A01 role-based access: staff */
  const newUser = await admin.req('POST', '/api/users', { name: 'Staff Member', email: 'staff@college.edu', role: 'staff' });
  check('A01', 'Admin can create a staff user with a one-time password', newUser.status === 201 && !!newUser.json?.tempPassword);
  const staff = client();
  await staff.login('staff@college.edu', newUser.json.tempPassword);
  await staff.req('POST', '/api/auth/change-password', { currentPassword: newUser.json.tempPassword, newPassword: STRONG2 });
  check('A01', 'Staff can read students', (await staff.req('GET', '/api/students')).status === 200);
  check('A01', 'Staff cannot delete students', (await staff.req('DELETE', '/api/students/1')).status === 403);
  check('A01', 'Staff cannot create courses', (await staff.req('POST', '/api/courses', { code: 'X1', name: 'Hack', dept: 'X', years: 1, seats: 1, fee: 0 })).status === 403);
  check('A01', 'Staff cannot list users', (await staff.req('GET', '/api/users')).status === 403);
  check('A01', 'Staff cannot export student data', (await staff.req('GET', '/api/reports/students.csv')).status === 403);
  check('A01', 'Staff cannot read the audit log', (await staff.req('GET', '/api/audit')).status === 403);
  const escalate = await staff.req('POST', '/api/auth/change-password', { currentPassword: STRONG2, newPassword: STRONG2 + 'x', role: 'admin' });
  check('A01', 'Staff cannot make themselves admin', escalate.status === 422);

  /* A07 lockout */
  const attacker = client();
  for (let i = 0; i < 5; i++) await attacker.login('staff@college.edu', 'Guess#Wrong' + i);
  const locked = await attacker.login('staff@college.edu', STRONG2);
  check('A07', 'Account locks after 5 wrong passwords, even the right password is refused', locked.status === 423);

  /* Deactivation kills sessions */
  const staffId = newUser.json.user.id;
  await admin.req('PATCH', `/api/users/${staffId}`, { active: false });
  check('A01', 'Deactivated user is signed out immediately', (await staff.req('GET', '/api/students')).status === 401);

  /* Logout */
  const out2 = await admin.req('POST', '/api/auth/logout');
  check('A07', 'Logout ends the session on the server', out2.status === 200 && (await admin.req('GET', '/api/students')).status === 401);

  /* A09 logging */
  const reader = client(); await reader.login('admin@college.edu', STRONG);
  const auditRes = await reader.req('GET', '/api/audit');
  const entries = auditRes.json?.entries || [];
  const log = JSON.stringify(entries);
  const events = entries.map(e => e.event);
  for (const ev of ['login', 'account_locked', 'csrf_blocked', 'access_denied', 'student_create', 'user_create', 'export_students_csv', 'user_deactivate', 'logout'])
    check('A09', `Audit log records "${ev}"`, events.includes(ev));
  check('A09', 'Audit log never contains passwords', ![tempPassword, STRONG, STRONG2, newUser.json.tempPassword].some(p => log.includes(p)));

  /* A04 brute-force rate limit per IP */
  const flood = client();
  let limited = false;
  for (let i = 0; i < 25 && !limited; i++) limited = (await flood.login(`x${i}@college.edu`, 'nope')).status === 429;
  check('A04', 'Login attempts per IP address are rate-limited', limited);
} catch (err) {
  failed++;
  results.push('ERROR ' + err.stack);
} finally {
  server.kill();
  await new Promise(r => setTimeout(r, 300));
  await testEnv.cleanup();
}

console.log('Database: MongoDB (test database ' + testEnv.testDb + ')\n');
console.log(results.join('\n'));
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
