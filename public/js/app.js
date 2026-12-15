// Student MS frontend. Talks to the server API; the server makes every security decision.
// Security notes:
//  - Everything shown on screen goes through esc() (output encoding, prevents XSS, A03).
//  - No inline event handlers: the Content-Security-Policy forbids them.
//  - The CSRF token is kept in memory only and sent in the X-CSRF-Token header (A01/A08).
//  - Hiding buttons by role is only for convenience; the server enforces permissions.

const LOGO = '<svg viewBox="0 0 48 48" fill="none" aria-hidden="true"><rect width="48" height="48" rx="12" fill="#2563EB"/><path d="M24 13L11 19.5 24 26l10-5v7.5" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/><path d="M16 23v6c0 2.2 3.6 4 8 4s8-1.8 8-4v-6" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const I = p => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${p}</svg>`;
const ICON = {
  dash: I('<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>'),
  users: I('<circle cx="9" cy="8" r="4"/><path d="M2 21c0-4 3-6 7-6s7 2 7 6"/><path d="M16 4a4 4 0 0 1 0 8M22 21c0-3-2-5-4-5.6"/>'),
  add: I('<circle cx="9" cy="8" r="4"/><path d="M2 21c0-4 3-6 7-6s7 2 7 6M19 8v6M16 11h6"/>'),
  book: I('<path d="M4 4h10a4 4 0 0 1 4 4v12H8a4 4 0 0 1-4-4z"/><path d="M4 16a4 4 0 0 1 4-4h10"/>'),
  plus: I('<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M12 8v8M8 12h8"/>'),
  chart: I('<path d="M3 3v18h18"/><path d="M7 15v3M12 10v8M17 6v12"/>'),
  gear: I('<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>'),
  shield: I('<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>'),
  log: I('<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>'),
  menu: I('<path d="M3 6h18M3 12h18M3 18h18"/>')
};

/* ---------- state ---------- */
const state = { user: null, csrf: null, settings: null, courses: [], notice: '' };
const isAdmin = () => state.user?.role === 'admin';

/* ---------- helpers ---------- */
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
const initials = n => String(n || '?').split(/\s+/).map(w => w[0]).slice(0, 2).join('').toUpperCase();
const inr = n => '₹' + Number(n || 0).toLocaleString('en-IN');
const fmtDate = d => d ? new Date(d.length === 10 ? d + 'T00:00' : d).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' }) : '—';
const fmtTime = d => d ? new Date(d).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : '—';
const courseById = id => state.courses.find(c => c.id === id);
const STATUSES = ['Active', 'Inactive', 'Graduated', 'Suspended'];

function toast(msg, bad = false) {
  const t = document.createElement('div');
  t.className = 'toast' + (bad ? ' bad' : '');
  t.setAttribute('role', 'status');
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3000);
}

function modal(html, onReady) {
  const s = document.createElement('div');
  s.className = 'scrim';
  s.innerHTML = `<div class="modal" role="dialog" aria-modal="true">${html}</div>`;
  document.body.appendChild(s);
  const close = () => s.remove();
  s.addEventListener('click', e => { if (e.target === s || e.target.closest('[data-close]')) close(); });
  onReady?.(s, close);
  (s.querySelector('[data-ok]') || s.querySelector('button'))?.focus();
  return close;
}

function confirmBox(title, text, okLabel, onOk) {
  modal(`<h3>${esc(title)}</h3><p class="muted">${esc(text)}</p><div class="row"><button class="btn" data-close>Cancel</button><button class="btn btn-danger" data-ok>${esc(okLabel)}</button></div>`,
    (s, close) => s.querySelector('[data-ok]').addEventListener('click', () => { close(); onOk(); }));
}

function applyBars(root = document) {
  // Widths are set through the CSSOM (allowed by CSP) instead of inline style attributes.
  root.querySelectorAll('[data-w]').forEach(el => { el.style.width = Math.max(0, Math.min(100, +el.dataset.w)) + '%'; });
}

/* ---------- API client ---------- */
class ApiError extends Error { constructor(status, data) { super(data?.error || 'Request failed.'); this.status = status; this.data = data || {}; } }

async function api(method, url, body) {
  const opts = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (method !== 'GET') {
    opts.headers['X-CSRF-Token'] = state.csrf || '';
    if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  }
  let res;
  try { res = await fetch(url, opts); }
  catch { throw new ApiError(0, { error: 'Can’t reach the server. Check that it’s running.' }); }
  const data = res.headers.get('content-type')?.includes('application/json') ? await res.json() : null;
  if (res.ok) return data;
  if (res.status === 401 && !url.endsWith('/login')) {
    state.user = null; state.csrf = null; state.notice = data?.error || 'Sign in to continue.';
    render();
  } else if (res.status === 403 && data?.code === 'MUST_CHANGE_PASSWORD') {
    state.user.mustChangePassword = true; render();
  }
  throw new ApiError(res.status, data);
}

// Show server validation errors next to their fields.
function showErrors(form, err) {
  form.querySelectorAll('.ferr').forEach(e => { e.textContent = ''; });
  form.querySelectorAll('.input.err').forEach(e => e.classList.remove('err'));
  const fields = err?.data?.fields;
  if (!fields) { toast(err.message, true); return; }
  let first = null;
  for (const [k, msg] of Object.entries(fields)) {
    const el = form.querySelector(`[name="${CSS.escape(k)}"]`);
    if (!el) { toast(msg, true); continue; }
    el.classList.add('err');
    el.setAttribute('aria-invalid', 'true');
    const fe = el.closest('.field')?.querySelector('.ferr');
    if (fe) fe.textContent = msg;
    first ||= el;
  }
  first?.focus();
  toast('Fix the highlighted fields.', true);
}

function formData(form) {
  const out = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    out[el.name] = el.type === 'number' || el.dataset.type === 'int' ? (el.value === '' ? '' : Number(el.value)) : el.value;
  }
  return out;
}

async function submitting(form, fn) {
  const btn = form.querySelector('[type="submit"]');
  btn && (btn.disabled = true);
  try { await fn(); } catch (err) { if (err.status !== 401) showErrors(form, err); }
  finally { btn && (btn.disabled = false); }
}

/* ---------- router ---------- */
const routes = {
  dashboard: dashboard, students: studentsList, 'student-add': studentForm, 'student-edit': studentForm, student: studentDetails,
  courses: coursesList, 'course-add': courseForm, 'course-edit': courseForm, reports: reports,
  account: accountPage, users: usersPage, 'audit-log': auditPage
};
const go = h => { location.hash = h; };

async function render() {
  if (!state.user) return loginPage();
  if (state.user.mustChangePassword) return forcedPasswordPage();
  const raw = location.hash.slice(1);
  const m = raw.match(/^([a-z-]+?)(?:-(\d+))?$/) || [];
  let name = m[1] || '', id = m[2] ? Number(m[2]) : null;
  if (!routes[name] && routes[raw]) { name = raw; id = null; }
  if (!routes[name]) name = 'dashboard';
  try { await routes[name](id, name); }
  catch (err) { if (err.status !== 401 && err.data?.code !== 'MUST_CHANGE_PASSWORD') errorPage(err); }
  window.scrollTo(0, 0);
}
window.addEventListener('hashchange', render);

/* ---------- layout ---------- */
function navItems() {
  const items = [['Overview'], ['dashboard', 'Dashboard', ICON.dash],
    ['Students'], ['students', 'All Students', ICON.users], ['student-add', 'Add Student', ICON.add],
    ['Courses'], ['courses', 'All Courses', ICON.book]];
  if (isAdmin()) items.push(['course-add', 'Add Course', ICON.plus]);
  items.push(['Administration'], ['reports', 'Reports', ICON.chart]);
  if (isAdmin()) items.push(['users', 'Users & Roles', ICON.shield], ['audit-log', 'Audit Log', ICON.log]);
  items.push(['account', 'Settings', ICON.gear]);
  return items;
}

function shell(title, active, body) {
  const u = state.user, s = state.settings || {};
  $('#app').innerHTML = `<div class="shell">
    <aside class="side" id="side">
      <div class="brand">${LOGO}<h1>Student MS</h1></div>
      <nav class="nav" aria-label="Main">${navItems().map(n => n.length === 1 ? `<div class="nav-label">${esc(n[0])}</div>` : `<a href="#${n[0]}" class="${n[0] === active ? 'on' : ''}">${n[2]}${esc(n[1])}</a>`).join('')}</nav>
      <div class="side-foot">${esc(s.college)}<br>Academic year ${esc(s.academicYear)}</div>
    </aside>
    <div class="main">
      <header class="top">
        <button class="btn btn-ghost menu-btn" data-action="menu" aria-label="Open menu">${ICON.menu}</button>
        <h2>${esc(title)}</h2>
        <div class="who"><div class="avatar">${esc(initials(u.name))}</div><span class="name">${esc(u.name)}<span class="role">${esc(u.role)}</span></span>
        <button class="btn btn-sm" data-action="logout">Sign out</button></div>
      </header>
      <main class="content">${body}</main>
    </div></div>`;
  applyBars();
}

function errorPage(err) {
  const title = err.status === 404 ? 'Not found' : err.status === 403 ? 'No access' : 'Something went wrong';
  shell(title, '', `<section class="panel empty"><p>${esc(err.message)}</p><p><a class="btn btn-primary" href="#dashboard">Back to dashboard</a></p></section>`);
}

/* ---------- global click handling (no inline handlers under CSP) ---------- */
document.addEventListener('click', async e => {
  const el = e.target.closest('[data-action]');
  if (!el) { if (!e.target.closest('#side')) $('#side')?.classList.remove('open'); return; }
  const { action, id } = el.dataset;
  if (action === 'menu') { e.stopPropagation(); $('#side').classList.toggle('open'); }
  if (action === 'logout') {
    try { await api('POST', '/api/auth/logout'); } catch {}
    state.user = null; state.csrf = null; state.notice = 'You’ve signed out.'; location.hash = ''; render();
  }
  if (action === 'open') go(el.dataset.href);
  if (action === 'toggle-pw') {
    const input = el.closest('.pw').querySelector('input');
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    el.textContent = show ? 'Hide' : 'Show';
    el.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  }
  if (action === 'copy') {
    const text = el.dataset.text;
    navigator.clipboard?.writeText(text).then(() => toast('Copied')).catch(() => toast('Select the text and copy it manually.'));
  }
  if (action === 'delete-student') deleteStudent(Number(id));
  if (action === 'delete-course') deleteCourse(Number(id));
});

const pwField = (name, label, auto, extra = '') => `<div class="field"><label for="${name}">${label} <span class="req">*</span></label>
  <div class="pw"><input class="input" type="password" id="${name}" name="${name}" autocomplete="${auto}" maxlength="128" required ${extra}><button type="button" data-action="toggle-pw" aria-label="Show password">Show</button></div><div class="ferr"></div></div>`;

/* ---------- login ---------- */
function loginPage() {
  const notice = state.notice; state.notice = '';
  $('#app').innerHTML = `<div class="auth"><form class="auth-card" id="loginForm" novalidate>
    <div class="brand">${LOGO}<h1>Student MS</h1></div>
    <p class="muted">Sign in to the college administration dashboard.</p>
    ${notice ? `<div class="alert info" role="status">${esc(notice)}</div>` : ''}
    <div class="alert" id="loginErr" role="alert" hidden></div>
    <div class="field"><label for="email">Email Address <span class="req">*</span></label>
      <input class="input" type="email" id="email" name="email" autocomplete="username" maxlength="120" required><div class="ferr"></div></div>
    ${pwField('password', 'Password', 'current-password')}
    <button class="btn btn-primary btn-block" type="submit">Sign In</button>
    <p class="muted small">Accounts lock for 15 minutes after 5 wrong passwords. Forgot your password? Ask an administrator to reset it.</p>
  </form></div>`;
  const form = $('#loginForm');
  form.addEventListener('submit', e => {
    e.preventDefault();
    const err = $('#loginErr'); err.hidden = true;
    submitting(form, async () => {
      try {
        const data = await api('POST', '/api/auth/login', formData(form));
        state.user = data.user; state.csrf = data.csrfToken;
        await bootstrap();
        if (!location.hash) location.hash = 'dashboard';
        render();
        toast('Signed in');
      } catch (ex) {
        if (ex.data?.fields) throw ex;
        err.textContent = ex.message; err.hidden = false;
        form.password.value = ''; form.password.focus();
      }
    });
  });
  $('#email').focus();
}

/* ---------- forced password change (first sign-in / after reset) ---------- */
const POLICY = [
  ['len', 'At least 12 characters', p => p.length >= 12],
  ['lower', 'A lowercase letter', p => /[a-z]/.test(p)],
  ['upper', 'An uppercase letter', p => /[A-Z]/.test(p)],
  ['digit', 'A number', p => /\d/.test(p)],
  ['sym', 'A symbol such as ! @ # or %', p => /[^A-Za-z0-9]/.test(p)]
];
const policyList = () => `<ul class="policy" id="policy" aria-live="polite">${POLICY.map(([k, t]) => `<li data-rule="${k}">${t}</li>`).join('')}</ul>`;
function wirePolicy(input) {
  input.addEventListener('input', () => POLICY.forEach(([k, , test]) => $(`[data-rule="${k}"]`).classList.toggle('met', test(input.value))));
}

function passwordFormHtml(id) {
  return `${pwField('currentPassword', 'Current Password', 'current-password')}
    ${pwField('newPassword', 'New Password', 'new-password')}
    ${policyList()}
    ${pwField('confirmPassword', 'Confirm New Password', 'new-password')}`;
}

function wirePasswordForm(form, after) {
  wirePolicy(form.newPassword);
  form.addEventListener('submit', e => {
    e.preventDefault();
    const { currentPassword, newPassword, confirmPassword } = formData(form);
    if (newPassword !== confirmPassword) return showErrors(form, { data: { fields: { confirmPassword: 'Passwords don’t match.' } } });
    submitting(form, async () => {
      const data = await api('POST', '/api/auth/change-password', { currentPassword, newPassword });
      state.csrf = data.csrfToken;
      state.user.mustChangePassword = false;
      form.reset();
      after();
    });
  });
}

function forcedPasswordPage() {
  $('#app').innerHTML = `<div class="auth"><form class="auth-card" id="pwForm" novalidate>
    <div class="brand">${LOGO}<h1>Set a new password</h1></div>
    <div class="alert info">You signed in with a one-time password. Choose your own password to continue.</div>
    ${passwordFormHtml()}
    <button class="btn btn-primary btn-block" type="submit">Save Password</button>
    <button class="btn btn-ghost btn-block" type="button" data-action="logout">Sign out</button>
  </form></div>`;
  const form = $('#pwForm');
  wirePasswordForm(form, async () => { await bootstrap(); toast('Password saved'); go('dashboard'); render(); });
  form.currentPassword.focus();
}

/* ---------- data bootstrap ---------- */
async function bootstrap() {
  const me = await api('GET', '/api/auth/me');
  state.user = me.user; state.csrf = me.csrfToken; state.settings = me.settings;
  if (!state.user.mustChangePassword) await loadCourses();
}
async function loadCourses() { state.courses = (await api('GET', '/api/courses')).courses; }

/* ---------- dashboard ---------- */
async function dashboard() {
  const [{ students, total }, summary] = await Promise.all([api('GET', '/api/students'), api('GET', '/api/reports/summary'), loadCourses()]);
  const active = summary.byStatus.find(x => x.key === 'Active')?.count || 0;
  const seats = state.courses.reduce((a, c) => a + c.seats, 0);
  const avg = students.length ? (students.reduce((a, s) => a + s.gpa, 0) / students.length).toFixed(2) : '0.00';
  const recent = [...students].sort((a, b) => b.enrolled.localeCompare(a.enrolled)).slice(0, 6);
  shell('Dashboard', 'dashboard', `
    <div class="stats">
      <div class="stat"><span class="k">Total Students</span><span class="v">${total}</span><span class="d">${active} currently active</span></div>
      <div class="stat"><span class="k">Courses Offered</span><span class="v">${state.courses.length}</span><span class="d">${new Set(state.courses.map(c => c.dept)).size} departments</span></div>
      <div class="stat"><span class="k">Seat Occupancy</span><span class="v">${seats ? Math.round(total / seats * 100) : 0}%</span><span class="d">${total} of ${seats} seats filled</span></div>
      <div class="stat"><span class="k">Average CGPA</span><span class="v">${avg}</span><span class="d">on a 10-point scale</span></div>
    </div>
    <div class="two">
      <section class="panel"><div class="panel-h"><h3>Recent Admissions</h3><a class="btn btn-sm" href="#students">View all</a></div>
        <div class="tbl-wrap"><table><thead><tr><th>Student</th><th>Course</th><th>Enrolled</th><th>Status</th></tr></thead><tbody>
        ${recent.map(s => `<tr class="clickable" data-action="open" data-href="student-${s.id}"><td><div class="person"><div class="avatar">${esc(initials(s.name))}</div><div><b>${esc(s.name)}</b><small>${esc(s.roll)}</small></div></div></td><td>${esc(courseById(s.courseId)?.code || '—')}</td><td class="tnum">${fmtDate(s.enrolled)}</td><td><span class="pill ${esc(s.status)}">${esc(s.status)}</span></td></tr>`).join('') || '<tr><td colspan="4" class="empty">No students yet.</td></tr>'}
        </tbody></table></div></section>
      <section class="panel"><div class="panel-h"><h3>Enrollment by Course</h3></div><div class="panel-b bars">
        ${state.courses.map(c => `<div class="bar-row" title="${esc(c.name)}"><span>${esc(c.code)}</span><div class="track"><div class="fill" data-w="${c.seats ? c.enrolled / c.seats * 100 : 0}"></div></div><span class="n">${c.enrolled}/${c.seats}</span></div>`).join('') || '<p class="empty">No courses yet.</p>'}
      </div></section>
    </div>
    <div class="toolbar"><a class="btn btn-primary" href="#student-add">Add Student</a>${isAdmin() ? '<a class="btn" href="#course-add">Add Course</a>' : ''}<a class="btn" href="#reports">Open Reports</a></div>`);
}

/* ---------- students ---------- */
let filt = { q: '', course: '', status: '' };
async function studentsList() {
  await loadCourses();
  shell('Students', 'students', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / Students</div>
    <section class="panel">
      <div class="panel-h"><h3>All Students <span class="muted small" id="count"></span></h3><a class="btn btn-primary btn-sm" href="#student-add">Add Student</a></div>
      <div class="panel-b toolbar">
        <input class="input" id="q" type="search" maxlength="80" placeholder="Search name, roll no. or email" value="${esc(filt.q)}" aria-label="Search students">
        <select class="input" id="fc" aria-label="Filter by course"><option value="">All courses</option>${state.courses.map(c => `<option value="${c.id}" ${String(filt.course) === String(c.id) ? 'selected' : ''}>${esc(c.code)}</option>`).join('')}</select>
        <select class="input" id="fs" aria-label="Filter by status"><option value="">All statuses</option>${STATUSES.map(s => `<option ${filt.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
      </div>
      <div class="tbl-wrap"><table><thead><tr><th>Student</th><th>Roll No.</th><th>Course</th><th>Year</th><th>CGPA</th><th>Status</th><th>Actions</th></tr></thead><tbody id="rows"><tr><td colspan="7" class="empty">Loading…</td></tr></tbody></table></div>
    </section>`);
  let timer, seq = 0;
  const draw = async () => {
    const mine = ++seq;
    const qs = new URLSearchParams({ q: filt.q, course: filt.course, status: filt.status });
    const { students, total } = await api('GET', '/api/students?' + qs);
    if (mine !== seq || !$('#rows')) return;
    $('#count').textContent = `· ${students.length} of ${total}`;
    $('#rows').innerHTML = students.map(s => `<tr>
      <td><div class="person"><div class="avatar">${esc(initials(s.name))}</div><div><b>${esc(s.name)}</b><small>${esc(s.email)}</small></div></div></td>
      <td class="tnum">${esc(s.roll)}</td><td>${esc(courseById(s.courseId)?.code || '—')}</td><td class="tnum">Year ${esc(s.year)}</td><td class="tnum">${esc(s.gpa.toFixed(1))}</td>
      <td><span class="pill ${esc(s.status)}">${esc(s.status)}</span></td>
      <td><div class="actions"><a class="btn btn-sm" href="#student-${s.id}">View</a><a class="btn btn-sm" href="#student-edit-${s.id}">Edit</a>${isAdmin() ? `<button class="btn btn-sm link-danger" data-action="delete-student" data-id="${s.id}">Delete</button>` : ''}</div></td></tr>`).join('')
      || '<tr><td colspan="7" class="empty">No students match these filters.</td></tr>';
  };
  $('#q').addEventListener('input', e => { filt.q = e.target.value; clearTimeout(timer); timer = setTimeout(draw, 250); });
  $('#fc').addEventListener('change', e => { filt.course = e.target.value; draw(); });
  $('#fs').addEventListener('change', e => { filt.status = e.target.value; draw(); });
  await draw();
}

function deleteStudent(id) {
  confirmBox('Delete student?', 'This student record will be removed permanently. The deletion is recorded in the audit log.', 'Delete', async () => {
    try { await api('DELETE', `/api/students/${id}`); toast('Student deleted'); location.hash === '#students' ? render() : go('students'); }
    catch (err) { toast(err.message, true); }
  });
}

const fld = (name, label, val, { type = 'text', req = false, ph = '', max = 200, attrs = '' } = {}) =>
  `<div class="field"><label for="${name}">${label}${req ? ' <span class="req">*</span>' : ''}</label><input class="input" id="${name}" name="${name}" type="${type}" value="${esc(val)}" ${ph ? `placeholder="${esc(ph)}"` : ''} ${type === 'text' || type === 'email' || type === 'tel' ? `maxlength="${max}"` : ''} ${req ? 'required' : ''} ${attrs}><div class="ferr"></div></div>`;
const sel = (name, label, options, val, req = true, extra = '') =>
  `<div class="field"><label for="${name}">${label}${req ? ' <span class="req">*</span>' : ''}</label><select class="input" id="${name}" name="${name}" ${extra}>${options.map(([v, t]) => `<option value="${esc(v)}" ${String(v) === String(val) ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select><div class="ferr"></div></div>`;

async function studentForm(id, name) {
  const editing = name === 'student-edit';
  await loadCourses();
  const s = editing ? (await api('GET', `/api/students/${id}`)).student : null;
  const v = s || { name: '', roll: '', email: '', phone: '', dob: '', gender: '', courseId: '', year: 1, status: 'Active', gpa: '', address: '', guardian: '', enrolled: new Date().toISOString().slice(0, 10) };
  shell(editing ? 'Edit Student' : 'Add Student', editing ? 'students' : 'student-add', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / <a href="#students">Students</a> / ${editing ? esc(s.name) : 'Add'}</div>
    <form class="panel" id="sf" novalidate>
      <div class="panel-h"><h3>${editing ? 'Update student details' : 'New student admission'}</h3></div>
      <div class="panel-b grid2">
        ${fld('name', 'Full Name', v.name, { req: true, max: 80 })}
        ${fld('roll', 'Roll Number', v.roll, { ph: 'Leave blank to generate', max: 20 })}
        ${fld('email', 'Email Address', v.email, { type: 'email', req: true, max: 120 })}
        ${fld('phone', 'Phone Number', v.phone, { type: 'tel', req: true, ph: '10-digit mobile number', max: 10, attrs: 'inputmode="numeric" pattern="[6-9][0-9]{9}"' })}
        ${fld('dob', 'Date of Birth', v.dob, { type: 'date', req: true })}
        ${sel('gender', 'Gender', [['', 'Select gender'], ['Male', 'Male'], ['Female', 'Female'], ['Other', 'Other']], v.gender)}
        ${sel('courseId', 'Course', [['', 'Select course'], ...state.courses.map(c => [c.id, `${c.code} · ${c.name}`])], v.courseId, true, 'data-type="int"')}
        ${sel('year', 'Year of Study', [1, 2, 3, 4, 5].map(y => [y, 'Year ' + y]), v.year, true, 'data-type="int"')}
        ${sel('status', 'Status', STATUSES.map(x => [x, x]), v.status, false)}
        ${fld('gpa', 'CGPA', v.gpa, { type: 'number', ph: '0 – 10', attrs: 'step="0.1" min="0" max="10"' })}
        ${fld('enrolled', 'Admission Date', v.enrolled, { type: 'date', req: true })}
        ${fld('guardian', 'Guardian Name', v.guardian, { max: 80 })}
        <div class="field span2"><label for="address">Address</label><textarea class="input" id="address" name="address" maxlength="250">${esc(v.address)}</textarea><div class="ferr"></div></div>
      </div>
      <div class="panel-f"><a class="btn" href="${editing ? '#student-' + s.id : '#students'}">Cancel</a><button class="btn btn-primary" type="submit">${editing ? 'Save Changes' : 'Add Student'}</button></div>
    </form>`);
  const form = $('#sf');
  form.addEventListener('submit', e => {
    e.preventDefault();
    submitting(form, async () => {
      const body = formData(form);
      const { student } = editing ? await api('PUT', `/api/students/${s.id}`, body) : await api('POST', '/api/students', body);
      toast(editing ? 'Changes saved' : 'Student added');
      go('student-' + student.id);
    });
  });
}

async function studentDetails(id) {
  await loadCourses();
  const { student: s } = await api('GET', `/api/students/${id}`);
  const c = courseById(s.courseId);
  const age = s.dob ? Math.floor((Date.now() - new Date(s.dob)) / 3.15576e10) : '—';
  shell('Student Details', 'students', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / <a href="#students">Students</a> / ${esc(s.name)}</div>
    <section class="panel"><div class="panel-b profile">
      <div class="avatar lg">${esc(initials(s.name))}</div>
      <div class="grow"><h2>${esc(s.name)}</h2><p class="muted">${esc(s.roll)} · ${esc(c?.name || 'No course')} · Year ${esc(s.year)}</p></div>
      <span class="pill ${esc(s.status)}">${esc(s.status)}</span>
      <div class="actions"><a class="btn" href="#student-edit-${s.id}">Edit</a>${isAdmin() ? `<button class="btn btn-danger" data-action="delete-student" data-id="${s.id}">Delete</button>` : ''}</div>
    </div></section>
    <div class="two">
      <section class="panel"><div class="panel-h"><h3>Personal Information</h3></div><div class="panel-b"><dl class="dl">
        <div><dt>Email</dt><dd>${esc(s.email)}</dd></div><div><dt>Phone</dt><dd class="tnum">+91 ${esc(s.phone)}</dd></div>
        <div><dt>Date of Birth</dt><dd>${fmtDate(s.dob)} (${age} yrs)</dd></div><div><dt>Gender</dt><dd>${esc(s.gender)}</dd></div>
        <div><dt>Guardian</dt><dd>${esc(s.guardian || '—')}</dd></div><div><dt>Address</dt><dd>${esc(s.address || '—')}</dd></div>
      </dl></div></section>
      <section class="panel"><div class="panel-h"><h3>Academic Record</h3></div><div class="panel-b"><dl class="dl">
        <div><dt>Course</dt><dd>${esc(c?.code || '—')}</dd></div><div><dt>Department</dt><dd>${esc(c?.dept || '—')}</dd></div>
        <div><dt>Year of Study</dt><dd>${esc(s.year)} of ${esc(c?.years || '—')}</dd></div><div><dt>CGPA</dt><dd class="tnum">${esc(s.gpa.toFixed(1))} / 10</dd></div>
        <div><dt>Admitted On</dt><dd>${fmtDate(s.enrolled)}</dd></div><div><dt>Annual Fee</dt><dd class="tnum">${c ? inr(c.fee) : '—'}</dd></div>
        <div><dt>Last Updated</dt><dd>${fmtTime(s.updatedAt)}${s.updatedBy ? ' by ' + esc(s.updatedBy) : ''}</dd></div>
      </dl></div></section>
    </div>`);
}

/* ---------- courses ---------- */
async function coursesList() {
  await loadCourses();
  const depts = new Set(state.courses.map(c => c.dept)).size;
  shell('Courses', 'courses', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / Courses</div>
    <div class="row between"><span class="muted">${state.courses.length} courses across ${depts} departments</span>${isAdmin() ? '<a class="btn btn-primary" href="#course-add">Add Course</a>' : ''}</div>
    <div class="cards">${state.courses.map(c => {
      const p = c.seats ? c.enrolled / c.seats * 100 : 0;
      return `<article class="course"><div><div class="code">${esc(c.code)}</div><h3>${esc(c.name)}</h3></div>
      <div class="meta"><span>${esc(c.dept)}</span><span>${esc(c.years)} years</span><span class="tnum">${inr(c.fee)}/yr</span></div>
      <div><div class="bar-row compact"><div class="track"><div class="fill ${p >= 90 ? 'warn' : ''}" data-w="${p}"></div></div><span class="n">${c.enrolled}/${c.seats}</span></div><small class="muted">seats filled</small></div>
      ${isAdmin() ? `<div class="actions"><a class="btn btn-sm" href="#course-edit-${c.id}">Edit</a><button class="btn btn-sm link-danger" data-action="delete-course" data-id="${c.id}">Delete</button></div>` : ''}</article>`;
    }).join('') || '<p class="empty">No courses yet.</p>'}</div>`);
}

function deleteCourse(id) {
  const c = courseById(id);
  confirmBox('Delete course?', `${c?.code || 'This course'} will be removed.`, 'Delete', async () => {
    try { await api('DELETE', `/api/courses/${id}`); toast('Course deleted'); render(); }
    catch (err) { toast(err.message, true); }
  });
}

async function courseForm(id, name) {
  if (!isAdmin()) return errorPage({ status: 403, message: 'Only administrators can manage courses.' });
  const editing = name === 'course-edit';
  const c = editing ? (await api('GET', `/api/courses/${id}`)).course : null;
  const v = c || { code: '', name: '', dept: '', years: 3, seats: 60, fee: '' };
  shell(editing ? 'Edit Course' : 'Add Course', editing ? 'courses' : 'course-add', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / <a href="#courses">Courses</a> / ${editing ? esc(c.code) : 'Add'}</div>
    <form class="panel" id="cf" novalidate><div class="panel-h"><h3>${editing ? 'Update course' : 'New course'}</h3></div>
      <div class="panel-b grid2">
        ${fld('code', 'Course Code', v.code, { req: true, ph: 'e.g. BCA', max: 12 })}
        ${fld('name', 'Course Name', v.name, { req: true, max: 100 })}
        ${fld('dept', 'Department', v.dept, { req: true, max: 60 })}
        ${sel('years', 'Duration', [1, 2, 3, 4, 5].map(y => [y, `${y} year${y > 1 ? 's' : ''}`]), v.years, true, 'data-type="int"')}
        ${fld('seats', 'Total Seats', v.seats, { type: 'number', req: true, attrs: 'min="1" max="1000" step="1"' })}
        ${fld('fee', 'Annual Fee (₹)', v.fee, { type: 'number', req: true, attrs: 'min="0" step="500"' })}
      </div>
      <div class="panel-f"><a class="btn" href="#courses">Cancel</a><button class="btn btn-primary" type="submit">${editing ? 'Save Changes' : 'Add Course'}</button></div>
    </form>`);
  const form = $('#cf');
  form.addEventListener('submit', e => {
    e.preventDefault();
    submitting(form, async () => {
      const body = formData(form);
      editing ? await api('PUT', `/api/courses/${c.id}`, body) : await api('POST', '/api/courses', body);
      toast(editing ? 'Course updated' : 'Course added');
      go('courses');
    });
  });
}

/* ---------- reports ---------- */
async function reports() {
  const r = await api('GET', '/api/reports/summary');
  const get = (arr, k) => arr.find(x => x.key === k)?.count || 0;
  const totalRev = r.courses.reduce((a, c) => a + c.revenue, 0);
  const barList = (arr, label) => { const max = Math.max(1, ...arr.map(x => x.count)); return `<div class="bars">${arr.map(x => `<div class="bar-row"><span>${esc(label(x.key))}</span><div class="track"><div class="fill" data-w="${x.count / max * 100}"></div></div><span class="n">${x.count}</span></div>`).join('')}</div>`; };
  shell('Reports', 'reports', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / Reports</div>
    <div class="stats">
      <div class="stat"><span class="k">Expected Fee Revenue</span><span class="v">${inr(totalRev)}</span><span class="d">Active students × annual fee</span></div>
      <div class="stat"><span class="k">Graduated</span><span class="v">${get(r.byStatus, 'Graduated')}</span><span class="d">${r.total ? Math.round(get(r.byStatus, 'Graduated') / r.total * 100) : 0}% of all records</span></div>
      <div class="stat"><span class="k">Needs Attention</span><span class="v">${get(r.byStatus, 'Inactive') + get(r.byStatus, 'Suspended')}</span><span class="d">Inactive or suspended</span></div>
    </div>
    <div class="cards">
      <section class="panel"><div class="panel-h"><h3>By Status</h3></div><div class="panel-b">${barList(r.byStatus, k => k)}</div></section>
      <section class="panel"><div class="panel-h"><h3>By Year of Study</h3></div><div class="panel-b">${barList(r.byYear, k => 'Year ' + k)}</div></section>
      <section class="panel"><div class="panel-h"><h3>By Department</h3></div><div class="panel-b">${barList(r.byDept, k => k)}</div></section>
    </div>
    <section class="panel"><div class="panel-h"><h3>Course Summary</h3>${isAdmin() ? '<a class="btn btn-sm" href="/api/reports/students.csv" download>Download students CSV</a>' : ''}</div>
      <div class="tbl-wrap"><table><thead><tr><th>Code</th><th>Course</th><th>Enrolled</th><th>Active</th><th>Seats</th><th>Avg CGPA</th><th>Fee Revenue</th></tr></thead><tbody>
      ${r.courses.map(c => `<tr><td><b>${esc(c.code)}</b></td><td>${esc(c.name)}</td><td class="tnum">${c.enrolled}</td><td class="tnum">${c.active}</td><td class="tnum">${c.seats}</td><td class="tnum">${c.avgGpa ?? '—'}</td><td class="tnum">${inr(c.revenue)}</td></tr>`).join('')}
      </tbody></table></div>
    </section>`);
}

/* ---------- settings / account ---------- */
async function accountPage() {
  const s = state.settings;
  shell('Settings', 'account', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / Settings</div>
    <form class="panel" id="gf" novalidate><div class="panel-h"><h3>Institution</h3>${isAdmin() ? '' : '<span class="muted small">Only administrators can change these.</span>'}</div><div class="panel-b grid2">
      ${fld('college', 'College Name', s.college, { req: true, max: 100, attrs: isAdmin() ? '' : 'disabled' })}
      ${fld('academicYear', 'Academic Year', s.academicYear, { req: true, ph: '2026-27', max: 7, attrs: isAdmin() ? '' : 'disabled' })}
    </div>${isAdmin() ? '<div class="panel-f"><button class="btn btn-primary" type="submit">Save Settings</button></div>' : ''}</form>
    <section class="panel"><div class="panel-h"><h3>Your Account</h3></div><div class="panel-b"><dl class="dl">
      <div><dt>Name</dt><dd>${esc(state.user.name)}</dd></div><div><dt>Email</dt><dd>${esc(state.user.email)}</dd></div><div><dt>Role</dt><dd><span class="pill ${esc(state.user.role)}">${esc(state.user.role)}</span></dd></div>
    </dl></div></section>
    <form class="panel" id="pf" novalidate><div class="panel-h"><h3>Change Password</h3><span class="muted small">Changing it signs you out on every other device.</span></div>
      <div class="panel-b grid2">${passwordFormHtml()}</div>
      <div class="panel-f"><button class="btn btn-primary" type="submit">Update Password</button></div></form>`);
  if (isAdmin()) {
    const gf = $('#gf');
    gf.addEventListener('submit', e => {
      e.preventDefault();
      submitting(gf, async () => { state.settings = (await api('PUT', '/api/settings', formData(gf))).settings; toast('Settings saved'); render(); });
    });
  }
  wirePasswordForm($('#pf'), () => toast('Password updated'));
}

/* ---------- users & roles (admin) ---------- */
function showTempPassword(email, temp) {
  modal(`<h3>One-time password</h3>
    <p class="muted">Give this password to <b>${esc(email)}</b> in person or another safe way. They must change it at first sign-in. It won’t be shown again.</p>
    <div class="secret"><code>${esc(temp)}</code><button class="btn btn-sm" data-action="copy" data-text="${esc(temp)}">Copy</button></div>
    <div class="row"><button class="btn btn-primary" data-close data-ok>Done</button></div>`);
}

async function usersPage() {
  if (!isAdmin()) return errorPage({ status: 403, message: 'Only administrators can manage users.' });
  const { users } = await api('GET', '/api/users');
  shell('Users & Roles', 'users', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / Users & Roles</div>
    <section class="panel"><div class="panel-h"><h3>Who can do what</h3></div><div class="panel-b tbl-wrap"><table>
      <thead><tr><th>Action</th><th>Admin</th><th>Staff</th></tr></thead><tbody>
      <tr><td>View students, courses and reports</td><td>Yes</td><td>Yes</td></tr>
      <tr><td>Add and edit students</td><td>Yes</td><td>Yes</td></tr>
      <tr><td>Delete students</td><td>Yes</td><td>No</td></tr>
      <tr><td>Add, edit and delete courses</td><td>Yes</td><td>No</td></tr>
      <tr><td>Export student data (CSV)</td><td>Yes</td><td>No</td></tr>
      <tr><td>Manage users, settings and the audit log</td><td>Yes</td><td>No</td></tr>
      </tbody></table></div></section>
    <section class="panel"><div class="panel-h"><h3>Accounts</h3></div>
      <div class="tbl-wrap"><table><thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>Actions</th></tr></thead><tbody>
      ${users.map(u => `<tr><td><div class="person"><div class="avatar">${esc(initials(u.name))}</div><div><b>${esc(u.name)}</b><small>${esc(u.email)}</small></div></div></td>
        <td><span class="pill ${esc(u.role)}">${esc(u.role)}</span></td>
        <td>${u.locked ? '<span class="pill blocked">Locked</span>' : u.active ? (u.mustChangePassword ? '<span class="pill blocked">Password not set</span>' : '<span class="pill Active">Active</span>') : '<span class="pill Inactive">Deactivated</span>'}</td>
        <td class="tnum">${fmtTime(u.lastLoginAt)}</td>
        <td>${u.id === state.user.id ? '<span class="muted small">You</span>' : `<div class="actions">
          <button class="btn btn-sm" data-user-reset="${u.id}" data-email="${esc(u.email)}">Reset password</button>
          <button class="btn btn-sm ${u.active ? 'link-danger' : ''}" data-user-toggle="${u.id}" data-active="${u.active}">${u.active ? 'Deactivate' : 'Activate'}</button></div>`}</td></tr>`).join('')}
      </tbody></table></div></section>
    <form class="panel" id="uf" novalidate><div class="panel-h"><h3>Add a user</h3><span class="muted small">They get a one-time password and must set their own at first sign-in.</span></div>
      <div class="panel-b grid2">
        ${fld('name', 'Full Name', '', { req: true, max: 80 })}
        ${fld('email', 'Email Address', '', { type: 'email', req: true, max: 120 })}
        ${sel('role', 'Role', [['staff', 'Staff'], ['admin', 'Admin']], 'staff')}
      </div>
      <div class="panel-f"><button class="btn btn-primary" type="submit">Create User</button></div></form>`);
  const uf = $('#uf');
  uf.addEventListener('submit', e => {
    e.preventDefault();
    submitting(uf, async () => {
      const data = await api('POST', '/api/users', formData(uf));
      await usersPage();
      showTempPassword(data.user.email, data.tempPassword);
    });
  });
  $$('[data-user-toggle]').forEach(b => b.addEventListener('click', () => {
    const active = b.dataset.active !== 'true';
    const run = async () => { try { await api('PATCH', `/api/users/${b.dataset.userToggle}`, { active }); toast(active ? 'User activated' : 'User deactivated'); usersPage(); } catch (err) { toast(err.message, true); } };
    active ? run() : confirmBox('Deactivate user?', 'They’ll be signed out immediately and won’t be able to sign in.', 'Deactivate', run);
  }));
  $$('[data-user-reset]').forEach(b => b.addEventListener('click', () => confirmBox('Reset password?', `${b.dataset.email} will be signed out and given a new one-time password.`, 'Reset', async () => {
    try { const data = await api('POST', `/api/users/${b.dataset.userReset}/reset-password`); await usersPage(); showTempPassword(data.user.email, data.tempPassword); }
    catch (err) { toast(err.message, true); }
  })));
}

/* ---------- audit log (admin) ---------- */
async function auditPage() {
  if (!isAdmin()) return errorPage({ status: 403, message: 'Only administrators can view the audit log.' });
  const { entries } = await api('GET', '/api/audit');
  const label = e => e.replace(/_/g, ' ');
  shell('Audit Log', 'audit-log', `
    <div class="crumbs"><a href="#dashboard">Dashboard</a> / Audit Log</div>
    <section class="panel"><div class="panel-h"><h3>Security and data events</h3><span class="muted small">Latest ${entries.length} events · stored in MongoDB (audit_log collection)</span></div>
      <div class="tbl-wrap"><table><thead><tr><th>Time</th><th>Event</th><th>Result</th><th>User</th><th>IP address</th><th>Details</th></tr></thead><tbody>
      ${entries.map(e => `<tr><td class="tnum">${fmtTime(e.ts)}</td><td>${esc(label(e.event))}</td><td><span class="pill ${esc(e.outcome)}">${esc(e.outcome)}</span></td><td>${esc(e.user || '—')}</td><td class="mono">${esc(e.ip)}</td><td class="wrap">${esc([e.target, e.detail].filter(Boolean).join(' · ') || '—')}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">No events yet.</td></tr>'}
      </tbody></table></div></section>`);
}

/* ---------- start ---------- */
(async () => {
  try { await bootstrap(); } catch { state.user = null; }
  render();
})();
