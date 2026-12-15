// Server-side input validation (A03 Injection, A04 Insecure Design).
// Allow-list approach: every field has a type, length and pattern. Unknown fields are rejected,
// which also prevents "mass assignment" (e.g. a user sending role:"admin" in a request).

const today = () => new Date().toISOString().slice(0, 10);
const NO_CONTROL = /^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]*$/;

function isRealDate(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(s + 'T00:00:00Z');
  return !isNaN(d) && d.toISOString().slice(0, 10) === s;
}

const rules = {
  str: (o = {}) => (v, label) => {
    if (v === undefined || v === null || v === '') return o.required ? `${label} is required.` : { value: o.empty ?? '' };
    if (typeof v !== 'string') return `${label} must be text.`;
    const s = v.trim().normalize('NFC');
    if (o.min && s.length < o.min) return `${label} must be at least ${o.min} characters.`;
    if (s.length > (o.max ?? 200)) return `${label} must be ${o.max ?? 200} characters or fewer.`;
    if (!NO_CONTROL.test(s)) return `${label} contains characters that aren’t allowed.`;
    if (o.pattern && !o.pattern.test(s)) return o.message || `${label} has an invalid format.`;
    return { value: o.upper ? s.toUpperCase() : o.lower ? s.toLowerCase() : s };
  },
  int: (o = {}) => (v, label) => {
    if (v === undefined || v === null || v === '') return o.required ? `${label} is required.` : { value: null };
    const n = typeof v === 'string' && /^-?\d+$/.test(v.trim()) ? Number(v) : v;
    if (!Number.isInteger(n)) return `${label} must be a whole number.`;
    if (n < o.min || n > o.max) return `${label} must be between ${o.min} and ${o.max}.`;
    return { value: n };
  },
  num: (o = {}) => (v, label) => {
    if (v === undefined || v === null || v === '') return o.required ? `${label} is required.` : { value: o.empty ?? null };
    const n = typeof v === 'string' && /^\d+(\.\d+)?$/.test(v.trim()) ? Number(v) : v;
    if (typeof n !== 'number' || !Number.isFinite(n)) return `${label} must be a number.`;
    if (n < o.min || n > o.max) return `${label} must be between ${o.min} and ${o.max}.`;
    return { value: o.decimals != null ? Number(n.toFixed(o.decimals)) : n };
  },
  oneOf: (values, o = {}) => (v, label) => {
    if (v === undefined || v === null || v === '') return o.required ? `${label} is required.` : { value: o.empty ?? values[0] };
    return values.includes(v) ? { value: v } : `${label} must be one of: ${values.join(', ')}.`;
  },
  date: (o = {}) => (v, label) => {
    if (v === undefined || v === null || v === '') return o.required ? `${label} is required.` : { value: null };
    if (typeof v !== 'string' || !isRealDate(v)) return `${label} must be a valid date.`;
    if (o.min && v < o.min) return `${label} is too far in the past.`;
    const max = typeof o.max === 'function' ? o.max() : o.max;
    if (max && v > max) return `${label} can’t be in the future.`;
    return { value: v };
  },
  bool: () => (v, label) => typeof v === 'boolean' ? { value: v } : `${label} must be true or false.`
};

export function validate(body, schema, { partial = false } = {}) {
  const errors = {}, value = {};
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { errors: { _: 'Send a JSON object.' } };
  for (const key of Object.keys(body)) if (!(key in schema)) errors[key] = `Unknown field “${String(key).slice(0, 40)}”.`;
  for (const [key, [label, rule]] of Object.entries(schema)) {
    if (partial && !(key in body)) continue;
    const r = rule(body[key], label);
    if (typeof r === 'string') errors[key] = r; else value[key] = r.value;
  }
  return Object.keys(errors).length ? { errors } : { value };
}

const NAME = /^[\p{L}][\p{L}\p{M} .'-]*$/u;
const minus = years => () => { const d = new Date(); d.setUTCFullYear(d.getUTCFullYear() - years); return d.toISOString().slice(0, 10); };

export const schemas = {
  login: {
    email: ['Email', rules.str({ required: true, max: 120, lower: true })],
    password: ['Password', rules.str({ required: true, max: 128 })]
  },
  student: {
    name: ['Full name', rules.str({ required: true, min: 3, max: 80, pattern: NAME, message: 'Full name can contain only letters, spaces, dots, hyphens and apostrophes.' })],
    roll: ['Roll number', rules.str({ max: 20, upper: true, pattern: /^[A-Z0-9-]{3,20}$/i, message: 'Roll number can use 3–20 letters, digits or hyphens.' })],
    email: ['Email', rules.str({ required: true, max: 120, lower: true, pattern: /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/, message: 'Enter a valid email address.' })],
    phone: ['Phone', rules.str({ required: true, pattern: /^[6-9]\d{9}$/, message: 'Enter a 10-digit mobile number starting with 6–9.' })],
    dob: ['Date of birth', rules.date({ required: true, min: '1950-01-01', max: minus(15) })],
    gender: ['Gender', rules.oneOf(['Male', 'Female', 'Other'], { required: true })],
    courseId: ['Course', rules.int({ required: true, min: 1, max: 1e6 })],
    year: ['Year of study', rules.int({ required: true, min: 1, max: 5 })],
    status: ['Status', rules.oneOf(['Active', 'Inactive', 'Graduated', 'Suspended'])],
    gpa: ['CGPA', rules.num({ min: 0, max: 10, decimals: 1, empty: 0 })],
    enrolled: ['Admission date', rules.date({ required: true, min: '2000-01-01', max: today })],
    guardian: ['Guardian name', rules.str({ max: 80, pattern: NAME, message: 'Guardian name can contain only letters and spaces.' })],
    address: ['Address', rules.str({ max: 250 })]
  },
  course: {
    code: ['Course code', rules.str({ required: true, upper: true, pattern: /^[A-Z0-9-]{2,12}$/i, message: 'Use 2–12 letters, digits or hyphens.' })],
    name: ['Course name', rules.str({ required: true, min: 3, max: 100 })],
    dept: ['Department', rules.str({ required: true, min: 2, max: 60 })],
    years: ['Duration', rules.int({ required: true, min: 1, max: 5 })],
    seats: ['Seats', rules.int({ required: true, min: 1, max: 1000 })],
    fee: ['Annual fee', rules.int({ required: true, min: 0, max: 10000000 })]
  },
  settings: {
    college: ['College name', rules.str({ required: true, min: 3, max: 100 })],
    academicYear: ['Academic year', rules.str({ required: true, pattern: /^\d{4}-\d{2}$/, message: 'Use the format 2026-27.' })]
  },
  changePassword: {
    currentPassword: ['Current password', rules.str({ required: true, max: 128 })],
    newPassword: ['New password', rules.str({ required: true, max: 128 })]
  },
  newUser: {
    name: ['Name', rules.str({ required: true, min: 3, max: 80, pattern: NAME, message: 'Name can contain only letters and spaces.' })],
    email: ['Email', rules.str({ required: true, max: 120, lower: true, pattern: /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/, message: 'Enter a valid email address.' })],
    role: ['Role', rules.oneOf(['admin', 'staff'], { required: true })]
  },
  userUpdate: {
    active: ['Active', rules.bool()]
  }
};

export function parseId(s) {
  return /^[1-9]\d{0,8}$/.test(s) ? Number(s) : null;
}
