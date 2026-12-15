// Cryptography, password policy, tokens, rate limiting and HTTP security headers.
import crypto from 'node:crypto';
import { config } from './config.js';

/* ---------- Password hashing (A02 Cryptographic Failures) ----------
   scrypt is a memory-hard key-derivation function recommended by the
   OWASP Password Storage Cheat Sheet. Each hash has its own random salt. */
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), hash.toString('base64')].join('$');
}

export function verifyPassword(password, stored) {
  try {
    const [alg, N, r, p, saltB64, hashB64] = String(stored).split('$');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(hashB64, 'base64');
    const actual = crypto.scryptSync(String(password), Buffer.from(saltB64, 'base64'), expected.length, { N: +N, r: +r, p: +p });
    // Constant-time comparison prevents timing attacks.
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// Used when the email doesn't exist, so the response takes the same time
// and attackers can't discover which emails are registered (A07).
export const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

/* ---------- Password policy (A07 Identification & Authentication Failures) ---------- */
const COMMON = new Set(['password', 'password123', 'admin123', 'qwerty', '123456', '12345678', 'letmein', 'welcome', 'iloveyou', 'college123', 'student123', 'admin@123', 'password@123']);

export function checkPasswordPolicy(password, email = '') {
  const errors = [];
  const pw = String(password ?? '');
  if (pw.length < 12) errors.push('Use at least 12 characters.');
  if (pw.length > 128) errors.push('Use 128 characters or fewer.');
  if (!/[a-z]/.test(pw)) errors.push('Add a lowercase letter.');
  if (!/[A-Z]/.test(pw)) errors.push('Add an uppercase letter.');
  if (!/[0-9]/.test(pw)) errors.push('Add a number.');
  if (!/[^A-Za-z0-9]/.test(pw)) errors.push('Add a symbol such as ! @ # or %.');
  const local = String(email).split('@')[0].toLowerCase();
  if (local.length >= 3 && pw.toLowerCase().includes(local)) errors.push('Don’t include your email name in the password.');
  if (COMMON.has(pw.toLowerCase())) errors.push('This password is too common.');
  return errors;
}

/* ---------- Random tokens ---------- */
export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');

export function generateTempPassword() {
  // Meets the password policy: guaranteed upper, lower, digit and symbol.
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*'];
  const all = sets.join('');
  const pick = s => s[crypto.randomInt(s.length)];
  const chars = sets.map(pick);
  while (chars.length < 16) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
  return chars.join('');
}

export function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? '')), y = Buffer.from(String(b ?? ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/* ---------- Rate limiting (A04 Insecure Design / A07) ---------- */
export class RateLimiter {
  constructor(windowMs, max) { this.windowMs = windowMs; this.max = max; this.hits = new Map(); }
  hit(key) {
    const now = Date.now();
    let e = this.hits.get(key);
    if (!e || now - e.start > this.windowMs) { e = { start: now, count: 0 }; this.hits.set(key, e); }
    e.count++;
    return { allowed: e.count <= this.max, retryAfterSec: Math.ceil((e.start + this.windowMs - now) / 1000) };
  }
  reset(key) { this.hits.delete(key); }
  sweep() { const now = Date.now(); for (const [k, e] of this.hits) if (now - e.start > this.windowMs) this.hits.delete(k); }
}

/* ---------- HTTP security headers (A05 Security Misconfiguration) ---------- */
const CSP = [
  "default-src 'self'",
  "script-src 'self'",                                   // no inline or third-party scripts (blocks XSS payloads)
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'"                               // cannot be framed (clickjacking)
].join('; ');

export function setSecurityHeaders(res, { isApi }) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (config.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  // Personal data must not be cached by browsers or proxies.
  if (isApi) { res.setHeader('Cache-Control', 'no-store'); res.setHeader('Pragma', 'no-cache'); }
}
