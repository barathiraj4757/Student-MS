// Server-side sessions (A01 Broken Access Control, A07 Authentication Failures).
// The browser only holds a random, unguessable session ID in an HttpOnly cookie;
// who the user is and what they may do is decided here on the server.
import { config } from './config.js';
import { randomToken } from './security.js';

const sessions = new Map(); // sid -> { userId, csrf, createdAt, lastSeen }

// "__Host-" prefix forces Secure, Path=/ and no Domain: the strongest cookie setup (needs HTTPS).
export const COOKIE_NAME = config.secure ? '__Host-sms_sid' : 'sms_sid';

export function createSession(userId) {
  const sid = randomToken(32);
  sessions.set(sid, { userId, csrf: randomToken(32), createdAt: Date.now(), lastSeen: Date.now() });
  return sid;
}

export function getSession(sid) {
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s) return null;
  const now = Date.now();
  if (now - s.lastSeen > config.session.idleMs || now - s.createdAt > config.session.absoluteMs) {
    sessions.delete(sid);
    return { expired: true };
  }
  s.lastSeen = now;
  return s;
}

export const destroySession = sid => sessions.delete(sid);

// After a password change or account deactivation, sign the user out everywhere else.
export function destroyUserSessions(userId, exceptSid = null) {
  for (const [sid, s] of sessions) if (s.userId === userId && sid !== exceptSid) sessions.delete(sid);
}

export function sessionCookie(sid, maxAgeSec) {
  const parts = [`${COOKIE_NAME}=${sid}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAgeSec}`];
  if (config.secure) parts.push('Secure');
  return parts.join('; ');
}

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions)
    if (now - s.lastSeen > config.session.idleMs || now - s.createdAt > config.session.absoluteMs) sessions.delete(sid);
}, 60 * 1000).unref();
