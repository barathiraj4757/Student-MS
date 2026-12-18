// Student Management System: secure HTTP server.
// Uses only Node.js built-in modules, so there are no third-party packages to keep patched (A06).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { config } from './src/config.js';
import { initStore, store } from './src/store/index.js';
import { routes, HttpError } from './src/routes.js';
import { getSession, parseCookies, COOKIE_NAME, sessionCookie } from './src/sessions.js';
import { setSecurityHeaders, RateLimiter, safeEqual } from './src/security.js';
import { audit } from './src/audit.js';

await initStore();

const apiLimiter = new RateLimiter(config.api.windowMs, config.api.maxRequests);
setInterval(() => apiLimiter.sweep(), 60_000).unref();

const STATIC_TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2'
};
const STATE_CHANGING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function clientIp(req) {
  if (config.trustProxy) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (fwd) return fwd;
  }
  return req.socket.remoteAddress || 'unknown';
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > config.bodyLimitBytes) return reject(new HttpError(413, 'Request is too large.'));
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > config.bodyLimitBytes) { reject(new HttpError(413, 'Request is too large.')); req.destroy(); }
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

// Requests that change data must come from this site's own pages (A01/A08, CSRF defence in depth).
function sameOrigin(req) {
  const origin = req.headers.origin;
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin') return false;
  if (!origin) return true; // non-browser clients; the CSRF token still applies
  const host = req.headers.host;
  return origin === `http://${host}` || origin === `https://${host}`;
}

/* ---------- static files (only from /public, no directory traversal) ---------- */
function serveStatic(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed.' });
  let urlPath;
  try { urlPath = decodeURIComponent(new URL(req.url, 'http://x').pathname); }
  catch { return sendJson(res, 400, { error: 'Bad request.' }); }
  if (urlPath.includes('\0')) return sendJson(res, 400, { error: 'Bad request.' });
  if (urlPath === '/') urlPath = '/index.html';
  const filePath = path.resolve(config.publicDir, '.' + path.posix.normalize(urlPath));
  // Path traversal guard (e.g. /../.env) (A01).
  if (!filePath.startsWith(config.publicDir + path.sep)) return sendJson(res, 404, { error: 'Not found.' });
  const type = STATIC_TYPES[path.extname(filePath).toLowerCase()];
  fs.stat(filePath, (err, st) => {
    if (err || !st.isFile() || !type) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': type, 'Content-Length': st.size, 'Cache-Control': type.startsWith('text/html') ? 'no-cache' : 'public, max-age=3600' });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).pipe(res);
  });
}

/* ---------- API pipeline ---------- */
async function handleApi(req, res, url) {
  const ip = clientIp(req);

  const match = routes.map(r => ({ r, m: r.re.exec(url.pathname) })).filter(x => x.m);
  if (!match.length) return sendJson(res, 404, { error: 'Not found.' });
  const found = match.find(x => x.r.method === req.method);
  if (!found) { res.setHeader('Allow', [...new Set(match.map(x => x.r.method))].join(', ')); return sendJson(res, 405, { error: 'Method not allowed.' }); }
  const { r, m } = found;

  // Authenticated users behind the same NAT/proxy must not consume one shared
  // API quota. Anonymous/public requests remain limited by IP.
  let apiKey = `ip:${ip}`;
  if (!r.public) {
    const sid = parseCookies(req.headers.cookie)[COOKIE_NAME];
    const session = getSession(sid);
    if (session && !session.expired) apiKey = `session:${sid}`;
  }
  const limit = apiLimiter.hit(apiKey);
  if (!limit.allowed) { res.setHeader('Retry-After', String(limit.retryAfterSec)); return sendJson(res, 429, { error: 'Too many requests. Slow down and try again shortly.' }); }
  const params = Object.fromEntries(r.keys.map((k, i) => [k, m[i + 1]]));

  // Body: JSON only, size-limited.
  let body = {};
  if (STATE_CHANGING.has(req.method)) {
    if (!sameOrigin(req)) { audit('csrf_blocked', { ip, target: url.pathname, outcome: 'blocked', detail: 'cross-origin request' }); return sendJson(res, 403, { error: 'Request blocked: it did not come from this site.' }); }
    const raw = await readBody(req);
    if (raw.length) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return sendJson(res, 415, { error: 'Send data as JSON.' });
      try { body = JSON.parse(raw); } catch { return sendJson(res, 400, { error: 'Request body is not valid JSON.' }); }
    }
  }

  // Authentication and authorisation (deny by default).
  let session = null, sid = null, user = null;
  if (!r.public) {
    sid = parseCookies(req.headers.cookie)[COOKIE_NAME];
    session = getSession(sid);
    if (!session || session.expired) {
      if (session?.expired) res.setHeader('Set-Cookie', sessionCookie('', 0));
      return sendJson(res, 401, { error: session?.expired ? 'Your session expired. Sign in again.' : 'Sign in to continue.' });
    }
    user = await store.users.byId(session.userId);
    if (!user || !user.active) return sendJson(res, 401, { error: 'Sign in to continue.' });
    if (STATE_CHANGING.has(req.method) && !safeEqual(req.headers['x-csrf-token'], session.csrf)) {
      audit('csrf_blocked', { user, ip, target: url.pathname, outcome: 'blocked', detail: 'missing or wrong CSRF token' });
      return sendJson(res, 403, { error: 'Your session token is missing or out of date. Reload the page and try again.' });
    }
    if (user.mustChangePassword && !r.allowWhenMustChange) return sendJson(res, 403, { error: 'Change your password to continue.', code: 'MUST_CHANGE_PASSWORD' });
    if (!r.roles.includes(user.role)) {
      audit('access_denied', { user, ip, target: `${req.method} ${url.pathname}`, outcome: 'blocked' });
      return sendJson(res, 403, { error: 'You don’t have permission to do this.' });
    }
  }

  const result = await r.handler({ req, res, body, params, query: url.searchParams, ip, user, session, sid });
  if (result && result.raw !== undefined) { res.writeHead(200); return res.end(result.raw); }
  if (result && result._sid) { result.csrfToken = getSession(result._sid).csrf; delete result._sid; }
  return sendJson(res, r.status || 200, result);
}

const server = http.createServer(async (req, res) => {
  res.removeHeader('X-Powered-By');
  const url = new URL(req.url, 'http://localhost');
  const isApi = url.pathname.startsWith('/api/');
  setSecurityHeaders(res, { isApi });
  try {
    if (isApi) await handleApi(req, res, url);
    else serveStatic(req, res);
  } catch (err) {
    if (err instanceof HttpError) return res.headersSent ? res.end() : sendJson(res, err.status, { error: err.message, ...err.extra });
    // Duplicate key from a MongoDB unique index (two requests racing for the same email, roll number or course code).
    if (err?.code === 11000) return sendJson(res, 409, { error: 'That value already exists. Reload the page and try again.' });
    // Log details on the server only; the user sees a generic message (A05: no stack traces).
    console.error('[error]', new Date().toISOString(), err);
    if (!res.headersSent) sendJson(res, 500, { error: 'Something went wrong on the server. Try again.' });
    else res.end();
  }
});

server.headersTimeout = 15_000;
server.requestTimeout = 30_000;
server.listen(config.port, config.host, () => {
  console.log(`Student MS running at http://${config.host}:${config.port}`);
  if (!config.secure) console.log('Note: running without HTTPS. For production, put it behind HTTPS and set COOKIE_SECURE=true.');
});

// Close database connections cleanly on Ctrl+C or a stop signal.
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => { server.close(); Promise.resolve(store?.close()).finally(() => process.exit(0)); });
}
