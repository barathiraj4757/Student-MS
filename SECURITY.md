# Security design: OWASP Top 10 (2021) mapping

This file explains how the Student Management System handles each OWASP Top 10 risk, where the
code lives, and how it's tested. Run `npm run test:security` to check the controls automatically.

## Summary

| # | OWASP risk | Status | Main controls |
|---|---|---|---|
| A01 | Broken Access Control | ✅ Addressed | Server-side sessions, deny-by-default roles, CSRF token + Origin check, path traversal guard |
| A02 | Cryptographic Failures | ✅ Addressed | scrypt password hashing with salt, HttpOnly/SameSite cookies, HTTPS mode with HSTS, TLS to MongoDB |
| A03 | Injection | ✅ Addressed | Allow-list validation, typed and escaped MongoDB queries, output escaping, strict CSP, CSV formula guard |
| A04 | Insecure Design | ✅ Addressed | Rate limits, lockout, body size limits, business rules enforced on the server |
| A05 | Security Misconfiguration | ✅ Addressed | Security headers, no default password, generic errors, localhost binding, secrets in `.env` |
| A06 | Vulnerable & Outdated Components | ✅ Addressed | One dependency (the official `mongodb` driver), no web framework |
| A07 | Identification & Authentication Failures | ✅ Addressed | Password policy, lockout, session timeouts, no user enumeration, forced first-login change |
| A08 | Software & Data Integrity Failures | ✅ Addressed | Data kept in the database on the server, CSRF protection, no CDN scripts, unique indexes |
| A09 | Security Logging & Monitoring Failures | ✅ Addressed | Audit log (MongoDB) of logins, lockouts, blocked requests and every data change |
| A10 | Server-Side Request Forgery | ✅ Not applicable | The server never fetches URLs |

---

## A01: Broken Access Control

- **Server decides who you are.** The browser holds only a random 256-bit session ID in an
  `HttpOnly` cookie. The user and role are looked up on the server for every request (`server.js`, `src/sessions.js`).
- **Deny by default.** Each route in `src/routes.js` lists the roles allowed to call it. Anything
  not listed is refused with 403 and logged as `access_denied`.
- **Role-based access control:** admin vs. staff (see the table in README.md). The UI hides
  buttons by role, but the server enforces the rules either way.
- **CSRF protection:** every request that changes data needs the per-session `X-CSRF-Token`
  header. The server also rejects cross-site `Origin` and `Sec-Fetch-Site` values, and cookies are `SameSite=Strict`.
- **No path traversal:** static files are served only from `public/`. Paths like `/../.env` return 404.
- **Data minimisation:** the student list returns only list fields. Full personal details come only from the single-record endpoint.
  MongoDB's internal `_id` is never sent to the browser.
- **Deactivating a user** ends all of their sessions immediately.

## A02: Cryptographic Failures

- Passwords are hashed with **scrypt** (memory-hard, N=16384, r=8, p=1), each with its own random 16-byte salt.
  Hashes are compared in constant time (`src/security.js`).
- Plain-text passwords are never stored or logged. One-time passwords are shown once and stored only as hashes.
- Cookies: `HttpOnly; SameSite=Strict`. With `COOKIE_SECURE=true`, cookies also get `Secure` and the `__Host-` prefix, and `Strict-Transport-Security` (HSTS) is sent.
- API responses use `Cache-Control: no-store`, so student personal data isn't cached.
- The MongoDB connection string (with its password) comes from `MONGODB_URI` in `.env`, never from the code or the browser, and `.env` is git-ignored.
  It is never printed to the console or logs.
- Remote MongoDB servers should use TLS (`tls=true` in the URI). The Docker database is bound to `127.0.0.1` only.

## A03: Injection

- **Allow-list validation** on the server for every field: type, length, pattern and enum (`src/validate.js`).
  Names allow only letters and a few punctuation marks. Phone numbers must be 10 digits, dates must be real dates, and so on.
- **Unknown fields are rejected**, which prevents mass assignment (for example sending `"role":"admin"`).
- **Type confusion blocked:** objects or arrays sent in place of values are rejected.
- **NoSQL injection (MongoDB):** values are forced to plain strings or numbers before a query is built
  (`String(email)`, `Number(id)`), so `{"$ne": null}` can't be used to bypass a lookup or login.
  Search text is regex-escaped, so `.*` is searched literally. Only allow-listed field names can be written
  (`src/store/fields.js`), so operators like `$set` can't be smuggled into an update.
- **XSS:** every value shown in the UI passes through `esc()` (`public/js/app.js`). The **Content-Security-Policy**
  allows scripts only from this site (`script-src 'self'`, no `unsafe-inline`), so injected script won't run even if a bug slipped through.
- **CSV injection:** cells in the export that start with `= + - @` get a leading `'`, so Excel won't run them as formulas.

## A04: Insecure Design

- Login is limited to 20 attempts per IP address every 15 minutes, and the whole API to 300 requests per minute per IP.
- Request bodies are limited to 64 KB, must be JSON, and are parsed safely.
- Business rules are enforced on the server: unique email and roll number, year of study within the course length,
  seats can't drop below enrolment, and courses with students can't be deleted.
- Server timeouts (`headersTimeout`, `requestTimeout`) limit slow-request attacks.

## A05: Security Misconfiguration

- Headers on every response: `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`.
- **No default credentials.** The first admin password is random and single-use.
- Errors shown to users are generic. Stack traces are only printed to the server console.
- The web server binds to `127.0.0.1` by default, so it isn't exposed on the network by accident.
- `docker-compose.yml` refuses to start without a MongoDB password and publishes the port on `127.0.0.1` only.
- `.gitignore` keeps `.env` out of version control.

## A06: Vulnerable and Outdated Components

- No web framework. The only dependency is the official `mongodb` driver. Run `npm audit` and update it regularly.
- Keep Node.js and MongoDB on supported versions.

## A07: Identification and Authentication Failures

- **Password policy:** at least 12 characters, with upper and lowercase letters, a number and a symbol. Common passwords
  and passwords containing the email name are refused, and the current password can't be reused.
- **Account lockout:** 5 wrong passwords lock the account for 15 minutes.
- **No user enumeration:** the same error message and similar timing whether the email exists or not (a dummy hash check runs for unknown emails).
- **Sessions:** a new session ID is issued at login and after a password change (prevents session fixation).
  Sessions expire after 30 minutes idle or 8 hours total. Logout destroys the session on the server.
- **Password change** signs the user out on all other devices.
- **One-time passwords** for new and reset accounts must be changed before anything else works.

## A08: Software and Data Integrity Failures

- All records live in MongoDB on the server. The browser can't edit grades or passwords directly.
- Unique indexes (email, roll number, course code) reject duplicates even if two requests race. The server turns that into a clear 409 message.
- No third-party scripts are loaded, so no CDN can inject code.
- CSRF tokens make sure state-changing requests came from this app's own pages.

## A09: Security Logging and Monitoring Failures

- The `audit_log` collection records: logins (success/failure/blocked), lockouts, logouts, password changes,
  CSRF blocks, access-denied events, and every create, update and delete of students, courses, users and settings, plus CSV exports.
- Each entry has a timestamp, user, role, IP address, target and outcome. Admins can view it on the **Audit Log** page.
- Log entries never contain passwords, tokens or session IDs. Control characters are stripped to prevent log injection.
- Failed and blocked events are also printed to the server console. If MongoDB is unreachable when an event happens,
  the entry is printed to the console instead of being lost.

## A10: Server-Side Request Forgery

- The server never makes outbound HTTP requests based on user input, so SSRF doesn't apply.
  If a feature like "import from URL" is added later, validate it against an allow-list of hosts.

---

## Known limitations

- **HTTPS** must be provided by your hosting or reverse proxy. Without it, cookies can be intercepted on the network.
- **Sessions live in memory**, so restarting the server signs everyone out. Use a session store such as Redis for multiple servers.
- **MongoDB is not encrypted at rest by default.** Turn on disk or database encryption for real student data, and use backups.
- **No multi-factor authentication (MFA)** yet. Adding TOTP (authenticator app) for admins is the recommended next step.
- **Data protection law:** student records are personal data under India's DPDP Act 2023. Define who can access them, how long to keep them, and how to handle deletion requests.
- **Tested against a stand-in:** the test suites passed against an in-memory stand-in for the `mongodb` driver. Run `npm run test:store` and `npm run test:security` against your real MongoDB before relying on it.
