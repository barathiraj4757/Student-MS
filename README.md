# Student Management System (MongoDB + Node.js)

A college administration app for managing students, courses, users and reports. It's built
against the **OWASP Top 10 (2021)**. See [SECURITY.md](SECURITY.md) for how each risk is handled.

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, plain JavaScript (ES modules), hash routing (single-page app) |
| Backend | Node.js built-in `http` server (no framework), REST API with JSON, server-side sessions |
| Database | **MongoDB** through the official `mongodb` driver |
| Tools | Docker Compose (local MongoDB), `.env` settings file, Node test scripts |

## Requirements

- Node.js 20.12 or newer: https://nodejs.org (choose the LTS version)
- MongoDB: Docker Desktop (easiest), a local MongoDB install, or a free MongoDB Atlas cluster
- VS Code (optional)

## Run it

1. Unzip the project and open the folder in VS Code (**File → Open Folder**).
2. Open the terminal (**Terminal → New Terminal**) and install the MongoDB driver:
   ```
   npm install
   ```
3. Create your settings file. Windows: `copy .env.example .env`. Mac/Linux: `cp .env.example .env`.
   Open `.env` and replace both `CHANGE_ME` passwords with strong ones (use the same password in `MONGO_PASSWORD` and inside `MONGODB_URI`).
4. Start MongoDB with Docker:
   ```
   docker compose up -d
   ```
   *Not using Docker?* Skip this step and put your own connection string in `MONGODB_URI`
   (for example a MongoDB Atlas one, or `mongodb://127.0.0.1:27017` for a local install without a password).
5. Start the app:
   ```
   npm start
   ```
6. **The first time only**, the terminal prints a box with a **one-time admin password**. Copy it.
7. Open http://127.0.0.1:3000 and sign in with `admin@college.edu` and that password.
8. Set your own password: at least 12 characters, with upper and lowercase letters, a number and a symbol.

If `.env` isn't picked up (older Node), set the variables in the terminal instead,
for example in PowerShell: `$env:MONGODB_URI="mongodb://..."; npm start`.

**Lost the one-time password?** In MongoDB, drop the `sms_db` database (for example in MongoDB Compass), then run `npm start` again. This deletes all data.

## What's stored in MongoDB

Database `sms_db` (change with `MONGODB_DB`), created automatically with its indexes on first start:

| Collection | Contents |
|---|---|
| `users` | Admin and staff accounts (password hashes only) |
| `students` | Student records. `courseId` links to a course. |
| `courses` | Course details and seats |
| `settings` | College name and academic year |
| `audit_log` | Security and data-change events |
| `counters` | Next id numbers (so URLs look like `#student-5`) |

Unique indexes on email, roll number and course code reject duplicates even if two requests race.

## Roles

| Action | Admin | Staff |
|---|---|---|
| View students, courses, reports | ✓ | ✓ |
| Add and edit students | ✓ | ✓ |
| Delete students | ✓ | ✗ |
| Manage courses | ✓ | ✗ |
| Export student CSV | ✓ | ✗ |
| Users, settings, audit log | ✓ | ✗ |

Admins create staff accounts under **Users & Roles**. Each new user gets a one-time password
and must change it at first sign-in.

## Tests

```
npm run test:security      57 attack-style tests: CSRF, path traversal, brute force, NoSQL injection, privilege escalation...
npm run test:store         44 checks of every database operation
```

Each run creates its own throw-away database (`sms_test_...`) and deletes it afterwards. Your real data is never touched.
The MongoDB account in `MONGODB_URI` needs permission to create databases (the Docker root account has it).

## Project structure

```
server.js                 HTTP server: routing, static files, auth / CSRF / role checks
src/config.js             Settings from environment / .env
src/security.js           Password hashing, password policy, rate limiter, security headers
src/sessions.js           Server-side sessions and cookies
src/validate.js           Allow-list input validation for every form
src/routes.js             API endpoints and their permissions
src/seed.js               First-run data (admin account, example courses and students)
src/audit.js              Security audit log (saved in MongoDB)
src/store/index.js        Connects to MongoDB and runs first-time setup
src/store/mongodb.js      All database queries
src/store/fields.js       Allow-lists of writable fields
docker-compose.yml        Local MongoDB for development
public/                   Frontend (index.html, css/style.css, js/app.js)
tests/                    Security tests and database tests
```

## API

| Method | Endpoint | Who |
|---|---|---|
| POST | /api/auth/login, /api/auth/logout, /api/auth/change-password | anyone / signed in |
| GET | /api/auth/me | signed in |
| GET, POST | /api/students | admin, staff |
| GET, PUT | /api/students/:id | admin, staff |
| DELETE | /api/students/:id | admin |
| GET | /api/courses, /api/courses/:id | admin, staff |
| POST, PUT, DELETE | /api/courses(/:id) | admin |
| GET | /api/reports/summary | admin, staff |
| GET | /api/reports/students.csv | admin |
| PUT | /api/settings | admin |
| GET, POST, PATCH | /api/users(/:id), /api/users/:id/reset-password | admin |
| GET | /api/audit | admin |

## Going to production

- Serve it over **HTTPS** (for example behind Nginx or Caddy) and start it with `COOKIE_SECURE=true`.
  This turns on Secure cookies and HSTS.
- Behind a reverse proxy, also set `TRUST_PROXY=true` so the logs record real IP addresses.
- Use a strong, unique MongoDB password and give the app its own database user with rights only on its own database.
- For a MongoDB server on another computer, turn on TLS (`tls=true` in `MONGODB_URI`; Atlas does this by default)
  and allow connections only from the app server.
- Turn on encryption at rest and regular backups for the database.
