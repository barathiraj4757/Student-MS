// Central configuration. Override with environment variables or a .env file; never hard-code secrets.
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Load .env if present (Node 20.12+). Real environment variables always win over the file.
try { process.loadEnvFile?.(path.join(root, '.env')); } catch { /* no .env file: that's fine */ }

const env = process.env;

// Keep the database name plain so it can't carry odd characters.
const ident = (value, name) => {
  if (!/^[A-Za-z0-9_]{1,64}$/.test(value)) throw new Error(`${name} may contain only letters, digits and underscores (max 64).`);
  return value;
};

export const config = {
  port: Number(env.PORT) || 3000,
  // Bind to localhost by default so the app isn't exposed on the network by accident (A05).
  host: env.HOST || '127.0.0.1',
  // Set COOKIE_SECURE=true when serving over HTTPS (enables Secure cookies + HSTS) (A02).
  secure: env.COOKIE_SECURE === 'true',
  // Set TRUST_PROXY=true only when running behind a reverse proxy that sets X-Forwarded-For.
  trustProxy: env.TRUST_PROXY === 'true',
  rootDir: root,
  publicDir: path.join(root, 'public'),

  db: {
    mongodb: {
      uri: env.MONGODB_URI || 'mongodb://127.0.0.1:27017', // add tls=true for remote servers
      dbName: ident(env.MONGODB_DB || 'sms_db', 'MONGODB_DB')
    }
  },

  session: {
    idleMs: 30 * 60 * 1000,        // log out after 30 min of inactivity (A07)
    absoluteMs: 8 * 60 * 60 * 1000 // log out after 8 h no matter what (A07)
  },
  login: {
    maxFailures: 5,                // lock the account after 5 wrong passwords (A07)
    lockoutMs: 15 * 60 * 1000,
    ipWindowMs: 15 * 60 * 1000,    // and limit login attempts per IP address (A04/A07)
    ipMaxAttempts: 20
  },
  api: { windowMs: 60 * 1000, maxRequests: 300 }, // general API rate limit per IP (A04)
  bodyLimitBytes: 64 * 1024        // reject oversized request bodies (A04/A05)
};
