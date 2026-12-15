// Security audit log (A09 Security Logging & Monitoring Failures).
// Entries go to the active database (the MongoDB collection audit_log).
// Never logs passwords, tokens or session IDs.
import { store } from './store/index.js';

// Strip control characters so attackers can't forge extra log lines (log injection).
const clean = v => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 200);

let chain = Promise.resolve(); // keeps entries in order without making requests wait

export function audit(event, { user = null, ip = '', target = '', outcome = 'success', detail = '' } = {}) {
  const entry = {
    ts: new Date().toISOString(),
    event: clean(event),
    user: user ? clean(user.email) : null,
    role: user ? clean(user.role) : null,
    ip: clean(ip),
    target: clean(target),
    outcome: clean(outcome),
    detail: clean(detail)
  };
  if (outcome !== 'success') console.warn(`[security] ${entry.ts} ${entry.event} ${entry.outcome} user=${entry.user ?? '-'} ip=${entry.ip}`);
  chain = chain
    .then(() => store.audit.add(entry))
    .catch(err => {
      // If the database is down the event is still kept in the server console.
      console.error('[audit] could not store entry:', err.message);
      console.error('[audit-fallback]', JSON.stringify(entry));
    });
}

export async function readAudit(limit = 200) {
  await chain; // include entries that are still being written
  return store.audit.recent(limit);
}
