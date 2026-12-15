// Gives each test run its own throw-away MongoDB database (sms_test_<random>) and removes it afterwards.
// Your real database is never touched.
import path from 'node:path';
import crypto from 'node:crypto';

export function setupTestEnv(root) {
  try { process.loadEnvFile?.(path.join(root, '.env')); } catch { /* no .env: fine */ }
  const testDb = 'sms_test_' + crypto.randomBytes(5).toString('hex');
  const uri = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017';
  const vars = { MONGODB_DB: testDb };

  async function cleanup() {
    try {
      const { MongoClient } = await import('mongodb');
      const cl = new MongoClient(uri); await cl.connect();
      await cl.db(testDb).dropDatabase(); await cl.close();
    } catch (e) { console.warn(`Could not remove test database ${testDb}: ${e.message}`); }
  }
  return { testDb, uri, vars, cleanup };
}
