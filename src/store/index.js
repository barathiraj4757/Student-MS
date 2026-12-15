// Connects to MongoDB and makes it available as `store`. The rest of the app only talks to `store`.
import { config } from '../config.js';
import { buildSeed } from '../seed.js';
import { create } from './mongodb.js';

export let store = null;

export async function initStore() {
  const s = await create(config.db);
  await s.init();
  if (await s.isEmpty()) {
    // No default password (A07): a random one-time password is printed once and stored only as a hash.
    const seed = buildSeed();
    await s.seed(seed);
    console.log('\n' + '='.repeat(62));
    console.log('  First run: admin account created');
    console.log('  Email:              admin@college.edu');
    console.log('  One-time password:  ' + seed.tempPassword);
    console.log('  You must change this password when you first sign in.');
    console.log('  It is shown only once and is not stored in plain text.');
    console.log('='.repeat(62) + '\n');
  }
  store = s;
  console.log('Database: ' + s.label);
  return s;
}
