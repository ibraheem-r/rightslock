'use strict';
/** Creates demo accounts (local demonstration only - change these passwords for any shared use). */
const { createApp } = require('../src/app');
const { hashPassword } = require('../src/engine/passwords');
const { randomId } = require('../src/engine/crypto');

const DEMO_USERS = [
  { username: 'admin', displayName: 'System Administrator', role: 'admin', password: 'Admin#RightsLock26' },
  { username: 'alice', displayName: 'Alice (Publisher)', role: 'publisher', password: 'Alice#Publish26' },
  { username: 'bob', displayName: 'Bob (Viewer)', role: 'viewer', password: 'Bob#Viewer2026' },
  { username: 'carol', displayName: 'Carol (Viewer)', role: 'viewer', password: 'Carol#Viewer26' },
];

async function seed(app, { log = true } = {}) {
  const { repo, audit } = app.services;
  for (const u of DEMO_USERS) {
    if (repo.getUserByUsername(u.username)) { if (log) console.log(`- ${u.username} already exists`); continue; }
    const id = randomId('usr');
    repo.createUser({ id, username: u.username, displayName: u.displayName, role: u.role, passwordHash: await hashPassword(u.password), createdAt: Date.now() });
    audit.append({ actor: null, action: 'USER_CREATE', targetType: 'user', targetId: id, outcome: 'SUCCESS', details: { username: u.username, role: u.role, source: 'seed script' } });
    if (log) console.log(`+ ${u.role.padEnd(9)} ${u.username.padEnd(6)} password: ${u.password}`);
  }
}

if (require.main === module) {
  (async () => {
    const app = await createApp({ quiet: true });
    await seed(app);
    await app.close();
    console.log('\nSeed complete. Start the server with: npm start');
  })().catch((e) => { console.error(e.message); process.exit(1); });
}

module.exports = { seed, DEMO_USERS };
