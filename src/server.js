'use strict';
const { createApp } = require('./app');

(async () => {
  const app = await createApp();
  const addr = await app.listen();
  const users = app.services.repo.listUsers();
  console.log(`RightsLock running at http://${addr.address}:${addr.port}`);
  if (!users.length) console.log('No users yet. Stop the server and run "npm run seed" to create demo accounts.');
  const shutdown = async (sig) => {
    console.log(`\n${sig} received - closing database cleanly.`);
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
})().catch((err) => {
  console.error('Failed to start RightsLock:', err.message);
  process.exit(1);
});
