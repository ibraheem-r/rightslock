'use strict';
/** Deletes ALL local data (database, encrypted media, keys). Requires --yes. */
const fs = require('node:fs');
const path = require('node:path');

const dir = process.env.RIGHTSLOCK_DATA_DIR || path.join(__dirname, '..', 'data');
if (!process.argv.includes('--yes')) {
  console.log(`This permanently deletes ${dir} (database, encrypted media and keys).\nRun: npm run reset -- --yes`);
  process.exit(1);
}
fs.rmSync(dir, { recursive: true, force: true });
console.log(`Removed ${dir}. Run "npm run seed" to start fresh.`);
