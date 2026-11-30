'use strict';
const path = require('node:path');

function loadConfig(overrides = {}) {
  const root = path.resolve(__dirname, '..');
  return {
    port: Number(process.env.PORT || 3000),
    host: process.env.HOST || '127.0.0.1',
    dataDir: process.env.RIGHTSLOCK_DATA_DIR || path.join(root, 'data'),
    publicDir: path.join(root, 'public'),
    secureCookies: process.env.RIGHTSLOCK_SECURE_COOKIES === '1',
    sessionIdleMs: 30 * 60 * 1000, // 30 minutes idle timeout
    sessionAbsoluteMs: 8 * 60 * 60 * 1000, // 8 hours absolute lifetime
    maxJsonBytes: 64 * 1024,
    hardMaxUploadBytes: 20 * 1024 * 1024, // ceiling regardless of admin setting
    ...overrides,
  };
}

module.exports = { loadConfig };
