'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../src/app');
const { seed, DEMO_USERS } = require('../scripts/seed');

const FIX = path.join(__dirname, '..', 'fixtures');
const fixture = (name) => fs.readFileSync(path.join(FIX, name));
const PW = Object.fromEntries(DEMO_USERS.map((u) => [u.username, u.password]));

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'rightslock-test-'));
}

async function startApp(dataDir = tempDir(), opts = {}) {
  const app = await createApp({ dataDir, quiet: true, ...opts });
  await seed(app, { log: false });
  const addr = await app.listen(0, '127.0.0.1');
  app.base = `http://127.0.0.1:${addr.port}`;
  app.dataDir = dataDir;
  return app;
}

/** Minimal cookie-aware API client (simulates one browser session). */
class Client {
  constructor(base) { this.base = base; this.cookie = ''; this.csrf = ''; }
  async req(method, url, { json, raw, headers = {}, rawContentType = 'application/octet-stream' } = {}) {
    const h = { ...headers };
    if (this.cookie) h.cookie = this.cookie;
    if (this.csrf && method !== 'GET') h['x-csrf-token'] = this.csrf;
    let body;
    if (json !== undefined) { h['content-type'] = 'application/json'; body = typeof json === 'string' ? json : JSON.stringify(json); }
    if (raw !== undefined) { h['content-type'] = rawContentType; body = raw; }
    const res = await fetch(this.base + url, { method, headers: h, body });
    const set = res.headers.get('set-cookie');
    if (set) this.cookie = set.split(';')[0];
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : Buffer.from(await res.arrayBuffer());
    return { status: res.status, data, headers: res.headers };
  }
  async login(username, password = PW[username]) {
    const r = await this.req('POST', '/api/auth/login', { json: { username, password } });
    if (r.status === 200) this.csrf = r.data.csrfToken;
    return r;
  }
  upload(name, buf, title = name) {
    return this.req('POST', '/api/media', { raw: buf, headers: { 'x-file-name': encodeURIComponent(name), 'x-media-title': encodeURIComponent(title) } });
  }
}

async function as(app, username) {
  const c = new Client(app.base);
  const r = await c.login(username);
  if (r.status !== 200) throw new Error(`login failed for ${username}: ${JSON.stringify(r.data)}`);
  return c;
}

module.exports = { startApp, Client, as, fixture, tempDir, PW };
