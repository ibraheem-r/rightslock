'use strict';
/**
 * Application composition: browser UI (static) -> API layer (auth, authZ, CSRF, rate limits,
 * safe errors) -> security engine (src/engine) -> repository + append-only audit (src/repo).
 */
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { loadConfig } = require('./config');
const { openDatabase } = require('./repo/db');
const { createRepository } = require('./repo/repository');
const { createAuditLog } = require('./repo/audit');
const { loadKeyring } = require('./engine/keys');
const { createVault } = require('./engine/vault');
const { typed } = require('./engine/settings');
const { sha256Hex, randomId, randomToken, hmacSha256Hex, safeEqual } = require('./engine/crypto');
const core = require('./http/core');

const { AppError, Errors, sendJson, setSecurityHeaders, createRouter, createRateLimiter, parseCookies } = core;

const STATIC_TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const COOKIE = 'rl_sid';

async function createApp(overrides = {}) {
  const config = loadConfig(overrides);
  const db = openDatabase(config.dataDir);
  const repo = createRepository(db);
  const audit = createAuditLog(db);
  const keyring = await loadKeyring(config.dataDir);
  const vault = createVault(config.dataDir, keyring);
  const limiter = createRateLimiter();
  const router = createRouter();
  const clock = overrides.clock || (() => Date.now());

  repo.ensureDefaultSettings(clock());
  repo.purgeExpiredSessions(clock());

  const services = {
    config, repo, audit, keyring, vault, limiter, router, clock, core,
    settings: () => typed(repo.getSettings()),
    rawSettings: () => repo.getSettings(),
  };

  // ---------------- sessions ----------------
  services.sessions = {
    create(res, user) {
      const now = clock();
      const token = randomToken(32);
      const csrf = randomToken(24);
      repo.createSession({ idHash: sha256Hex(token), userId: user.id, csrf, now, expiresAt: now + config.sessionAbsoluteMs });
      const attrs = [`${COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${Math.floor(config.sessionAbsoluteMs / 1000)}`];
      if (config.secureCookies) attrs.push('Secure');
      res.setHeader('Set-Cookie', attrs.join('; '));
      return csrf;
    },
    destroy(res, ctx) {
      if (ctx.sessionHash) repo.deleteSession(ctx.sessionHash);
      res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
    },
    load(req) {
      const token = parseCookies(req.headers.cookie)[COOKIE];
      if (!token || token.length > 100) return null;
      const idHash = sha256Hex(token);
      const s = repo.getSession(idHash);
      if (!s) return null;
      const now = clock();
      if (now > s.expires_at || now - s.last_seen > config.sessionIdleMs) {
        repo.deleteSession(idHash);
        return { expired: true };
      }
      const user = repo.getUserById(s.user_id);
      if (!user || user.status !== 'active') { repo.deleteSession(idHash); return null; }
      if (now - s.last_seen > 15_000) repo.touchSession(idHash, now);
      return { idHash, csrf: s.csrf_token, user };
    },
  };

  services.clientRef = async (req) => (await hmacSha256Hex(keyring.clientRefKey, req.socket.remoteAddress || 'unknown')).slice(0, 16);
  services.publicUser = (u) => ({ id: u.id, username: u.username, displayName: u.display_name, role: u.role, status: u.status });

  // ---------------- routes ----------------
  for (const mod of ['auth', 'media', 'licenses', 'access', 'admin', 'reports']) {
    require(`./api/${mod}`).register(router, services);
  }

  async function serveStatic(req, res, pathname) {
    if (req.method !== 'GET' && req.method !== 'HEAD') throw new AppError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
    const rel = pathname === '/' ? 'index.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
    const file = path.resolve(config.publicDir, rel);
    if (!file.startsWith(config.publicDir + path.sep) || !STATIC_TYPES[path.extname(file)] || !fs.existsSync(file)) throw Errors.notFound();
    const body = fs.readFileSync(file);
    res.writeHead(200, { 'Content-Type': STATIC_TYPES[path.extname(file)], 'Content-Length': body.length, 'Cache-Control': 'no-cache' });
    res.end(req.method === 'HEAD' ? undefined : body);
  }

  async function handle(req, res) {
    const reqId = randomId('req', 6);
    setSecurityHeaders(res);
    const ctx = { req, res, reqId, now: clock() };
    try {
      const url = new URL(req.url, 'http://localhost');
      if (!url.pathname.startsWith('/api/')) return await serveStatic(req, res, url.pathname);
      res.setHeader('Cache-Control', 'no-store');
      const match = router.match(req.method, url.pathname);
      if (!match) throw new AppError(404, 'NOT_FOUND', 'Endpoint not found.');
      if (match.methodNotAllowed) throw new AppError(405, 'METHOD_NOT_ALLOWED', 'Method not allowed.');
      const { route, params } = match;
      Object.assign(ctx, { url, params, query: Object.fromEntries(url.searchParams), clientRef: await services.clientRef(req) });

      const session = services.sessions.load(req);
      if (session && !session.expired) Object.assign(ctx, { user: session.user, sessionHash: session.idHash, csrf: session.csrf });
      if (route.auth !== false && !ctx.user) {
        if (session && session.expired) throw new AppError(401, 'SESSION_EXPIRED', 'Session expired. Please sign in again.');
        throw Errors.auth();
      }
      if (route.roles && !route.roles.includes(ctx.user.role)) {
        audit.append({ actor: ctx.user, action: 'AUTHZ_DENIED', targetType: 'endpoint', targetId: `${req.method} ${route.re.source}`, outcome: 'DENY', reasonCode: 'ROLE_NOT_PERMITTED', clientRef: ctx.clientRef, now: ctx.now });
        throw Errors.denied();
      }
      if (!['GET', 'HEAD'].includes(req.method) && ctx.user) {
        const presented = String(req.headers['x-csrf-token'] || '');
        if (!presented || !safeEqual(presented, ctx.csrf)) {
          audit.append({ actor: ctx.user, action: 'CSRF_REJECTED', targetType: 'endpoint', targetId: url.pathname, outcome: 'DENY', reasonCode: 'CSRF_TOKEN_INVALID', clientRef: ctx.clientRef, now: ctx.now });
          throw new AppError(403, 'CSRF_TOKEN_INVALID', 'Missing or invalid CSRF token.');
        }
      }
      return await route.handler(ctx);
    } catch (err) {
      if (res.headersSent) { res.destroy(); return undefined; }
      if (err instanceof AppError) {
        const headers = err.status === 413 ? { Connection: 'close' } : {};
        if (err.extra && err.extra.retryAfterSeconds) headers['Retry-After'] = String(err.extra.retryAfterSeconds);
        return sendJson(res, err.status, { error: { code: err.code, message: err.message, ref: reqId, ...(err.extra || {}) } }, headers);
      }
      // Unexpected failure: log server-side only, never expose stack traces to the client.
      if (!overrides.quiet) console.error(`[${reqId}]`, err);
      try {
        audit.append({ actor: ctx.user || null, action: 'SYSTEM_FAILURE', targetType: 'request', targetId: reqId, outcome: 'ERROR', reasonCode: 'INTERNAL_ERROR', details: { errorName: err.name }, now: clock() });
      } catch { /* audit failure must not mask the response */ }
      return sendJson(res, 500, { error: { code: 'INTERNAL_ERROR', message: 'An internal error occurred.', ref: reqId } });
    }
  }

  const server = http.createServer((req, res) => { handle(req, res); });
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;

  audit.append({ actor: null, action: 'SYSTEM_START', outcome: 'SUCCESS', details: { engine: require('./engine/policy').ENGINE_VERSION, policyVersion: services.settings().policy_version }, now: clock() });

  return {
    server, services, config,
    listen(port = config.port, host = config.host) {
      return new Promise((resolve) => server.listen(port, host, () => resolve(server.address())));
    },
    async close() {
      await new Promise((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); });
      db.close();
    },
  };
}

module.exports = { createApp };
