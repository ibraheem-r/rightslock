'use strict';
const { Errors, AppError, readJson, sendJson } = require('../http/core');
const { verifyPassword, hashPassword, passwordPolicyError, DUMMY_HASH } = require('../engine/passwords');
const { str } = require('./validate');

const LOGIN_WINDOW = 15 * 60 * 1000;
const MAX_FAILS_PER_USER = 5;
const MAX_ATTEMPTS_PER_CLIENT = 30;

function register(router, s) {
  router.add('POST', '/api/auth/login', {
    auth: false,
    handler: async (ctx) => {
      const ipCheck = s.limiter.hit(`login-ip:${ctx.clientRef}`, MAX_ATTEMPTS_PER_CLIENT, LOGIN_WINDOW, ctx.now);
      if (!ipCheck.allowed) throw Errors.rateLimited(ipCheck.retryAfter);
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      const username = str(body, 'username', { max: 64 }).toLowerCase();
      const password = str(body, 'password', { max: 256 });

      const userBucket = `login-user:${username}`;
      const lock = s.limiter.peek(userBucket, MAX_FAILS_PER_USER, LOGIN_WINDOW, ctx.now);
      if (!lock.allowed) {
        s.audit.append({ actor: null, action: 'LOGIN_BLOCKED', targetType: 'user', targetId: username, outcome: 'DENY', reasonCode: 'RATE_LIMITED', clientRef: ctx.clientRef, now: ctx.now });
        throw Errors.rateLimited(lock.retryAfter);
      }

      const user = s.repo.getUserByUsername(username);
      const ok = await verifyPassword(password, user ? user.password_hash : DUMMY_HASH);
      if (!user || !ok || user.status !== 'active') {
        s.limiter.hit(userBucket, MAX_FAILS_PER_USER, LOGIN_WINDOW, ctx.now);
        const reason = !user ? 'UNKNOWN_USER' : !ok ? 'BAD_PASSWORD' : 'USER_REVOKED';
        s.audit.append({ actor: user || null, action: 'LOGIN_FAILURE', targetType: 'user', targetId: username, outcome: 'DENY', reasonCode: reason, clientRef: ctx.clientRef, now: ctx.now });
        throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid username or password.');
      }
      s.limiter.reset(userBucket);
      const csrfToken = s.sessions.create(ctx.res, user);
      s.audit.append({ actor: user, action: 'LOGIN_SUCCESS', targetType: 'user', targetId: user.id, outcome: 'SUCCESS', clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { user: s.publicUser(user), csrfToken, sessionIdleMinutes: s.config.sessionIdleMs / 60000 });
    },
  });

  router.add('POST', '/api/auth/logout', {
    handler: async (ctx) => {
      s.sessions.destroy(ctx.res, ctx);
      s.audit.append({ actor: ctx.user, action: 'LOGOUT', targetType: 'user', targetId: ctx.user.id, outcome: 'SUCCESS', clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { ok: true });
    },
  });

  router.add('GET', '/api/auth/me', {
    handler: async (ctx) => sendJson(ctx.res, 200, { user: s.publicUser(ctx.user), csrfToken: ctx.csrf }),
  });

  router.add('POST', '/api/auth/password', {
    handler: async (ctx) => {
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      const current = str(body, 'currentPassword', { max: 256 });
      const next = str(body, 'newPassword', { max: 256 });
      if (!(await verifyPassword(current, ctx.user.password_hash))) throw new AppError(401, 'INVALID_CREDENTIALS', 'Current password is incorrect.');
      const policy = passwordPolicyError(next);
      if (policy) throw Errors.badRequest('WEAK_PASSWORD', policy);
      s.repo.setPassword(ctx.user.id, await hashPassword(next));
      s.audit.append({ actor: ctx.user, action: 'PASSWORD_CHANGE', targetType: 'user', targetId: ctx.user.id, outcome: 'SUCCESS', clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { ok: true });
    },
  });

  router.add('GET', '/api/health', { auth: false, handler: async (ctx) => sendJson(ctx.res, 200, { status: 'ok' }) });
}

module.exports = { register };
