'use strict';
/** Administration: users (incl. FR-6 user revocation), rule configuration, audit review, leak tracing. */
const { Errors, AppError, readJson, readRaw, sendJson } = require('../http/core');
const { hashPassword, passwordPolicyError } = require('../engine/passwords');
const { SCHEMA, validateSetting } = require('../engine/settings');
const { trace } = require('../engine/watermark');
const { randomId } = require('../engine/crypto');
const { str, confirmed, USERNAME, ID } = require('./validate');

const ADMIN = ['admin'];

function register(router, s) {
  router.add('GET', '/api/admin/users', { roles: ADMIN, handler: async (ctx) => sendJson(ctx.res, 200, { users: s.repo.listUsers() }) });

  router.add('POST', '/api/admin/users', {
    roles: ADMIN,
    handler: async (ctx) => {
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      const username = str(body, 'username', { pattern: USERNAME });
      const displayName = str(body, 'displayName', { max: 80 }).replace(/[<>]/g, '');
      const role = str(body, 'role', { pattern: /^(admin|publisher|viewer)$/ });
      const password = str(body, 'password', { max: 128 });
      const weak = passwordPolicyError(password);
      if (weak) throw Errors.badRequest('WEAK_PASSWORD', weak);
      if (s.repo.getUserByUsername(username)) throw Errors.conflict('USERNAME_TAKEN', 'Username already exists.');
      const id = randomId('usr');
      s.repo.createUser({ id, username, displayName, role, passwordHash: await hashPassword(password), createdAt: ctx.now });
      s.audit.append({ actor: ctx.user, action: 'USER_CREATE', targetType: 'user', targetId: id, outcome: 'SUCCESS', details: { username, role }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 201, { user: { id, username, displayName, role, status: 'active' } });
    },
  });

  router.add('POST', '/api/admin/users/:id/revoke', {
    roles: ADMIN,
    handler: async (ctx) => {
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      confirmed(body);
      const reason = str(body, 'reason', { max: 200 });
      const target = ID('usr').test(ctx.params.id) ? s.repo.getUserById(ctx.params.id) : null;
      if (!target) throw Errors.notFound();
      if (target.id === ctx.user.id) throw Errors.badRequest('SELF_REVOCATION', 'Administrators cannot revoke their own account.');
      if (target.status === 'revoked') throw new AppError(409, 'ALREADY_REVOKED', 'User is already revoked.');
      const result = s.repo.tx(() => {
        s.repo.setUserStatus(target.id, 'revoked', reason, ctx.now);
        return {
          licensesRevoked: s.repo.revokeLicensesForUser(target.id, ctx.user.id, `User revoked: ${reason}`, ctx.now),
          streamLinksInvalidated: s.repo.burnTicketsForUser(target.id, ctx.now),
          sessionsTerminated: s.repo.deleteSessionsForUser(target.id),
        };
      });
      s.audit.append({ actor: ctx.user, action: 'USER_REVOKE', targetType: 'user', targetId: target.id, outcome: 'SUCCESS', details: { username: target.username, reason, ...result }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { ok: true, userId: target.id, status: 'revoked', ...result });
    },
  });

  router.add('POST', '/api/admin/users/:id/reactivate', {
    roles: ADMIN,
    handler: async (ctx) => {
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      confirmed(body);
      const target = ID('usr').test(ctx.params.id) ? s.repo.getUserById(ctx.params.id) : null;
      if (!target) throw Errors.notFound();
      if (target.status === 'active') throw new AppError(409, 'ALREADY_ACTIVE', 'User is already active.');
      s.repo.setUserStatus(target.id, 'active', null, ctx.now);
      s.audit.append({ actor: ctx.user, action: 'USER_REACTIVATE', targetType: 'user', targetId: target.id, outcome: 'SUCCESS', details: { username: target.username, note: 'Previously revoked licenses stay revoked.' }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { ok: true, userId: target.id, status: 'active' });
    },
  });

  router.add('POST', '/api/admin/users/:id/password', {
    roles: ADMIN,
    handler: async (ctx) => {
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      confirmed(body);
      const target = ID('usr').test(ctx.params.id) ? s.repo.getUserById(ctx.params.id) : null;
      if (!target) throw Errors.notFound();
      const password = str(body, 'password', { max: 128 });
      const weak = passwordPolicyError(password);
      if (weak) throw Errors.badRequest('WEAK_PASSWORD', weak);
      s.repo.setPassword(target.id, await hashPassword(password));
      const sessions = s.repo.deleteSessionsForUser(target.id);
      s.audit.append({ actor: ctx.user, action: 'PASSWORD_RESET', targetType: 'user', targetId: target.id, outcome: 'SUCCESS', details: { username: target.username, sessionsTerminated: sessions }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { ok: true });
    },
  });

  router.add('GET', '/api/admin/settings', {
    roles: ADMIN,
    handler: async (ctx) => sendJson(ctx.res, 200, { settings: s.rawSettings(), schema: SCHEMA }),
  });

  router.add('PUT', '/api/admin/settings', {
    roles: ADMIN,
    handler: async (ctx) => {
      const rl = s.limiter.hit(`settings:${ctx.user.id}`, 20, 60_000, ctx.now);
      if (!rl.allowed) throw Errors.rateLimited(rl.retryAfter);
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      confirmed(body);
      const key = str(body, 'key', { max: 64 });
      const reason = str(body, 'reason', { max: 200 });
      let value;
      try {
        value = validateSetting(key, body.value);
      } catch (e) {
        s.audit.append({ actor: ctx.user, action: 'CONFIG_CHANGE', targetType: 'setting', targetId: key.slice(0, 64), outcome: 'REJECTED', reasonCode: e.code || 'SETTING_INVALID', details: { attemptedValue: String(body.value).slice(0, 100) }, clientRef: ctx.clientRef, now: ctx.now });
        throw Errors.badRequest(e.code || 'SETTING_INVALID', e.message);
      }
      const before = s.rawSettings();
      if (before[key] === value) throw new AppError(409, 'NO_CHANGE', 'Setting already has this value.');
      const newVersion = String(Number(before.policy_version) + 1);
      s.repo.tx(() => {
        s.repo.setSetting(key, value, ctx.user.id, ctx.now);
        s.repo.setSetting('policy_version', newVersion, ctx.user.id, ctx.now);
      });
      s.audit.append({ actor: ctx.user, action: 'CONFIG_CHANGE', targetType: 'setting', targetId: key, outcome: 'SUCCESS', details: { key, oldValue: before[key], newValue: value, reason, policyVersionFrom: Number(before.policy_version), policyVersionTo: Number(newVersion) }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { ok: true, key, oldValue: before[key], newValue: value, policyVersion: Number(newVersion) });
    },
  });

  router.add('GET', '/api/admin/audit', {
    roles: ADMIN,
    handler: async (ctx) => {
      const action = /^[A-Z_]{2,40}$/.test(ctx.query.action || '') ? ctx.query.action : null;
      const outcome = /^[A-Z]{2,20}$/.test(ctx.query.outcome || '') ? ctx.query.outcome : null;
      sendJson(ctx.res, 200, { events: s.audit.list({ action, outcome, limit: ctx.query.limit }) });
    },
  });

  router.add('GET', '/api/admin/audit/verify', {
    roles: ADMIN,
    handler: async (ctx) => {
      const result = s.audit.verify();
      s.audit.append({ actor: ctx.user, action: 'AUDIT_VERIFY', outcome: result.valid ? 'SUCCESS' : 'ALERT', details: result, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, result);
    },
  });

  router.add('POST', '/api/admin/trace', {
    roles: ADMIN,
    handler: async (ctx) => {
      const rl = s.limiter.hit(`trace:${ctx.user.id}`, 20, 60_000, ctx.now);
      if (!rl.allowed) throw Errors.rateLimited(rl.retryAfter);
      if (!String(ctx.req.headers['content-type'] || '').startsWith('application/octet-stream')) throw Errors.mediaType();
      const buf = await readRaw(ctx.req, s.config.hardMaxUploadBytes);
      if (!buf.length) throw Errors.badRequest('EMPTY_FILE', 'Upload the suspected leaked file.');
      const t = await trace(s.keyring.watermarkKey, buf);
      let view = null;
      if (t.valid) {
        const v = s.repo.getViewTrace(t.viewId);
        if (v) view = { viewId: v.id, licenseId: v.license_id, username: v.username, mediaTitle: v.media_title, viewNumber: v.view_number, maxViews: v.max_views, issuedAt: new Date(v.created_at).toISOString(), deliveredAt: v.delivered_at ? new Date(v.delivered_at).toISOString() : null };
      }
      const verdict = !t.found ? 'NO_WATERMARK' : !t.valid ? 'FORGED_WATERMARK' : view ? 'TRACED' : 'UNKNOWN_VIEW';
      s.audit.append({ actor: ctx.user, action: 'LEAK_TRACE', targetType: 'view', targetId: view ? view.viewId : null, outcome: verdict, details: { bytes: buf.length, licenseId: view ? view.licenseId : null }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { verdict, watermarkFound: t.found, hmacValid: t.valid, view });
    },
  });
}

module.exports = { register };
