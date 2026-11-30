'use strict';
/** FR-3 License issuance + FR-6 Revocation (license level). */
const { Errors, AppError, readJson, sendJson } = require('../http/core');
const { issueToken } = require('../engine/license');
const { sha256Hex, randomId, seal } = require('../engine/crypto');
const { str, int, confirmed, USERNAME, ID } = require('./validate');

function register(router, s) {
  router.add('POST', '/api/licenses', {
    roles: ['publisher', 'admin'],
    handler: async (ctx) => {
      const rl = s.limiter.hit(`license:${ctx.user.id}`, 60, 60_000, ctx.now);
      if (!rl.allowed) throw Errors.rateLimited(rl.retryAfter);
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      const settings = s.settings();
      const mediaId = str(body, 'mediaId', { pattern: ID('med') });
      const username = str(body, 'username', { pattern: USERNAME });
      const maxViews = int(body, 'maxViews', { min: 1, max: settings.max_views_cap, optional: true, fallback: settings.default_max_views });
      const maxSeconds = settings.max_license_days * 86400;
      const durationSeconds = body.durationSeconds !== undefined
        ? int(body, 'durationSeconds', { min: 2, max: maxSeconds })
        : int(body, 'durationMinutes', { min: 1, max: maxSeconds / 60 }) * 60;
      let notBefore = ctx.now;
      if (body.notBefore) {
        const t = Date.parse(str(body, 'notBefore', { max: 40 }));
        if (!Number.isFinite(t) || t < ctx.now - 60_000 || t > ctx.now + maxSeconds * 1000) throw Errors.badRequest('VALIDATION_FAILED', 'notBefore must be a valid time within the allowed license window.', { field: 'notBefore' });
        notBefore = t;
      }

      const media = s.repo.getMedia(mediaId);
      // Generic not-found for media the caller does not own (no existence oracle).
      if (!media || media.status !== 'active' || (ctx.user.role !== 'admin' && media.owner_id !== ctx.user.id)) throw Errors.notFound();
      const holder = s.repo.getUserByUsername(username);
      if (!holder || holder.role !== 'viewer') throw Errors.badRequest('VALIDATION_FAILED', 'Licenses can only be issued to existing viewer accounts.', { field: 'username' });
      if (holder.status !== 'active') throw Errors.conflict('USER_REVOKED', 'This viewer account is revoked.');

      const licenseId = randomId('lic');
      const claims = { lid: licenseId, mid: media.id, sub: holder.id, iat: ctx.now, nbf: notBefore, exp: notBefore + durationSeconds * 1000, mv: maxViews, pv: settings.policy_version };
      const token = issueToken(s.keyring, claims);
      s.repo.insertLicense({
        id: licenseId, mediaId: media.id, userId: holder.id, issuedBy: ctx.user.id, notBefore, expiresAt: claims.exp, maxViews,
        tokenHash: sha256Hex(token), tokenSealed: await seal(s.keyring.mediaKek, Buffer.from(token), `token:${licenseId}`),
        policyVersion: settings.policy_version, createdAt: ctx.now,
      });
      s.audit.append({ actor: ctx.user, action: 'LICENSE_ISSUE', targetType: 'license', targetId: licenseId, outcome: 'SUCCESS', details: { mediaId: media.id, holder: holder.username, maxViews, notBefore: new Date(notBefore).toISOString(), expiresAt: new Date(claims.exp).toISOString(), policyVersion: settings.policy_version }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 201, {
        license: { id: licenseId, mediaId: media.id, mediaTitle: media.title, holder: holder.username, notBefore: new Date(notBefore).toISOString(), expiresAt: new Date(claims.exp).toISOString(), maxViews, viewsUsed: 0, status: 'active' },
        token,
        evidence: { signature: 'Ed25519', keyId: s.keyring.kid, claims, tokenSha256: sha256Hex(token) },
      });
    },
  });

  router.add('GET', '/api/licenses', {
    roles: ['publisher', 'admin'],
    handler: async (ctx) => {
      const status = ['active', 'revoked'].includes(ctx.query.status) ? ctx.query.status : null;
      const mediaId = ID('med').test(ctx.query.mediaId || '') ? ctx.query.mediaId : null;
      sendJson(ctx.res, 200, { licenses: s.repo.listLicenses({ ownerId: ctx.user.role === 'admin' ? null : ctx.user.id, mediaId, status }) });
    },
  });

  router.add('POST', '/api/licenses/:id/revoke', {
    roles: ['publisher', 'admin'],
    handler: async (ctx) => {
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      confirmed(body);
      const reason = str(body, 'reason', { max: 200 });
      const license = ID('lic').test(ctx.params.id) ? s.repo.getLicense(ctx.params.id) : null;
      const media = license ? s.repo.getMedia(license.media_id) : null;
      if (!license || (ctx.user.role !== 'admin' && media.owner_id !== ctx.user.id)) throw Errors.notFound();
      const changed = s.repo.revokeLicense(license.id, ctx.user.id, reason, ctx.now);
      if (!changed) throw new AppError(409, 'ALREADY_REVOKED', 'License is already revoked.');
      const burned = s.repo.burnTicketsForLicense(license.id, ctx.now);
      s.audit.append({ actor: ctx.user, action: 'LICENSE_REVOKE', targetType: 'license', targetId: license.id, outcome: 'SUCCESS', details: { reason, pendingStreamLinksInvalidated: burned }, clientRef: ctx.clientRef, now: ctx.now });
      sendJson(ctx.res, 200, { ok: true, licenseId: license.id, status: 'revoked', pendingStreamLinksInvalidated: burned });
    },
  });
}

module.exports = { register };
