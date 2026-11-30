'use strict';
/**
 * FR-4 Authorised viewer, FR-5 Expiry/view counter, FR-7 Watermark.
 * Flow: viewer presents signed license -> policy engine decides -> on ALLOW one view is consumed
 * atomically and a single-use, session-bound, short-lived stream ticket is issued ->
 * GET /api/stream/<ticket> decrypts, watermarks and returns content (no-store).
 */
const { performance } = require('node:perf_hooks');
const { Errors, AppError, readJson, sendJson } = require('../http/core');
const { verifyToken } = require('../engine/license');
const { evaluateAccess, evaluateTicket } = require('../engine/policy');
const { makeTag, embed } = require('../engine/watermark');
const { sha256Hex, randomId, randomToken, unseal } = require('../engine/crypto');

function licenseState(l, now) {
  if (l.status === 'revoked') return 'revoked';
  if (now < l.not_before) return 'not-yet-valid';
  if (now >= l.expires_at) return 'expired';
  if (l.views_used >= l.max_views) return 'exhausted';
  return 'active';
}

function register(router, s) {
  router.add('GET', '/api/my/licenses', {
    roles: ['viewer'],
    handler: async (ctx) => {
      const sealed = new Map(s.repo.sealedTokensForUser(ctx.user.id).map((r) => [r.id, r.token_sealed]));
      const rows = s.repo.listLicenses({ userId: ctx.user.id });
      const licenses = [];
      for (const l of rows) {
        const state = licenseState(l, ctx.now);
        licenses.push({
          id: l.id, mediaTitle: l.media_title, mime: l.mime, issuedBy: l.issued_by_name, state,
          notBefore: new Date(l.not_before).toISOString(), expiresAt: new Date(l.expires_at).toISOString(),
          maxViews: l.max_views, viewsUsed: l.views_used, viewsRemaining: Math.max(0, l.max_views - l.views_used),
          token: state === 'revoked' ? null : (await unseal(s.keyring.mediaKek, sealed.get(l.id), `token:${l.id}`)).toString(),
        });
      }
      sendJson(ctx.res, 200, { licenses });
    },
  });

  router.add('POST', '/api/access', {
    roles: ['viewer'],
    handler: async (ctx) => {
      const rl = s.limiter.hit(`access:${ctx.user.id}`, 30, 60_000, ctx.now);
      if (!rl.allowed) throw Errors.rateLimited(rl.retryAfter);
      const body = await readJson(ctx.req, s.config.maxJsonBytes);
      const token = typeof body.token === 'string' ? body.token.trim() : '';
      const t0 = performance.now();
      const settings = s.settings();
      const verification = verifyToken(s.keyring, token);
      const lid = verification.claims ? verification.claims.lid : null;
      const lookup = () => {
        const license = lid ? s.repo.getLicense(lid) : null;
        return { license, holder: license ? s.repo.getUserById(license.user_id) : null, media: license ? s.repo.getMedia(license.media_id) : null };
      };
      const input = { now: ctx.now, verification, presentedTokenHash: sha256Hex(token), sessionUser: ctx.user, policyVersion: settings.policy_version, ...lookup() };
      let decision = evaluateAccess(input);

      let viewId = null; let ticket = null; let viewNumber = null;
      if (decision.outcome === 'ALLOW') {
        // Atomic consume; if a concurrent request used the last view, re-evaluate with fresh state.
        const consumed = s.repo.consumeView(input.license.id, ctx.now);
        if (!consumed) {
          decision = evaluateAccess({ ...input, ...lookup() });
        } else {
          viewNumber = s.repo.getLicense(input.license.id).views_used;
          viewId = randomId('vw');
          ticket = randomToken(32);
          s.repo.insertView({ id: viewId, licenseId: input.license.id, userId: ctx.user.id, mediaId: input.license.media_id, viewNumber, now: ctx.now });
          s.repo.insertTicket({ idHash: sha256Hex(ticket), licenseId: input.license.id, userId: ctx.user.id, sessionHash: ctx.sessionHash, viewId, expiresAt: ctx.now + settings.ticket_ttl_seconds * 1000, now: ctx.now });
        }
      }
      const latencyMs = Number((performance.now() - t0).toFixed(3));
      const decisionId = randomId('dec');
      const license = input.license;
      s.repo.insertDecision({
        id: decisionId, kind: 'ACCESS', userId: ctx.user.id, licenseId: license ? license.id : null, mediaId: license ? license.media_id : null,
        outcome: decision.outcome, reasonCode: decision.reasonCode, severity: decision.severity, explanation: decision.explanation,
        recommendedAction: decision.recommendedAction, rules: decision.rules, policyVersion: settings.policy_version, engineVersion: decision.engineVersion, latencyMs, createdAt: ctx.now,
      });
      s.audit.append({ actor: ctx.user, action: 'ACCESS_DECISION', targetType: 'license', targetId: license ? license.id : null, outcome: decision.outcome, reasonCode: decision.reasonCode, details: { decisionId, severity: decision.severity, viewId, viewNumber, policyVersion: settings.policy_version }, clientRef: ctx.clientRef, now: ctx.now });

      if (decision.outcome !== 'ALLOW') {
        const safe = decision.viewerMessage !== require('../engine/reasons').GENERIC;
        throw new AppError(403, safe ? decision.reasonCode : 'ACCESS_DENIED', decision.viewerMessage, { decisionRef: decisionId });
      }
      const media = input.media;
      sendJson(ctx.res, 200, {
        decision: { id: decisionId, outcome: 'ALLOW', message: decision.viewerMessage, viewNumber, maxViews: license.max_views },
        stream: {
          url: `/api/stream/${ticket}`, expiresInSeconds: settings.ticket_ttl_seconds, singleUse: true, mime: media.mime,
          watermarkText: `Licensed to ${ctx.user.username} | ${license.id} | view ${viewNumber}/${license.max_views} | ${new Date(ctx.now).toISOString()}`,
        },
      });
    },
  });

  router.add('GET', '/api/stream/:ticket', {
    auth: false,
    handler: async (ctx) => {
      const rl = s.limiter.hit(`stream:${ctx.clientRef}`, 60, 60_000, ctx.now);
      if (!rl.allowed) throw Errors.rateLimited(rl.retryAfter);
      const t0 = performance.now();
      const idHash = sha256Hex(ctx.params.ticket);
      const ticket = s.repo.getTicket(idHash);
      const license = ticket ? s.repo.getLicense(ticket.license_id) : null;
      let decision = evaluateTicket({ now: ctx.now, ticket, sessionHash: ctx.sessionHash || null, license });
      if (decision.outcome === 'ALLOW' && !s.repo.useTicket(idHash, ctx.now)) {
        decision = evaluateTicket({ now: ctx.now, ticket: s.repo.getTicket(idHash), sessionHash: ctx.sessionHash || null, license });
      }
      if (decision.reasonCode === 'STREAM_SESSION_MISMATCH' && ticket && !ticket.used_at) s.repo.useTicket(idHash, ctx.now); // burn leaked link

      let body = null;
      if (decision.outcome === 'ALLOW') {
        const media = s.repo.getMedia(license.media_id);
        const plaintext = await s.vault.decrypt(media);
        const tag = await makeTag(s.keyring.watermarkKey, ticket.view_id);
        body = { buf: embed(plaintext, media.mime, tag), mime: media.mime, tag };
        s.repo.markViewDelivered(ticket.view_id, ctx.now);
      }
      const latencyMs = Number((performance.now() - t0).toFixed(3));
      const decisionId = randomId('dec');
      s.repo.insertDecision({
        id: decisionId, kind: 'STREAM', userId: ctx.user ? ctx.user.id : null, licenseId: license ? license.id : null, mediaId: license ? license.media_id : null,
        outcome: decision.outcome, reasonCode: decision.reasonCode, severity: decision.severity, explanation: decision.explanation,
        recommendedAction: decision.recommendedAction, rules: decision.rules, policyVersion: s.settings().policy_version, engineVersion: decision.engineVersion, latencyMs, createdAt: ctx.now,
      });
      s.audit.append({ actor: ctx.user || null, action: decision.outcome === 'ALLOW' ? 'CONTENT_DELIVERED' : 'STREAM_DENIED', targetType: 'license', targetId: license ? license.id : null, outcome: decision.outcome, reasonCode: decision.reasonCode, details: { decisionId, viewId: ticket ? ticket.view_id : null, holderId: ticket ? ticket.user_id : null, watermarked: Boolean(body) }, clientRef: ctx.clientRef, now: ctx.now });

      if (!body) throw new AppError(403, 'ACCESS_DENIED', 'Access denied.', { decisionRef: decisionId });
      ctx.res.writeHead(200, {
        'Content-Type': body.mime, 'Content-Length': body.buf.length, 'Cache-Control': 'no-store, private, max-age=0', Pragma: 'no-cache',
        'Content-Disposition': 'inline; filename="protected-content"', 'Content-Security-Policy': "sandbox; default-src 'none'",
        'X-RL-View': ticket.view_id,
      });
      ctx.res.end(body.buf);
    },
  });
}

module.exports = { register, licenseState };
