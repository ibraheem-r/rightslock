'use strict';
/** FR-1 Publisher upload + FR-2 Encryption. */
const { performance } = require('node:perf_hooks');
const { Errors, readRaw, sendJson } = require('../http/core');
const { validateUpload } = require('../engine/validator');
const { describe } = require('../engine/reasons');
const { ENGINE_VERSION } = require('../engine/policy');
const { sha256Hex, randomId, entropy } = require('../engine/crypto');

function decodeHeader(value) {
  if (typeof value !== 'string') return null;
  try { return decodeURIComponent(value); } catch { return null; }
}

function register(router, s) {
  router.add('POST', '/api/media', {
    roles: ['publisher', 'admin'],
    handler: async (ctx) => {
      const rl = s.limiter.hit(`upload:${ctx.user.id}`, 20, 60_000, ctx.now);
      if (!rl.allowed) throw Errors.rateLimited(rl.retryAfter);
      if (!String(ctx.req.headers['content-type'] || '').startsWith('application/octet-stream')) throw Errors.mediaType();

      let buffer;
      try {
        buffer = await readRaw(ctx.req, s.config.hardMaxUploadBytes);
      } catch (err) {
        if (err.code === 'PAYLOAD_TOO_LARGE') {
          s.audit.append({ actor: ctx.user, action: 'MEDIA_UPLOAD', targetType: 'submission', outcome: 'REJECTED', reasonCode: 'PAYLOAD_TOO_LARGE', details: { hardLimitBytes: s.config.hardMaxUploadBytes }, clientRef: ctx.clientRef, now: ctx.now });
        }
        throw err;
      }

      const t0 = performance.now();
      const settings = s.settings();
      const fileName = decodeHeader(ctx.req.headers['x-file-name']);
      const title = decodeHeader(ctx.req.headers['x-media-title']);
      const result = validateUpload({ buffer, fileName, title, settings });
      const sha256 = buffer.length ? sha256Hex(buffer) : null;
      let reasonCode = result.reasonCode;
      let duplicateOf = null;

      if (result.ok) {
        const dup = s.repo.findMediaByHash(ctx.user.id, sha256);
        result.rules.push({ id: 'U9', name: 'Not a duplicate', result: dup ? 'FAIL' : 'PASS', detail: dup ? `Same SHA-256 as ${dup.id}` : `SHA-256 ${sha256.slice(0, 16)}... is new` });
        if (dup) { reasonCode = 'DUPLICATE_MEDIA'; duplicateOf = dup.id; }
      } else {
        result.rules.push({ id: 'U9', name: 'Not a duplicate', result: 'SKIPPED', detail: 'Skipped: earlier rule failed' });
      }

      const accepted = reasonCode === 'ACCEPTED';
      const submissionId = randomId('sub');
      let media = null;
      let encryption = null;
      if (accepted) {
        const mediaId = randomId('med');
        encryption = await s.vault.encrypt(mediaId, sha256, buffer);
        s.repo.insertMedia({ id: mediaId, ownerId: ctx.user.id, title: result.title, originalName: result.normalizedName, mime: result.mime, size: buffer.length, sha256, wrappedDek: encryption.wrappedDek, iv: encryption.iv, cipher: encryption.cipher, createdAt: ctx.now });
        media = { id: mediaId, title: result.title, mime: result.mime, size: buffer.length, sha256 };
        result.rules.push({ id: 'E1', name: 'Encrypted at rest', result: 'PASS', detail: `AES-256-GCM, 96-bit IV, per-file DEK wrapped by HKDF-derived KEK; ${encryption.ciphertextBytes} bytes ciphertext` });
      }
      const latencyMs = Number((performance.now() - t0).toFixed(3));
      const d = describe(reasonCode);
      const submission = {
        id: submissionId, userId: ctx.user.id, fileName: result.normalizedName || null, detectedType: result.mime, size: buffer.length,
        outcome: accepted ? 'ACCEPTED' : 'REJECTED', reasonCode, severity: d.severity, rules: result.rules,
        policyVersion: settings.policy_version, engineVersion: ENGINE_VERSION, mediaId: media ? media.id : null, latencyMs, createdAt: ctx.now,
      };
      s.repo.insertSubmission(submission);
      s.audit.append({ actor: ctx.user, action: 'MEDIA_UPLOAD', targetType: 'submission', targetId: submissionId, outcome: submission.outcome, reasonCode, details: { fileName: submission.fileName, size: buffer.length, type: result.mime, mediaId: submission.mediaId, duplicateOf, policyVersion: settings.policy_version }, clientRef: ctx.clientRef, now: ctx.now });
      if (accepted) {
        s.audit.append({ actor: ctx.user, action: 'MEDIA_ENCRYPT', targetType: 'media', targetId: media.id, outcome: 'SUCCESS', details: { cipher: 'AES-256-GCM', sha256, ciphertextBytes: encryption.ciphertextBytes }, now: ctx.now });
      }

      const payload = {
        submission: { ...submission, explanation: d.explanation, recommendedAction: d.recommendedAction },
        media,
        evidence: accepted ? {
          cipher: 'AES-256-GCM', keyWrap: 'AES-256-GCM under HKDF-SHA256 derived KEK', ivBits: 96, tagBits: 128,
          plaintextSha256: sha256, ciphertextEntropyBitsPerByte: Number(entropy(require('node:fs').readFileSync(s.vault.pathFor(media.id))).toFixed(3)),
          plaintextStoredOnDisk: false,
        } : null,
      };
      const status = accepted ? 201 : reasonCode === 'DUPLICATE_MEDIA' ? 409 : 422;
      sendJson(ctx.res, status, payload);
    },
  });

  router.add('GET', '/api/media', {
    roles: ['publisher', 'admin'],
    handler: async (ctx) => sendJson(ctx.res, 200, { media: s.repo.listMedia(ctx.user.role === 'admin' ? null : ctx.user.id) }),
  });

  router.add('GET', '/api/submissions', {
    roles: ['publisher', 'admin'],
    handler: async (ctx) => {
      const outcome = ['ACCEPTED', 'REJECTED'].includes(ctx.query.outcome) ? ctx.query.outcome : null;
      sendJson(ctx.res, 200, { submissions: s.repo.listSubmissions({ userId: ctx.user.role === 'admin' ? null : ctx.user.id, outcome, limit: ctx.query.limit }) });
    },
  });
}

module.exports = { register };
