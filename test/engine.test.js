'use strict';
/** Unit tests for the security engine (independent of HTTP and database). */
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { loadKeyring } = require('../src/engine/keys');
const { issueToken, verifyToken } = require('../src/engine/license');
const { evaluateAccess, evaluateTicket } = require('../src/engine/policy');
const { validateUpload } = require('../src/engine/validator');
const { makeTag, embed, trace } = require('../src/engine/watermark');
const { aesGcmEncrypt, aesGcmDecrypt, sha256Hex, b64u } = require('../src/engine/crypto');
const { typed, defaults, validateSetting } = require('../src/engine/settings');
const { hashPassword, verifyPassword, passwordPolicyError } = require('../src/engine/passwords');
const { redact } = require('../src/engine/redact');
const { fixture, tempDir } = require('./helpers');

const settings = typed(defaults());
let kr;
test.before(async () => { kr = await loadKeyring(tempDir()); });

function scenario(overrides = {}) {
  const now = 1_800_000_000_000;
  const claims = { lid: 'lic_1', mid: 'med_1', sub: 'usr_1', iat: now, nbf: now - 1000, exp: now + 60_000, mv: 3, pv: 1 };
  const token = issueToken(kr, claims);
  const base = {
    now, verification: verifyToken(kr, token), presentedTokenHash: sha256Hex(token), policyVersion: 1,
    license: { id: 'lic_1', media_id: 'med_1', user_id: 'usr_1', token_hash: sha256Hex(token), status: 'active', not_before: now - 1000, expires_at: now + 60_000, views_used: 0, max_views: 3 },
    holder: { id: 'usr_1', status: 'active' }, media: { id: 'med_1', status: 'active' }, sessionUser: { id: 'usr_1' },
  };
  return { ...base, ...overrides, license: { ...base.license, ...(overrides.license || {}) } };
}

test('AES-256-GCM round trip and tamper detection', async () => {
  const key = randomBytes(32);
  const { iv, ct } = await aesGcmEncrypt(key, Buffer.from('secret media'), 'aad');
  assert.equal((await aesGcmDecrypt(key, iv, ct, 'aad')).toString(), 'secret media');
  ct[0] ^= 1;
  await assert.rejects(aesGcmDecrypt(key, iv, ct, 'aad'));
  await assert.rejects(aesGcmDecrypt(randomBytes(32), iv, ct, 'aad'));
});

test('license token verifies and detects tampering', () => {
  const token = issueToken(kr, { lid: 'lic_x', mid: 'med_x', sub: 'usr_x', iat: 1, nbf: 1, exp: 2, mv: 3, pv: 1 });
  assert.equal(verifyToken(kr, token).signatureOk, true);
  const [p, payload, sig] = token.split('.');
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  claims.mv = 999;
  const forged = `${p}.${b64u(JSON.stringify(claims))}.${sig}`;
  const v = verifyToken(kr, forged);
  assert.equal(v.signatureOk, false);
  assert.equal(v.claims, null);
  assert.equal(verifyToken(kr, 'garbage').formatOk, false);
});

test('policy: valid license is allowed with all 10 rules passing', () => {
  const d = evaluateAccess(scenario());
  assert.equal(d.outcome, 'ALLOW');
  assert.equal(d.rules.length, 10);
  assert.ok(d.rules.every((r) => r.result === 'PASS'));
  assert.equal(d.severity, 'info');
});

const denyCases = [
  ['expired', { now: 1_800_000_000_000 + 61_000 }, 'LICENSE_EXPIRED'],
  ['not yet valid', { license: { not_before: 1_800_000_000_000 + 5000 } }, 'LICENSE_NOT_YET_VALID'],
  ['views exhausted', { license: { views_used: 3 } }, 'VIEW_LIMIT_EXHAUSTED'],
  ['license revoked', { license: { status: 'revoked', revoked_at: 1 } }, 'LICENSE_REVOKED'],
  ['holder revoked', { holder: { id: 'usr_1', status: 'revoked' } }, 'USER_REVOKED'],
  ['other user', { sessionUser: { id: 'usr_2' } }, 'LICENSE_NOT_FOR_USER'],
  ['record mismatch', { license: { token_hash: 'x' } }, 'LICENSE_MISMATCH'],
  ['record missing', { license: null }, 'LICENSE_NOT_FOUND'],
  ['media withdrawn', { media: { id: 'med_1', status: 'withdrawn' } }, 'MEDIA_UNAVAILABLE'],
];
for (const [name, ov, code] of denyCases) {
  test(`policy: ${name} -> ${code}`, () => {
    const sc = scenario(ov);
    if (ov.license === null) sc.license = null;
    const d = evaluateAccess(sc);
    assert.equal(d.outcome, 'DENY');
    assert.equal(d.reasonCode, code);
    assert.ok(d.rules.some((r) => r.result === 'FAIL'));
  });
}

test('policy: stream ticket rules (copied URL, reuse, expiry)', () => {
  const now = 1000;
  const ticket = { session_hash: 'S1', used_at: null, expires_at: 5000 };
  const lic = { status: 'active' };
  assert.equal(evaluateTicket({ now, ticket, sessionHash: 'S1', license: lic }).outcome, 'ALLOW');
  assert.equal(evaluateTicket({ now, ticket, sessionHash: 'S2', license: lic }).reasonCode, 'STREAM_SESSION_MISMATCH');
  assert.equal(evaluateTicket({ now, ticket, sessionHash: null, license: lic }).reasonCode, 'STREAM_SESSION_MISMATCH');
  assert.equal(evaluateTicket({ now, ticket: { ...ticket, used_at: 10 }, sessionHash: 'S1', license: lic }).reasonCode, 'STREAM_TICKET_REUSED');
  assert.equal(evaluateTicket({ now: 9000, ticket, sessionHash: 'S1', license: lic }).reasonCode, 'STREAM_TICKET_EXPIRED');
  assert.equal(evaluateTicket({ now, ticket: null, sessionHash: 'S1', license: null }).reasonCode, 'STREAM_TICKET_UNKNOWN');
});

const uploadCases = [
  ['sample-lecture-notes.txt', 'ACCEPTED'], ['sample-artwork.png', 'ACCEPTED'], ['sample-report.pdf', 'ACCEPTED'],
  ['adverse-disguised.png', 'MAGIC_MISMATCH'], ['adverse-active-content.pdf', 'PDF_ACTIVE_CONTENT'],
  ['adverse-truncated.png', 'STRUCTURE_INVALID'], ['adverse-binary.txt', 'TEXT_NOT_UTF8'],
  ['adverse-script.html', 'TYPE_NOT_ALLOWED'], ['adverse-empty.txt', 'EMPTY_FILE'],
];
for (const [file, code] of uploadCases) {
  test(`validator: ${file} -> ${code}`, () => {
    const r = validateUpload({ buffer: fixture(file), fileName: file, title: 'Test', settings });
    assert.equal(r.reasonCode, code);
  });
}

test('validator: path traversal in file name is normalised', () => {
  const r = validateUpload({ buffer: fixture('sample-lecture-notes.txt'), fileName: '../../etc/passwd.txt', title: 'x', settings });
  assert.equal(r.normalizedName, 'passwd.txt');
});

test('validator: size limit enforced from settings', () => {
  const r = validateUpload({ buffer: Buffer.alloc(2048, 65), fileName: 'a.txt', title: 'x', settings: { ...settings, max_upload_bytes: 1024 } });
  assert.equal(r.reasonCode, 'FILE_TOO_LARGE');
});

for (const [file, mime] of [['sample-lecture-notes.txt', 'text/plain'], ['sample-artwork.png', 'image/png'], ['sample-report.pdf', 'application/pdf']]) {
  test(`watermark embeds and traces for ${mime}`, async () => {
    const tag = await makeTag(kr.watermarkKey, 'vw_0123456789abcdef01234567');
    const marked = embed(fixture(file), mime, tag);
    const t = await trace(kr.watermarkKey, marked);
    assert.equal(t.valid, true);
    assert.equal(t.viewId, 'vw_0123456789abcdef01234567');
    if (mime === 'image/png') assert.equal(validateUpload({ buffer: marked, fileName: 'x.png', title: 'x', settings }).reasonCode, 'ACCEPTED');
  });
}

test('watermark: forged tag is detected', async () => {
  const marked = embed(fixture('sample-report.pdf'), 'application/pdf', 'RLWM1:vw_0123456789abcdef01234567:0000000000000000');
  const t = await trace(kr.watermarkKey, marked);
  assert.equal(t.found, true);
  assert.equal(t.valid, false);
});

test('passwords: scrypt hash verifies, policy rejects weak passwords', async () => {
  const h = await hashPassword('Correct#Horse9');
  assert.ok(h.startsWith('scrypt$'));
  assert.equal(await verifyPassword('Correct#Horse9', h), true);
  assert.equal(await verifyPassword('wrong', h), false);
  assert.ok(passwordPolicyError('short'));
  assert.equal(passwordPolicyError('Long#Enough1'), null);
});

test('settings validation rejects out-of-range values', () => {
  assert.equal(validateSetting('default_max_views', 5), '5');
  assert.throws(() => validateSetting('default_max_views', 0));
  assert.throws(() => validateSetting('allowed_types', 'application/x-msdownload'));
  assert.throws(() => validateSetting('nope', 1));
});

test('redaction removes secrets from audit details', () => {
  const r = redact({ password: 'p', token: 't', nested: { csrfToken: 'c', ok: 'v' } });
  assert.equal(r.password, '[REDACTED]');
  assert.equal(r.token, '[REDACTED]');
  assert.equal(r.nested.csrfToken, '[REDACTED]');
  assert.equal(r.nested.ok, 'v');
});

test('validator: missing file name and invalid title are rejected', () => {
  assert.equal(validateUpload({ buffer: Buffer.from('hi'), fileName: 'noextension', title: 'x', settings }).reasonCode, 'FILENAME_INVALID');
  assert.equal(validateUpload({ buffer: Buffer.from('hi'), fileName: 'a.txt', title: 'x'.repeat(200), settings }).reasonCode, 'TITLE_INVALID');
});
