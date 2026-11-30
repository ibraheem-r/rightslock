'use strict';
/**
 * Mandatory evaluation cases T1-T7 and T-final (integration, real HTTP + SQLite + crypto).
 * Each case records input, expected result, actual result, evidence and PASS/FAIL into
 * evidence/test-results.{md,json} so every report claim links to a measured result.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { startApp, Client, as, fixture } = require('./helpers');
const { entropy } = require('../src/engine/crypto');
const { REASONS } = require('../src/engine/reasons');
const { aesGcmDecrypt } = require('../src/engine/crypto');

const EVIDENCE_DIR = path.join(__dirname, '..', 'evidence');
const results = [];
const classifications = [];
const httpLatencies = [];

function record(id, title, { input, expected, actual, evidence, pass }) {
  results.push({ id, title, input, expected, actual, evidence, status: pass ? 'PASS' : 'FAIL' });
  assert.ok(pass, `${id} ${title}: expected ${expected} but got ${actual}`);
}
const classify = (name, expectAdverse, flagged) => classifications.push({ name, expectAdverse, flagged });

let app; let admin; let alice; let bob; let carol;
const media = {};

async function issue(publisher, body) {
  const r = await publisher.req('POST', '/api/licenses', { json: body });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  return r.data;
}
async function open(viewer, token) {
  const t0 = performance.now();
  const r = await viewer.req('POST', '/api/access', { json: { token } });
  httpLatencies.push(performance.now() - t0);
  return r;
}
async function decision(ref) {
  const r = await admin.req('GET', `/api/decisions/${ref}`);
  return r.data.decision;
}

test.before(async () => {
  app = await startApp();
  admin = await as(app, 'admin');
  alice = await as(app, 'alice');
  bob = await as(app, 'bob');
  carol = await as(app, 'carol');
  for (const f of ['sample-lecture-notes.txt', 'sample-artwork.png', 'sample-report.pdf']) {
    const r = await alice.upload(f, fixture(f), `Sample ${f}`);
    assert.equal(r.status, 201);
    media[f] = r.data.media;
  }
});

test.after(async () => {
  // ---------- metrics ----------
  const { repo } = app.services;
  const all = repo.listDecisions({ limit: 1000 });
  const engineLat = all.map((d) => d.latency_ms).filter((x) => typeof x === 'number').sort((a, b) => a - b);
  const pct = (arr, p) => (arr.length ? arr[Math.min(arr.length - 1, Math.floor((p / 100) * arr.length))] : 0);
  const httpSorted = httpLatencies.slice().sort((a, b) => a - b);
  const subs = repo.listSubmissions({ limit: 500 });
  const seen = new Set([...all.map((d) => d.reason_code), ...subs.map((s) => s.reason_code)]);
  const tp = classifications.filter((c) => c.expectAdverse && c.flagged).length;
  const tn = classifications.filter((c) => !c.expectAdverse && !c.flagged).length;
  const fp = classifications.filter((c) => !c.expectAdverse && c.flagged).length;
  const fn = classifications.filter((c) => c.expectAdverse && !c.flagged).length;
  const metrics = {
    decisionsRecorded: all.length,
    engineDecisionLatencyMs: { p50: +pct(engineLat, 50).toFixed(3), p95: +pct(engineLat, 95).toFixed(3), max: +(engineLat.at(-1) || 0).toFixed(3) },
    httpAccessRoundTripMs: { samples: httpSorted.length, p50: +pct(httpSorted, 50).toFixed(2), p95: +pct(httpSorted, 95).toFixed(2), max: +(httpSorted.at(-1) || 0).toFixed(2) },
    reasonCodeCoverage: { exercised: [...seen].filter((c) => REASONS[c]).length, total: Object.keys(REASONS).length, notExercised: Object.keys(REASONS).filter((c) => !seen.has(c)) },
    confusion: { labelledCases: classifications.length, truePositives: tp, trueNegatives: tn, falsePositives: fp, falseNegatives: fn, falsePositiveRate: +(fp / Math.max(1, fp + tn)).toFixed(3), falseNegativeRate: +(fn / Math.max(1, fn + tp)).toFixed(3) },
  };
  const passed = results.filter((r) => r.status === 'PASS').length;
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'test-results.json'), JSON.stringify({ generatedAt: new Date().toISOString(), node: process.version, passed, total: results.length, results, metrics, classifications }, null, 2));
  const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const md = [
    '# RightsLock - Evaluation results (auto-generated)', '',
    `Generated: ${new Date().toISOString()} | Node ${process.version} | **${passed}/${results.length} cases passed**`, '',
    '| ID | Case | Input | Expected | Actual | Evidence | Status |', '|---|---|---|---|---|---|---|',
    ...results.map((r) => `| ${r.id} | ${esc(r.title)} | ${esc(r.input)} | ${esc(r.expected)} | ${esc(r.actual)} | ${esc(r.evidence)} | **${r.status}** |`),
    '', '## Measurements', '',
    `- Decisions recorded: ${metrics.decisionsRecorded}`,
    `- Policy-engine decision latency (server-side, ms): p50 ${metrics.engineDecisionLatencyMs.p50}, p95 ${metrics.engineDecisionLatencyMs.p95}, max ${metrics.engineDecisionLatencyMs.max}`,
    `- HTTP round trip for POST /api/access (ms, ${metrics.httpAccessRoundTripMs.samples} samples): p50 ${metrics.httpAccessRoundTripMs.p50}, p95 ${metrics.httpAccessRoundTripMs.p95}, max ${metrics.httpAccessRoundTripMs.max}`,
    `- Reason-code coverage: ${metrics.reasonCodeCoverage.exercised}/${metrics.reasonCodeCoverage.total} codes exercised${metrics.reasonCodeCoverage.notExercised.length ? ` (not exercised in integration: ${metrics.reasonCodeCoverage.notExercised.join(', ')} - covered by unit tests)` : ''}`,
    `- Labelled cases: ${metrics.confusion.labelledCases} | TP ${tp} | TN ${tn} | **FP ${fp}** | **FN ${fn}** | FPR ${metrics.confusion.falsePositiveRate} | FNR ${metrics.confusion.falseNegativeRate}`,
    '', '## Labelled cases', '', '| Case | Expected | Flagged/denied |', '|---|---|---|',
    ...classifications.map((c) => `| ${esc(c.name)} | ${c.expectAdverse ? 'adverse' : 'legitimate'} | ${c.flagged ? 'yes' : 'no'} |`), '',
  ].join('\n');
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'test-results.md'), md);
  await app.close();
});

// ------------------------------------------------------------------ T1
test('T1 copied URL: stream link is bound to session and single-use', async () => {
  const { license, token } = await issue(alice, { mediaId: media['sample-artwork.png'].id, username: 'bob', durationMinutes: 60, maxViews: 5 });
  const ok = await open(bob, token);
  const url = ok.data.stream.url;
  const anon = await new Client(app.base).req('GET', url);
  const other = await carol.req('GET', url);
  const ownerAfterLeak = await bob.req('GET', url);
  const d = await decision(anon.data.error.decisionRef);
  const d2 = await decision(other.data.error.decisionRef);

  const fresh = await open(bob, token);
  const first = await bob.req('GET', fresh.data.stream.url);
  const replay = await bob.req('GET', fresh.data.stream.url);
  const dr = await decision(replay.data.error.decisionRef);
  classify('Copied URL opened without session', true, anon.status === 403);
  classify('Copied URL opened by another user', true, other.status === 403);
  classify('Owner opens fresh link', false, first.status !== 200);
  classify('Replay of used link', true, replay.status === 403);

  const genericOnly = anon.data.error.message === 'Access denied.' && !JSON.stringify(anon.data).includes(license.id);
  record('T1', 'Copied URL', {
    input: `Stream URL issued to bob for ${license.id}; replayed anonymously, by carol, then reused by bob`,
    expected: 'Anonymous/other-session -> 403 generic, STREAM_SESSION_MISMATCH logged, link burned; reuse -> STREAM_TICKET_REUSED',
    actual: `anon ${anon.status} ${d.reason_code}; carol ${other.status} ${d2.reason_code}; bob after leak ${ownerAfterLeak.status}; fresh link ${first.status}; replay ${replay.status} ${dr.reason_code}`,
    evidence: `decisions ${d.id}, ${dr.id}; rule S2 "${d.rules.find((r) => r.id === 'S2').detail}"; viewer body has no license id: ${genericOnly}`,
    pass: anon.status === 403 && other.status === 403 && ownerAfterLeak.status === 403 && d.reason_code === 'STREAM_SESSION_MISMATCH'
      && first.status === 200 && replay.status === 403 && dr.reason_code === 'STREAM_TICKET_REUSED' && genericOnly,
  });
});

// ------------------------------------------------------------------ T2
test('T2 altered license: signature check rejects tampered claims', async () => {
  const { license, token } = await issue(alice, { mediaId: media['sample-report.pdf'].id, username: 'bob', durationMinutes: 60, maxViews: 1 });
  const [p, payload, sig] = token.split('.');
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  claims.mv = 999; claims.exp += 365 * 86400000;
  const forged = `${p}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.${sig}`;
  const r = await open(bob, forged);
  const d = await decision(r.data.error.decisionRef);
  const garbage = await open(bob, 'RL1.not-a-real-token');
  const dg = await decision(garbage.data.error.decisionRef);
  const carolLic = await issue(alice, { mediaId: media['sample-report.pdf'].id, username: 'carol', durationMinutes: 60, maxViews: 1 });
  const shared = await open(bob, carolLic.token);
  const ds = await decision(shared.data.error.decisionRef);
  const after = app.services.repo.getLicense(license.id);
  const legit = await open(bob, token);
  classify('Tampered license (mv=999)', true, r.status === 403);
  classify('Malformed license token', true, garbage.status === 403);
  classify('License of another user (shared)', true, shared.status === 403);
  classify('Original untampered license', false, legit.status !== 200);
  record('T2', 'Altered license', {
    input: 'Bob edits his token payload (max views 1 -> 999, expiry +1 year) keeping the original signature; also a malformed token and Carol\'s token',
    expected: 'DENY LICENSE_SIGNATURE_INVALID (critical), no view consumed; malformed -> TOKEN_MALFORMED; shared -> LICENSE_NOT_FOR_USER; original still works',
    actual: `${r.status} ${d.reason_code}/${d.severity}; viewer saw "${r.data.error.code}"; views_used=${after.views_used}; malformed ${dg.reason_code}; shared ${ds.reason_code}; original ${legit.status}`,
    evidence: `decision ${d.id} rule P2 = ${d.rules.find((x) => x.id === 'P2').result}`,
    pass: r.status === 403 && d.reason_code === 'LICENSE_SIGNATURE_INVALID' && d.severity === 'critical' && r.data.error.code === 'ACCESS_DENIED'
      && after.views_used === 0 && dg.reason_code === 'TOKEN_MALFORMED' && ds.reason_code === 'LICENSE_NOT_FOR_USER' && legit.status === 200,
  });
});

// ------------------------------------------------------------------ T3
test('T3 expiry: license stops working after expires_at', async () => {
  const { license, token } = await issue(alice, { mediaId: media['sample-lecture-notes.txt'].id, username: 'bob', durationSeconds: 2, maxViews: 5 });
  const before = await open(bob, token);
  await new Promise((r) => setTimeout(r, 2300));
  const afterExp = await open(bob, token);
  const d = await decision(afterExp.data.error.decisionRef);
  const future = await issue(alice, { mediaId: media['sample-lecture-notes.txt'].id, username: 'bob', durationMinutes: 10, notBefore: new Date(Date.now() + 3600_000).toISOString() });
  const early = await open(bob, future.token);
  const de = await decision(early.data.error.decisionRef);
  classify('Expired license', true, afterExp.status === 403);
  classify('Valid license before expiry', false, before.status !== 200);
  classify('License before start time', true, early.status === 403);
  record('T3', 'Expiry', {
    input: `${license.id}: 2-second license opened at t=0 and t=2.3s; second license starting in 1 hour`,
    expected: 't=0 ALLOW; t=2.3s DENY LICENSE_EXPIRED with viewer-safe message; future license DENY LICENSE_NOT_YET_VALID',
    actual: `t=0 ${before.status}; t=2.3s ${afterExp.status} ${d.reason_code} ("${afterExp.data.error.message}"); future ${early.status} ${de.reason_code}`,
    evidence: `decision ${d.id} rule P9: ${d.rules.find((x) => x.id === 'P9').detail}`,
    pass: before.status === 200 && afterExp.status === 403 && d.reason_code === 'LICENSE_EXPIRED' && de.reason_code === 'LICENSE_NOT_YET_VALID',
  });
});

// ------------------------------------------------------------------ T4
test('T4 exhausted views: counter enforced atomically, also under concurrency', async () => {
  const { license, token } = await issue(alice, { mediaId: media['sample-artwork.png'].id, username: 'bob', durationMinutes: 60, maxViews: 2 });
  const a = await open(bob, token); const b = await open(bob, token); const c = await open(bob, token);
  const d = await decision(c.data.error.decisionRef);
  const race = await issue(alice, { mediaId: media['sample-artwork.png'].id, username: 'bob', durationMinutes: 60, maxViews: 3 });
  const burst = await Promise.all(Array.from({ length: 10 }, () => open(bob, race.token)));
  const allowed = burst.filter((x) => x.status === 200).length;
  const stored = app.services.repo.getLicense(race.license.id);
  classify('View 1 of 2', false, a.status !== 200);
  classify('View 2 of 2', false, b.status !== 200);
  classify('View 3 of 2 (exhausted)', true, c.status === 403);
  record('T4', 'Exhausted views', {
    input: `${license.id} with max_views=2 opened 3 times; second license max_views=3 hit by 10 parallel requests`,
    expected: 'Views 1-2 ALLOW, view 3 DENY VIEW_LIMIT_EXHAUSTED; burst allows exactly 3, counter never exceeds limit',
    actual: `${a.status}, ${b.status}, ${c.status} ${d.reason_code}; burst allowed ${allowed}/10, stored views_used=${stored.views_used}`,
    evidence: `decision ${d.id} rule P10: ${d.rules.find((x) => x.id === 'P10').detail}; SQL guard "views_used < max_views" + CHECK constraint`,
    pass: a.status === 200 && b.status === 200 && c.status === 403 && d.reason_code === 'VIEW_LIMIT_EXHAUSTED' && allowed === 3 && stored.views_used === 3,
  });
});

// ------------------------------------------------------------------ T5
test('T5 revoked user / license: access withdrawn immediately', async () => {
  const { license, token } = await issue(alice, { mediaId: media['sample-report.pdf'].id, username: 'bob', durationMinutes: 60, maxViews: 5 });
  const pending = await open(bob, token);
  const noConfirm = await alice.req('POST', `/api/licenses/${license.id}/revoke`, { json: { reason: 'test' } });
  const rev = await alice.req('POST', `/api/licenses/${license.id}/revoke`, { json: { reason: 'Contract ended', confirm: true } });
  const streamAfter = await bob.req('GET', pending.data.stream.url);
  const after = await open(bob, token);
  const d = await decision(after.data.error.decisionRef);

  const carolLic = await issue(alice, { mediaId: media['sample-artwork.png'].id, username: 'carol', durationMinutes: 60, maxViews: 5 });
  const carolUser = app.services.repo.getUserByUsername('carol');
  const ur = await admin.req('POST', `/api/admin/users/${carolUser.id}/revoke`, { json: { reason: 'Account compromised', confirm: true } });
  const carolSession = await carol.req('GET', '/api/my/licenses');
  const relogin = await new Client(app.base).login('carol');
  const lic = app.services.repo.getLicense(carolLic.license.id);
  const failEvt = app.services.audit.list({ action: 'LOGIN_FAILURE' }).find((e) => e.target_id === 'carol');
  classify('Revoked license used', true, after.status === 403);
  classify('Revoked user session reused', true, carolSession.status === 401);
  record('T5', 'Revoked user', {
    input: `Alice revokes ${license.id} (first without confirmation); admin revokes user carol`,
    expected: 'Unconfirmed -> 400; pending stream link invalidated; next access DENY LICENSE_REVOKED; revoked user loses sessions, licenses and cannot log in',
    actual: `no-confirm ${noConfirm.status} ${noConfirm.data.error.code}; revoke ${rev.status} (${rev.data.pendingStreamLinksInvalidated} links burned); pending stream ${streamAfter.status}; access ${after.status} ${d.reason_code}; carol: ${ur.data.licensesRevoked} licenses revoked, ${ur.data.sessionsTerminated} sessions ended, old session ${carolSession.status}, login ${relogin.status}`,
    evidence: `decision ${d.id}; carol license status=${lic.status}; audit LOGIN_FAILURE reason=${failEvt && failEvt.reason_code}`,
    pass: noConfirm.status === 400 && rev.status === 200 && streamAfter.status === 403 && after.status === 403 && d.reason_code === 'LICENSE_REVOKED'
      && carolSession.status === 401 && relogin.status === 401 && lic.status === 'revoked' && failEvt && failEvt.reason_code === 'USER_REVOKED',
  });
});

// ------------------------------------------------------------------ T6
test('T6 offline limitations: no offline path; leaked copies are traceable', async () => {
  const m = app.services.repo.getMedia(media['sample-artwork.png'].id);
  const blob = fs.readFileSync(app.services.vault.pathFor(m.id));
  const plain = fixture('sample-artwork.png');
  const hasMagic = blob.subarray(0, 8).equals(plain.subarray(0, 8));
  const h = entropy(blob);
  let wrongKeyFails = false;
  try { await aesGcmDecrypt(require('node:crypto').randomBytes(32), Buffer.from(m.iv, 'base64url'), blob, `media:${m.id}:${m.sha256}`); } catch { wrongKeyFails = true; }
  const { token } = await issue(alice, { mediaId: m.id, username: 'bob', durationMinutes: 60, maxViews: 3 });
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url'));
  const tokenHasKey = Object.keys(claims).some((k) => /key|dek|secret/i.test(k));
  const ok = await open(bob, token);
  const leaked = (await bob.req('GET', ok.data.stream.url)).data;
  const traced = await admin.req('POST', '/api/admin/trace', { raw: leaked });
  const clean = await admin.req('POST', '/api/admin/trace', { raw: plain });
  record('T6', 'Offline limitations', {
    input: 'Inspect encrypted blob on disk, try decrypting without the server key, inspect license claims, trace a copy saved by an authorised viewer',
    expected: 'Blob is ciphertext; decryption without server KEK fails; token carries no key (online check mandatory); saved copy traces to bob. Documented limitation: screen capture of rendered content cannot be prevented',
    actual: `plaintext magic on disk=${hasMagic}; entropy=${h.toFixed(3)} bits/byte; wrong-key decrypt fails=${wrongKeyFails}; token has key material=${tokenHasKey}; trace=${traced.data.verdict} -> ${traced.data.view && traced.data.view.username} ${traced.data.view && traced.data.view.licenseId}; unmarked original=${clean.data.verdict}`,
    evidence: 'docs/limitations-and-ethics.md section 1; audit LEAK_TRACE event',
    pass: !hasMagic && h > 7.9 && wrongKeyFails && !tokenHasKey && traced.data.verdict === 'TRACED' && traced.data.view.username === 'bob' && clean.data.verdict === 'NO_WATERMARK',
  });
});

// ------------------------------------------------------------------ T7
test('T7 threat-model documentation is complete and mapped', async () => {
  const tm = fs.readFileSync(path.join(__dirname, '..', 'docs', 'threat-model.md'), 'utf8');
  const rows = tm.split('\n').filter((l) => /^\|\s*TM-\d{2}\s*\|/.test(l));
  const complete = rows.filter((l) => {
    const cells = l.split('|').map((c) => c.trim()).filter(Boolean);
    return cells.length >= 6 && cells.every((c) => c.length > 1) && /T\d|T-final|unit/.test(cells[cells.length - 1]);
  });
  const hasDfd = fs.existsSync(path.join(__dirname, '..', 'docs', 'diagrams', 'data-flow.mmd')) && /trust boundar/i.test(tm);
  const stride = ['Spoofing', 'Tampering', 'Repudiation', 'Information disclosure', 'Denial of service', 'Elevation of privilege'].filter((c) => tm.includes(c));
  record('T7', 'Threat-model documentation', {
    input: 'docs/threat-model.md and docs/diagrams/data-flow.mmd',
    expected: '>= 8 threats, each with asset, STRIDE category, mitigation and verifying test; DFD with trust boundaries',
    actual: `${rows.length} threats, ${complete.length} fully mapped; STRIDE categories covered ${stride.length}/6; DFD with trust boundaries=${hasDfd}`,
    evidence: 'docs/threat-model.md table; docs/diagrams/data-flow.png',
    pass: rows.length >= 8 && complete.length === rows.length && hasDfd && stride.length === 6,
  });
});

// ------------------------------------------------------------------ T-final
test('T-final: malformed/oversized input, unauthorised requests, repeats, safe failure, config change, restart recovery', async () => {
  const checks = [];
  const c = (name, cond, detail) => checks.push({ name, ok: Boolean(cond), detail });

  const malformed = await bob.req('POST', '/api/access', { json: '{"token": ' });
  c('Malformed JSON -> 400 MALFORMED_JSON', malformed.status === 400 && malformed.data.error.code === 'MALFORMED_JSON', malformed.status);
  const wrongCt = await bob.req('POST', '/api/access', { raw: Buffer.from('x'), rawContentType: 'text/plain' });
  c('Wrong Content-Type -> 415', wrongCt.status === 415, wrongCt.status);
  const huge = await alice.upload('big.txt', Buffer.alloc(21 * 1024 * 1024, 65));
  c('21 MB upload -> 413 (hard limit, stream aborted)', huge.status === 413, huge.status);
  const big = await alice.upload('big.txt', Buffer.alloc(6 * 1024 * 1024, 65));
  c('6 MB upload -> 422 FILE_TOO_LARGE (policy limit)', big.status === 422 && big.data.submission.reasonCode === 'FILE_TOO_LARGE', big.status);
  classify('Oversized upload', true, big.status === 422);

  for (const [file, code] of [['adverse-disguised.png', 'MAGIC_MISMATCH'], ['adverse-active-content.pdf', 'PDF_ACTIVE_CONTENT'], ['adverse-truncated.png', 'STRUCTURE_INVALID'], ['adverse-binary.txt', 'TEXT_NOT_UTF8'], ['adverse-script.html', 'TYPE_NOT_ALLOWED'], ['adverse-empty.txt', 'EMPTY_FILE']]) {
    const r = await alice.upload(file, fixture(file));
    c(`${file} -> ${code}`, r.status === 422 && r.data.submission.reasonCode === code, `${r.status} ${r.data.submission && r.data.submission.reasonCode}`);
    classify(`Upload ${file}`, true, r.status === 422);
  }
  const trav = await alice.upload('../../../etc/notes.txt', Buffer.from('traversal test'));
  c('Path traversal file name normalised', trav.status === 201 && !trav.data.submission.fileName.includes('/'), trav.data.submission && trav.data.submission.fileName);
  classify('Upload with traversal name (benign content)', false, trav.status !== 201);
  const dup = await alice.upload('sample-artwork.png', fixture('sample-artwork.png'));
  c('Repeated submission -> 409 DUPLICATE_MEDIA', dup.status === 409 && dup.data.submission.reasonCode === 'DUPLICATE_MEDIA', dup.status);
  classify('Upload sample-lecture-notes.txt/png/pdf (3 normal)', false, false);

  const anon = await new Client(app.base).req('GET', '/api/media');
  c('Unauthenticated API call -> 401', anon.status === 401, anon.status);
  const viewerAdmin = await bob.req('GET', '/api/admin/users');
  c('Viewer calls admin endpoint -> 403 + AUTHZ_DENIED logged', viewerAdmin.status === 403 && app.services.audit.list({ action: 'AUTHZ_DENIED' }).length > 0, viewerAdmin.status);
  classify('Viewer calls admin API', true, viewerAdmin.status === 403);
  const pubSettings = await alice.req('PUT', '/api/admin/settings', { json: { key: 'default_max_views', value: 9, reason: 'x', confirm: true } });
  c('Publisher changes settings -> 403', pubSettings.status === 403, pubSettings.status);
  const viewerUpload = await bob.upload('sample-lecture-notes.txt', fixture('sample-lecture-notes.txt'));
  c('Viewer uploads media -> 403', viewerUpload.status === 403, viewerUpload.status);
  const noCsrf = new Client(app.base); noCsrf.cookie = alice.cookie;
  const csrf = await noCsrf.req('POST', '/api/licenses', { json: { mediaId: media['sample-report.pdf'].id, username: 'bob', durationMinutes: 5 } });
  c('State change without CSRF token -> 403 CSRF_TOKEN_INVALID', csrf.status === 403 && csrf.data.error.code === 'CSRF_TOKEN_INVALID', csrf.status);
  const sqli = await new Client(app.base).login("admin' OR '1'='1", 'x');
  c('SQL injection in login -> 401 (parameterised query)', sqli.status === 401, sqli.status);
  const sqliFilter = await admin.req('GET', `/api/decisions?reason=${encodeURIComponent("' OR 1=1 --")}`);
  c('SQL injection in filter ignored', sqliFilter.status === 200, sqliFilter.status);
  const xssUser = await admin.req('POST', '/api/admin/users', { json: { username: 'x<script>', displayName: 'X', role: 'viewer', password: 'Strong#Pass123' } });
  c('Invalid username rejected', xssUser.status === 400, xssUser.status);

  const brute = new Client(app.base);
  for (let i = 0; i < 5; i += 1) await brute.login('alice', 'wrong-password');
  const locked = await brute.login('alice');
  c('Brute force: 6th attempt -> 429 even with correct password', locked.status === 429, locked.status);
  classify('Password brute force', true, locked.status === 429);

  const notFound = await admin.req('GET', '/api/does-not-exist');
  const bodies = JSON.stringify([malformed.data, notFound.data, viewerAdmin.data, csrf.data]);
  c('Errors use stable codes and never leak stack traces', notFound.status === 404 && !/at .+\.js:\d+|Error:/.test(bodies), bodies.slice(0, 80));
  let auditImmutable = false;
  try { app.services.repo.db.exec("UPDATE audit_events SET outcome = 'X' WHERE seq = 1"); } catch { auditImmutable = true; }
  c('Audit log rejects UPDATE (append-only trigger)', auditImmutable, auditImmutable);
  const exp = await admin.req('GET', '/api/reports/export?format=json');
  const leak = /RL1\.[A-Za-z0-9_-]{10,}\.|scrypt\$|wrapped_dek|token_hash|client_ref/.test(JSON.stringify(exp.data));
  c('Exported report is sanitised (no tokens/hashes/keys)', exp.status === 200 && !leak, `leak=${leak}`);
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'sample-export.json'), JSON.stringify(exp.data, null, 2));
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'sample-export.html'), (await admin.req('GET', '/api/reports/export?format=html')).data);

  // Administrator changes a rule; repeat the test; both results and the change are traceable.
  const v1 = app.services.settings().policy_version;
  const before = await alice.upload('sample-artwork-copy.png', Buffer.concat([fixture('sample-artwork.png')]), 'before change');
  const cfg = await admin.req('PUT', '/api/admin/settings', { json: { key: 'max_upload_bytes', value: 10240, reason: 'Demo: tighten upload limit', confirm: true } });
  const repeat = await alice.upload('sample-artwork-2.png', fixture('sample-artwork.png'), 'after change');
  const cfgEvt = app.services.audit.list({ action: 'CONFIG_CHANGE', outcome: 'SUCCESS' })[0];
  c('Config change bumps policy version and is audited with old/new values', cfg.status === 200 && cfg.data.policyVersion === v1 + 1 && cfgEvt.details.oldValue === '5242880', `v${v1} -> v${cfg.data.policyVersion}`);
  c('Repeated upload under new rule is rejected and tagged with new policy version', repeat.status === 422 && repeat.data.submission.reasonCode === 'FILE_TOO_LARGE' && repeat.data.submission.policyVersion === v1 + 1, `${before.status}/${before.data.submission.reasonCode} (v${v1}) -> ${repeat.status}/${repeat.data.submission.reasonCode} (v${repeat.data.submission.policyVersion})`);
  await admin.req('PUT', '/api/admin/settings', { json: { key: 'max_upload_bytes', value: 5242880, reason: 'Restore default', confirm: true } });
  const badCfg = await admin.req('PUT', '/api/admin/settings', { json: { key: 'max_upload_bytes', value: -1, reason: 'bad', confirm: true } });
  c('Invalid setting value rejected', badCfg.status === 400, badCfg.status);

  // Recovery after restart.
  const { license, token } = await issue(alice, { mediaId: media['sample-lecture-notes.txt'].id, username: 'bob', durationMinutes: 60, maxViews: 3 });
  await open(bob, token);
  const dataDir = app.dataDir;
  await app.close();
  app = await startApp(dataDir);
  bob.base = app.base; admin.base = app.base; alice.base = app.base;
  const stillLoggedIn = await bob.req('GET', '/api/my/licenses');
  const reopened = await open(bob, token);
  const content = reopened.status === 200 ? await bob.req('GET', reopened.data.stream.url) : { status: 0, data: Buffer.alloc(0) };
  const chain = await admin.req('GET', '/api/admin/audit/verify');
  const lic = app.services.repo.getLicense(license.id);
  c('Restart: session, license counter, keys and audit chain survive', stillLoggedIn.status === 200 && reopened.status === 200 && content.status === 200
    && content.data.toString('utf8').startsWith('RightsLock sample lecture notes') && lic.views_used === 2 && chain.data.valid, `views_used=${lic.views_used}; chain ${chain.data.valid} (${chain.data.events} events)`);

  const failed = checks.filter((x) => !x.ok);
  record('T-final', 'Robustness, authorisation, repeats, safe failure, rule change, restart', {
    input: `${checks.length} sub-checks: ${checks.map((x) => x.name).join('; ')}`,
    expected: 'All sub-checks behave safely with specific error codes',
    actual: failed.length ? `FAILED: ${failed.map((x) => `${x.name} (${x.detail})`).join('; ')}` : `${checks.length}/${checks.length} sub-checks passed`,
    evidence: 'evidence/sample-export.json, evidence/sample-export.html, audit events AUTHZ_DENIED, CSRF_REJECTED, LOGIN_BLOCKED, CONFIG_CHANGE, SYSTEM_START',
    pass: failed.length === 0,
  });
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'tfinal-subchecks.json'), JSON.stringify(checks, null, 2));
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'audit-excerpt.json'), JSON.stringify(app.services.audit.list({ limit: 40 }), null, 2));
});
