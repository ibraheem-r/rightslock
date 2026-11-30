'use strict';
/**
 * Policy decision point (FR-4 authorised viewer, FR-5 expiry/view counter, FR-6 revocation).
 * Pure, independently testable functions. Each returns every evaluated rule plus the first
 * failing rule as the primary reason, the policy version and engine version.
 */
const { describe } = require('./reasons');

const ENGINE_VERSION = 'rightslock-engine/1.0.0';

function ruleCollector() {
  const rules = [];
  let primary = null;
  const add = (id, name, passed, detail, failCode) => {
    rules.push({ id, name, result: passed === null ? 'SKIPPED' : passed ? 'PASS' : 'FAIL', detail });
    if (passed === false && !primary) primary = failCode;
    return passed === true;
  };
  return { rules, add, primary: () => primary };
}

const iso = (ms) => new Date(ms).toISOString();

/**
 * @param {object} p
 * @param {number} p.now                  epoch ms
 * @param {{formatOk,signatureOk,claims}} p.verification result of license.verifyToken
 * @param {string} p.presentedTokenHash   sha256 of the presented token
 * @param {object|null} p.license          DB record for claims.lid
 * @param {object|null} p.holder           DB user record of the license holder
 * @param {object|null} p.media            DB media record
 * @param {object} p.sessionUser           authenticated user making the request
 * @param {number} p.policyVersion
 */
function evaluateAccess({ now, verification, presentedTokenHash, license, holder, media, sessionUser, policyVersion }) {
  const r = ruleCollector();
  const fmt = r.add('P1', 'Token well-formed', verification.formatOk, verification.formatOk ? 'RL1.<payload>.<signature>' : 'Not an RL1 token', 'TOKEN_MALFORMED');
  const sig = r.add('P2', 'Ed25519 signature valid', fmt ? verification.signatureOk : null,
    verification.signatureOk ? 'Signature verified with server public key' : 'Signature does not match payload', 'LICENSE_SIGNATURE_INVALID');
  const c = sig ? verification.claims : null;

  let recordOk = false;
  if (c) {
    if (!license) {
      r.add('P3', 'License record matches token', false, `No license ${c.lid}`, 'LICENSE_NOT_FOUND');
    } else {
      const same = license.token_hash === presentedTokenHash && license.id === c.lid && license.media_id === c.mid && license.user_id === c.sub;
      recordOk = r.add('P3', 'License record matches token', same, same ? `License ${license.id}` : 'Token hash or bound fields differ from stored record', 'LICENSE_MISMATCH');
    }
  } else {
    r.add('P3', 'License record matches token', null, 'Skipped: token not trusted', 'LICENSE_NOT_FOUND');
  }

  const skip = (id, name) => r.add(id, name, null, 'Skipped: earlier rule failed', null);
  if (!recordOk) {
    ['User binding', 'Holder account active', 'License not revoked', 'Media available', 'Start time reached', 'Not expired', 'Views remaining']
      .forEach((name, i) => skip(`P${i + 4}`, name));
  } else {
    r.add('P4', 'User binding', license.user_id === sessionUser.id, `License bound to ${license.user_id}; requester ${sessionUser.id}`, 'LICENSE_NOT_FOR_USER');
    r.add('P5', 'Holder account active', Boolean(holder && holder.status === 'active'), `Account status: ${holder ? holder.status : 'missing'}`, 'USER_REVOKED');
    r.add('P6', 'License not revoked', license.status === 'active',
      license.status === 'active' ? 'Status active' : `Revoked at ${iso(license.revoked_at)}`, 'LICENSE_REVOKED');
    r.add('P7', 'Media available', Boolean(media && media.status === 'active'), `Media status: ${media ? media.status : 'missing'}`, 'MEDIA_UNAVAILABLE');
    r.add('P8', 'Start time reached', now >= license.not_before, `now ${iso(now)} >= nbf ${iso(license.not_before)}`, 'LICENSE_NOT_YET_VALID');
    r.add('P9', 'Not expired', now < license.expires_at, `now ${iso(now)} < exp ${iso(license.expires_at)}`, 'LICENSE_EXPIRED');
    r.add('P10', 'Views remaining', license.views_used < license.max_views, `${license.views_used} of ${license.max_views} views used`, 'VIEW_LIMIT_EXHAUSTED');
  }

  const code = r.primary() || 'ALLOW';
  return {
    outcome: code === 'ALLOW' ? 'ALLOW' : 'DENY',
    ...describe(code),
    rules: r.rules,
    policyVersion,
    engineVersion: ENGINE_VERSION,
    evaluatedAt: iso(now),
  };
}

/** Evaluates redemption of a single-use stream ticket (protects against copied URLs). */
function evaluateTicket({ now, ticket, sessionHash, license }) {
  const r = ruleCollector();
  const exists = r.add('S1', 'Ticket exists', Boolean(ticket), ticket ? 'Ticket found' : 'Unknown ticket', 'STREAM_TICKET_UNKNOWN');
  if (!exists) {
    ['Bound to this session', 'Not previously used', 'Not expired', 'License still active'].forEach((n, i) => r.add(`S${i + 2}`, n, null, 'Skipped', null));
  } else {
    r.add('S2', 'Bound to this session', Boolean(sessionHash) && ticket.session_hash === sessionHash,
      sessionHash ? (ticket.session_hash === sessionHash ? 'Session matches' : 'Different session presented the link') : 'No session presented the link', 'STREAM_SESSION_MISMATCH');
    r.add('S3', 'Not previously used', !ticket.used_at, ticket.used_at ? `Used at ${iso(ticket.used_at)}` : 'Unused', 'STREAM_TICKET_REUSED');
    r.add('S4', 'Not expired', now < ticket.expires_at, `now ${iso(now)} < ${iso(ticket.expires_at)}`, 'STREAM_TICKET_EXPIRED');
    r.add('S5', 'License still active', Boolean(license && license.status === 'active'), license ? `License status ${license.status}` : 'License missing', 'LICENSE_REVOKED');
  }
  const code = r.primary() || 'STREAM_ALLOW';
  return { outcome: code === 'STREAM_ALLOW' ? 'ALLOW' : 'DENY', ...describe(code), rules: r.rules, engineVersion: ENGINE_VERSION, evaluatedAt: iso(now) };
}

module.exports = { evaluateAccess, evaluateTicket, ENGINE_VERSION };
