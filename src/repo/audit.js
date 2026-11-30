'use strict';
/**
 * Append-only, hash-chained audit trail (FR-7).
 *   hash_n = SHA-256(hash_{n-1} || canonical(event_n))
 * SQLite triggers reject UPDATE/DELETE; verify() recomputes the whole chain to detect
 * edits made outside the application (e.g. with a raw SQLite tool after dropping triggers).
 */
const { canonicalize } = require('../engine/canonical');
const { sha256Hex, randomId } = require('../engine/crypto');
const { redact } = require('../engine/redact');

const GENESIS = '0'.repeat(64);

function eventBody(row) {
  return {
    id: row.id, ts: row.ts, actor_id: row.actor_id, actor_role: row.actor_role, action: row.action,
    target_type: row.target_type, target_id: row.target_id, outcome: row.outcome,
    reason_code: row.reason_code, details: row.details, client_ref: row.client_ref,
  };
}

function createAuditLog(db) {
  const lastStmt = db.prepare('SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1');
  const insertStmt = db.prepare(`INSERT INTO audit_events
    (id, ts, actor_id, actor_role, action, target_type, target_id, outcome, reason_code, details, client_ref, prev_hash, hash)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`);

  function append({ actor, action, targetType = null, targetId = null, outcome, reasonCode = null, details = {}, clientRef = null, now = Date.now() }) {
    const row = {
      id: randomId('evt'), ts: now, actor_id: actor ? actor.id : null, actor_role: actor ? actor.role : null,
      action, target_type: targetType, target_id: targetId, outcome, reason_code: reasonCode,
      details: JSON.stringify(redact(details)), client_ref: clientRef,
    };
    // node:sqlite is synchronous and single-threaded, so read-last + insert is atomic.
    const prev = lastStmt.get();
    const prevHash = prev ? prev.hash : GENESIS;
    const hash = sha256Hex(prevHash + canonicalize(eventBody(row)));
    insertStmt.run(row.id, row.ts, row.actor_id, row.actor_role, row.action, row.target_type, row.target_id,
      row.outcome, row.reason_code, row.details, row.client_ref, prevHash, hash);
    return { ...row, prev_hash: prevHash, hash };
  }

  function list({ action, outcome, actorId, limit = 200 } = {}) {
    const where = []; const params = [];
    if (action) { where.push('action = ?'); params.push(action); }
    if (outcome) { where.push('outcome = ?'); params.push(outcome); }
    if (actorId) { where.push('actor_id = ?'); params.push(actorId); }
    const sql = `SELECT seq, id, ts, actor_id, actor_role, action, target_type, target_id, outcome, reason_code, details, prev_hash, hash
      FROM audit_events ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY seq DESC LIMIT ?`;
    params.push(Math.min(Math.max(Number(limit) || 200, 1), 1000));
    return db.prepare(sql).all(...params).map((r) => ({ ...r, details: JSON.parse(r.details) }));
  }

  function verify() {
    const rows = db.prepare('SELECT * FROM audit_events ORDER BY seq ASC').all();
    let prev = GENESIS;
    for (const row of rows) {
      const expected = sha256Hex(prev + canonicalize(eventBody(row)));
      if (row.prev_hash !== prev || row.hash !== expected) {
        return { valid: false, events: rows.length, brokenAt: row.seq, eventId: row.id };
      }
      prev = row.hash;
    }
    return { valid: true, events: rows.length, head: prev };
  }

  return { append, list, verify };
}

module.exports = { createAuditLog, GENESIS };
