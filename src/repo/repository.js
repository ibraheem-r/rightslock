'use strict';
/** Repository layer: all SQL lives here and every query is parameterised. */
const { defaults } = require('../engine/settings');

function createRepository(db) {
  const cache = new Map();
  const q = (sql) => {
    if (!cache.has(sql)) cache.set(sql, db.prepare(sql));
    return cache.get(sql);
  };

  const repo = {
    db,
    tx(fn) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const out = fn();
        db.exec('COMMIT');
        return out;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    },

    // ---------- settings ----------
    ensureDefaultSettings(now) {
      for (const [k, v] of Object.entries(defaults())) {
        q('INSERT OR IGNORE INTO settings (key, value, updated_at, updated_by) VALUES (?,?,?,NULL)').run(k, v, now);
      }
    },
    getSettings() {
      const out = {};
      for (const r of q('SELECT key, value FROM settings').all()) out[r.key] = r.value;
      return out;
    },
    setSetting(key, value, userId, now) {
      q('UPDATE settings SET value = ?, updated_at = ?, updated_by = ? WHERE key = ?').run(value, now, userId, key);
    },

    // ---------- users ----------
    createUser(u) {
      q(`INSERT INTO users (id, username, display_name, role, password_hash, status, created_at)
         VALUES (?,?,?,?,?,'active',?)`).run(u.id, u.username, u.displayName, u.role, u.passwordHash, u.createdAt);
    },
    getUserById: (id) => q('SELECT * FROM users WHERE id = ?').get(id),
    getUserByUsername: (username) => q('SELECT * FROM users WHERE username = ?').get(username),
    listUsers: () => q('SELECT id, username, display_name, role, status, created_at, revoked_at, revoked_reason FROM users ORDER BY created_at').all(),
    setUserStatus(id, status, reason, now) {
      return q('UPDATE users SET status = ?, revoked_at = ?, revoked_reason = ? WHERE id = ?')
        .run(status, status === 'revoked' ? now : null, status === 'revoked' ? reason : null, id).changes;
    },
    setPassword: (id, hash) => q('UPDATE users SET password_hash = ? WHERE id = ?').run(hash, id),

    // ---------- sessions ----------
    createSession: (s) => q('INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen, expires_at) VALUES (?,?,?,?,?,?)')
      .run(s.idHash, s.userId, s.csrf, s.now, s.now, s.expiresAt),
    getSession: (idHash) => q('SELECT * FROM sessions WHERE id_hash = ?').get(idHash),
    touchSession: (idHash, now) => q('UPDATE sessions SET last_seen = ? WHERE id_hash = ?').run(now, idHash),
    deleteSession: (idHash) => q('DELETE FROM sessions WHERE id_hash = ?').run(idHash),
    deleteSessionsForUser: (userId) => q('DELETE FROM sessions WHERE user_id = ?').run(userId).changes,
    purgeExpiredSessions: (now) => q('DELETE FROM sessions WHERE expires_at < ?').run(now),

    // ---------- media & submissions ----------
    insertMedia(m) {
      q(`INSERT INTO media (id, owner_id, title, original_name, mime, size, sha256, wrapped_dek, iv, cipher, status, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,'active',?)`)
        .run(m.id, m.ownerId, m.title, m.originalName, m.mime, m.size, m.sha256, m.wrappedDek, m.iv, m.cipher, m.createdAt);
    },
    getMedia: (id) => q('SELECT * FROM media WHERE id = ?').get(id),
    findMediaByHash: (ownerId, sha) => q('SELECT id, title FROM media WHERE owner_id = ? AND sha256 = ?').get(ownerId, sha),
    listMedia(ownerId) {
      const base = `SELECT m.id, m.title, m.original_name, m.mime, m.size, m.sha256, m.cipher, m.status, m.created_at, u.username AS owner,
        (SELECT COUNT(*) FROM licenses l WHERE l.media_id = m.id) AS license_count FROM media m JOIN users u ON u.id = m.owner_id`;
      return ownerId ? q(`${base} WHERE m.owner_id = ? ORDER BY m.created_at DESC`).all(ownerId) : q(`${base} ORDER BY m.created_at DESC`).all();
    },
    insertSubmission(s) {
      q(`INSERT INTO submissions (id, user_id, file_name, detected_type, size, outcome, reason_code, severity, rules_json, policy_version, engine_version, media_id, latency_ms, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
        .run(s.id, s.userId, s.fileName, s.detectedType, s.size, s.outcome, s.reasonCode, s.severity, JSON.stringify(s.rules),
          s.policyVersion, s.engineVersion, s.mediaId, s.latencyMs, s.createdAt);
    },
    listSubmissions({ userId, outcome, limit = 100 }) {
      const where = []; const params = [];
      if (userId) { where.push('s.user_id = ?'); params.push(userId); }
      if (outcome) { where.push('s.outcome = ?'); params.push(outcome); }
      params.push(Math.min(Number(limit) || 100, 500));
      return db.prepare(`SELECT s.*, u.username FROM submissions s JOIN users u ON u.id = s.user_id
        ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY s.created_at DESC LIMIT ?`).all(...params)
        .map((r) => ({ ...r, rules: JSON.parse(r.rules_json), rules_json: undefined }));
    },

    // ---------- licenses ----------
    insertLicense(l) {
      q(`INSERT INTO licenses (id, media_id, user_id, issued_by, not_before, expires_at, max_views, views_used, token_hash, token_sealed, status, policy_version, created_at)
         VALUES (?,?,?,?,?,?,?,0,?,?,'active',?,?)`)
        .run(l.id, l.mediaId, l.userId, l.issuedBy, l.notBefore, l.expiresAt, l.maxViews, l.tokenHash, l.tokenSealed, l.policyVersion, l.createdAt);
    },
    getLicense: (id) => q('SELECT * FROM licenses WHERE id = ?').get(id),
    sealedTokensForUser: (userId) => q('SELECT id, token_sealed FROM licenses WHERE user_id = ?').all(userId),
    listLicenses({ ownerId, userId, mediaId, status }) {
      const where = []; const params = [];
      if (ownerId) { where.push('m.owner_id = ?'); params.push(ownerId); }
      if (userId) { where.push('l.user_id = ?'); params.push(userId); }
      if (mediaId) { where.push('l.media_id = ?'); params.push(mediaId); }
      if (status) { where.push('l.status = ?'); params.push(status); }
      return db.prepare(`SELECT l.id, l.media_id, l.user_id, l.not_before, l.expires_at, l.max_views, l.views_used, l.status,
          l.revoked_at, l.revoked_reason, l.policy_version, l.created_at, m.title AS media_title, m.mime, u.username AS holder, i.username AS issued_by_name
        FROM licenses l JOIN media m ON m.id = l.media_id JOIN users u ON u.id = l.user_id JOIN users i ON i.id = l.issued_by
        ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY l.created_at DESC`).all(...params);
    },
    /** Atomic view consumption: succeeds only if all limits still hold (race-safe). */
    consumeView(id, now) {
      return q(`UPDATE licenses SET views_used = views_used + 1
        WHERE id = ? AND status = 'active' AND views_used < max_views AND not_before <= ? AND expires_at > ?`).run(id, now, now).changes;
    },
    revokeLicense(id, byId, reason, now) {
      return q(`UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE id = ? AND status = 'active'`)
        .run(now, byId, reason, id).changes;
    },
    revokeLicensesForUser(userId, byId, reason, now) {
      return q(`UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE user_id = ? AND status = 'active'`)
        .run(now, byId, reason, userId).changes;
    },

    // ---------- tickets & views ----------
    insertTicket: (t) => q('INSERT INTO tickets (id_hash, license_id, user_id, session_hash, view_id, expires_at, created_at) VALUES (?,?,?,?,?,?,?)')
      .run(t.idHash, t.licenseId, t.userId, t.sessionHash, t.viewId, t.expiresAt, t.now),
    getTicket: (idHash) => q('SELECT * FROM tickets WHERE id_hash = ?').get(idHash),
    useTicket: (idHash, now) => q('UPDATE tickets SET used_at = ? WHERE id_hash = ? AND used_at IS NULL').run(now, idHash).changes,
    burnTicketsForLicense: (licenseId, now) => q('UPDATE tickets SET used_at = ? WHERE license_id = ? AND used_at IS NULL').run(now, licenseId).changes,
    burnTicketsForUser: (userId, now) => q('UPDATE tickets SET used_at = ? WHERE user_id = ? AND used_at IS NULL').run(now, userId).changes,
    insertView: (v) => q('INSERT INTO views (id, license_id, user_id, media_id, view_number, created_at) VALUES (?,?,?,?,?,?)')
      .run(v.id, v.licenseId, v.userId, v.mediaId, v.viewNumber, v.now),
    markViewDelivered: (id, now) => q('UPDATE views SET delivered_at = ? WHERE id = ?').run(now, id),
    getViewTrace: (id) => q(`SELECT v.*, u.username, m.title AS media_title, l.max_views FROM views v
      JOIN users u ON u.id = v.user_id JOIN media m ON m.id = v.media_id JOIN licenses l ON l.id = v.license_id WHERE v.id = ?`).get(id),

    // ---------- decisions ----------
    insertDecision(d) {
      q(`INSERT INTO decisions (id, kind, user_id, license_id, media_id, outcome, reason_code, severity, explanation, recommended_action, rules_json, policy_version, engine_version, latency_ms, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
        .run(d.id, d.kind, d.userId, d.licenseId, d.mediaId, d.outcome, d.reasonCode, d.severity, d.explanation, d.recommendedAction,
          JSON.stringify(d.rules), d.policyVersion, d.engineVersion, d.latencyMs, d.createdAt);
    },
    listDecisions({ ownerId, outcome, reasonCode, severity, kind, since, limit = 200 }) {
      const where = []; const params = [];
      if (ownerId) { where.push('m.owner_id = ?'); params.push(ownerId); }
      if (outcome) { where.push('d.outcome = ?'); params.push(outcome); }
      if (reasonCode) { where.push('d.reason_code = ?'); params.push(reasonCode); }
      if (severity) { where.push('d.severity = ?'); params.push(severity); }
      if (kind) { where.push('d.kind = ?'); params.push(kind); }
      if (since) { where.push('d.created_at >= ?'); params.push(Number(since)); }
      params.push(Math.min(Number(limit) || 200, 1000));
      return db.prepare(`SELECT d.*, u.username, m.title AS media_title FROM decisions d
        LEFT JOIN users u ON u.id = d.user_id LEFT JOIN media m ON m.id = d.media_id
        ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY d.created_at DESC LIMIT ?`).all(...params)
        .map((r) => ({ ...r, rules: JSON.parse(r.rules_json), rules_json: undefined }));
    },
    stats(ownerId) {
      const scope = ownerId ? 'WHERE m.owner_id = ?' : '';
      const p = ownerId ? [ownerId] : [];
      const one = (sql) => db.prepare(sql).get(...p).n;
      return {
        media: one(`SELECT COUNT(*) n FROM media m ${scope}`),
        activeLicenses: one(`SELECT COUNT(*) n FROM licenses l JOIN media m ON m.id = l.media_id ${scope ? `${scope} AND` : 'WHERE'} l.status = 'active'`),
        revokedLicenses: one(`SELECT COUNT(*) n FROM licenses l JOIN media m ON m.id = l.media_id ${scope ? `${scope} AND` : 'WHERE'} l.status = 'revoked'`),
        allow: one(`SELECT COUNT(*) n FROM decisions d LEFT JOIN media m ON m.id = d.media_id ${scope ? `${scope} AND` : 'WHERE'} d.outcome = 'ALLOW'`),
        deny: one(`SELECT COUNT(*) n FROM decisions d LEFT JOIN media m ON m.id = d.media_id ${scope ? `${scope} AND` : 'WHERE'} d.outcome = 'DENY'`),
        byReason: db.prepare(`SELECT d.reason_code, d.severity, COUNT(*) n FROM decisions d LEFT JOIN media m ON m.id = d.media_id
          ${scope ? `${scope} AND` : 'WHERE'} d.outcome = 'DENY' GROUP BY d.reason_code, d.severity ORDER BY n DESC`).all(...p),
        rejectedUploads: ownerId
          ? db.prepare("SELECT COUNT(*) n FROM submissions WHERE user_id = ? AND outcome = 'REJECTED'").get(ownerId).n
          : db.prepare("SELECT COUNT(*) n FROM submissions WHERE outcome = 'REJECTED'").get().n,
      };
    },
  };
  return repo;
}

module.exports = { createRepository };
