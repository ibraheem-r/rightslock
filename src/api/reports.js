'use strict';
/** Dashboard, decision history (with filters) and sanitised report export. */
const { Errors, sendJson } = require('../http/core');
const { ENGINE_VERSION } = require('../engine/policy');
const { ID } = require('./validate');

const SCOPE = ['publisher', 'admin'];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const csvCell = (v) => {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // CSV/formula injection guard
  return `"${s.replace(/"/g, '""')}"`;
};

function filters(q) {
  return {
    outcome: ['ALLOW', 'DENY'].includes(q.outcome) ? q.outcome : null,
    severity: ['info', 'low', 'medium', 'high', 'critical'].includes(q.severity) ? q.severity : null,
    reasonCode: /^[A-Z_]{3,40}$/.test(q.reason || '') ? q.reason : null,
    kind: ['ACCESS', 'STREAM'].includes(q.kind) ? q.kind : null,
    since: /^\d{1,15}$/.test(q.since || '') ? Number(q.since) : null,
    limit: q.limit,
  };
}

function register(router, s) {
  const ownerScope = (ctx) => (ctx.user.role === 'admin' ? null : ctx.user.id);

  router.add('GET', '/api/dashboard', {
    roles: SCOPE,
    handler: async (ctx) => {
      const settings = s.settings();
      sendJson(ctx.res, 200, {
        stats: s.repo.stats(ownerScope(ctx)),
        recentDecisions: s.repo.listDecisions({ ownerId: ownerScope(ctx), limit: 10 }),
        recentSubmissions: s.repo.listSubmissions({ userId: ownerScope(ctx), limit: 5 }),
        policyVersion: settings.policy_version, engineVersion: ENGINE_VERSION,
        auditChain: ctx.user.role === 'admin' ? s.audit.verify() : undefined,
      });
    },
  });

  router.add('GET', '/api/decisions', {
    roles: SCOPE,
    handler: async (ctx) => sendJson(ctx.res, 200, { decisions: s.repo.listDecisions({ ownerId: ownerScope(ctx), ...filters(ctx.query) }) }),
  });

  router.add('GET', '/api/decisions/:id', {
    roles: SCOPE,
    handler: async (ctx) => {
      if (!ID('dec').test(ctx.params.id)) throw Errors.notFound();
      const row = s.repo.db.prepare(`SELECT d.*, u.username, m.title AS media_title, m.owner_id FROM decisions d
        LEFT JOIN users u ON u.id = d.user_id LEFT JOIN media m ON m.id = d.media_id WHERE d.id = ?`).get(ctx.params.id);
      if (!row || (ctx.user.role !== 'admin' && row.owner_id !== ctx.user.id)) throw Errors.notFound();
      sendJson(ctx.res, 200, { decision: { ...row, rules: JSON.parse(row.rules_json), rules_json: undefined, owner_id: undefined } });
    },
  });

  router.add('GET', '/api/reports/export', {
    roles: SCOPE,
    handler: async (ctx) => {
      const rl = s.limiter.hit(`export:${ctx.user.id}`, 10, 60_000, ctx.now);
      if (!rl.allowed) throw Errors.rateLimited(rl.retryAfter);
      const format = ['json', 'csv', 'html'].includes(ctx.query.format) ? ctx.query.format : 'json';
      const owner = ownerScope(ctx);
      const decisions = s.repo.listDecisions({ ownerId: owner, ...filters(ctx.query), limit: 1000 });
      const submissions = s.repo.listSubmissions({ userId: owner, limit: 500 });
      const configChanges = ctx.user.role === 'admin' ? s.audit.list({ action: 'CONFIG_CHANGE', limit: 200 }).map((e) => ({ at: new Date(e.ts).toISOString(), outcome: e.outcome, ...e.details })) : [];
      const chain = s.audit.verify();
      // Sanitised: no tokens, ticket hashes, client references, password hashes or wrapped keys.
      const report = {
        title: 'RightsLock decision report', generatedAt: new Date(ctx.now).toISOString(), generatedBy: ctx.user.username, scope: owner ? 'own media' : 'all',
        policyVersion: s.settings().policy_version, engineVersion: ENGINE_VERSION,
        auditChain: { valid: chain.valid, events: chain.events },
        summary: s.repo.stats(owner),
        decisions: decisions.map((d) => ({ id: d.id, at: new Date(d.created_at).toISOString(), kind: d.kind, user: d.username, media: d.media_title, license: d.license_id, outcome: d.outcome, reason: d.reason_code, severity: d.severity, explanation: d.explanation, recommendedAction: d.recommended_action, policyVersion: d.policy_version, engineVersion: d.engine_version, latencyMs: d.latency_ms, rules: d.rules })),
        submissions: submissions.map((x) => ({ id: x.id, at: new Date(x.created_at).toISOString(), user: x.username, file: x.file_name, type: x.detected_type, size: x.size, outcome: x.outcome, reason: x.reason_code, severity: x.severity, policyVersion: x.policy_version, rules: x.rules })),
        configChanges,
      };
      s.audit.append({ actor: ctx.user, action: 'REPORT_EXPORT', targetType: 'report', outcome: 'SUCCESS', details: { format, decisions: decisions.length, submissions: submissions.length }, clientRef: ctx.clientRef, now: ctx.now });
      const stamp = new Date(ctx.now).toISOString().replace(/[:.]/g, '-');
      if (format === 'json') {
        return sendJson(ctx.res, 200, report, { 'Content-Disposition': `attachment; filename="rightslock-report-${stamp}.json"` });
      }
      if (format === 'csv') {
        const head = ['id', 'at', 'kind', 'user', 'media', 'license', 'outcome', 'reason', 'severity', 'policyVersion', 'latencyMs', 'explanation'];
        const lines = [head.join(',')].concat(report.decisions.map((d) => head.map((h) => csvCell(d[h])).join(',')));
        const body = lines.join('\r\n');
        ctx.res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="rightslock-decisions-${stamp}.csv"` });
        return ctx.res.end(body);
      }
      const rows = report.decisions.map((d) => `<tr class="${esc(d.outcome)}"><td>${esc(d.at)}</td><td>${esc(d.kind)}</td><td>${esc(d.user)}</td><td>${esc(d.media)}</td><td>${esc(d.outcome)}</td><td>${esc(d.reason)}</td><td>${esc(d.severity)}</td><td>${esc(d.explanation)}</td><td>v${esc(d.policyVersion)}</td></tr>`).join('');
      const subs = report.submissions.map((x) => `<tr><td>${esc(x.at)}</td><td>${esc(x.user)}</td><td>${esc(x.file)}</td><td>${esc(x.outcome)}</td><td>${esc(x.reason)}</td><td>v${esc(x.policyVersion)}</td></tr>`).join('');
      const cfg = report.configChanges.map((c) => `<tr><td>${esc(c.at)}</td><td>${esc(c.key)}</td><td>${esc(c.oldValue)}</td><td>${esc(c.newValue)}</td><td>${esc(c.outcome)}</td><td>${esc(c.reason)}</td></tr>`).join('');
      const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>RightsLock report</title><style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1d2433}table{border-collapse:collapse;width:100%;margin-bottom:2rem;font-size:13px}td,th{border:1px solid #d0d5dd;padding:4px 6px;text-align:left}th{background:#eef1f6}tr.DENY td:nth-child(5){color:#b42318;font-weight:600}tr.ALLOW td:nth-child(5){color:#067647;font-weight:600}</style></head><body>
<h1>RightsLock decision report</h1><p>Generated ${esc(report.generatedAt)} by ${esc(report.generatedBy)} (scope: ${esc(report.scope)}). Policy v${esc(report.policyVersion)}, ${esc(report.engineVersion)}. Audit chain: ${chain.valid ? 'VALID' : 'BROKEN'} (${chain.events} events).</p>
<p>Allow: ${report.summary.allow} &middot; Deny: ${report.summary.deny} &middot; Active licenses: ${report.summary.activeLicenses} &middot; Rejected uploads: ${report.summary.rejectedUploads}</p>
<h2>Access decisions</h2><table><tr><th>Time</th><th>Kind</th><th>User</th><th>Media</th><th>Outcome</th><th>Reason</th><th>Severity</th><th>Explanation</th><th>Policy</th></tr>${rows}</table>
<h2>Upload submissions</h2><table><tr><th>Time</th><th>User</th><th>File</th><th>Outcome</th><th>Reason</th><th>Policy</th></tr>${subs}</table>
${ctx.user.role === 'admin' ? `<h2>Configuration changes</h2><table><tr><th>Time</th><th>Key</th><th>Old</th><th>New</th><th>Outcome</th><th>Reason</th></tr>${cfg}</table>` : ''}
</body></html>`;
      ctx.res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Disposition': `attachment; filename="rightslock-report-${stamp}.html"`, 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'" });
      return ctx.res.end(html);
    },
  });
}

module.exports = { register };
