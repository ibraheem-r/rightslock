'use strict';
/* RightsLock browser client. All untrusted text is inserted with textContent (no innerHTML). */
(() => {
  const state = { user: null, csrf: null, view: null };
  const $main = document.getElementById('main');

  // ---------- tiny DOM helpers ----------
  function el(tag, attrs = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return n;
  }
  const badge = (v) => el('span', { class: `badge ${v}` }, v);
  const fmt = (t) => (t ? new Date(typeof t === 'number' ? t : Date.parse(t)).toLocaleString() : '-');
  const card = (title, ...kids) => el('section', { class: 'card' }, title ? el('h2', {}, title) : null, ...kids);
  function toast(msg, isErr = false) {
    const t = el('div', { class: isErr ? 'err' : '' }, msg);
    document.getElementById('toast').append(t);
    setTimeout(() => t.remove(), 5000);
  }
  function table(headers, rows, onRow) {
    return el('table', {}, el('thead', {}, el('tr', {}, headers.map((h) => el('th', { scope: 'col' }, h)))),
      el('tbody', {}, rows.length ? rows.map((r) => el('tr', onRow ? { class: 'clickable', tabindex: 0, onclick: () => onRow(r.data), onkeydown: (e) => { if (e.key === 'Enter') onRow(r.data); } } : {}, r.cells.map((c) => el('td', {}, c))))
        : el('tr', {}, el('td', { colspan: headers.length, class: 'muted' }, 'No records.'))));
  }
  function rulesTable(rules) {
    return table(['Rule', 'Check', 'Result', 'Detail'], (rules || []).map((r) => ({ cells: [r.id, r.name, badge(r.result), r.detail] })));
  }

  // ---------- API ----------
  async function api(method, url, { json, raw, headers = {} } = {}) {
    const h = { ...headers };
    if (method !== 'GET' && state.csrf) h['X-CSRF-Token'] = state.csrf;
    let body;
    if (json !== undefined) { h['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
    if (raw !== undefined) { h['Content-Type'] = 'application/octet-stream'; body = raw; }
    const res = await fetch(url, { method, headers: h, body, credentials: 'same-origin' });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.blob();
    if (res.status === 401 && state.user && url !== '/api/auth/login') { state.user = null; render(); toast('Session ended. Please sign in again.', true); }
    return { ok: res.ok, status: res.status, data, headers: res.headers };
  }
  const errText = (r) => (r.data && r.data.error ? `${r.data.error.message} [${r.data.error.code}${r.data.error.decisionRef ? ` ref ${r.data.error.decisionRef}` : ''}]` : `HTTP ${r.status}`);

  // ---------- navigation ----------
  const VIEWS = {
    dashboard: { label: 'Dashboard', roles: ['admin', 'publisher'], render: viewDashboard },
    upload: { label: 'Upload', roles: ['admin', 'publisher'], render: viewUpload },
    licenses: { label: 'Media & licenses', roles: ['admin', 'publisher'], render: viewLicenses },
    my: { label: 'My licenses', roles: ['viewer'], render: viewMyLicenses },
    audit: { label: 'Audit trail', roles: ['admin'], render: viewAudit },
    admin: { label: 'Administration', roles: ['admin'], render: viewAdmin },
    reports: { label: 'Reports', roles: ['admin', 'publisher'], render: viewReports },
  };
  function render() {
    const nav = document.getElementById('nav'); const who = document.getElementById('who');
    nav.replaceChildren(); who.replaceChildren(); $main.replaceChildren();
    if (!state.user) return viewLogin();
    const allowed = Object.entries(VIEWS).filter(([, v]) => v.roles.includes(state.user.role));
    if (!state.view || !allowed.find(([k]) => k === state.view)) state.view = allowed[0][0];
    for (const [k, v] of allowed) nav.append(el('button', { 'aria-current': k === state.view ? 'page' : null, onclick: () => { state.view = k; render(); } }, v.label));
    who.append(el('span', {}, `${state.user.displayName} (${state.user.role})`), el('button', { class: 'btn small secondary', onclick: logout }, 'Sign out'));
    VIEWS[state.view].render();
    $main.focus();
  }
  async function logout() { await api('POST', '/api/auth/logout'); state.user = null; state.csrf = null; render(); }

  // ---------- login ----------
  function viewLogin() {
    const u = el('input', { id: 'u', autocomplete: 'username', required: true });
    const p = el('input', { id: 'p', type: 'password', autocomplete: 'current-password', required: true });
    const form = el('form', { onsubmit: async (e) => {
      e.preventDefault();
      const r = await api('POST', '/api/auth/login', { json: { username: u.value.trim(), password: p.value } });
      p.value = '';
      if (!r.ok) return toast(errText(r), true);
      state.user = r.data.user; state.csrf = r.data.csrfToken; state.view = null; render();
    } }, el('label', { for: 'u' }, 'Username'), u, el('label', { for: 'p' }, 'Password'), p, el('button', { class: 'btn', type: 'submit' }, 'Sign in'));
    $main.append(el('div', { class: 'login' }, card('Sign in to RightsLock', form,
      el('p', { class: 'muted' }, 'Demo accounts are created by "npm run seed" (see README). Sessions expire after 30 minutes idle.'))));
  }

  // ---------- dashboard ----------
  async function viewDashboard() {
    $main.append(el('h1', {}, 'Dashboard'));
    const r = await api('GET', '/api/dashboard');
    if (!r.ok) return toast(errText(r), true);
    const s = r.data.stats;
    const tiles = [['Media items', s.media], ['Active licenses', s.activeLicenses], ['Revoked licenses', s.revokedLicenses], ['Allowed', s.allow], ['Denied', s.deny], ['Rejected uploads', s.rejectedUploads]];
    $main.append(el('div', { class: 'tiles' }, tiles.map(([l, n]) => el('div', { class: 'tile' }, el('div', { class: 'n' }, n), el('div', { class: 'l' }, l)))));
    $main.append(el('p', { class: 'muted' }, `Policy version v${r.data.policyVersion} | ${r.data.engineVersion}`,
      r.data.auditChain ? ` | Audit chain: ${r.data.auditChain.valid ? 'VALID' : 'BROKEN'} (${r.data.auditChain.events} events)` : ''));
    $main.append(card('Denials by indicator', table(['Reason', 'Severity', 'Count'], s.byReason.map((x) => ({ cells: [x.reason_code, badge(x.severity), x.n] })))));
    const outcome = el('select', { 'aria-label': 'Outcome' }, ['', 'ALLOW', 'DENY'].map((v) => el('option', { value: v }, v || 'Any outcome')));
    const severity = el('select', { 'aria-label': 'Severity' }, ['', 'info', 'low', 'medium', 'high', 'critical'].map((v) => el('option', { value: v }, v || 'Any severity')));
    const kind = el('select', { 'aria-label': 'Kind' }, ['', 'ACCESS', 'STREAM'].map((v) => el('option', { value: v }, v || 'Any kind')));
    const holder = el('div'); const detail = el('div');
    async function load() {
      const q = new URLSearchParams({ outcome: outcome.value, severity: severity.value, kind: kind.value, limit: 200 });
      const d = await api('GET', `/api/decisions?${q}`);
      holder.replaceChildren(table(['Time', 'Kind', 'User', 'Media', 'Outcome', 'Reason', 'Severity', 'Policy'],
        d.data.decisions.map((x) => ({ data: x, cells: [fmt(x.created_at), x.kind, x.username || '(anonymous)', x.media_title || '-', badge(x.outcome), x.reason_code, badge(x.severity), `v${x.policy_version}`] })), showDecision));
    }
    function showDecision(x) {
      detail.replaceChildren(card(`Decision ${x.id}`,
        el('div', { class: 'explain' }, el('strong', {}, `${x.outcome} - ${x.reason_code}: `), x.explanation),
        el('p', {}, el('strong', {}, 'Recommended action: '), x.recommended_action),
        el('p', { class: 'muted' }, `Engine ${x.engine_version}, policy v${x.policy_version}, latency ${x.latency_ms} ms, ${fmt(x.created_at)}`),
        rulesTable(x.rules)));
      detail.scrollIntoView({ behavior: 'smooth' });
    }
    [outcome, severity, kind].forEach((s2) => s2.addEventListener('change', load));
    $main.append(card('Decision history (click a row for evidence)', el('div', { class: 'filters' }, outcome, severity, kind), holder), detail);
    load();
  }

  // ---------- upload ----------
  function viewUpload() {
    $main.append(el('h1', {}, 'Publisher upload'));
    const file = el('input', { type: 'file', id: 'file', accept: '.png,.jpg,.jpeg,.pdf,.txt' });
    const title = el('input', { id: 'title', maxlength: 120, placeholder: 'e.g. Lecture 5 slides' });
    const result = el('div');
    const btn = el('button', { class: 'btn', onclick: async () => {
      const f = file.files[0];
      if (!f) return toast('Choose a file first.', true);
      btn.disabled = true;
      const r = await api('POST', '/api/media', { raw: await f.arrayBuffer(), headers: { 'X-File-Name': encodeURIComponent(f.name), 'X-Media-Title': encodeURIComponent(title.value || f.name) } });
      btn.disabled = false;
      if (!r.data.submission) return toast(errText(r), true);
      const s = r.data.submission;
      result.replaceChildren(card(`Result: ${s.outcome}`,
        el('div', { class: 'explain' }, badge(s.outcome), ' ', el('strong', {}, s.reasonCode), ' - ', s.explanation),
        el('p', {}, el('strong', {}, 'Recommended action: '), s.recommendedAction),
        el('p', { class: 'muted' }, `Policy v${s.policyVersion} | ${s.engineVersion} | ${s.latencyMs} ms | submission ${s.id}`),
        rulesTable(s.rules),
        r.data.evidence ? el('pre', { class: 'mono' }, JSON.stringify(r.data.evidence, null, 2)) : null));
      loadHistory();
    } }, 'Validate & encrypt');
    $main.append(el('div', { class: 'grid' }, card('Upload media (PNG, JPEG, PDF, TXT)', el('label', { for: 'file' }, 'File'), file, el('label', { for: 'title' }, 'Title'), title, btn,
      el('p', { class: 'muted' }, 'Files are checked (type, magic bytes, structure, size, PDF active content, duplicates) and encrypted with AES-256-GCM. Plaintext is never stored.'))), result);
    const filter = el('select', { 'aria-label': 'Outcome filter', onchange: () => loadHistory() }, ['', 'ACCEPTED', 'REJECTED'].map((v) => el('option', { value: v }, v || 'All submissions')));
    const hist = el('div');
    $main.append(card('Submission history', el('div', { class: 'filters' }, filter), hist));
    async function loadHistory() {
      const r = await api('GET', `/api/submissions?outcome=${filter.value}`);
      hist.replaceChildren(table(['Time', 'User', 'File', 'Type', 'Outcome', 'Reason', 'Policy'],
        r.data.submissions.map((s) => ({ data: s, cells: [fmt(s.created_at), s.username, s.file_name || '-', s.detected_type || '-', badge(s.outcome), s.reason_code, `v${s.policy_version}`] })),
        (s) => result.replaceChildren(card(`Submission ${s.id}`, el('div', { class: 'explain' }, badge(s.outcome), ' ', s.reason_code), rulesTable(s.rules)))));
    }
    loadHistory();
  }

  // ---------- media & licenses ----------
  async function viewLicenses() {
    $main.append(el('h1', {}, 'Media & licenses'));
    const m = await api('GET', '/api/media');
    const mediaSel = el('select', { id: 'media' }, m.data.media.filter((x) => x.status === 'active').map((x) => el('option', { value: x.id }, `${x.title} (${x.mime})`)));
    const user = el('input', { id: 'viewer', placeholder: 'viewer username, e.g. bob' });
    const minutes = el('input', { id: 'mins', type: 'number', min: 1, value: 60 });
    const views = el('input', { id: 'views', type: 'number', min: 1, value: 3 });
    const out = el('div');
    const issue = el('button', { class: 'btn', onclick: async () => {
      const r = await api('POST', '/api/licenses', { json: { mediaId: mediaSel.value, username: user.value.trim(), durationMinutes: Number(minutes.value), maxViews: Number(views.value) } });
      if (!r.ok) return toast(errText(r), true);
      toast(`License ${r.data.license.id} issued to ${r.data.license.holder}.`);
      out.replaceChildren(card('License issued', el('p', {}, `Expires ${fmt(r.data.license.expiresAt)}, ${r.data.license.maxViews} views, signed with Ed25519 key ${r.data.evidence.keyId}.`),
        el('label', {}, 'Signed token (also available to the viewer under "My licenses")'), el('textarea', { readonly: true }, r.data.token),
        el('pre', { class: 'mono' }, JSON.stringify(r.data.evidence.claims, null, 2))));
      loadLicenses();
    } }, 'Issue license');
    $main.append(el('div', { class: 'grid' },
      card('Issue a license', el('label', { for: 'media' }, 'Media'), mediaSel, el('label', { for: 'viewer' }, 'Viewer'), user,
        el('div', { class: 'row' }, el('div', {}, el('label', { for: 'mins' }, 'Valid for (minutes)'), minutes), el('div', {}, el('label', { for: 'views' }, 'Max views'), views)), issue),
      out));
    $main.append(card('Protected media', table(['Title', 'File', 'Type', 'Size', 'SHA-256', 'Cipher', 'Owner', 'Licenses'],
      m.data.media.map((x) => ({ cells: [x.title, x.original_name, x.mime, `${x.size} B`, el('span', { class: 'mono' }, `${x.sha256.slice(0, 16)}...`), x.cipher, x.owner, x.license_count] })))));
    const holder = el('div');
    $main.append(card('Licenses', holder));
    async function loadLicenses() {
      const r = await api('GET', '/api/licenses');
      holder.replaceChildren(table(['License', 'Media', 'Holder', 'Expires', 'Views', 'Status', 'Action'], r.data.licenses.map((l) => ({ cells: [
        el('span', { class: 'mono' }, l.id), l.media_title, l.holder, fmt(l.expires_at), `${l.views_used}/${l.max_views}`, badge(l.status),
        l.status === 'active' ? el('button', { class: 'btn small danger', onclick: () => revoke(l) }, 'Revoke') : (l.revoked_reason || ''),
      ] }))));
    }
    async function revoke(l) {
      const reason = window.prompt(`Revoke ${l.id} for ${l.holder}? Enter a reason:`);
      if (!reason) return;
      if (!window.confirm('Revocation takes effect immediately and cannot be undone. Continue?')) return;
      const r = await api('POST', `/api/licenses/${l.id}/revoke`, { json: { reason, confirm: true } });
      toast(r.ok ? `Revoked. ${r.data.pendingStreamLinksInvalidated} pending link(s) invalidated.` : errText(r), !r.ok);
      loadLicenses();
    }
    loadLicenses();
  }

  // ---------- viewer ----------
  async function viewMyLicenses() {
    $main.append(el('h1', {}, 'My licenses'));
    const pane = el('div');
    const r = await api('GET', '/api/my/licenses');
    if (!r.ok) return toast(errText(r), true);
    $main.append(card('Licensed media', table(['Media', 'Issued by', 'Expires', 'Views left', 'State', ''], r.data.licenses.map((l) => ({ cells: [
      l.mediaTitle, l.issuedBy, fmt(l.expiresAt), `${l.viewsRemaining} of ${l.maxViews}`, badge(l.state),
      l.token ? el('button', { class: 'btn small', onclick: () => openToken(l.token) }, 'Open') : '-',
    ] })))));
    const manual = el('textarea', { id: 'tok', placeholder: 'RL1.xxxxx.yyyyy' });
    $main.append(card('Present a license token manually', el('label', { for: 'tok' }, 'License token'), manual,
      el('button', { class: 'btn secondary', onclick: () => openToken(manual.value.trim()) }, 'Present token'),
      el('p', { class: 'muted' }, 'Used to demonstrate that edited or foreign tokens are rejected.')), pane);

    async function openToken(token) {
      const a = await api('POST', '/api/access', { json: { token } });
      if (!a.ok) {
        pane.replaceChildren(card('Access denied', el('div', { class: 'explain' }, badge('DENY'), ' ', a.data.error ? a.data.error.message : 'Access denied.'),
          el('p', { class: 'muted' }, `Reference: ${a.data.error && a.data.error.decisionRef}`)));
        return;
      }
      const st = a.data.stream;
      const urlBox = el('input', { readonly: true, value: location.origin + st.url, class: 'mono' });
      const c = await api('GET', st.url);
      if (!c.ok) return toast('Stream denied.', true);
      const blobUrl = URL.createObjectURL(c.data);
      let content;
      if (st.mime.startsWith('image/')) content = el('img', { src: blobUrl, alt: 'Licensed image', draggable: 'false' });
      else if (st.mime === 'application/pdf') content = el('iframe', { src: blobUrl, title: 'Licensed PDF' });
      else { content = el('pre'); content.textContent = await c.data.text(); }
      const overlay = el('div', { class: 'overlay', 'aria-hidden': 'true' }, Array.from({ length: 60 }, () => el('span', {}, st.watermarkText)));
      const box = el('div', { class: 'viewer', oncontextmenu: (e) => e.preventDefault() }, content, overlay);
      pane.replaceChildren(card(`Viewing (view ${a.data.decision.viewNumber} of ${a.data.decision.maxViews})`,
        el('div', { class: 'wm-bar' }, st.watermarkText), box,
        el('label', {}, 'Single-use stream link (already used; try it in another browser to see the copied-URL denial)'), urlBox));
      setTimeout(() => URL.revokeObjectURL(blobUrl), 120000);
      const again = await api('GET', '/api/my/licenses');
      if (again.ok) { /* counts refresh on next visit */ }
    }
  }

  // ---------- audit ----------
  function viewAudit() {
    $main.append(el('h1', {}, 'Audit trail'));
    const verifyOut = el('span', { class: 'muted' });
    const action = el('select', { 'aria-label': 'Action' }, ['', 'LOGIN_SUCCESS', 'LOGIN_FAILURE', 'LOGIN_BLOCKED', 'MEDIA_UPLOAD', 'MEDIA_ENCRYPT', 'LICENSE_ISSUE', 'LICENSE_REVOKE', 'ACCESS_DECISION', 'CONTENT_DELIVERED', 'STREAM_DENIED', 'USER_REVOKE', 'CONFIG_CHANGE', 'AUTHZ_DENIED', 'CSRF_REJECTED', 'REPORT_EXPORT', 'LEAK_TRACE', 'SYSTEM_START', 'SYSTEM_FAILURE'].map((v) => el('option', { value: v }, v || 'All actions')));
    const holder = el('div');
    async function load() {
      const r = await api('GET', `/api/admin/audit?action=${action.value}&limit=300`);
      holder.replaceChildren(table(['#', 'Time', 'Actor', 'Action', 'Target', 'Outcome', 'Reason', 'Details', 'Hash'], r.data.events.map((e) => ({ cells: [
        e.seq, fmt(e.ts), e.actor_role ? `${e.actor_role}:${e.actor_id.slice(4, 12)}` : 'system/anon', e.action, e.target_id || '-', badge(e.outcome), e.reason_code || '-',
        el('span', { class: 'mono' }, JSON.stringify(e.details)), el('span', { class: 'mono' }, `${e.hash.slice(0, 12)}...`),
      ] }))));
    }
    action.addEventListener('change', load);
    $main.append(card('Integrity', el('button', { class: 'btn', onclick: async () => {
      const r = await api('GET', '/api/admin/audit/verify');
      verifyOut.textContent = r.data.valid ? ` Chain VALID - ${r.data.events} events, head ${r.data.head.slice(0, 16)}...` : ` Chain BROKEN at event #${r.data.brokenAt}`;
    } }, 'Verify hash chain'), verifyOut), card('Events (append-only)', el('div', { class: 'filters' }, action), holder));
    load();
  }

  // ---------- administration ----------
  async function viewAdmin() {
    $main.append(el('h1', {}, 'Administration'));
    const s = await api('GET', '/api/admin/settings');
    const settingsRows = Object.entries(s.data.schema).map(([key, def]) => {
      const input = el('input', { value: s.data.settings[key], 'aria-label': def.label });
      return { cells: [def.label, el('span', { class: 'mono' }, key), input, el('button', { class: 'btn small', onclick: async () => {
        const reason = window.prompt(`Reason for changing ${key}:`);
        if (!reason || !window.confirm(`Change ${key} from "${s.data.settings[key]}" to "${input.value}"? This bumps the policy version.`)) return;
        const r = await api('PUT', '/api/admin/settings', { json: { key, value: def.type === 'int' ? Number(input.value) : input.value, reason, confirm: true } });
        toast(r.ok ? `Saved. Policy is now v${r.data.policyVersion}.` : errText(r), !r.ok);
        if (r.ok) render();
      } }, 'Save')] };
    });
    $main.append(card(`Policy rules (current version v${s.data.settings.policy_version})`, table(['Setting', 'Key', 'Value', ''], settingsRows)));

    const users = await api('GET', '/api/admin/users');
    $main.append(card('Users', table(['Username', 'Name', 'Role', 'Status', 'Created', 'Action'], users.data.users.map((u) => ({ cells: [
      u.username, u.display_name, u.role, badge(u.status), fmt(u.created_at),
      u.id === state.user.id ? '(you)' : u.status === 'active'
        ? el('button', { class: 'btn small danger', onclick: async () => {
          const reason = window.prompt(`Revoke user ${u.username}? This revokes all their licenses and ends their sessions. Reason:`);
          if (!reason || !window.confirm('Confirm user revocation.')) return;
          const r = await api('POST', `/api/admin/users/${u.id}/revoke`, { json: { reason, confirm: true } });
          toast(r.ok ? `Revoked: ${r.data.licensesRevoked} licenses, ${r.data.sessionsTerminated} sessions.` : errText(r), !r.ok); render();
        } }, 'Revoke user')
        : el('button', { class: 'btn small secondary', onclick: async () => {
          if (!window.confirm(`Reactivate ${u.username}? Old licenses stay revoked.`)) return;
          const r = await api('POST', `/api/admin/users/${u.id}/reactivate`, { json: { confirm: true } });
          toast(r.ok ? 'Reactivated.' : errText(r), !r.ok); render();
        } }, 'Reactivate'),
    ] })))));

    const nu = { username: el('input', { id: 'nu' }), displayName: el('input', { id: 'nd' }), role: el('select', { id: 'nr' }, ['viewer', 'publisher', 'admin'].map((r) => el('option', { value: r }, r))), password: el('input', { id: 'np', type: 'password', autocomplete: 'new-password' }) };
    const traceFile = el('input', { type: 'file', id: 'tf' }); const traceOut = el('div');
    $main.append(el('div', { class: 'grid' },
      card('Create user', el('label', { for: 'nu' }, 'Username (3-32: a-z 0-9 . _ -)'), nu.username, el('label', { for: 'nd' }, 'Display name'), nu.displayName,
        el('label', { for: 'nr' }, 'Role'), nu.role, el('label', { for: 'np' }, 'Password (10+ chars, 3 character classes)'), nu.password,
        el('button', { class: 'btn', onclick: async () => {
          const r = await api('POST', '/api/admin/users', { json: { username: nu.username.value.trim(), displayName: nu.displayName.value.trim(), role: nu.role.value, password: nu.password.value } });
          nu.password.value = '';
          toast(r.ok ? `User ${r.data.user.username} created.` : errText(r), !r.ok); if (r.ok) render();
        } }, 'Create')),
      card('Trace a leaked copy (forensic watermark)', el('label', { for: 'tf' }, 'Suspected leaked file'), traceFile,
        el('button', { class: 'btn', onclick: async () => {
          const f = traceFile.files[0]; if (!f) return toast('Choose a file.', true);
          const r = await api('POST', '/api/admin/trace', { raw: await f.arrayBuffer() });
          if (!r.ok) return toast(errText(r), true);
          traceOut.replaceChildren(el('div', { class: 'explain' }, badge(r.data.verdict), ' ',
            r.data.view ? `Copy delivered to ${r.data.view.username} - license ${r.data.view.licenseId}, view ${r.data.view.viewNumber}/${r.data.view.maxViews}, delivered ${fmt(r.data.view.deliveredAt)} (${r.data.view.mediaTitle}).`
              : r.data.verdict === 'FORGED_WATERMARK' ? 'A watermark is present but its HMAC is invalid (forged or corrupted).' : 'No RightsLock watermark found.'));
        } }, 'Trace'), traceOut)));
  }

  // ---------- reports ----------
  function viewReports() {
    $main.append(el('h1', {}, 'Reports'));
    const dl = async (format) => {
      const r = await api('GET', `/api/reports/export?format=${format}`);
      if (!r.ok) return toast(errText(r), true);
      const blob = r.data instanceof Blob ? r.data : new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
      const a = el('a', { href: URL.createObjectURL(blob), download: `rightslock-report.${format}` });
      document.body.append(a); a.click(); a.remove();
      toast(`Exported ${format.toUpperCase()} report (logged in audit trail).`);
    };
    $main.append(card('Export sanitised report',
      el('p', {}, 'Includes decisions with rule evidence, upload submissions, policy versions and (for administrators) configuration changes. Tokens, password hashes, wrapped keys and client references are never exported.'),
      el('button', { class: 'btn', onclick: () => dl('html') }, 'Export HTML'), ' ',
      el('button', { class: 'btn secondary', onclick: () => dl('json') }, 'Export JSON'), ' ',
      el('button', { class: 'btn secondary', onclick: () => dl('csv') }, 'Export CSV')));
  }

  // ---------- boot ----------
  (async () => {
    const r = await api('GET', '/api/auth/me');
    if (r.ok) { state.user = r.data.user; state.csrf = r.data.csrfToken; }
    render();
  })();
})();
