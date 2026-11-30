'use strict';
/** Administrator-configurable rules/thresholds. Every change bumps policy_version (traceability). */
const SCHEMA = {
  max_upload_bytes: { type: 'int', min: 1024, max: 20 * 1024 * 1024, default: 5 * 1024 * 1024, label: 'Maximum upload size (bytes)' },
  allowed_types: { type: 'list', options: ['image/png', 'image/jpeg', 'application/pdf', 'text/plain'], default: 'image/png,image/jpeg,application/pdf,text/plain', label: 'Allowed media types' },
  default_max_views: { type: 'int', min: 1, max: 1000, default: 3, label: 'Default views per license' },
  max_views_cap: { type: 'int', min: 1, max: 1000, default: 50, label: 'Maximum views a publisher may grant' },
  max_license_days: { type: 'int', min: 1, max: 365, default: 30, label: 'Maximum license duration (days)' },
  ticket_ttl_seconds: { type: 'int', min: 10, max: 600, default: 60, label: 'Stream link lifetime (seconds)' },
  pdf_block_active_content: { type: 'bool', default: 'true', label: 'Reject PDFs with active content' },
};

function defaults() {
  const out = { policy_version: '1' };
  for (const [k, def] of Object.entries(SCHEMA)) out[k] = String(def.default);
  return out;
}

/** Returns normalised string value or throws {code}. */
function validateSetting(key, value) {
  const def = SCHEMA[key];
  if (!def) throw Object.assign(new Error('Unknown setting'), { code: 'SETTING_UNKNOWN' });
  if (def.type === 'int') {
    const n = Number(value);
    if (!Number.isInteger(n) || n < def.min || n > def.max) {
      throw Object.assign(new Error(`${key} must be an integer between ${def.min} and ${def.max}`), { code: 'SETTING_INVALID' });
    }
    return String(n);
  }
  if (def.type === 'bool') {
    if (!['true', 'false', true, false].includes(value)) throw Object.assign(new Error(`${key} must be true or false`), { code: 'SETTING_INVALID' });
    return String(value);
  }
  if (def.type === 'list') {
    const items = String(value).split(',').map((s) => s.trim()).filter(Boolean);
    if (!items.length || items.some((i) => !def.options.includes(i)) || new Set(items).size !== items.length) {
      throw Object.assign(new Error(`${key} must be a comma list drawn from ${def.options.join(', ')}`), { code: 'SETTING_INVALID' });
    }
    return items.join(',');
  }
  throw new Error('unreachable');
}

/** Typed view used by the engine. */
function typed(raw) {
  return {
    policy_version: Number(raw.policy_version),
    max_upload_bytes: Number(raw.max_upload_bytes),
    allowed_types: raw.allowed_types,
    default_max_views: Number(raw.default_max_views),
    max_views_cap: Number(raw.max_views_cap),
    max_license_days: Number(raw.max_license_days),
    ticket_ttl_seconds: Number(raw.ticket_ttl_seconds),
    pdf_block_active_content: raw.pdf_block_active_content,
  };
}

module.exports = { SCHEMA, defaults, validateSetting, typed };
