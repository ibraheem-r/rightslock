'use strict';
/** Field validators for JSON bodies. Throw stable VALIDATION_FAILED errors. */
const { Errors } = require('../http/core');

function str(body, field, { min = 1, max = 200, pattern = null, optional = false } = {}) {
  const v = body[field];
  if (v === undefined || v === null || v === '') {
    if (optional) return null;
    throw Errors.badRequest('VALIDATION_FAILED', `Field "${field}" is required.`, { field });
  }
  if (typeof v !== 'string' || v.length < min || v.length > max || (pattern && !pattern.test(v))) {
    throw Errors.badRequest('VALIDATION_FAILED', `Field "${field}" is invalid.`, { field });
  }
  return v;
}

function int(body, field, { min, max, optional = false, fallback = null } = {}) {
  const v = body[field];
  if (v === undefined || v === null || v === '') {
    if (optional) return fallback;
    throw Errors.badRequest('VALIDATION_FAILED', `Field "${field}" is required.`, { field });
  }
  const n = typeof v === 'string' && /^-?\d+$/.test(v) ? Number(v) : v;
  if (!Number.isInteger(n) || n < min || n > max) {
    throw Errors.badRequest('VALIDATION_FAILED', `Field "${field}" must be an integer between ${min} and ${max}.`, { field });
  }
  return n;
}

/** High-impact actions require an explicit confirmation flag. */
function confirmed(body) {
  if (body.confirm !== true) throw Errors.badRequest('CONFIRMATION_REQUIRED', 'This action requires explicit confirmation (confirm: true).');
}

const USERNAME = /^[a-z0-9_.-]{3,32}$/;
const ID = (prefix) => new RegExp(`^${prefix}_[0-9a-f]{24}$`);

module.exports = { str, int, confirmed, USERNAME, ID };
