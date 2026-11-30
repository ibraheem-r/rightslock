'use strict';
/** Removes secrets and limits size before anything is written to the audit log or exported. */
const SECRET_KEY = /(pass(word)?|token|secret|ticket|cookie|csrf|authorization|session|dek|private|master)/i;

function redact(value, depth = 0) {
  if (depth > 5) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return value.length > 300 ? `${value.slice(0, 300)}...[TRUNCATED]` : value;
  if (typeof value !== 'object') return value;
  if (Buffer.isBuffer(value)) return `[BINARY ${value.length} bytes]`;
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redact(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] = SECRET_KEY.test(k) ? '[REDACTED]' : redact(v, depth + 1);
  }
  return out;
}

module.exports = { redact };
