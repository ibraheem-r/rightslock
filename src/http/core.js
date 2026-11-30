'use strict';
/** HTTP plumbing: stable error codes, bounded body readers, tiny router, rate limiter, headers. */

class AppError extends Error {
  constructor(status, code, message, extra = undefined) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

const Errors = {
  badRequest: (code, msg, extra) => new AppError(400, code, msg, extra),
  auth: () => new AppError(401, 'AUTH_REQUIRED', 'Authentication required.'),
  denied: () => new AppError(403, 'ACCESS_DENIED', 'Access denied.'),
  notFound: () => new AppError(404, 'NOT_FOUND', 'Resource not found.'),
  conflict: (code, msg, extra) => new AppError(409, code, msg, extra),
  tooLarge: () => new AppError(413, 'PAYLOAD_TOO_LARGE', 'Request body is too large.'),
  mediaType: () => new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Unsupported Content-Type.'),
  rateLimited: (retryAfter) => new AppError(429, 'RATE_LIMITED', 'Too many requests. Try again later.', { retryAfterSeconds: retryAfter }),
};

function readRaw(req, limit) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limit) {
      req.resume();
      reject(Errors.tooLarge());
      return;
    }
    const chunks = [];
    let size = 0;
    let failed = false;
    req.on('data', (chunk) => {
      if (failed) return;
      size += chunk.length;
      if (size > limit) {
        failed = true;
        chunks.length = 0;
        reject(Errors.tooLarge());
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!failed) resolve(Buffer.concat(chunks)); });
    req.on('error', (e) => { if (!failed) { failed = true; reject(e); } });
  });
}

async function readJson(req, limit) {
  const ct = String(req.headers['content-type'] || '');
  if (!ct.toLowerCase().startsWith('application/json')) throw Errors.mediaType();
  const raw = await readRaw(req, limit);
  let body;
  try {
    body = JSON.parse(raw.toString('utf8') || '{}');
  } catch {
    throw Errors.badRequest('MALFORMED_JSON', 'Request body is not valid JSON.');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw Errors.badRequest('MALFORMED_JSON', 'Request body must be a JSON object.');
  return body;
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), ...extraHeaders });
  res.end(body);
}

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; frame-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
}

function createRouter() {
  const routes = [];
  return {
    add(method, pattern, opts) {
      const keys = [];
      const re = new RegExp(`^${pattern.replace(/:([a-zA-Z]+)/g, (_, k) => { keys.push(k); return '([A-Za-z0-9_-]{1,100})'; })}$`);
      routes.push({ method, re, keys, ...opts });
    },
    match(method, pathname) {
      let pathMatched = false;
      for (const r of routes) {
        const m = pathname.match(r.re);
        if (!m) continue;
        pathMatched = true;
        if (r.method !== method) continue;
        const params = {};
        r.keys.forEach((k, i) => { params[k] = m[i + 1]; });
        return { route: r, params };
      }
      return pathMatched ? { methodNotAllowed: true } : null;
    },
  };
}

/** Fixed-window in-memory limiter keyed by bucket name. */
function createRateLimiter() {
  const buckets = new Map();
  return {
    hit(bucket, limit, windowMs, now = Date.now()) {
      let b = buckets.get(bucket);
      if (!b || now - b.start >= windowMs) { b = { start: now, count: 0 }; buckets.set(bucket, b); }
      b.count += 1;
      return { allowed: b.count <= limit, retryAfter: Math.ceil((b.start + windowMs - now) / 1000) };
    },
    peek(bucket, limit, windowMs, now = Date.now()) {
      const b = buckets.get(bucket);
      if (!b || now - b.start >= windowMs) return { allowed: true, retryAfter: 0 };
      return { allowed: b.count < limit, retryAfter: Math.ceil((b.start + windowMs - now) / 1000) };
    },
    reset(bucket) { buckets.delete(bucket); },
  };
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

module.exports = { AppError, Errors, readRaw, readJson, sendJson, setSecurityHeaders, createRouter, createRateLimiter, parseCookies };
