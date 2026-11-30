'use strict';
/**
 * FR-3 License issuance and verification.
 * Token format: RL1.<base64url(canonical JSON claims)>.<base64url(Ed25519 signature)>
 * The signature covers "RL1.<payload>", so changing any claim (e.g. max views) breaks it.
 */
const { sign, verify } = require('node:crypto');
const { canonicalize } = require('./canonical');
const { b64u, fromB64u } = require('./crypto');

const TOKEN_RE = /^RL1\.[A-Za-z0-9_-]{10,1500}\.[A-Za-z0-9_-]{40,200}$/;

function issueToken(keyring, claims) {
  const payload = b64u(canonicalize({ ...claims, v: 1, iss: 'rightslock', kid: keyring.kid }));
  const signature = sign(null, Buffer.from(`RL1.${payload}`), keyring.signingPrivate);
  return `RL1.${payload}.${b64u(signature)}`;
}

function claimsValid(c) {
  return c && c.v === 1 && c.iss === 'rightslock'
    && ['lid', 'mid', 'sub'].every((k) => typeof c[k] === 'string' && c[k].length <= 64)
    && ['iat', 'nbf', 'exp', 'mv', 'pv'].every((k) => Number.isInteger(c[k]));
}

/** Returns {formatOk, signatureOk, claims}. Claims are only parsed after the signature verifies. */
function verifyToken(keyring, token) {
  if (typeof token !== 'string' || !TOKEN_RE.test(token)) return { formatOk: false, signatureOk: false, claims: null };
  const [, payload, sig] = token.split('.');
  let signatureOk = false;
  try {
    signatureOk = verify(null, Buffer.from(`RL1.${payload}`), keyring.signingPublic, fromB64u(sig));
  } catch {
    signatureOk = false;
  }
  if (!signatureOk) return { formatOk: true, signatureOk: false, claims: null };
  let claims = null;
  try {
    claims = JSON.parse(fromB64u(payload).toString('utf8'));
  } catch {
    return { formatOk: false, signatureOk: true, claims: null };
  }
  if (!claimsValid(claims)) return { formatOk: false, signatureOk: true, claims: null };
  return { formatOk: true, signatureOk: true, claims };
}

/** Decode claims WITHOUT verifying (used only for display / tamper demonstrations). */
function decodeUnverified(token) {
  try {
    return JSON.parse(fromB64u(String(token).split('.')[1]).toString('utf8'));
  } catch {
    return null;
  }
}

module.exports = { issueToken, verifyToken, decodeUnverified };
