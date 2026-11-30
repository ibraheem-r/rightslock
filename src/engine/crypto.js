'use strict';
/**
 * Cryptographic primitives for RightsLock.
 * - AES-256-GCM (Web Crypto API) for media encryption and key wrapping (envelope encryption).
 * - HKDF-SHA256 to derive purpose-specific keys from one master key.
 * - HMAC-SHA256 (Web Crypto API) for watermark tags and pseudonymous client references.
 * - SHA-256 for integrity fingerprints, token hashes and the audit hash chain.
 */
const { webcrypto, randomBytes, createHash, hkdfSync, timingSafeEqual } = require('node:crypto');

const subtle = webcrypto.subtle;

const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const fromB64u = (str) => Buffer.from(String(str), 'base64url');

/** Server-generated identifier, e.g. med_3kq9... (never derived from user input). */
function randomId(prefix, bytes = 12) {
  return `${prefix}_${randomBytes(bytes).toString('hex')}`;
}

function randomToken(bytes = 32) {
  return randomBytes(bytes).toString('base64url');
}

function deriveKey(master, label) {
  return Buffer.from(hkdfSync('sha256', master, Buffer.alloc(0), Buffer.from(label, 'utf8'), 32));
}

async function aesGcmEncrypt(keyRaw, plaintext, aad) {
  const iv = randomBytes(12);
  const key = await subtle.importKey('raw', keyRaw, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = Buffer.from(
    await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: Buffer.from(aad, 'utf8'), tagLength: 128 }, key, plaintext)
  );
  return { iv, ct };
}

/** Throws if the key, IV, AAD or ciphertext/tag were altered. */
async function aesGcmDecrypt(keyRaw, iv, ct, aad) {
  const key = await subtle.importKey('raw', keyRaw, { name: 'AES-GCM' }, false, ['decrypt']);
  return Buffer.from(
    await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: Buffer.from(aad, 'utf8'), tagLength: 128 }, key, ct)
  );
}

/** Seal a small secret (e.g. a data-encryption key) as "v1.<iv>.<ciphertext+tag>". */
async function seal(keyRaw, secret, aad) {
  const { iv, ct } = await aesGcmEncrypt(keyRaw, secret, aad);
  return `v1.${b64u(iv)}.${b64u(ct)}`;
}

async function unseal(keyRaw, sealed, aad) {
  const parts = String(sealed).split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') throw new Error('SEALED_FORMAT');
  return aesGcmDecrypt(keyRaw, fromB64u(parts[1]), fromB64u(parts[2]), aad);
}

async function hmacSha256Hex(keyRaw, data) {
  const key = await subtle.importKey('raw', keyRaw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return Buffer.from(await subtle.sign('HMAC', key, Buffer.from(String(data), 'utf8'))).toString('hex');
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

/** Shannon entropy in bits/byte - used as evidence that stored blobs are ciphertext. */
function entropy(buf) {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (const byte of buf) counts[byte] += 1;
  let h = 0;
  for (const c of counts) {
    if (!c) continue;
    const p = c / buf.length;
    h -= p * Math.log2(p);
  }
  return h;
}

module.exports = {
  sha256Hex, b64u, fromB64u, randomId, randomToken, deriveKey,
  aesGcmEncrypt, aesGcmDecrypt, seal, unseal, hmacSha256Hex, safeEqual, entropy,
};
