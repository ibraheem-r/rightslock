'use strict';
/** Password hashing with scrypt (memory-hard), per-user 16-byte salt, constant-time compare. */
const { scrypt, randomBytes, timingSafeEqual } = require('node:crypto');

const N = 16384; const R = 8; const P = 1; const LEN = 32;

function scryptAsync(pw, salt, n, r, p) {
  return new Promise((resolve, reject) => {
    scrypt(pw, salt, LEN, { N: n, r, p, maxmem: 64 * 1024 * 1024 }, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, N, R, P);
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, n, r, p, salt, hash] = parts;
  const key = await scryptAsync(password, Buffer.from(salt, 'base64'), Number(n), Number(r), Number(p));
  const expected = Buffer.from(hash, 'base64');
  return key.length === expected.length && timingSafeEqual(key, expected);
}

/** Password policy: 10-128 chars with at least 3 of 4 character classes. */
function passwordPolicyError(pw) {
  if (typeof pw !== 'string' || pw.length < 10 || pw.length > 128) return 'Password must be 10-128 characters.';
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(pw)).length;
  if (classes < 3) return 'Password must include at least three of: lowercase, uppercase, digit, symbol.';
  return null;
}

// Used to equalise timing when the username does not exist (prevents user enumeration).
const DUMMY_HASH = 'scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

module.exports = { hashPassword, verifyPassword, passwordPolicyError, DUMMY_HASH };
