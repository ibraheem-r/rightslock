'use strict';
/**
 * Keyring: one 256-bit master key -> purpose-specific keys via HKDF.
 * The Ed25519 license-signing key is stored sealed (AES-256-GCM) under a derived wrap key,
 * so the only raw secret on disk is data/keys/master.key (mode 0600) or RIGHTSLOCK_MASTER_KEY.
 */
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, generateKeyPairSync, createPrivateKey, createPublicKey } = require('node:crypto');
const { deriveKey, seal, unseal, sha256Hex } = require('./crypto');

async function loadKeyring(dataDir) {
  const dir = path.join(dataDir, 'keys');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  let master;
  if (process.env.RIGHTSLOCK_MASTER_KEY) {
    master = Buffer.from(process.env.RIGHTSLOCK_MASTER_KEY, 'base64');
    if (master.length !== 32) throw new Error('RIGHTSLOCK_MASTER_KEY must be 32 bytes, base64-encoded');
  } else {
    const file = path.join(dir, 'master.key');
    if (!fs.existsSync(file)) {
      fs.writeFileSync(file, randomBytes(32).toString('base64'), { mode: 0o600, flag: 'wx' });
    }
    master = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'base64');
    if (master.length !== 32) throw new Error('data/keys/master.key is corrupt (expected 32 bytes)');
  }

  const keyring = {
    mediaKek: deriveKey(master, 'rightslock/v1/media-kek'),
    watermarkKey: deriveKey(master, 'rightslock/v1/watermark'),
    clientRefKey: deriveKey(master, 'rightslock/v1/client-ref'),
  };
  const signWrap = deriveKey(master, 'rightslock/v1/signing-wrap');

  const signingFile = path.join(dir, 'signing-key.json');
  if (!fs.existsSync(signingFile)) {
    const { privateKey } = generateKeyPairSync('ed25519');
    const der = privateKey.export({ type: 'pkcs8', format: 'der' });
    const sealed = await seal(signWrap, der, 'rightslock/signing-key');
    fs.writeFileSync(signingFile, JSON.stringify({ alg: 'Ed25519', sealed }, null, 2), { mode: 0o600, flag: 'wx' });
  }
  const stored = JSON.parse(fs.readFileSync(signingFile, 'utf8'));
  const der = await unseal(signWrap, stored.sealed, 'rightslock/signing-key');
  keyring.signingPrivate = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  keyring.signingPublic = createPublicKey(keyring.signingPrivate);
  keyring.kid = sha256Hex(keyring.signingPublic.export({ type: 'spki', format: 'der' })).slice(0, 16);
  master.fill(0);
  return keyring;
}

module.exports = { loadKeyring };
