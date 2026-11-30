'use strict';
/**
 * FR-2 Encryption: envelope encryption of media.
 *   DEK  = random 256-bit key per media item
 *   blob = AES-256-GCM(DEK, plaintext, AAD="media:<id>:<sha256>")   -> data/vault/<id>.enc
 *   wrapped DEK = AES-256-GCM(KEK, DEK, AAD="dek:<id>")              -> database
 * Plaintext is never written to disk; the AAD binds ciphertext to its record (no blob swapping).
 */
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { aesGcmEncrypt, aesGcmDecrypt, seal, unseal, b64u, fromB64u } = require('./crypto');

function createVault(dataDir, keyring) {
  const dir = path.join(dataDir, 'vault');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const fileFor = (mediaId) => {
    if (!/^med_[0-9a-f]{24}$/.test(mediaId)) throw new Error('bad media id');
    return path.join(dir, `${mediaId}.enc`);
  };

  return {
    async encrypt(mediaId, sha256, plaintext) {
      const dek = randomBytes(32);
      const { iv, ct } = await aesGcmEncrypt(dek, plaintext, `media:${mediaId}:${sha256}`);
      const wrappedDek = await seal(keyring.mediaKek, dek, `dek:${mediaId}`);
      dek.fill(0);
      fs.writeFileSync(fileFor(mediaId), ct, { mode: 0o600 });
      return { iv: b64u(iv), wrappedDek, cipher: 'AES-256-GCM', ciphertextBytes: ct.length };
    },
    async decrypt(media) {
      const dek = await unseal(keyring.mediaKek, media.wrapped_dek, `dek:${media.id}`);
      const ct = fs.readFileSync(fileFor(media.id));
      try {
        return await aesGcmDecrypt(dek, fromB64u(media.iv), ct, `media:${media.id}:${media.sha256}`);
      } finally {
        dek.fill(0);
      }
    },
    pathFor: fileFor,
  };
}

module.exports = { createVault };
