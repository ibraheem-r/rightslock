'use strict';
/**
 * FR-7 Forensic watermarking. Every delivered copy carries a per-view tag
 *   RLWM1:<viewId>:<HMAC-SHA256(watermarkKey, viewId)[0..16]>
 * embedded in a format-appropriate, non-destructive way:
 *   text -> invisible zero-width characters;  PNG -> tEXt chunk before IEND;
 *   JPEG -> COM segment after SOI;            PDF -> trailing comment line.
 * The viewer UI additionally draws a visible overlay (user, license, time).
 * A leaked copy can be traced back to the view, license and user by an administrator.
 */
const zlib = require('node:zlib');
const { hmacSha256Hex, safeEqual } = require('./crypto');

const ZW0 = '​';
const ZW1 = '‌';
const ZWB = '⁠';
const TAG_RE = /RLWM1:(vw_[0-9a-f]{24}):([0-9a-f]{16})/;

async function makeTag(key, viewId) {
  return `RLWM1:${viewId}:${(await hmacSha256Hex(key, viewId)).slice(0, 16)}`;
}

function zwEncode(text) {
  const bits = [...Buffer.from(text, 'utf8')].map((b) => b.toString(2).padStart(8, '0')).join('');
  return ZWB + [...bits].map((b) => (b === '0' ? ZW0 : ZW1)).join('') + ZWB;
}

function zwDecode(str) {
  const m = str.match(new RegExp(`${ZWB}([${ZW0}${ZW1}]+)${ZWB}`));
  if (!m) return null;
  const bits = [...m[1]].map((ch) => (ch === ZW0 ? '0' : '1')).join('');
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes).toString('utf8');
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(zlib.crc32(td) >>> 0);
  return Buffer.concat([len, td, crc]);
}

function embed(buffer, mime, tag) {
  switch (mime) {
    case 'text/plain':
      return Buffer.concat([buffer, Buffer.from(`\n${zwEncode(tag)}`, 'utf8')]);
    case 'image/png': {
      const iendStart = buffer.length - 12; // IEND chunk = 4 len + 4 type + 0 data + 4 crc
      const chunk = pngChunk('tEXt', Buffer.from(`RightsLock\0${tag}`, 'latin1'));
      return Buffer.concat([buffer.subarray(0, iendStart), chunk, buffer.subarray(iendStart)]);
    }
    case 'image/jpeg': {
      const data = Buffer.from(tag, 'latin1');
      const seg = Buffer.alloc(4);
      seg.writeUInt16BE(0xfffe, 0);
      seg.writeUInt16BE(data.length + 2, 2);
      return Buffer.concat([buffer.subarray(0, 2), seg, data, buffer.subarray(2)]);
    }
    case 'application/pdf':
      return Buffer.concat([buffer, Buffer.from(`\n%${tag}\n`, 'latin1')]);
    default:
      throw new Error(`Unsupported mime for watermark: ${mime}`);
  }
}

function extractTag(buffer) {
  const latin = buffer.toString('latin1');
  const m = latin.match(TAG_RE);
  if (m) return m[0];
  const zw = zwDecode(buffer.toString('utf8'));
  if (zw && TAG_RE.test(zw)) return zw.match(TAG_RE)[0];
  return null;
}

/** Returns {found, valid, viewId, tag}. valid=false means a tag was present but forged/corrupted. */
async function trace(key, buffer) {
  const tag = extractTag(buffer);
  if (!tag) return { found: false, valid: false, viewId: null, tag: null };
  const [, viewId, mac] = tag.match(TAG_RE);
  const expected = (await hmacSha256Hex(key, viewId)).slice(0, 16);
  return { found: true, valid: safeEqual(mac, expected), viewId, tag };
}

module.exports = { makeTag, embed, extractTag, trace, zwEncode, zwDecode };
