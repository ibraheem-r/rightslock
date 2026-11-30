'use strict';
/**
 * FR-1 Publisher upload validation. Pure function: same input + settings => same result.
 * Every rule is recorded (PASS/FAIL/SKIPPED) so the decision is explainable and reproducible.
 */
const TYPES = {
  png: { mime: 'image/png', magic: (b) => b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) },
  jpg: { mime: 'image/jpeg', magic: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  jpeg: { mime: 'image/jpeg', magic: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  pdf: { mime: 'application/pdf', magic: (b) => b.subarray(0, 5).toString('latin1') === '%PDF-' },
  txt: { mime: 'text/plain', magic: () => true },
};

const PDF_ACTIVE = [/\/JavaScript\b/, /\/JS\b/, /\/Launch\b/, /\/EmbeddedFile\b/, /\/RichMedia\b/, /\/XFA\b/];

function normaliseFileName(raw) {
  if (typeof raw !== 'string') return null;
  let name = raw.normalize('NFKC').replace(/^.*[\\/]/, ''); // strip any path component
  name = name.replace(/[^A-Za-z0-9._-]/g, '_').replace(/_+/g, '_').replace(/^\.+/, '');
  if (!name || name.length > 100 || !name.includes('.')) return null;
  return name;
}

function normaliseTitle(raw) {
  if (typeof raw !== 'string') return null;
  // eslint-disable-next-line no-control-regex
  const t = raw.normalize('NFKC').replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (t.length < 1 || t.length > 120) return null;
  return t;
}

function checkStructure(ext, buf) {
  if (ext === 'png') return buf.length >= 12 && buf.subarray(buf.length - 8, buf.length - 4).toString('latin1') === 'IEND';
  if (ext === 'jpg' || ext === 'jpeg') return buf[buf.length - 2] === 0xff && buf[buf.length - 1] === 0xd9;
  if (ext === 'pdf') return buf.subarray(Math.max(0, buf.length - 1024)).toString('latin1').includes('%%EOF');
  return true;
}

function isValidUtf8Text(buf) {
  if (buf.includes(0)) return false;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

/**
 * @returns {{ok:boolean, reasonCode:string, rules:Array, normalizedName?:string, title?:string, ext?:string, mime?:string}}
 */
function validateUpload({ buffer, fileName, title, settings }) {
  const rules = [];
  let reasonCode = null;
  const add = (id, name, passed, detail, failCode) => {
    rules.push({ id, name, result: passed === null ? 'SKIPPED' : passed ? 'PASS' : 'FAIL', detail });
    if (passed === false && !reasonCode) reasonCode = failCode;
    return passed;
  };

  const normalizedName = normaliseFileName(fileName);
  add('U1', 'File name normalised', Boolean(normalizedName), normalizedName ? `Stored as "${normalizedName}"` : 'Missing, too long or no extension', 'FILENAME_INVALID');

  const cleanTitle = normaliseTitle(title);
  add('U2', 'Title valid', Boolean(cleanTitle), cleanTitle ? `${cleanTitle.length} characters` : 'Title must be 1-120 printable characters', 'TITLE_INVALID');

  const size = buffer ? buffer.length : 0;
  const nonEmpty = add('U3', 'Non-empty', size > 0, `${size} bytes`, 'EMPTY_FILE');
  add('U4', 'Within size limit', nonEmpty ? size <= settings.max_upload_bytes : null, `${size} <= ${settings.max_upload_bytes} bytes`, 'FILE_TOO_LARGE');

  const ext = normalizedName ? normalizedName.split('.').pop().toLowerCase() : null;
  const allowedMimes = String(settings.allowed_types).split(',').map((s) => s.trim());
  const type = ext ? TYPES[ext] : null;
  const allowed = Boolean(type && allowedMimes.includes(type.mime));
  add('U5', 'Type allowed', normalizedName ? allowed : null, ext ? `.${ext} -> ${type ? type.mime : 'unknown'}; allowed: ${allowedMimes.join(', ')}` : 'No extension', 'TYPE_NOT_ALLOWED');

  const canInspect = allowed && nonEmpty;
  const magicOk = add('U6', 'Magic bytes match extension', canInspect ? type.magic(buffer) : null,
    canInspect ? `First bytes: ${buffer.subarray(0, 8).toString('hex')}` : 'Not inspected', 'MAGIC_MISMATCH');

  if (ext === 'txt') {
    add('U7', 'Valid UTF-8 text, no NUL bytes', canInspect ? isValidUtf8Text(buffer) : null, 'Strict UTF-8 decode', 'TEXT_NOT_UTF8');
  } else {
    add('U7', 'File structure complete', canInspect && magicOk ? checkStructure(ext, buffer) : null,
      ext === 'pdf' ? 'Looks for %%EOF trailer' : ext === 'png' ? 'Looks for IEND chunk' : 'Looks for JPEG EOI marker', 'STRUCTURE_INVALID');
  }

  if (ext === 'pdf' && settings.pdf_block_active_content === 'true' && canInspect && magicOk) {
    const text = buffer.toString('latin1');
    const hits = PDF_ACTIVE.filter((re) => re.test(text)).map((re) => re.source.replace(/\\b|\\/g, ''));
    add('U8', 'No PDF active content', hits.length === 0, hits.length ? `Indicators found: ${hits.join(', ')}` : 'No /JavaScript, /JS, /Launch, /EmbeddedFile, /RichMedia, /XFA', 'PDF_ACTIVE_CONTENT');
  } else {
    add('U8', 'No PDF active content', null, ext === 'pdf' ? 'Check disabled by administrator setting' : 'Not a PDF', 'PDF_ACTIVE_CONTENT');
  }

  return {
    ok: !reasonCode,
    reasonCode: reasonCode || 'ACCEPTED',
    rules,
    normalizedName,
    title: cleanTitle,
    ext,
    mime: type ? type.mime : null,
    size,
  };
}

module.exports = { validateUpload, normaliseFileName, normaliseTitle };
