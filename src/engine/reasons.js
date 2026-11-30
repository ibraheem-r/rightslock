'use strict';
/**
 * Reason catalogue: every allow/deny/reject result maps to a stable code with a severity,
 * a reviewer explanation, a recommended action and a viewer-safe message.
 * viewerSafe=false means the end user only sees a generic denial (no record details leaked).
 */
const GENERIC = 'Access denied. If you believe this is an error, contact the publisher and quote the reference.';

const REASONS = {
  // ---- access decisions (FR-4, FR-5, FR-6) ----
  ALLOW: { severity: 'info', explanation: 'All license policy rules passed; one view was consumed.', action: 'None.', viewerSafe: true, viewerMessage: 'Access granted.' },
  TOKEN_MALFORMED: { severity: 'high', explanation: 'The presented license is not a well-formed RL1 token.', action: 'Ask the viewer to reopen the license from "My licenses"; investigate repeated attempts.', viewerSafe: false },
  LICENSE_SIGNATURE_INVALID: { severity: 'critical', explanation: 'The Ed25519 signature does not match the license contents: the license was altered or forged.', action: 'Treat as tampering. Review the user\'s activity and consider revoking the account.', viewerSafe: false },
  LICENSE_NOT_FOUND: { severity: 'high', explanation: 'The signed license refers to a record that does not exist on this server.', action: 'Check for tokens from another deployment or a reset database.', viewerSafe: false },
  LICENSE_MISMATCH: { severity: 'critical', explanation: 'The token is validly signed but does not match the stored license record (replayed or substituted token).', action: 'Investigate token reuse; revoke the license if misuse is confirmed.', viewerSafe: false },
  LICENSE_NOT_FOR_USER: { severity: 'high', explanation: 'The license is bound to a different user (possible license sharing).', action: 'Contact the license holder; revoke the license if it was shared.', viewerSafe: false },
  USER_REVOKED: { severity: 'medium', explanation: 'The license holder\'s account has been revoked.', action: 'None unless the revocation was a mistake (an administrator can reactivate).', viewerSafe: true, viewerMessage: 'Your account access has been revoked.' },
  LICENSE_REVOKED: { severity: 'medium', explanation: 'The license was revoked by the publisher or an administrator.', action: 'None. Issue a new license if access should be restored.', viewerSafe: true, viewerMessage: 'This license has been revoked.' },
  MEDIA_UNAVAILABLE: { severity: 'low', explanation: 'The protected media item is no longer available.', action: 'Check whether the media was withdrawn.', viewerSafe: true, viewerMessage: 'This media is no longer available.' },
  LICENSE_NOT_YET_VALID: { severity: 'low', explanation: 'The current time is before the license start time (not-before).', action: 'Wait until the start time or reissue with an earlier start.', viewerSafe: true, viewerMessage: 'This license is not active yet.' },
  LICENSE_EXPIRED: { severity: 'low', explanation: 'The current time is after the license expiry time.', action: 'Issue a new license if continued access is intended.', viewerSafe: true, viewerMessage: 'This license has expired.' },
  VIEW_LIMIT_EXHAUSTED: { severity: 'low', explanation: 'All permitted views for this license have been used.', action: 'Issue a new license if more views are intended.', viewerSafe: true, viewerMessage: 'You have used all views allowed by this license.' },

  // ---- stream link (copied URL) decisions ----
  STREAM_TICKET_UNKNOWN: { severity: 'high', explanation: 'The stream link does not correspond to any issued ticket (guessed or fabricated URL).', action: 'Investigate the source if repeated.', viewerSafe: false },
  STREAM_SESSION_MISMATCH: { severity: 'high', explanation: 'The stream link was opened outside the session it was issued to (copied URL). The ticket was invalidated.', action: 'Ask the license holder how the link was shared; consider revocation.', viewerSafe: false },
  STREAM_TICKET_REUSED: { severity: 'medium', explanation: 'The single-use stream link had already been used (replayed URL).', action: 'Investigate if repeated; legitimate users simply reopen the license.', viewerSafe: false },
  STREAM_TICKET_EXPIRED: { severity: 'low', explanation: 'The stream link expired before it was used.', action: 'None; the viewer can reopen the license.', viewerSafe: false },
  STREAM_ALLOW: { severity: 'info', explanation: 'Single-use stream ticket redeemed by its bound session; content decrypted and watermarked.', action: 'None.', viewerSafe: true, viewerMessage: 'Content delivered.' },

  // ---- upload submissions (FR-1, FR-2) ----
  ACCEPTED: { severity: 'info', explanation: 'File passed all validation rules and was encrypted with AES-256-GCM.', action: 'Issue licenses for authorised viewers.' },
  FILENAME_INVALID: { severity: 'low', explanation: 'File name is missing or invalid after normalisation.', action: 'Rename the file using letters, digits, dot, dash or underscore.' },
  EMPTY_FILE: { severity: 'low', explanation: 'The uploaded file is empty.', action: 'Upload a non-empty file.' },
  FILE_TOO_LARGE: { severity: 'medium', explanation: 'The file exceeds the configured maximum upload size.', action: 'Compress the file or ask an administrator to review the limit.' },
  TYPE_NOT_ALLOWED: { severity: 'medium', explanation: 'The file extension is not in the allowed type list.', action: 'Upload PNG, JPEG, PDF or TXT media.' },
  MAGIC_MISMATCH: { severity: 'high', explanation: 'The file content (magic bytes) does not match its extension - possible disguised file.', action: 'Do not trust the file; verify its origin.' },
  STRUCTURE_INVALID: { severity: 'medium', explanation: 'The file is truncated or structurally malformed.', action: 'Re-export the file from its source application.' },
  TEXT_NOT_UTF8: { severity: 'medium', explanation: 'The text file contains invalid UTF-8 or binary (NUL) bytes.', action: 'Save the file as plain UTF-8 text.' },
  PDF_ACTIVE_CONTENT: { severity: 'high', explanation: 'The PDF contains active content (JavaScript, launch actions, embedded files or rich media).', action: 'Remove active content (print to PDF) and upload again.' },
  DUPLICATE_MEDIA: { severity: 'low', explanation: 'An identical file (same SHA-256) was already uploaded by this publisher.', action: 'Reuse the existing media item.' },
  TITLE_INVALID: { severity: 'low', explanation: 'Title must be 1-120 printable characters.', action: 'Provide a shorter, plain-text title.' },
};

function describe(code) {
  const r = REASONS[code];
  if (!r) throw new Error(`Unknown reason code ${code}`);
  return {
    reasonCode: code,
    severity: r.severity,
    explanation: r.explanation,
    recommendedAction: r.action,
    viewerMessage: r.viewerSafe ? (r.viewerMessage || r.explanation) : GENERIC,
  };
}

module.exports = { REASONS, describe, GENERIC };
