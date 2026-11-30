# RightsLock - Threat Model

**Method:** STRIDE applied to the data-flow diagram (`docs/diagrams/data-flow.png`, source `data-flow.mmd`).
**Scope:** the local prototype (browser UI, Node.js API, security engine, SQLite + encrypted vault, key files).
**Out of scope:** production hosting, OS/host compromise, physical attacks on the laptop, side channels.

## 1. Assets

| Asset | Why it matters |
|---|---|
| A1 Plaintext media | The thing being protected; must never be stored or served without a valid license |
| A2 Master key, KEK, Ed25519 signing key | Whoever holds them can decrypt all media or mint licenses |
| A3 License records and tokens | Encode who may view what, until when, how many times |
| A4 Credentials and sessions | Grant role-based authority (admin, publisher, viewer) |
| A5 Audit trail and decision history | Evidence for reviewers; must be tamper-evident |
| A6 Configuration (policy rules) | Changing it changes every later decision |

## 2. Trust boundaries

| ID | Boundary | Crossing data | Controls at the boundary |
|---|---|---|---|
| TB1 | Browser <-> API (network) | Credentials, session cookie, license token, uploads, stream bytes | Session cookie `HttpOnly; SameSite=Strict` (+`Secure` on HTTPS), CSRF header token, server-side validation, rate limits, CSP and security headers |
| TB2 | API layer <-> security engine | Normalised inputs only | Engine functions are pure and receive validated, typed values; no HTTP objects |
| TB3 | Application <-> storage (SQLite, vault, key files) | Records, ciphertext, wrapped keys | Parameterised SQL, AES-256-GCM at rest, key files mode 0600, append-only audit triggers |
| TB4 | Authorised viewer <-> outside world (analog hole) | Rendered content | Visible + forensic watermark, leak tracing (cannot be prevented, see limitations) |

## 3. Threats and mitigations

STRIDE categories: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege.

| ID | Threat | Asset | STRIDE | Mitigation (implemented) | Verified by |
|---|---|---|---|---|---|
| TM-01 | Attacker copies the media stream URL and opens it in another browser or shares it | A1 | Information disclosure | Stream URL contains a random 256-bit single-use ticket, stored only as SHA-256, bound to the issuing session hash, 60 s lifetime; misuse burns the ticket; generic 403 to the requester; decision `STREAM_SESSION_MISMATCH` logged | T1 |
| TM-02 | Viewer edits the license token (more views, later expiry) or forges one | A3 | Tampering | Ed25519 signature over canonical claims; claims parsed only after signature verifies; token hash must match stored record; tampering scored `critical` | T2, unit |
| TM-03 | Viewer keeps using a license after it expires or after all views are used | A3 | Elevation of privilege | Server-side clock checks (P8, P9); view counter consumed by an atomic conditional `UPDATE ... WHERE views_used < max_views` plus a `CHECK` constraint, so concurrent requests cannot overspend | T3, T4 |
| TM-04 | Revoked user or revoked license continues to access content (incl. open sessions or links) | A3, A4 | Elevation of privilege | Revocation sets status, revokes all licenses of a revoked user, deletes their sessions and burns outstanding stream tickets in one transaction; every access re-checks status online | T5 |
| TM-05 | Theft of the database or vault files from disk (backup leak, copied laptop folder) | A1, A2 | Information disclosure | Envelope encryption: per-file random DEK, AES-256-GCM with AAD binding to media id + SHA-256; DEKs wrapped by HKDF-derived KEK; signing key sealed; plaintext never written to disk; master key separable via `RIGHTSLOCK_MASTER_KEY` | T6, unit |
| TM-06 | Password guessing / credential stuffing against login | A4 | Spoofing | scrypt (N=16384, r=8, p=1) with per-user salt; password policy; 5 failures per username per 15 min and 30 attempts per client lock out (429); generic error message; dummy hash for unknown users to equalise timing | T-final |
| TM-07 | Cross-site request forgery or session hijacking via XSS | A4 | Spoofing | `SameSite=Strict` + per-session CSRF token checked in constant time on every state-changing request; strict CSP without inline script; UI renders untrusted text with `textContent` only; 30 min idle / 8 h absolute session expiry | T-final |
| TM-08 | Lower-privileged user calls admin or publisher APIs, or reads other publishers' records (IDOR) | A3, A5, A6 | Elevation of privilege | Role checks enforced on the server for every route; publisher queries scoped by `owner_id`; non-owned objects return generic 404; denials logged as `AUTHZ_DENIED` | T-final |
| TM-09 | Malicious or disguised upload (polyglot, script, PDF with JavaScript, truncated files, huge files) | A1, service | Tampering / Denial of service | Extension allow-list, magic-byte match, structure checks, strict UTF-8, PDF active-content indicators, admin-set size limit plus 20 MB hard stream cut-off (413), file-name normalisation (no path traversal), server-generated ids | T-final, unit |
| TM-10 | SQL injection through login, filters or ids | A3-A6 | Tampering | All SQL in the repository layer uses prepared statements with bound parameters; filters are allow-listed; ids must match `prefix_[0-9a-f]{24}` | T-final |
| TM-11 | Insider edits or deletes audit records to hide activity | A5 | Repudiation | Append-only table (SQLite triggers abort UPDATE/DELETE) and SHA-256 hash chain verified on demand and on export; every login, upload, decision, revocation, config change and export is logged | T-final |
| TM-12 | Authorised viewer captures the screen or saves the delivered bytes and redistributes them | A1 | Information disclosure | Cannot be prevented in software (analog hole). Deterrence and attribution: visible overlay with user/license/time and per-view HMAC watermark embedded in the file; admin leak-trace identifies view, license and user | T6 |
| TM-13 | Sensitive data leaks through errors, logs or exported reports | A2-A4 | Information disclosure | Stable error codes with request reference, no stack traces to clients; audit details pass through a redactor (passwords, tokens, tickets, keys); client IP stored only as HMAC pseudonym; exports exclude tokens, hashes and wrapped keys; CSV formula-injection guard | T-final, unit |
| TM-14 | Administrator silently weakens a rule (e.g. raises upload limit) | A6 | Repudiation | Settings validated against a schema; changes require confirmation and a reason; old/new values and policy version recorded; every decision stores the policy version it was made under | T-final |

## 4. Residual risks (accepted for the prototype)

* **Host compromise.** An attacker with the master key file and the database can decrypt everything. Production would use an HSM/KMS.
* **Analog hole** (TM-12): only detection, not prevention.
* **In-memory rate limits** reset on restart; a distributed deployment would need a shared store.
* **HTTP only** on localhost by default; TLS termination is required for any network deployment (`RIGHTSLOCK_SECURE_COOKIES=1`).
* **Metadata watermarks** (PNG tEXt, JPEG COM, PDF comment) are removable by re-encoding; the visible overlay and audit trail remain.
