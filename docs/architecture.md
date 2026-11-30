# RightsLock - Architecture and Data Design

![Layered architecture](diagrams/architecture.png)

## 1. Layers

| # | Layer | Code | Responsibility |
|---|---|---|---|
| 1 | Browser interface | `public/` | Validated input forms, explainable output (rule tables, reasons, recommended actions), visible watermark overlay. No security decisions are made here. |
| 2 | API / service layer | `src/app.js`, `src/http/`, `src/api/` | Sessions, role checks, CSRF, rate limiting, request size limits, input validation, stable error codes, audit logging. |
| 3 | Security engine | `src/engine/` | Pure, independently testable functions: upload validation, AES-256-GCM vault, Ed25519 licenses, policy decisions, watermarking, password hashing, redaction. |
| 4 | Repository | `src/repo/` | All SQL (prepared statements), append-only hash-chained audit log. |
| 5 | Test fixtures | `fixtures/`, `test/` | Safe normal and adverse samples; unit and evaluation tests. |

**Technology choice.** The suggested stack is Node.js, Express, Web Crypto API, SQLite. RightsLock uses Node's built-in `http` module with a 60-line router instead of Express and `node:sqlite` instead of an npm SQLite driver. This keeps the project **dependency-free** (no supply-chain risk, no native build step, runs on any laptop with Node >= 22.13), which is itself a security decision. Web Crypto (`crypto.webcrypto.subtle`) is used for AES-GCM and HMAC; Node `crypto` provides Ed25519, HKDF and scrypt.

## 2. Working sequence

![Workflow](diagrams/workflow.png)

1. **Publisher upload (FR-1):** raw bytes (`application/octet-stream`) with URL-encoded `X-File-Name` and `X-Media-Title`. Rules U1-U9: name normalisation, title, non-empty, size limit, type allow-list, magic bytes, structure/UTF-8, PDF active content, duplicate SHA-256. A 20 MB hard limit aborts the stream (413).
2. **Encryption (FR-2):** per-file random 256-bit DEK; AES-256-GCM with 96-bit IV and AAD `media:<id>:<sha256>`; DEK sealed with the KEK (AAD `dek:<id>`). Plaintext is never written to disk.
3. **License issuance (FR-3):** claims `{lid, mid, sub, iat, nbf, exp, mv, pv, v, iss, kid}` signed with Ed25519 -> `RL1.<payload>.<sig>`. The server stores the SHA-256 of the token and a sealed copy for the holder.
4. **Authorised viewer (FR-4):** viewer presents the token; policy rules P1-P10 run; viewer gets a viewer-safe message or a generic denial.
5. **Expiry / view counter (FR-5):** P8 start time, P9 expiry, P10 views; consumption is an atomic conditional `UPDATE`.
6. **Revocation (FR-6):** license or user revocation is checked online on every request; outstanding stream tickets and sessions are invalidated.
7. **Watermark and audit (FR-7):** on ALLOW, a 256-bit single-use ticket (60 s, session-bound) is issued; `GET /api/stream/<ticket>` runs S1-S5, decrypts, embeds an HMAC watermark tag, returns `no-store` content, and logs `CONTENT_DELIVERED`.

## 3. Roles (least privilege, enforced on the server)

| Capability | admin | publisher | viewer |
|---|---|---|---|
| Upload / encrypt media | yes (any) | own | - |
| Issue / revoke licenses | any media | own media | - |
| Open licensed media | - | - | own licenses |
| Dashboard, decision history, reports | all | own media | - |
| Users, settings, audit trail, leak trace | yes | - | - |

## 4. Data model (SQLite)

| Table | Key fields | Notes |
|---|---|---|
| `users` | id, username, role, password_hash (scrypt), status | role CHECK constraint |
| `sessions` | id_hash (SHA-256 of cookie), user_id, csrf_token, last_seen, expires_at | raw session id never stored |
| `settings` | key, value, updated_by | includes `policy_version` |
| `media` | id, owner_id, mime, size, sha256, wrapped_dek, iv, cipher, status | ciphertext in `data/vault/<id>.enc` |
| `submissions` | outcome, reason_code, severity, rules_json, policy_version, engine_version, latency_ms | every upload attempt, accepted or rejected |
| `licenses` | media_id, user_id, not_before, expires_at, max_views, views_used, token_hash, token_sealed, status | `CHECK(views_used <= max_views)` |
| `decisions` | kind (ACCESS/STREAM), outcome, reason_code, severity, explanation, recommended_action, rules_json, policy_version, engine_version, latency_ms | reproducible decisions |
| `tickets` | id_hash, session_hash, view_id, expires_at, used_at | single-use stream links |
| `views` | id (watermark id), license_id, user_id, view_number, delivered_at | leak tracing |
| `audit_events` | seq, ts, actor, action, target, outcome, reason_code, details, client_ref, prev_hash, hash | triggers block UPDATE/DELETE |

All identifiers are generated server-side (`usr_`, `med_`, `lic_`, `dec_`, `vw_`, `sub_`, `evt_` + 24 hex chars).

## 5. Schemas

**Upload input:** body = file bytes (<= admin limit, hard cap 20 MB); headers `X-File-Name` (1-100 chars after normalisation, allowed extension), `X-Media-Title` (1-120 printable chars).

**License input:** `{ mediaId: "med_...", username: "bob", durationMinutes: 1..max | durationSeconds: 2..max, maxViews?: 1..cap, notBefore?: ISO-8601 }`.

**Access input:** `{ token: "RL1.<payload>.<signature>" }`.

**Decision / result schema** (stored and exported):

```json
{
  "id": "dec_...", "kind": "ACCESS", "outcome": "DENY", "reasonCode": "LICENSE_SIGNATURE_INVALID",
  "severity": "critical", "explanation": "The Ed25519 signature does not match ...",
  "recommendedAction": "Treat as tampering ...",
  "rules": [{ "id": "P2", "name": "Ed25519 signature valid", "result": "FAIL", "detail": "..." }],
  "policyVersion": 1, "engineVersion": "rightslock-engine/1.0.0", "latencyMs": 0.31
}
```

Severity scale: `info` (allowed), `low` (expected business-rule denial), `medium` (revocation, policy violation), `high` (copied URL, sharing, disguised file), `critical` (forged or altered license).

**Audit-event format:**

```json
{ "seq": 42, "id": "evt_...", "ts": 1764512345000, "actor_id": "usr_...", "actor_role": "viewer",
  "action": "ACCESS_DECISION", "target_type": "license", "target_id": "lic_...", "outcome": "DENY",
  "reason_code": "VIEW_LIMIT_EXHAUSTED", "details": { "decisionId": "dec_...", "severity": "low" },
  "client_ref": "HMAC pseudonym of client IP", "prev_hash": "...", "hash": "SHA-256(prev_hash || canonical(event))" }
```

Logged actions: `SYSTEM_START`, `SYSTEM_FAILURE`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGIN_BLOCKED`, `LOGOUT`, `PASSWORD_CHANGE`, `PASSWORD_RESET`, `MEDIA_UPLOAD`, `MEDIA_ENCRYPT`, `LICENSE_ISSUE`, `LICENSE_REVOKE`, `ACCESS_DECISION`, `CONTENT_DELIVERED`, `STREAM_DENIED`, `USER_CREATE`, `USER_REVOKE`, `USER_REACTIVATE`, `CONFIG_CHANGE`, `AUTHZ_DENIED`, `CSRF_REJECTED`, `REPORT_EXPORT`, `LEAK_TRACE`, `AUDIT_VERIFY`. Details pass through `redact()`.

## 6. API

| Method & path | Role | Purpose |
|---|---|---|
| `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password` | any | Authentication |
| `POST /api/media`, `GET /api/media`, `GET /api/submissions` | publisher, admin | Submission / import |
| `POST /api/licenses`, `GET /api/licenses`, `POST /api/licenses/:id/revoke` | publisher, admin | License issuance and revocation |
| `GET /api/my/licenses`, `POST /api/access` | viewer | Policy execution |
| `GET /api/stream/:ticket` | ticket holder session | Content delivery |
| `GET /api/dashboard`, `GET /api/decisions`, `GET /api/decisions/:id` | publisher, admin | Result retrieval |
| `GET /api/reports/export?format=json|csv|html` | publisher, admin | Report export |
| `GET/POST /api/admin/users`, `POST /api/admin/users/:id/{revoke,reactivate,password}`, `GET/PUT /api/admin/settings`, `GET /api/admin/audit`, `GET /api/admin/audit/verify`, `POST /api/admin/trace` | admin | Administration |
| `GET /api/health` | public | Liveness |

**Stable error codes:** `AUTH_REQUIRED`, `SESSION_EXPIRED`, `INVALID_CREDENTIALS`, `ACCESS_DENIED`, `CSRF_TOKEN_INVALID`, `VALIDATION_FAILED`, `MALFORMED_JSON`, `UNSUPPORTED_MEDIA_TYPE`, `PAYLOAD_TOO_LARGE`, `RATE_LIMITED`, `CONFIRMATION_REQUIRED`, `NOT_FOUND`, `METHOD_NOT_ALLOWED`, `ALREADY_REVOKED`, `USERNAME_TAKEN`, `WEAK_PASSWORD`, `SETTING_INVALID`, `NO_CHANGE`, `INTERNAL_ERROR`, plus viewer-safe policy codes (`LICENSE_EXPIRED`, `VIEW_LIMIT_EXHAUSTED`, `LICENSE_REVOKED`, ...). Every error carries a request or decision reference; stack traces are never returned.

## 7. Data flow and trust boundaries

![Data-flow diagram](diagrams/data-flow.png)

See `threat-model.md` for the boundary descriptions and the threat-to-mitigation mapping.
