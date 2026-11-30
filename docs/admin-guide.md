# RightsLock - Administrator Guide

## Install, start, stop
See `README.md`. `npm run seed` once, then `npm start`. Stop with Ctrl+C (the database is closed cleanly). The server listens on 127.0.0.1 only by default.

## First tasks
1. Sign in as `admin` and change the demo passwords (Administration -> create real accounts, or `POST /api/auth/password`).
2. Create publisher and viewer accounts (Administration -> Create user). Passwords need 10+ characters and three character classes.

## Policy rules (Administration -> Policy rules)
| Setting | Default | Effect |
|---|---|---|
| `max_upload_bytes` | 5 242 880 | Uploads above this are rejected with `FILE_TOO_LARGE` (hard cap 20 MB returns 413) |
| `allowed_types` | png, jpeg, pdf, txt | Type allow-list |
| `default_max_views` | 3 | Views when the publisher does not specify |
| `max_views_cap` | 50 | Highest view count a publisher can grant |
| `max_license_days` | 30 | Longest license |
| `ticket_ttl_seconds` | 60 | Lifetime of a single-use stream link |
| `pdf_block_active_content` | true | Reject PDFs with JavaScript / launch / embedded files |

Each change asks for a reason and a confirmation, is validated against the schema, increments the **policy version**, and is logged as `CONFIG_CHANGE` with old and new values. Every later decision stores the policy version it used, so you can show which rule set produced which result.

## Revoking a user
Administration -> Users -> **Revoke user** (reason + confirmation). In one transaction the account is disabled, all its licenses are revoked, all sessions are ended and outstanding stream links are invalidated. **Reactivate** restores login but not the old licenses.

## Reviewing evidence
* **Dashboard** - all decisions with filters; click a row for rule-level evidence.
* **Audit trail** - append-only events; filter by action; **Verify hash chain** recomputes every hash (any edit made outside the app shows as BROKEN at a specific event).
* **Reports** - sanitised HTML/JSON/CSV export (logged as `REPORT_EXPORT`).
* **Trace a leaked copy** - upload a file found outside the system; RightsLock reads the HMAC watermark and names the viewer, license, view number and delivery time (`TRACED`), or reports `NO_WATERMARK` / `FORGED_WATERMARK`.

## Secrets and backups
* `data/keys/master.key` (or env `RIGHTSLOCK_MASTER_KEY`) protects all media; `signing-key.json` is sealed with a key derived from it. Keep both out of version control (`.gitignore` already excludes `data/`).
* Back up `data/` while the server is stopped. Store the master key separately from the database backup.
* Rotating the master key is not automated in the prototype: export originals, reset, re-upload.

## Incident playbook
| Indicator | Action |
|---|---|
| `LICENSE_SIGNATURE_INVALID` / `LICENSE_MISMATCH` (critical) | Tampering attempt: review the user's audit events; revoke the user if repeated |
| `STREAM_SESSION_MISMATCH` (high) | Link was shared: contact the holder; revoke the license if needed |
| `LICENSE_NOT_FOR_USER` (high) | License token shared between accounts |
| Many `LOGIN_FAILURE` / `LOGIN_BLOCKED` | Password guessing: check client references, reset the password |
| `SYSTEM_FAILURE` | Note the request reference and check the server console |
| Audit verify BROKEN | Treat the database as tampered; restore from backup and investigate |

## Recovery
Restart with `npm start` after any crash (WAL journal). Rate limits clear on restart. Full reset: `npm run reset -- --yes && npm run seed`.
