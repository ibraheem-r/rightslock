# RightsLock - Policy-Based Digital Media Licensing

Information Security project - **Proposal 29, Class 2, Group 14** (Domain: Digital Rights Management).

RightsLock is a locally demonstrable web platform that **encrypts media** and enforces **time-, user- and usage-bound licenses**. Publishers upload media, the server validates and encrypts it (AES-256-GCM envelope encryption), issues Ed25519-signed licenses to specific viewers, and every view request is decided by an explainable policy engine (10 rules). Delivered copies carry a visible and a forensic watermark, licenses and users can be revoked instantly, and every security-relevant event lands in an append-only, hash-chained audit trail.

| Requirement | Where |
|---|---|
| FR-1 Publisher upload | `src/engine/validator.js`, `POST /api/media` |
| FR-2 Encryption | `src/engine/vault.js`, `src/engine/crypto.js` (Web Crypto API) |
| FR-3 License issuance | `src/engine/license.js`, `POST /api/licenses` |
| FR-4 Authorised viewer | `src/engine/policy.js` `evaluateAccess`, `POST /api/access`, `GET /api/stream/:ticket` |
| FR-5 Expiry / view counter | policy rules P8-P10, atomic `consumeView` in `src/repo/repository.js` |
| FR-6 Revocation | `POST /api/licenses/:id/revoke`, `POST /api/admin/users/:id/revoke` |
| FR-7 Watermark & audit trail | `src/engine/watermark.js`, `src/repo/audit.js`, `POST /api/admin/trace` |

## 1. Requirements

* **Node.js 22.13 or newer** (Node 22 LTS or 24 recommended). Nothing else: RightsLock has **zero npm dependencies** - it uses Node's built-in `http`, `crypto`/Web Crypto API and `node:sqlite`.
* Any OS that runs Node (Windows, macOS, Linux). VS Code recommended; Docker optional/not required.

Check your version: `node --version`. If older than 22.13, install the current LTS from nodejs.org.

## 2. Setup and run (VS Code)

```bash
# open the folder in VS Code, then in the integrated terminal:
npm run seed      # creates the database, keys and demo accounts
npm start         # http://127.0.0.1:3000
```

Demo accounts (local demonstration only - change them via Administration for any shared use):

| Role | Username | Password |
|---|---|---|
| Administrator | `admin` | `Admin#RightsLock26` |
| Publisher (operator) | `alice` | `Alice#Publish26` |
| Viewer (restricted) | `bob` | `Bob#Viewer2026` |
| Viewer (restricted) | `carol` | `Carol#Viewer26` |

Sample inputs are in `fixtures/` (normal and adverse; see `fixtures/README.md`). Regenerate with `npm run fixtures`.

## 3. Tests and evidence

```bash
npm test          # 40 automated tests: engine unit tests + mandatory cases T1-T7 and T-final
```

`npm test` regenerates `evidence/test-results.md` / `.json` (input, expected, actual, evidence, PASS/FAIL for every case plus latency, coverage, false positives / negatives), `evidence/sample-export.*` and `evidence/audit-excerpt.json`. Screenshots are in `evidence/screenshots/`.

## 4. Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PORT` / `HOST` | `3000` / `127.0.0.1` | Listen address (localhost only by default) |
| `RIGHTSLOCK_DATA_DIR` | `./data` | Database, encrypted vault and keys |
| `RIGHTSLOCK_MASTER_KEY` | generated in `data/keys/master.key` | 32-byte base64 master key; set it to keep the key outside the data folder |
| `RIGHTSLOCK_SECURE_COOKIES` | `0` | Set `1` when served over HTTPS |

Policy rules (upload limit, allowed types, default/max views, max license duration, stream-link lifetime, PDF active-content blocking) are changed in the UI under **Administration**; every change bumps the policy version and is audited.

## 5. Recovery

* **Restart / crash:** data is in SQLite (WAL mode); just run `npm start` again. Sessions, licenses, view counters, keys and the audit chain survive (verified by T-final).
* **Backup:** stop the server and copy the whole `data/` folder. The vault is useless without `data/keys/` (or `RIGHTSLOCK_MASTER_KEY`), so back up keys separately and securely.
* **Lost master key:** encrypted media cannot be recovered - re-upload originals.
* **Locked out by rate limit:** wait 15 minutes or restart the server (limits are in memory).
* **Full reset (deletes everything):** `npm run reset -- --yes` then `npm run seed`.

## 6. Project layout

```
src/
  app.js, server.js, config.js   composition, HTTP server, settings
  http/core.js                   errors, bounded body readers, router, rate limiter, headers
  api/                           auth, media, licenses, access (viewer), admin, reports
  engine/                        security engine: validator, vault, crypto, keys, license, policy,
                                 watermark, passwords, redact, reasons, settings
  repo/                          db schema, repository (parameterised SQL), audit (hash chain)
public/                          browser UI (index.html, app.js, styles.css)
fixtures/                        safe sample inputs (normal + adverse)
test/                            engine.test.js, evaluation.test.js, helpers.js
scripts/                         seed, reset, make-fixtures
docs/                            architecture, threat model, test plan, guides, limitations, demo script, diagrams
evidence/                        generated test results, exports, audit excerpt, screenshots
```

## 7. Documentation

* `docs/architecture.md` - layers, data model, roles, schemas, API, audit-event format
* `docs/threat-model.md` - DFD trust boundaries, 14 threats mapped to mitigations and tests
* `docs/test-plan.md` - test strategy and case catalogue; results in `evidence/test-results.md`
* `docs/user-guide.md`, `docs/admin-guide.md`
* `docs/limitations-and-ethics.md`
* `docs/demo-script.md` - 12-minute demonstration
* `Final_Report.docx` - final report
