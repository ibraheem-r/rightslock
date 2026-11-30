# RightsLock - Test Plan

## 1. Strategy
| Level | File | What it covers |
|---|---|---|
| Unit (security engine) | `test/engine.test.js` | AES-GCM round trip and tamper detection; Ed25519 token verification and tampering; every policy reason code; stream-ticket rules; every fixture through the validator; path traversal; size limit; watermark embed/trace for text, PNG, PDF and forged tags; scrypt and password policy; settings validation; redaction |
| Integration / evaluation | `test/evaluation.test.js` | Mandatory cases T1-T7 and T-final against a real server (HTTP, SQLite, crypto, temp data directory) |

Run everything with `npm test` (Node built-in test runner, no dependencies). Each evaluation case records **input, expected result, actual result, evidence and PASS/FAIL** in `evidence/test-results.md` and `.json`. Acceptance target: >= 80 % pass, zero open critical authorisation, injection, secret-exposure or unsafe-file defects.

## 2. Test data
`fixtures/` holds synthetic samples: 3 normal files (TXT, PNG, PDF) and 6 adverse files (disguised PNG, PDF with JavaScript, truncated PNG, binary "text", HTML script, empty file). Oversized inputs (6 MB, 21 MB) are generated in memory.

## 3. Mandatory evaluation cases
| ID | Scenario | Input | Expected result |
|---|---|---|---|
| T1 | Copied URL | Stream link opened anonymously, by another user, then reused | 403 generic; `STREAM_SESSION_MISMATCH` logged; link burned; replay `STREAM_TICKET_REUSED` |
| T2 | Altered license | Token payload edited (views 999, expiry +1 year); malformed token; another user's token | `LICENSE_SIGNATURE_INVALID` (critical), no view consumed; `TOKEN_MALFORMED`; `LICENSE_NOT_FOR_USER` |
| T3 | Expiry | 2-second license used before and after expiry; license starting in 1 hour | ALLOW then `LICENSE_EXPIRED`; `LICENSE_NOT_YET_VALID` |
| T4 | Exhausted views | 3 opens of a 2-view license; 10 parallel opens of a 3-view license | 3rd open `VIEW_LIMIT_EXHAUSTED`; exactly 3 of 10 parallel requests allowed |
| T5 | Revoked user | License revoked (with/without confirmation); user revoked by admin | 400 without confirmation; `LICENSE_REVOKED`; pending link dead; user's sessions/licenses ended, login refused |
| T6 | Offline limitations | Blob on disk, wrong-key decrypt, token contents, saved copy | Ciphertext only; decrypt fails; no key in token; saved copy traced to viewer |
| T7 | Threat-model documentation | `docs/threat-model.md`, DFD | >= 8 threats each mapped to mitigation and test; all STRIDE categories; trust boundaries |
| T-final | Robustness | Malformed JSON, wrong content type, 6 MB and 21 MB uploads, 6 adverse files, traversal name, duplicate upload, unauthenticated / wrong-role / no-CSRF requests, SQL injection, brute force, error bodies, audit UPDATE, export sanitisation, admin rule change + repeat, restart | Specific safe error code for each (400/401/403/409/413/415/422/429), no stack traces, policy-version traceability, all state survives restart |

## 4. Metrics reported
* Pass rate per case and overall.
* Policy-engine decision latency (p50/p95/max) and HTTP round-trip latency.
* Reason-code coverage (codes exercised / codes defined).
* Confusion counts on labelled cases: true/false positives and negatives, FPR, FNR.

## 5. Results
See `evidence/test-results.md` (generated) - latest run: **40/40 automated tests passed, 8/8 mandatory cases passed, FP 0, FN 0.**
