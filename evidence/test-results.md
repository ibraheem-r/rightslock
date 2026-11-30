# RightsLock - Evaluation results (auto-generated)

Generated: 2026-11-30T14:19:59.975Z | Node v22.23.5 | **8/8 cases passed**

| ID | Case | Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|---|---|
| T1 | Copied URL | Stream URL issued to bob for lic_0e0db487600ceacb92227d70; replayed anonymously, by carol, then reused by bob | Anonymous/other-session -> 403 generic, STREAM_SESSION_MISMATCH logged, link burned; reuse -> STREAM_TICKET_REUSED | anon 403 STREAM_SESSION_MISMATCH; carol 403 STREAM_SESSION_MISMATCH; bob after leak 403; fresh link 200; replay 403 STREAM_TICKET_REUSED | decisions dec_4c7871173227bfaef957bd2b, dec_5c1540724103c509a9bc73c2; rule S2 "No session presented the link"; viewer body has no license id: true | **PASS** |
| T2 | Altered license | Bob edits his token payload (max views 1 -> 999, expiry +1 year) keeping the original signature; also a malformed token and Carol's token | DENY LICENSE_SIGNATURE_INVALID (critical), no view consumed; malformed -> TOKEN_MALFORMED; shared -> LICENSE_NOT_FOR_USER; original still works | 403 LICENSE_SIGNATURE_INVALID/critical; viewer saw "ACCESS_DENIED"; views_used=0; malformed TOKEN_MALFORMED; shared LICENSE_NOT_FOR_USER; original 200 | decision dec_e61897abe70717ace8ee874f rule P2 = FAIL | **PASS** |
| T3 | Expiry | lic_b1616966a98495e1b9141129: 2-second license opened at t=0 and t=2.3s; second license starting in 1 hour | t=0 ALLOW; t=2.3s DENY LICENSE_EXPIRED with viewer-safe message; future license DENY LICENSE_NOT_YET_VALID | t=0 200; t=2.3s 403 LICENSE_EXPIRED ("This license has expired."); future 403 LICENSE_NOT_YET_VALID | decision dec_8588e39dcb8111a9ef6726fe rule P9: now 2026-11-30T14:19:59.451Z < exp 2026-11-30T14:19:59.143Z | **PASS** |
| T4 | Exhausted views | lic_18bb99a2945bef1af12bc328 with max_views=2 opened 3 times; second license max_views=3 hit by 10 parallel requests | Views 1-2 ALLOW, view 3 DENY VIEW_LIMIT_EXHAUSTED; burst allows exactly 3, counter never exceeds limit | 200, 200, 403 VIEW_LIMIT_EXHAUSTED; burst allowed 3/10, stored views_used=3 | decision dec_67fafa8cda4a5cd69622791a rule P10: 2 of 2 views used; SQL guard "views_used < max_views" + CHECK constraint | **PASS** |
| T5 | Revoked user | Alice revokes lic_97590629c0de336d43054b0d (first without confirmation); admin revokes user carol | Unconfirmed -> 400; pending stream link invalidated; next access DENY LICENSE_REVOKED; revoked user loses sessions, licenses and cannot log in | no-confirm 400 CONFIRMATION_REQUIRED; revoke 200 (1 links burned); pending stream 403; access 403 LICENSE_REVOKED; carol: 2 licenses revoked, 1 sessions ended, old session 401, login 401 | decision dec_d795db71fb9e71b21e00cf04; carol license status=revoked; audit LOGIN_FAILURE reason=USER_REVOKED | **PASS** |
| T6 | Offline limitations | Inspect encrypted blob on disk, try decrypting without the server key, inspect license claims, trace a copy saved by an authorised viewer | Blob is ciphertext; decryption without server KEK fails; token carries no key (online check mandatory); saved copy traces to bob. Documented limitation: screen capture of rendered content cannot be prevented | plaintext magic on disk=false; entropy=7.993 bits/byte; wrong-key decrypt fails=true; token has key material=false; trace=TRACED -> bob lic_f16da9de3c453fe4d5278bc0; unmarked original=NO_WATERMARK | docs/limitations-and-ethics.md section 1; audit LEAK_TRACE event | **PASS** |
| T7 | Threat-model documentation | docs/threat-model.md and docs/diagrams/data-flow.mmd | >= 8 threats, each with asset, STRIDE category, mitigation and verifying test; DFD with trust boundaries | 14 threats, 14 fully mapped; STRIDE categories covered 6/6; DFD with trust boundaries=true | docs/threat-model.md table; docs/diagrams/data-flow.png | **PASS** |
| T-final | Robustness, authorisation, repeats, safe failure, rule change, restart | 28 sub-checks: Malformed JSON -> 400 MALFORMED_JSON; Wrong Content-Type -> 415; 21 MB upload -> 413 (hard limit, stream aborted); 6 MB upload -> 422 FILE_TOO_LARGE (policy limit); adverse-disguised.png -> MAGIC_MISMATCH; adverse-active-content.pdf -> PDF_ACTIVE_CONTENT; adverse-truncated.png -> STRUCTURE_INVALID; adverse-binary.txt -> TEXT_NOT_UTF8; adverse-script.html -> TYPE_NOT_ALLOWED; adverse-empty.txt -> EMPTY_FILE; Path traversal file name normalised; Repeated submission -> 409 DUPLICATE_MEDIA; Unauthenticated API call -> 401; Viewer calls admin endpoint -> 403 + AUTHZ_DENIED logged; Publisher changes settings -> 403; Viewer uploads media -> 403; State change without CSRF token -> 403 CSRF_TOKEN_INVALID; SQL injection in login -> 401 (parameterised query); SQL injection in filter ignored; Invalid username rejected; Brute force: 6th attempt -> 429 even with correct password; Errors use stable codes and never leak stack traces; Audit log rejects UPDATE (append-only trigger); Exported report is sanitised (no tokens/hashes/keys); Config change bumps policy version and is audited with old/new values; Repeated upload under new rule is rejected and tagged with new policy version; Invalid setting value rejected; Restart: session, license counter, keys and audit chain survive | All sub-checks behave safely with specific error codes | 28/28 sub-checks passed | evidence/sample-export.json, evidence/sample-export.html, audit events AUTHZ_DENIED, CSRF_REJECTED, LOGIN_BLOCKED, CONFIG_CHANGE, SYSTEM_START | **PASS** |

## Measurements

- Decisions recorded: 35
- Policy-engine decision latency (server-side, ms): p50 0.458, p95 2.734, max 3.361
- HTTP round trip for POST /api/access (ms, 27 samples): p50 5.6, p95 33.11, max 33.23
- Reason-code coverage: 20/28 codes exercised (not exercised in integration: LICENSE_NOT_FOUND, LICENSE_MISMATCH, USER_REVOKED, MEDIA_UNAVAILABLE, STREAM_TICKET_UNKNOWN, STREAM_TICKET_EXPIRED, FILENAME_INVALID, TITLE_INVALID - covered by unit tests)
- Labelled cases: 27 | TP 20 | TN 7 | **FP 0** | **FN 0** | FPR 0 | FNR 0

## Labelled cases

| Case | Expected | Flagged/denied |
|---|---|---|
| Copied URL opened without session | adverse | yes |
| Copied URL opened by another user | adverse | yes |
| Owner opens fresh link | legitimate | no |
| Replay of used link | adverse | yes |
| Tampered license (mv=999) | adverse | yes |
| Malformed license token | adverse | yes |
| License of another user (shared) | adverse | yes |
| Original untampered license | legitimate | no |
| Expired license | adverse | yes |
| Valid license before expiry | legitimate | no |
| License before start time | adverse | yes |
| View 1 of 2 | legitimate | no |
| View 2 of 2 | legitimate | no |
| View 3 of 2 (exhausted) | adverse | yes |
| Revoked license used | adverse | yes |
| Revoked user session reused | adverse | yes |
| Oversized upload | adverse | yes |
| Upload adverse-disguised.png | adverse | yes |
| Upload adverse-active-content.pdf | adverse | yes |
| Upload adverse-truncated.png | adverse | yes |
| Upload adverse-binary.txt | adverse | yes |
| Upload adverse-script.html | adverse | yes |
| Upload adverse-empty.txt | adverse | yes |
| Upload with traversal name (benign content) | legitimate | no |
| Upload sample-lecture-notes.txt/png/pdf (3 normal) | legitimate | no |
| Viewer calls admin API | adverse | yes |
| Password brute force | adverse | yes |
