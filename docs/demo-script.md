# RightsLock - 12-minute Demonstration Script

Preparation: `npm run reset -- --yes; npm run seed; npm start`. Open two browsers (e.g. Chrome and a private window). Keep `fixtures/` open.

| Min | Who | Action | What to point out |
|---|---|---|---|
| 0-1 | - | Show README table FR-1..FR-7, architecture and DFD diagrams | Layers, trust boundaries |
| 1-3 | alice | Upload `sample-artwork.png` -> ACCEPTED | Rules U1-U9, AES-256-GCM evidence, entropy ~8 bits/byte |
| 3-4 | alice | Upload `adverse-active-content.pdf` and `adverse-disguised.png` | Specific indicators `PDF_ACTIVE_CONTENT`, `MAGIC_MISMATCH`; compare both in Submission history |
| 4-5 | alice | Issue license: artwork -> bob, 10 min, 2 views | Signed token, claims |
| 5-6 | bob | My licenses -> Open | Watermark overlay, views left decreases |
| 6-7 | bob + private window | Copy the stream link into the private window | Generic "Access denied" (T1); dashboard shows `STREAM_SESSION_MISMATCH` |
| 7-8 | bob | Edit one character of the token, Present token | Generic denial; admin sees `LICENSE_SIGNATURE_INVALID` critical (T2) |
| 8 | bob | Open twice more | `VIEW_LIMIT_EXHAUSTED` (T4) |
| 8-9 | alice / admin | Revoke a license; revoke user carol | Immediate denial, sessions ended (T5) |
| 9-10 | admin | Save the delivered image (`npm test` evidence or browser dev tools) and use **Trace a leaked copy** | Names bob, license, view (T6) |
| 10-11 | admin | Change `max_upload_bytes` to 10240 with reason; alice re-uploads the PNG | Rejected under policy v2; CONFIG_CHANGE in audit with old/new |
| 11-12 | admin | Audit trail -> Verify hash chain; Reports -> Export HTML; run `npm test` | Valid chain, sanitised report, 40/40 tests |
