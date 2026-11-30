# RightsLock - User Guide (Publisher and Viewer)

Open `http://127.0.0.1:3000` and sign in. The menu only shows what your role may do; the server enforces the same rules.

## Publisher (operator)

**Upload media** (Upload tab)
1. Choose a PNG, JPEG, PDF or TXT file and give it a title.
2. Click **Validate & encrypt**. The result card shows ACCEPTED or REJECTED, the specific reason code (e.g. `MAGIC_MISMATCH`, `PDF_ACTIVE_CONTENT`), the explanation, a recommended action and every rule U1-U9 with PASS/FAIL/SKIPPED.
3. Accepted files show encryption evidence (AES-256-GCM, ciphertext entropy, SHA-256 of the original). The plaintext is never stored.
4. **Submission history** lists every attempt; filter by ACCEPTED / REJECTED and click a row to see its rules again.

**Issue a license** (Media & licenses tab)
1. Pick the media, type the viewer's username, set the validity in minutes and the maximum number of views.
2. Click **Issue license**. The signed token and its claims are shown; the viewer also sees it under *My licenses*.

**Revoke a license:** click **Revoke** on the license row, enter a reason and confirm. It takes effect immediately; any stream link the viewer already holds stops working.

**Dashboard:** tiles (media, licenses, allowed/denied, rejected uploads), denials by indicator, and decision history with outcome / severity / kind filters. Click a decision for its explanation, recommended action, rule table, policy version and latency.

**Reports:** export a sanitised HTML, JSON or CSV report of your media's decisions and submissions.

## Viewer (restricted)

1. Open **My licenses**. Each license shows expiry, views left and state (active, expired, exhausted, revoked, not-yet-valid).
2. Click **Open**. If allowed, one view is used and the content appears with a visible watermark (your username, license id, view number and time). The delivered file also carries an invisible forensic watermark.
3. If access is not allowed you see a short message (for example "This license has expired") or a generic "Access denied" with a reference number to quote to the publisher.
4. The stream link shown under the content is single-use and bound to your session: copying it to another browser or person will not work.
5. *Present a license token manually* lets you paste a token; edited or someone else's tokens are rejected.

Sessions end after 30 minutes of inactivity or 8 hours in total. Five wrong passwords lock the username for 15 minutes.
