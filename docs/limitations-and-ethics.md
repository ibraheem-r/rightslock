# RightsLock - Limitations and Ethics Statement

## 1. Technical limitations

1. **Offline use is not supported (by design).** Content is only decrypted on the server after an online policy check; licenses carry no key material. This is what makes instant revocation and accurate view counting possible, but a viewer without a connection to the server cannot view anything (evaluation case T6).
2. **The analog hole cannot be closed.** Once content is rendered on an authorised viewer's screen it can be photographed, screen-recorded or saved from browser memory. Disabling right-click is only a deterrent. RightsLock compensates with attribution rather than prevention: a visible overlay naming the viewer and a per-view HMAC watermark that the administrator can trace (T6).
3. **Forensic watermarks are format metadata** (PNG `tEXt`, JPEG `COM`, PDF comment, zero-width characters in text). Re-encoding, printing or retyping removes them; robust pixel-domain or audio/video watermarking is out of scope.
4. **Key management is file based.** Whoever obtains `master.key` and the database can decrypt all media. Production systems would use an HSM or cloud KMS, key rotation and separation of duties.
5. **Single-node prototype.** Rate limits are in memory, HTTP is used on localhost (TLS must be added for any network use), and media is limited to 20 MB, buffered in memory.
6. **Supported media** are PNG, JPEG, PDF and plain text; video/audio streaming is not implemented.
7. **The server clock is trusted** for expiry decisions.

## 2. Evaluation limits

The measured false-positive and false-negative rates (0 / 0 on 27 labelled cases, `evidence/test-results.md`) apply to the synthetic fixtures and scripted attacks in this repository only. They do not prove resistance to unknown file-format attacks or to a determined attacker with host access.

## 3. Ethics statement

* **Proportionate data collection.** RightsLock stores usernames, display names, license and view records - only what is needed to enforce licenses and attribute leaks. Client IP addresses are stored only as keyed HMAC pseudonyms, passwords only as scrypt hashes, and tokens only as hashes or sealed copies. Exports exclude tokens, hashes and keys.
* **Transparency to users.** Viewers see the visible watermark naming them and are told when access is denied and why (unless the reason would reveal protected records). Deployers should inform users that views are logged and watermarked.
* **Fair use and accessibility.** DRM can block lawful uses (quotation, accessibility tools, archiving). Operators should provide a route to request access for such uses; the UI uses semantic HTML, labels and keyboard focus to stay usable with assistive technology.
* **Leak tracing is evidence, not proof of intent.** A traced copy shows which licensed session received the file, not who redistributed it (a device could be shared or compromised). Decisions about users should involve human review.
* **Testing ethics.** All fixtures are synthetic; no real personal data, copyrighted third-party media or working malware is included. Adverse tests run only against the local instance - no external targets were attacked.
* **Dual use.** The same controls could be used to restrict access to information unfairly; RightsLock is intended for content its publisher owns or is licensed to distribute.
