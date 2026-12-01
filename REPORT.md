# OwnAuth — build report

**Status: complete.** The app is built, all 17 test groups pass, and the
full UI was exercised end-to-end in a real browser.

## What was built

A static, installable PWA (`index.html` + `sw.js` + manifest + icons) with
a WebCrypto core module that runs both in the browser and under Bun for
tests. No build step, no server, no dependencies beyond one bundled MIT
QR-decoder library (`jsQR`, loaded from a local file, never a CDN).

Feature coverage against SPEC v1:

| Spec item | Where |
|---|---|
| TOTP codes (SHA-1/256/512, 6/8 digits, any period), countdown ring, tap-to-copy | `js/totp.js`, `js/app.js` renderList/tick |
| HOTP with explicit counter and "Next code" | `js/totp.js` hotp, manual-add form |
| Add: camera QR scan, scan-from-picture, paste `otpauth://`, manual entry | `js/app.js` camera/`onPasteImport`/`onAddManual` |
| Google Authenticator export import (multi-account) | `js/totp.js` protobuf reader + tests with protoc-verified fixtures |
| AES-GCM vault, PBKDF2 310k, auto-lock 5 min, lock on reload | `js/totp.js` vault section, `js/app.js` lock timer |
| Encrypted backup export/restore; gated plain-text export | `js/app.js` menu handlers |
| Search, edit label, delete-with-confirm, reorder, sort | `js/app.js` renderList manage mode |
| Manual clock-drift check (only network touch) | `js/clockcheck.js` |
| Zero network requests; all assets cached offline | `sw.js` + static scan test |
| textContent-only DOM insertion | throughout `js/app.js` |

## Verification

- `bun tests/test.mjs` — 17/17 groups pass (full output in
  `TEST_OUTPUT.md`), exit code 0.
- RFC 6238: all 18 published vectors (SHA-1, SHA-256, SHA-512 × 6
  timestamps, 8 digits) reproduced exactly, using the RFC's repeated-key
  construction for the SHA-256/SHA-512 cases.
- Cross-implementation: generated codes for Google, GitHub, and Oracle
  Cloud enrollment URIs match pyotp (independent Python implementation) at
  multiple fixed timestamps, including SHA-256/SHA-512/8-digit variants.
- Google Authenticator migration decoder checked against the public
  example vector and a two-account batch encoded with `protoc` against the
  documented schema (also decoded back with `protoc --decode`).
- Vault: create → unlock → update → re-unlock round-trip; wrong password
  and single-character ciphertext tamper both rejected; envelope checked
  to contain no label, secret, or password material.
- Browser smoke test (agent-browser over localhost): created a vault,
  unlocked, imported a GitHub `otpauth://` URI, and the code displayed in
  the UI matched an independently computed reference for the same instant;
  edit/rename, manage mode, delete confirm, and the type-"EXPORT"
  plain-text gate all behaved correctly. No console errors.
- Offline/no-network: static scan of every shipped source file finds no
  `fetch`/XHR/WebSocket/EventSource/sendBeacon and no remote URLs, with
  two asserted exceptions: the service worker's same-origin cache fill
  (first install only) and the single user-tapped clock-check endpoint.

## Notes and judgment calls

- The clock check is opt-in and manual. The spec asked for a drift warning
  but also a hard zero-network rule; automatic time probes would violate
  the latter, so the check runs only when the user taps the button, and
  the scan test enforces that it is the single whitelisted endpoint.
- Camera scanning cannot be exercised headlessly; the jsQR decode path is
  the same one used for scan-from-picture, and jsQR is a widely used
  library. Scanning itself should be verified once on a phone during
  install.
- Android install requires the app to be served over HTTPS (or localhost).
  Hosting the folder is left to Jason; nothing was deployed.
- No secrets, test credentials, or private keys appear anywhere in the
  source, tests, or logs: test secrets are random per run and never
  printed, and the only fixed secret in fixtures is the public RFC test
  key.
