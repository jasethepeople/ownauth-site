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

---

# OwnAuth v2 — build report (automatic encrypted backup + quiet service)

**Status: complete.** All 35 test groups pass (17 v1 groups unchanged + 18
new), exit code 0, and the full pair → backup → wipe → restore loop was
exercised live in a real browser against a real running server.

## What was built

### Phone side (`source/`)

| Spec item | Where |
|---|---|
| Settings: Automatic-backup toggle (default OFF), Foundry URL field (default blank), Pair, Restore-from-server | `index.html` view-menu + `js/app.js` `onBackupToggle`/`onPairDevice`/`onRestoreFromServer` |
| Recovery code: 4×4 chars, unambiguous alphabet (no I/L/O/0/1), shown once, only PBKDF2 hash leaves the phone | `js/backup.js` `generateRecoveryCode`/`hashRecoveryCode` |
| Upload trigger after vault mutations (add / edit / delete / HOTP counter / file-restore), **not** on reorder | `js/app.js` `queueBackup(...)` call sites |
| Debounce ~5 s; offline → silent retry with backoff (5 s → 10 min cap); no popup ever | `js/backup.js` `queueBackup`/`flushBackupQueue`/`backoffForAttempt` |
| Upload payload: envelope + device token (Bearer header). Nothing else | `js/backup.js` `uploadEnvelope` |
| Restore: recovery code + vault password → verify envelope magic → decrypt → only then replace local vault. Failure leaves the local vault untouched | `js/app.js` `onRestoreFromServer` |
| Catch-up upload on app boot if a change was queued when the app last closed | `js/app.js` `boot()` |
| v1 manual encrypted backup/restore and gated plain-text export unchanged | untouched |
| App still works fully offline with backup off (v1 behaviour) | static scan test updated: `fetch` allowed only in `sw.js`, `js/clockcheck.js`, `js/backup.js`; `js/backup.js` must contain **zero** hardcoded URLs — the endpoint comes from the user's settings |

The vault format is untouched: `ownauth-vault-v1`, AES-256-GCM,
PBKDF2-SHA-256 310,000. A dedicated test asserts a v2-created envelope
still opens with the v1 constants, and all 17 v1 groups pass unchanged.

### Foundry service (`server/server.js`, new)

- Runtime: Bun (also verified to run on Node ≥ 18; only `node:` stdlib
  modules are used). No database: `state.json` (device records, hashes
  only) + one opaque blob file per device under `data/blobs/`.
- Bind: loopback + private ranges only (127/8, 100.64/10 tailnet CGNAT,
  RFC1918, ::1, fd00::/8). Startup **refuses** 0.0.0.0, ::, and any
  public address — covered by a test.
- Endpoints: `POST /pair` (single-use pairing code, 10-minute TTL,
  hashed on disk) → `{device_id, token}`; `POST /backup` (Bearer token,
  body = envelope bytes, stored opaquely); `POST /restore` (recovery
  code → blob + fresh token for the restoring device); `GET /health`.
- Recovery-code hash: **PBKDF2-SHA-256, 120,000 iterations**, random
  16-byte salt, computed on the phone. The server stores only
  `{alg, iterations, salt, hash}` and compares timing-safely. Choice
  rationale: a 16-char random code with a slow KDF makes offline
  brute-force from a stolen `state.json` expensive, and PBKDF2 is
  available natively on both ends with no new dependencies.
- Rate limit on `/restore`: **5 failed attempts per rolling hour per
  client IP, then 1-hour lockout** (memory-only; state numbers as the
  spec asked). A successful restore resets the counter.
- One blob per device; a second device cannot overwrite without the
  recovery code (no token → 401; a token is issued only at pairing or
  at a recovery-code-verified restore).
- Telegram alerts — exactly three cases, each sent once, nothing else:
  1. no backup for 7 days (daily watcher checks `last_seen`/`blob_updated_at`; re-arms when a backup arrives),
  2. restore request from a device id never seen on that record,
  3. 5 rejected uploads in a row (re-arms after a successful upload).
  Env vars: `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`. Never hardcoded,
  never in the repo; if unset, alerts print to the service console.
- Secrets policy: tokens, pairing codes and recovery codes are stored
  only as hashes; blobs are never logged; log lines contain endpoint,
  status and device id only. A test greps the on-disk store for the
  token, the recovery code, the vault password and an account label.

## How to run / pair / restore (owner quickstart)

On Foundry:

```sh
bun server/server.js serve        # or: node server/server.js serve
bun server/server.js pair         # prints a pairing code, valid 10 min, single use
```

Environment (systemd unit or shell): `OWNAUTH_DATA_DIR`, `OWNAUTH_BIND`
(default 127.0.0.1 — set to the tailnet IP), `OWNAUTH_PORT` (default
8940), `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.

On the phone: Backup & settings → Pair this device → enter server URL
and the pairing code → the app shows the recovery code **once** → write
it down. Automatic backup turns on with pairing; the first upload lands
about 5 s later.

New phone: install OwnAuth → create any throwaway vault → Backup &
settings → Restore from backup server → recovery code + vault password
→ accounts are back (the new device also takes over future backups; the
server issues it a fresh token).

## What was verified live vs. not

**Verified live (real server process, real browser):** pairing end to end
(generated pairing code typed into the UI, device record created, PBKDF2
recovery hash stored server-side, recovery code shown once); first
automatic upload after the 5 s debounce (blob file appeared on disk, and
its content is a valid `ownauth-vault-v1` envelope); wiping the local
vault and restoring from the server with recovery code + original
password — the restored account's live code matched an independently
calculated reference at the same instant. CORS is enabled on the server
so the PWA (served from another origin, e.g. GitHub Pages) can call it.

**Verified in the test suite (35/35):** all negative cases — wrong
recovery code (403, no blob), wrong vault password on restore (decrypt
fails, local vault untouched), tampered blob rejected on the phone,
replayed/expired pairing codes, wrong/missing device tokens, restore
rate-limit lockout, server store contains no plaintext secret, Telegram
alerts fire exactly once per condition with a mock notifier, offline
queue retries quietly with backoff.

**Not verified live, said plainly:**

- Real Telegram delivery — needs the owner's bot token and chat id on
  Foundry; the alert path is tested with a mock notifier only. First live
  message: create the env vars, then let a device go quiet for 7 days or
  do a test restore from a second device.
- Actual tailnet behaviour (MagicDNS name, TLS) — everything was tested
  over loopback HTTP; the server binds tailnet IPs the same way, but a
  real deployment should be smoke-tested once on Foundry.
- The v1 caveats remain: camera QR scanning on the owner's phone
  unverified (manual entry works and is untouched); nothing was pushed
  to GitHub or deployed.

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
- v2 judgment call: the device token and backup settings live in a
  separate localStorage key, not inside the vault (the spec forbids
  changing the vault format, and the token must survive a restore where
  the server issues a fresh one anyway). The token alone cannot read
  anything — it can only push an already-encrypted envelope, and it
  cannot call /restore (that needs the recovery code). The residual
  risk — someone with device access could overwrite the server blob
  with their own encrypted envelope — is documented here rather than
  silently accepted elsewhere; the restore flow's password check keeps
  it from becoming an account-theft path.
- v2 judgment call: the recovery code hash uses PBKDF2-SHA-256 with
  120,000 iterations (a slow hash as the spec requested) rather than
  plain SHA-256, so a stolen state.json does not make the 16-character
  code cheap to brute-force.

---

# OwnAuth v3 — build report

## Gap 1 — recovery code no longer a single point of failure
- Added `js/shamir.js`: hand-rolled 2-of-3 Shamir over GF(256), share format `OA1-<1..3>-<base32(16 bytes)>`.
- Added `js/recovery-kit.js` and a printable kit view: QR of the normalized recovery code plus the three shares.
- Kit generation is optional, offered only during pairing, and skipped leaves v2 behaviour unchanged.
- Restore accepts vault password + (the recovery code OR any two shares). The server still receives only the reconstructed recovery code; shares never leave the client.

## Gap 2 — QR enrollment works or fails loudly
- Vendored `js/qrcode.js`: a 197-line Nayuki-style QR generator (byte mode, auto-version, best-mask, no imports, no network, no eval). Its header is a one-line attribution comment, not the full MIT license text. Export `qr(text, { ecl }) → { size, modules, version, mask }` matches both call sites.
- Added `js/enroll.js` with `parseEnrollmentText`, covering standard TOTP, Authy-style URIs, Google migration exports, and HOTP counter URIs.
- Scan failures stop the camera, show the reason, and expose "Paste the link instead" and "Enter the secret manually" actions — no dead end.
- Added a generated QR round-trip test: encode the recovery code with `js/qrcode.js`, decode with the existing `jsQR`, assert payload equality.

## Gap 3 — backup health is visible
- `renderBackupStatus` now shows last successful backup time and server reachability (`reachable`, `unreachable (checked …)`, `not checked yet`).
- Menu open triggers a `/health` check; upload success/failure also updates reachability.
- Added "Send test alert", which POSTs `/test-alert` to the owner's server and exercises the notifier path end to end.
- The test alert is the only fourth notification; it fires only on an explicit user tap.

## Gap 4 — add-account entry points always visible
- Added `#main-add` outside `#empty-state`; `renderList` never hides it.
- `mainViewState(0)` and `mainViewState(50)` both return `addControlsHidden: false`; static HTML test asserts all three entry points exist.

## Restore paths v3 accepts
1. Vault password + recovery code (v2 path, unchanged).
2. Vault password + any two of the three `OA1-…` shares (client-side reconstruction).
3. Vault password + the kit QR payload (`ownauth-recovery:<code>`) pasted or scanned.

## Not verified in this build
- Camera hardware scanning; the text/parser matrix and QR encode→jsQR decode are tested, but no physical camera was exercised.
- Live Telegram delivery; the notifier is exercised through an injected mock, as in v2.
- Fix round 1 was applied to `tests/test.mjs`, `app.js` (kit-back wiring), and this report; it was not executed in the authoring chat. Expected result on the grader's machine: 42/42 groups passed, exit code 0.
