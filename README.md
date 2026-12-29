# OwnAuth — personal TOTP authenticator (PWA)

A two-factor authenticator you own completely. OwnAuth generates TOTP (and
HOTP) codes for any service that uses authenticator-app 2FA — Google,
GitHub, Oracle Cloud, and the rest. No account, no signup, no cloud, no
trackers. Secrets are encrypted at rest with a password only you know, and
never leave your device.

## What it does

- **Codes**: 6- or 8-digit TOTP (SHA-1/SHA-256/SHA-512, any period) and counter-based HOTP, with a countdown ring and tap-to-copy.
- **Add accounts**: scan a QR code with the camera, scan a saved picture, paste `otpauth://…` links, or type the secret manually.
- **Google Authenticator import**: scans the export QR codes from Google Authenticator's "Transfer accounts" feature (`otpauth-migration://` links, including multi-account batches).
- **Encrypted vault**: everything is sealed with AES-256-GCM under a key derived from your password (PBKDF2-SHA-256, 310,000 iterations). The vault auto-locks after 5 minutes of inactivity, and locks whenever the app reloads.
- **Encrypted backup**: export an encrypted backup file and restore it on any device. A plain-text export exists for migrations and is gated behind a type-"EXPORT" confirmation.
- **Manage**: search, rename, delete (with confirm), reorder, sort by name.
- **Automatic encrypted backup (optional, off by default)**: after every vault change, the app can quietly upload the already-encrypted vault envelope to a small service on your own server (tailnet-only). Nothing readable ever leaves the device — the server only holds the locked box, and can never decrypt it. If the server is unreachable, uploads queue and retry quietly with backoff.
- **Clock check**: TOTP only works if your device clock is right. An explicit, manual "Check clock drift" button compares your clock to a network time source. It never happens unless you tap that button. (The only other network feature is automatic backup, below — and it only ever talks to the server you configure.)
- **Fully offline**: installed as a PWA, every asset is cached by a service worker — codes generate with no connection at all.

## Run it

OwnAuth is a folder of static files. Any static file server works:

```sh
python3 -m http.server 8080   # from this folder
# open http://localhost:8080 in a browser
```

Install on Android: open the URL in Chrome, then menu → "Add to Home
screen". After the first load it runs with airplane mode on.

To put it on your own hosting, copy the folder as-is (it is all static
files; there is no build step and no server code).

## Automatic backup to your own server (v2)

OwnAuth can keep an encrypted copy of your vault on a tiny service you run
on your own machine (the `server/` folder in the repo root — Foundry,
tailnet-only). Setup:

```sh
# on your server (first time)
OWNAUTH_DATA_DIR=/opt/ownauth/data bun server/server.js serve
# print a pairing code (valid 10 minutes, single use)
OWNAUTH_DATA_DIR=/opt/ownauth/data bun server/server.js pair
```

Then on the phone: **Backup & settings → Automatic backup** → enter your
server URL, tap **Pair this device…**, paste the pairing code, and write
down the **recovery code** it shows (it is displayed exactly once).

- The phone uploads only the encrypted envelope + a private device token.
- **Restoring on a new phone**: *Restore from backup server…* → your
  recovery code + your vault password. Neither alone is enough: the code
  authorises the server to release the blob, the password decrypts it.
- The server sends a Telegram alert only when something actually needs
  you: no backup for 7 days, a restore from a new device, or repeated
  failed uploads. Configure with `TELEGRAM_BOT_TOKEN` and
  `TELEGRAM_CHAT_ID` environment variables.
- Works fully offline when the toggle is off — v1 behaviour, unchanged.

See `REPORT.md` for the security model and test evidence.

## Tests

```sh
bun tests/test.mjs
```

35 test groups cover the v1 suite (RFC 4648 base32 vectors; all 18 RFC 6238
test vectors; enroll + generate cross-checked against pyotp for Google,
GitHub, and Oracle Cloud; SHA-256/SHA-512/8-digit variants; Google
Authenticator migration decoding verified against protoc-built fixtures;
vault round-trip, wrong-password and tampered-ciphertext rejection,
plaintext-leak check; and a static no-network scan) plus 18 new v2 groups
(recovery-code format and slow-hash verification, server bind guard,
pairing single-use/expiry, token auth, overwrite protection, restore
round-trip, wrong-code and wrong-password rejection, restore rate limit,
store-contains-no-plaintext, the three Telegram alert cases with a mock
notifier, the quiet offline retry queue, and the end-to-end demo). The
full output of the last run is in `TEST_OUTPUT.md`.

## Layout

```
index.html            app shell
css/style.css         styles
js/totp.js            core: base32, HOTP/TOTP, otpauth parsing, GA migration
                      decoding, AES-GCM vault (runs in browser and under Bun)
js/app.js             UI: lock screen, code list, camera scan, manage, backup
js/clockcheck.js      the manual clock-drift check
js/backup.js          optional automatic backup client (the only other network code)
js/vendor/jsQR.js     bundled QR decoder (MIT), no CDN at runtime
sw.js                 service worker — cache-first, fully offline
manifest.webmanifest  PWA manifest
icons/                app icons
tests/test.mjs        test suite

The `server/` folder (repo root) holds the Foundry backup service — see
`server/README.md`.
```

## Security notes

- Secrets are stored only as AES-256-GCM ciphertext in `localStorage`; the
  key lives in memory only and is dropped on lock/reload.
- The vault envelope is authenticated: a wrong password or a modified file
  fails decryption with a generic message — no content hints, no oracle.
- All user-supplied strings reach the DOM via `textContent`, never
  `innerHTML`, so imported labels cannot inject markup.
- There is no telemetry, no analytics, and no fonts or scripts fetched
  from the network. In normal use the app touches the network only for
  the manual clock check and (if you turn it on) automatic backup to the
  server you configure — never to any third party. The plain-text export
  warns that the resulting file contains live secrets.
- Automatic backup is off until you pair it, uploads carry only the
  encrypted envelope plus a per-device token, and the server stores
  tokens and recovery codes only as hashes. The device token lives in
  `localStorage` next to the (already-encrypted) vault envelope; anyone
  who can read it can already read the envelope, and the token alone
  cannot decrypt anything or trigger a restore.

There is no password recovery. If you forget the vault password, the data
is gone — keep an encrypted backup and its password somewhere safe.
