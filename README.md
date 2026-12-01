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
- **Clock check**: TOTP only works if your device clock is right. An explicit, manual "Check clock drift" button compares your clock to a network time source. This is the only network touch in the entire app, and it never happens unless you tap that button.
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

## Tests

```sh
bun tests/test.mjs
```

17 test groups cover: RFC 4648 base32 vectors; all 18 RFC 6238 test
vectors (SHA-1/SHA-256/SHA-512 × 6 timestamps); enroll + generate for
Google, GitHub, and Oracle Cloud enrollment URIs cross-checked against
pyotp; SHA-256/SHA-512/8-digit generation cross-checked against pyotp;
Google Authenticator migration decoding (known public vector plus a
two-account batch built and verified with protoc); vault round-trip, wrong
password rejection, tampered-ciphertext rejection, plaintext-leak check;
and a static scan proving no network APIs or remote URLs exist in the app
source (the manual clock-check endpoint is whitelisted and asserted).

## Layout

```
index.html            app shell
css/style.css         styles
js/totp.js            core: base32, HOTP/TOTP, otpauth parsing, GA migration
                      decoding, AES-GCM vault (runs in browser and under Bun)
js/app.js             UI: lock screen, code list, camera scan, manage, backup
js/clockcheck.js      the manual clock-drift check (the only network code)
js/vendor/jsQR.js     bundled QR decoder (MIT), no CDN at runtime
sw.js                 service worker — cache-first, fully offline
manifest.webmanifest  PWA manifest
icons/                app icons
tests/test.mjs        test suite
```

## Security notes

- Secrets are stored only as AES-256-GCM ciphertext in `localStorage`; the
  key lives in memory only and is dropped on lock/reload.
- The vault envelope is authenticated: a wrong password or a modified file
  fails decryption with a generic message — no content hints, no oracle.
- All user-supplied strings reach the DOM via `textContent`, never
  `innerHTML`, so imported labels cannot inject markup.
- There is no telemetry, no analytics, no fonts or scripts fetched from
  the network, and no server component. The plain-text export warns that
  the resulting file contains live secrets.

There is no password recovery. If you forget the vault password, the data
is gone — keep an encrypted backup and its password somewhere safe.
