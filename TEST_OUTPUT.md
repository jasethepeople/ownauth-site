# OwnAuth — test output (v2)

Run: `bun tests/test.mjs` (Bun 1.4.5, Debian 12), 2026-12-02 18:04 UTC.

**35/35 groups pass, exit code 0.** Groups 1–17 are the v1 groups (unchanged); 18–35 are new in v2.

```
  PASS base32 roundtrip (RFC 4648 vectors)
  PASS RFC 6238 vectors (SHA1, 8 digits, all 6 timestamps)
  PASS RFC 6238 vectors (SHA256, 8 digits, all 6 timestamps)
  PASS RFC 6238 vectors (SHA512, 8 digits, all 6 timestamps)
  PASS enroll + generate matches pyotp (Google)
  PASS enroll + generate matches pyotp (GitHub)
  PASS enroll + generate matches pyotp (OracleCloud)
  PASS SHA256/SHA512 generation matches pyotp
  PASS Google Authenticator migration import (known vector)
  PASS migration import: multi-account batch (protoc-built)
  PASS migration import: malformed input rejected
  PASS vault round-trip (create, unlock, update)
  PASS vault rejects wrong password
  PASS vault rejects tampered ciphertext
  PASS encrypted backup round-trip
  PASS vault envelope leaks no plaintext
  PASS no-network scan: no network APIs or remote URLs in app source
  PASS recovery code: format, unambiguous alphabet, normalize
  PASS recovery code hash: PBKDF2-SHA-256 120k, server verify accepts right / rejects wrong
  PASS server refuses to bind non-tailnet/loopback addresses
  PASS server: health endpoint
  PASS server: pair issues device id + token
  PASS server: pairing code is single-use and expired codes fail
  PASS server: backup upload stores the envelope; wrong token rejected
  PASS server: second device cannot overwrite without the recovery code
  PASS server: restore with right recovery code returns the blob and rebinds the device
  PASS server: wrong recovery code -> no blob
  PASS server: restore rate limit — 5 failures per hour per client, then lockout
  PASS server: stored blob is the envelope; state.json holds only hashes
  PASS end-to-end: wipe vault, restore with recovery code + password, identical accounts and codes
  PASS server: Telegram alert fires once for 7-day silence, cleared by a new backup
  PASS server: Telegram alert fires for restore from a never-seen device
  PASS server: Telegram alert fires once after repeated rejected uploads
  PASS offline: upload queue retries quietly with backoff, no crash, no popup
  PASS vault format unchanged: v2 envelope opens with v1 constants
35 test groups passed
```
Real Telegram delivery is not exercised here: alerts run through an injected mock notifier (see REPORT.md).
