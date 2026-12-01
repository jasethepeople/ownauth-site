# OwnAuth — test output

Run: `bun tests/test.mjs` on Debian 12, Bun 1.4.5, 2026-12-01 17:17 UTC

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

17 test groups passed
```

17/17 test groups pass, exit code 0.
