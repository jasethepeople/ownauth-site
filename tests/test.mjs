import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  base32Decode, base32Encode,
  hotp, totp,
  parseOtpauthUri, decodeMigrationUri,
  createVaultEnvelope, openVaultEnvelope, resealEnvelope,
} from "../js/totp.js";

let passed = 0;
function ok(name, fn) {
  return fn().then(
    () => { passed++; console.log(`  PASS ${name}`); },
    (e) => { console.error(`  FAIL ${name}: ${e && e.message}`); process.exitCode = 1; }
  );
}

// ---------------------------------------------------------------- base32
await ok("base32 roundtrip (RFC 4648 vectors)", async () => {
  assert.equal(base32Encode(new Uint8Array([0x66, 0x6f, 0x6f, 0x62, 0x61, 0x72])), "MZXW6YTBOI"); // otpauth secrets are unpadded
  assert.deepEqual(base32Decode("MZXW6YTBOI======"), new Uint8Array([0x66, 0x6f, 0x6f, 0x62, 0x61, 0x72]));
  assert.deepEqual(base32Decode("MZXW6YTBOI"), new Uint8Array([0x66, 0x6f, 0x6f, 0x62, 0x61, 0x72])); // unpadded
  assert.deepEqual(base32Decode("mzxw6ytboi======"), new Uint8Array([0x66, 0x6f, 0x6f, 0x62, 0x61, 0x72])); // lowercase
  assert.deepEqual(base32Decode("MZXW6YTB"), new Uint8Array([0x66, 0x6f, 0x6f, 0x62, 0x61])); // 40 bits -> 5 bytes
  assert.throws(() => base32Decode("MZXW6YTB1")); // invalid char
  assert.throws(() => base32Decode("MZXW6YTBO")); // stray bits
  assert.throws(() => base32Decode("MZXW6YTB=I")); // padding mid-string
});

// ------------------------------------------------------------- RFC 6238
// Secret is the ASCII string "12345678901234567890": SHA1 uses it as a
// 20-byte key; SHA256/SHA512 use it repeated to 32/64 bytes (this is how
// the RFC's published values are reproduced; pyotp does the same).
const ascii20 = "12345678901234567890";
const rfcKeys = {
  SHA1: ascii20,
  SHA256: (ascii20 + ascii20).slice(0, 32),
  SHA512: (ascii20 + ascii20 + ascii20 + ascii20).slice(0, 64),
};
const rfcVectors = [
  { t: 59,          SHA1: "94287082", SHA256: "46119246", SHA512: "90693936" },
  { t: 1111111109,  SHA1: "07081804", SHA256: "68084774", SHA512: "25091201" },
  { t: 1111111111,  SHA1: "14050471", SHA256: "67062674", SHA512: "99943326" },
  { t: 1234567890,  SHA1: "89005924", SHA256: "91819424", SHA512: "93441116" },
  { t: 2000000000,  SHA1: "69279037", SHA256: "90698825", SHA512: "38618901" },
  { t: 20000000000, SHA1: "65353130", SHA256: "77737706", SHA512: "47863826" },
];
for (const alg of ["SHA1", "SHA256", "SHA512"]) {
  await ok(`RFC 6238 vectors (${alg}, 8 digits, all 6 timestamps)`, async () => {
    for (const v of rfcVectors) {
      const keyBytes = new TextEncoder().encode(rfcKeys[alg]);
      const code = await totp(keyBytes, v.t * 1000, { algorithm: alg, digits: 8, period: 30 });
      assert.equal(code, v[alg], `${alg} at t=${v.t}`);
    }
  });
}

// --------------------------------------------------- enroll/generate x3
// Canonical enrollment URIs for Google, GitHub, Oracle Cloud. Expected
// codes come from pyotp (independent reference implementation) at fixed
// times; secrets are random per run and never printed.
function randomB32(n) {
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  return base32Encode(bytes).replace(/=+$/, "");
}
const services = [
  {
    name: "Google",
    uri: (s) => `otpauth://totp/Google:jason%40example.com?secret=${s}&issuer=Google&algorithm=SHA1&digits=6&period=30`,
  },
  {
    name: "GitHub",
    uri: (s) => `otpauth://totp/GitHub:jason?secret=${s}&issuer=GitHub&algorithm=SHA1&digits=6&period=30`,
  },
  {
    name: "OracleCloud",
    uri: (s) => `otpauth://totp/OracleCloud:jason%40example.com?secret=${s}&issuer=OracleCloud&algorithm=SHA1&digits=6&period=30`,
  },
];
async function pyotpCode(secretB32, alg, digits, unixSec) {
  const script = `import pyotp,sys
totp = pyotp.TOTP(sys.argv[1], digits=${digits}, interval=30, name="", issuer="")
import hashlib
totp.digest = hashlib.${alg.toLowerCase()}
print(totp.at(${unixSec}))`;
  return execFileSync("python3", ["-c", script, secretB32], { encoding: "utf8" }).trim();
}
for (const svc of services) {
  await ok(`enroll + generate matches pyotp (${svc.name})`, async () => {
    const secret = randomB32(20);
    const acct = parseOtpauthUri(svc.uri(secret));
    assert.equal(acct.issuer, svc.name);
    assert.equal(acct.digits, 6);
    assert.equal(acct.period, 30);
    assert.equal(acct.algorithm, "SHA1");
    for (const t of [1700000000, 1700000031, 1750000000]) {
      const mine = await totp(acct.secretBytes, t * 1000, acct);
      const ref = await pyotpCode(secret, "sha1", 6, t);
      assert.equal(mine, ref, `${svc.name} code at t=${t} (code compared, secret not logged)`);
    }
  });
}

// Also cross-check SHA256/SHA512/digits=8 generation against pyotp.
await ok("SHA256/SHA512 generation matches pyotp", async () => {
  for (const alg of ["sha256", "sha512"]) {
    const secret = randomB32(32);
    const acct = {
      label: "test", issuer: "", secret, algorithm: alg.toUpperCase(),
      digits: 8, period: 30, type: "totp", counter: 0, id: "x",
    };
    for (const t of [1700000000, 1750000000]) {
      const mine = await totp(base32Decode(acct.secret), t * 1000, acct);
      const ref = await pyotpCode(secret, alg, 8, t);
      assert.equal(mine, ref, `${alg} at t=${t}`);
    }
  }
});

// --------------------------------------------------- GA migration import
// Public, well-known example vector from the otpauth-migration format
// documentation (secret is the published example bytes "Hello!\xde\xad\xbe\xef").
await ok("Google Authenticator migration import (known vector)", async () => {
  const uri = "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC";
  const accts = decodeMigrationUri(uri);
  assert.equal(accts.length, 1);
  assert.equal(accts[0].label, "alice@google.com");
  assert.equal(accts[0].issuer, "Example");
  assert.equal(base32Encode(accts[0].secretBytes), "JBSWY3DPEHPK3PXP");
  assert.equal(accts[0].algorithm, "SHA1");
  assert.equal(accts[0].digits, 6);
  assert.equal(accts[0].period, 30);
  assert.equal(accts[0].type, "totp");
});

// Two-account export with SHA512 second account. Built with protoc using
// the documented OtpMigration.proto schema and cross-checked with
// protoc --decode; fixture secrets are random test bytes, not credentials.
await ok("migration import: multi-account batch (protoc-built)", async () => {
  const uri = "otpauth-migration://offline?data=CiQKCx8QERITFBUWFxgZEgdBY2NvdW50GgZJc3N1ZXIgASgBMAIKJwoKERITFBUWFxgZGhILQWNjb3VudCBUd28aBklzc3VlciADKAIwAhABGAEo0gk%3D";
  const accts = decodeMigrationUri(decodeURIComponent(uri));
  assert.equal(accts.length, 2);
  assert.equal(accts[0].label, "Account");
  assert.equal(accts[0].issuer, "Issuer");
  assert.equal(accts[0].algorithm, "SHA1");
  assert.equal(accts[0].digits, 6);
  assert.equal(accts[0].type, "totp");
  assert.equal(base32Encode(accts[0].secretBytes), "D4IBCEQTCQKRMFYYDE");
  assert.equal(accts[1].label, "Account Two");
  assert.equal(accts[1].algorithm, "SHA512");
  assert.equal(accts[1].digits, 8);
  assert.equal(accts[1].period, 30);
  assert.equal(base32Encode(accts[1].secretBytes), "CEJBGFAVCYLRQGI2");
});

await ok("migration import: malformed input rejected", async () => {
  assert.throws(() => decodeMigrationUri("otpauth-migration://offline?data=!!!not-base64!!!"));
  assert.throws(() => decodeMigrationUri("otpauth-migration://offline?data=YWJj"));
  assert.throws(() => decodeMigrationUri("https://example.com/foo"));
});

// ---------------------------------------------------------------- vault
await ok("vault round-trip (create, unlock, update)", async () => {
  const password = "correct horse " + randomB32(10);
  let env = await createVaultEnvelope(password, [{ id: "a1", label: "Test", issuer: "X", secret: randomB32(20), algorithm: "SHA1", digits: 6, period: 30, type: "totp", counter: 0, order: 0 }]);
  let accts = await openVaultEnvelope(env, password).then(r => r.accounts);
  assert.equal(accts.length, 1);
  assert.equal(accts[0].label, "Test");
  env = await resealEnvelope(env, password, [{ ...accts[0], label: "Renamed" }, ...accts]);
  accts = await openVaultEnvelope(env, password).then(r => r.accounts);
  assert.equal(accts.length, 2);
  assert.equal(accts[0].label, "Renamed");
});

await ok("vault rejects wrong password", async () => {
  const password = "right-" + randomB32(10);
  const env = await createVaultEnvelope(password, []);
  await assert.rejects(() => openVaultEnvelope(env, "wrong-" + randomB32(10)));
});

await ok("vault rejects tampered ciphertext", async () => {
  const password = "right-" + randomB32(10);
  const env = JSON.parse(JSON.stringify(await createVaultEnvelope(password, [])));
  const i = env.ct.indexOf("A") === -1 ? 0 : env.ct.indexOf("A");
  env.ct = env.ct.slice(0, i) + (env.ct[i] === "A" ? "B" : "A") + env.ct.slice(i + 1);
  await assert.rejects(() => openVaultEnvelope(env, password));
});

await ok("encrypted backup round-trip", async () => {
  const password = "backup-" + randomB32(10);
  const accounts = [{ id: "b1", label: "B", issuer: "Y", secret: randomB32(20), algorithm: "SHA1", digits: 6, period: 30, type: "totp", counter: 0, order: 0 }];
  const backup = await createVaultEnvelope(password, accounts);
  const restored = await openVaultEnvelope(backup, password).then(r => r.accounts);
  assert.deepEqual(restored, accounts);
  await assert.rejects(() => openVaultEnvelope(backup, "nope-" + randomB32(10)));
});

await ok("vault envelope leaks no plaintext", async () => {
  const password = "leak-" + randomB32(10);
  const secret = randomB32(20);
  const env = await createVaultEnvelope(password, [{ id: "c1", label: "LeakCheck", issuer: "", secret, algorithm: "SHA1", digits: 6, period: 30, type: "totp", counter: 0, order: 0 }]);
  const blob = JSON.stringify(env);
  assert.ok(!blob.includes("LeakCheck"), "label visible in envelope");
  assert.ok(!blob.includes(password), "password visible in envelope");
  assert.ok(!blob.includes(secret), "secret visible in envelope");
});

// ------------------------------------------------- no-network static scan
await ok("no-network scan: no network APIs or remote URLs in app source", async () => {
  const { readFileSync, readdirSync, statSync } = await import("node:fs");
  const { join } = await import("node:path");
  const root = join(import.meta.dirname, "..");
  const files = ["index.html", "sw.js", "manifest.webmanifest", "js/app.js", "js/totp.js", "js/clockcheck.js", "js/vendor/jsQR.js"];
  const walk = (dir) => {
    for (const f of readdirSync(dir)) {
      const p = join(dir, f);
      if (statSync(p).isDirectory()) {
        if (f !== "node_modules" && f !== "icons") walk(p);
      } else if (!files.includes(p.slice(root.length + 1))) files.push(p.slice(root.length + 1));
    }
  };
  walk(join(root, "css"));
  const patterns = [
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bWebSocket\b/,
    /\bEventSource\b/,
    /\bsendBeacon\b/,
    /\bnavigator\.serviceWorker\.register/, // covered separately below
  ];
  const urlPattern = /https?:\/\/(?!www\.w3\.org\/2000\/svg|www\.w3\.org\/1999\/xhtml|xmlns\.mozilla\.org)[^\s"'`<>]+/gi;
  const hits = [];
  for (const f of files) {
    let src = "";
    try { src = readFileSync(join(root, f), "utf8"); } catch { continue; }
    // strip comments to avoid false positives from docs inside code
    const stripped = src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|\s)\/\/[^\n]*/g, " ").replace(/<!--[\s\S]*?-->/g, " ");
    // Sanctioned exceptions, all deliberate and user-triggered:
    //  - sw.js fetch(): the SW's own install-time cache fill + cache-first lookup
    //    (same-origin only; this is what makes the app work offline).
    //  - js/app.js: navigator.serviceWorker.register(...) (offline cache wiring).
    //  - js/clockcheck.js: the single manual clock-check fetch (see assert below).
    const allowFetch = f === "sw.js" || f === "js/clockcheck.js";
    const allowRemote = f === "js/clockcheck.js";
    for (const p of patterns) {
      if (p.source.includes("fetch") && allowFetch) continue;
      if (p.source.includes("serviceWorker") && f === "js/app.js") continue;
      if (p.test(stripped)) hits.push(`${f}: network API ${p}`);
    }
    const m = stripped.match(urlPattern);
    if (m) for (const u of m) if (!allowRemote) hits.push(`${f}: remote URL ${u}`);
  }
  assert.deepEqual(hits, [], `network references found: ${hits.join("; ")}`);
  // The one and only whitelisted endpoint: the manual, opt-in clock check.
  const cc = readFileSync(join(root, "js/clockcheck.js"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|\s)\/\/[^\n]*/g, " ");
  assert.deepEqual(cc.match(/https?:\/\/[^\s"'`<>]+/g) || [], ["https://www.cloudflare.com/cdn-cgi/trace"],
    "clock check must use exactly the one whitelisted manual endpoint");
});

console.log(`\n${passed} test groups passed${process.exitCode ? " (with failures above)" : ""}`);
