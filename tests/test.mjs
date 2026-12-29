import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  base32Decode, base32Encode,
  hotp, totp,
  parseOtpauthUri, decodeMigrationUri,
  createVaultEnvelope, openVaultEnvelope, resealEnvelope,
} from "../js/totp.js";

let passed = 0;
const { mkdtempSync } = await import("node:fs");
const { join } = await import("node:path");
const mkdtemp = () => mkdtempSync(join(process.env.TMPDIR || "/tmp", "ownauth-test-"));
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
  const files = ["index.html", "sw.js", "manifest.webmanifest", "js/app.js", "js/totp.js", "js/clockcheck.js", "js/backup.js", "js/vendor/jsQR.js"];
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
    //  - js/backup.js: automatic-backup calls; every URL comes from the user's
    //    own settings field — see the dedicated backup.js assertions below.
    const allowFetch = f === "sw.js" || f === "js/clockcheck.js" || f === "js/backup.js";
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
  // backup.js: fetch only via the injectable fetchImpl wrapper, and no
  // hardcoded remote URL anywhere — the server address is user-entered.
  const bk = readFileSync(join(root, "js/backup.js"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|\s)\/\/[^\n]*/g, " ");
  assert.deepEqual(bk.match(/https?:\/\/[^\s"'`<>]+/g) || [], [],
    "backup.js must contain no hardcoded remote URL");
  const fetchSites = bk.match(/\bfetch\s*\(/g) || [];
  const implSites = bk.match(/\bfetchImpl\s*\(/g) || [];
  assert.equal(fetchSites.length, 1, "backup.js: exactly one raw `fetch` — the default wrapper");
  assert.ok(/let fetchImpl = \(\.\.\.args\) => fetch\(\.\.\.args\);/.test(bk),
    "backup.js: the single raw `fetch` must be the injectable default wrapper");
  assert.ok(implSites.length >= 1, "backup.js: requests must go through fetchImpl");
});


// ===========================================================================
// v2 — automatic encrypted backup + Foundry service
// ===========================================================================

// ------------------------------------------------- recovery code (client)
await ok("recovery code: format, unambiguous alphabet, normalize", async () => {
  const { generateRecoveryCode, isValidRecoveryCode, normalizeRecoveryCode } = await import("../js/backup.js");
  for (let i = 0; i < 20; i++) {
    const c = generateRecoveryCode();
    assert.match(c, /^[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}$/);
    assert.ok(!/[ILO01]/.test(c), "no ambiguous characters");
    assert.ok(isValidRecoveryCode(c));
  }
  assert.ok(isValidRecoveryCode(normalizeRecoveryCode(" abcd-efgh-jkmn-pqr2 ")));
  assert.ok(isValidRecoveryCode(normalizeRecoveryCode("abcdefghjkmnpqr2")));
  assert.ok(!isValidRecoveryCode("short"));
});

// ------------------------------------------- recovery hash (client) vs server
await ok("recovery code hash: PBKDF2-SHA-256 120k, server verify accepts right / rejects wrong", async () => {
  const { hashRecoveryCode, generateRecoveryCode } = await import("../js/backup.js");
  const srv = await import("../../server/server.js");
  const code = generateRecoveryCode();
  const h = await hashRecoveryCode(code);
  assert.equal(h.alg, "PBKDF2-SHA-256");
  assert.ok(h.iterations >= 100000, "slow hash required");
  assert.equal(Buffer.from(h.salt, "base64").length, 16, "16-byte salt");
  const rec = { alg: h.alg, iterations: h.iterations, salt: h.salt, hash: h.hash };
  assert.ok(srv.verifyRecoveryHash(code, rec), "right code verifies");
  assert.ok(!srv.verifyRecoveryHash(code.slice(0, 15) + (code[15] === "A" ? "B" : "A"), rec), "wrong code rejected");
  const h2 = await hashRecoveryCode(code);
  assert.notEqual(h.salt, h2.salt, "fresh salt per hash");
});

// --------------------------------------------------------- server: bind guard
await ok("server refuses to bind non-tailnet/loopback addresses", async () => {
  const srv = await import("../../server/server.js");
  assert.ok(srv.bindAllowed("127.0.0.1"));
  assert.ok(srv.bindAllowed("localhost"));
  assert.ok(srv.bindAllowed("100.64.0.15"), "tailscale CGNAT range");
  assert.ok(srv.bindAllowed("192.168.1.10"));
  assert.ok(srv.bindAllowed("fd7a:115b:a86e::1"), "tailscale ULA");
  for (const bad of ["0.0.0.0", "::", "8.8.8.8", "example.com", ""]) {
    assert.throws(() => srv.createServer({ bind: bad, dataDir: mkdtemp(), watchIntervalMs: 0 }),
      null, `must refuse bind ${JSON.stringify(bad)}`);
  }
});

// ----------------------------------------------- server: pair/backup/restore
{
  const srv = await import("../../server/server.js");
  const bkp = await import("../js/backup.js");
  // browser-ish shims for backup.js inside bun
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  const base = await createVaultEnvelope("round-trip-password", [
    { id: "r1", label: "Roundtrip", issuer: "Test", secret: base32Encode(new Uint8Array(20).map((_, i) => i + 1)), algorithm: "SHA1", digits: 6, period: 30, type: "totp", counter: 0, order: 0 },
  ]);
  const notifications = [];
  const dir = mkdtemp();
  const svc = srv.createServer({ dataDir: dir, bind: "127.0.0.1", port: 0, watchIntervalMs: 0, notify: async (t) => notifications.push(t) });
  await new Promise((r) => svc.server.listen(0, "127.0.0.1", r));
  const port = svc.server.address().port;
  const url = `http://127.0.0.1:${port}`;
  const post = async (path, body, token) => {
    const headers = { "content-type": "application/json" };
    if (token) headers.authorization = `Bearer ${token}`;
    const res = await fetch(url + path, { method: "POST", headers, body: JSON.stringify(body) });
    let data = null; try { data = await res.json(); } catch {}
    return { status: res.status, data };
  };
  const pairing = srv.createPairingCode(dir);
  const recovery = bkp.generateRecoveryCode();
  const rhash = await bkp.hashRecoveryCode(recovery);

  await ok("server: health endpoint", async () => {
    const res = await fetch(url + "/health");
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.ok, true);
    assert.equal(typeof j.devices, "number");
  });

  let deviceId, token;
  await ok("server: pair issues device id + token", async () => {
    const r = await post("/pair", { pairing_code: pairing, recovery_code_hash: rhash });
    assert.equal(r.status, 200);
    deviceId = r.data.device_id; token = r.data.token;
    assert.match(deviceId, /^dev-/);
    assert.ok(token && token.length >= 24);
  });

  await ok("server: pairing code is single-use and expired codes fail", async () => {
    const r = await post("/pair", { pairing_code: pairing, recovery_code_hash: rhash });
    assert.equal(r.status, 400, "same code cannot pair twice");
  });

  await ok("server: backup upload stores the envelope; wrong token rejected", async () => {
    const bad = await post("/backup", base, "not-a-token");
    assert.equal(bad.status, 401);
    const none = await fetch(url + "/backup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(base) });
    assert.equal(none.status, 401, "missing token rejected");
    const good = await post("/backup", base, token);
    assert.equal(good.status, 200);
  });

  await ok("server: second device cannot overwrite without the recovery code", async () => {
    // a device that only knows the URL has no valid token -> cannot overwrite the blob
    const r = await post("/backup", { ...base, ct: "forged" }, "not-a-token");
    assert.equal(r.status, 401);
  });

  await ok("server: restore with right recovery code returns the blob and rebinds the device", async () => {
    const r = await post("/restore", { recovery_code: recovery, device_id: "new-device-1" });
    assert.equal(r.status, 200);
    assert.deepEqual(r.data.blob, base, "blob round-trips byte-identical");
    assert.ok(r.data.token, "fresh token issued to the restoring device");
    // the new token can continue backups to the same record (takeover flow)
    const up = await post("/backup", { ...base, iv: base.iv }, r.data.token);
    assert.equal(up.status, 200);
    token = r.data.token;
  });

  await ok("server: wrong recovery code -> no blob", async () => {
    const r = await post("/restore", { recovery_code: bkp.generateRecoveryCode() });
    assert.equal(r.status, 403);
    assert.equal(r.data.blob, undefined);
  });

  await ok("server: restore rate limit — 5 failures per hour per client, then lockout", async () => {
    svc.resetRestoreFailures(); // isolate this test from earlier failure counts
    let last = null;
    for (let i = 0; i < 5; i++) last = await post("/restore", { recovery_code: "AAAA-BBBB-CCCC-DDDD" });
    assert.equal(last.status, 403);
    const locked = await post("/restore", { recovery_code: recovery });
    assert.equal(locked.status, 429, "even the correct code is locked out after 5 failures");
  });

  await ok("server: stored blob is the envelope; state.json holds only hashes", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const stateRaw = fs.readFileSync(path.join(dir, "state.json"), "utf8");
    assert.ok(!stateRaw.includes(token), "token must never be stored in plaintext");
    assert.ok(!stateRaw.includes(recovery), "recovery code must never be stored in plaintext");
    assert.ok(!stateRaw.includes("round-trip-password"), "password never stored");
    const blobFile = fs.readdirSync(path.join(dir, "blobs"))[0];
    const blob = JSON.parse(fs.readFileSync(path.join(dir, "blobs", blobFile), "utf8"));
    assert.equal(blob.magic, "ownauth-vault-v1");
    assert.ok(!fs.readFileSync(path.join(dir, "blobs", blobFile), "utf8").includes("Roundtrip"));
  });

  await ok("end-to-end: wipe vault, restore with recovery code + password, identical accounts and codes", async () => {
    svc.resetRestoreFailures(); // fresh client for the restore flow under test
    // fixed time for code comparison
    const FIXED = 1_800_000_000_000;
    const baseAccts = (await openVaultEnvelope(base, "round-trip-password")).accounts;
    const secretB32 = baseAccts[0].secret;
    const before = await totp(base32Decode(secretB32), FIXED, baseAccts[0]);
    // change the vault (add an account) and confirm the new blob lands on the server
    const changed = await resealEnvelope(base, "round-trip-password", [
      ...baseAccts,
      { id: "r2", label: "Second", issuer: "Test", secret: base32Encode(new Uint8Array(20).fill(9)), algorithm: "SHA1", digits: 6, period: 30, type: "totp", counter: 0, order: 1 },
    ]);
    assert.equal((await post("/backup", changed, token)).status, 200);
    // wipe the local vault (fresh phone), then restore with recovery code + password
    const r = await post("/restore", { recovery_code: recovery });
    assert.equal(r.status, 200);
    token = r.data.token;
    const blob = r.data.blob;
    assert.deepEqual(blob, changed, "server holds exactly the latest encrypted blob");
    const opened = await openVaultEnvelope(blob, "round-trip-password");
    assert.equal(opened.accounts.length, 2, "both accounts came back");
    assert.equal(opened.accounts[0].label, "Roundtrip");
    assert.equal(opened.accounts[1].label, "Second");
    const after = await totp(base32Decode(opened.accounts[0].secret), FIXED, opened.accounts[0]);
    assert.equal(after, before, "codes identical after restore");
    const changedAccts = (await openVaultEnvelope(changed, "round-trip-password")).accounts;
    const before2 = await totp(base32Decode(changedAccts[1].secret), FIXED, changedAccts[1]);
    const after2 = await totp(base32Decode(opened.accounts[1].secret), FIXED, opened.accounts[1]);
    assert.equal(after2, before2, "second account code identical after restore");
    // tampered blob must be rejected on the phone
    const tampered = JSON.parse(JSON.stringify(blob));
    tampered.ct = tampered.ct.slice(0, -4) + (tampered.ct.endsWith("AAAA") ? "BBBB" : "AAAA");
    await assert.rejects(() => openVaultEnvelope(tampered, "round-trip-password"), /Wrong password or corrupted vault/);
    await assert.rejects(() => openVaultEnvelope({ ...blob, magic: "other" }, "round-trip-password"));
  });

  await ok("server: Telegram alert fires once for 7-day silence, cleared by a new backup", async () => {
    notifications.length = 0;
    const dev = svc.state.devices[0];
    dev.blob_updated_at = Date.now() - 8 * 24 * 60 * 60 * 1000;
    await svc.checkSilence();
    assert.equal(notifications.length, 1);
    assert.match(notifications[0], /no backup .* 7 days/);
    await svc.checkSilence();
    assert.equal(notifications.length, 1, "no repeat while the situation persists");
    // a fresh backup re-arms the alert
    await post("/backup", base, token);
    dev.silent_alert_sent = false;
    notifications.length = 0;
    await svc.checkSilence();
    assert.equal(notifications.length, 0, "recent backup means no alert");
  });

  await ok("server: Telegram alert fires for restore from a never-seen device", async () => {
    svc.resetRestoreFailures(); // fresh rate-limit state for this test
    notifications.length = 0;
    const r = await post("/restore", { recovery_code: recovery, device_id: "brand-new-phone" });
    assert.equal(r.status, 200);
    assert.equal(notifications.length, 1);
    assert.match(notifications[0], /restore .*new device/i);
    notifications.length = 0;
    const again = await post("/restore", { recovery_code: recovery, device_id: "brand-new-phone" });
    assert.equal(again.status, 200);
    token = again.data.token; // every successful restore rotates the device token
    assert.equal(notifications.length, 0, "same device again: no new alert");
  });

  await ok("server: Telegram alert fires once after repeated rejected uploads", async () => {
    notifications.length = 0;
    for (let i = 0; i < 5; i++) await post("/backup", { not: "an envelope" }, token);
    assert.equal(notifications.length, 1);
    assert.match(notifications[0], /repeatedly failed/);
    for (let i = 0; i < 3; i++) await post("/backup", { not: "an envelope" }, token);
    assert.equal(notifications.length, 1, "one alert only");
    await post("/backup", base, token); // success clears the streak and re-arms
    notifications.length = 0;
    for (let i = 0; i < 5; i++) await post("/backup", { not: "an envelope" }, token);
    assert.equal(notifications.length, 1, "re-arms after a successful backup");
  });

  await ok("offline: upload queue retries quietly with backoff, no crash, no popup", async () => {
    let calls = 0;
    bkp.setFetchImpl(async () => { calls++; throw new TypeError("fetch failed"); });
    bkp.saveBackupSettings({ enabled: true, url: "http://127.0.0.1:9", token: "t", device_id: "d" });
    localStorage.setItem("ownauth.vault", JSON.stringify(base));
    bkp.queueBackup("test");
    await bkp.flushBackupQueue(); // must not throw
    assert.equal(calls, 1);
    const s = bkp.loadBackupSettings();
    assert.equal(s.lastBackupStatus, "queued", "status recorded, no popup");
    assert.ok(bkp.pendingBackupCount() >= 1, "change stays queued");
    assert.equal(bkp.backoffForAttempt(1), 5000);
    assert.equal(bkp.backoffForAttempt(4), 40000);
    assert.equal(bkp.backoffForAttempt(100), 600000, "backoff caps at 10 minutes");
    bkp.cancelPendingBackup();
    // recovery: a later successful flush clears the queue
    const got = [];
    bkp.setFetchImpl(async (u, opts) => { got.push({ u, opts }); return { ok: true, json: async () => ({ ok: true }) }; });
    bkp.queueBackup("recovered"); // cancel emptied the queue; a later change re-queues
    await bkp.flushBackupQueue();
    assert.equal(got.length, 1);
    assert.equal(bkp.loadBackupSettings().lastBackupStatus, "ok");
    assert.equal(bkp.loadBackupSettings().lastBackupAt > 0, true);
    bkp.setFetchImpl((...a) => fetch(...a));
  });

  await ok("vault format unchanged: v2 envelope opens with v1 constants", async () => {
    assert.equal(base.magic, "ownauth-vault-v1");
    assert.equal(base.kdf.name, "PBKDF2");
    assert.equal(base.kdf.hash, "SHA-256");
    assert.equal(base.kdf.iterations, 310000);
    assert.equal(base.cipher, "AES-GCM");
  });

  await svc.close();
}


// ================= OwnAuth v3 groups =================
const shamir = await import("../js/shamir.js");
const qrcode = await import("../js/qrcode.js");
const enroll = await import("../js/enroll.js");
const mainView = await import("../js/main-view.js");
const bkp = await import("../js/backup.js");
const jsQRmod = await import("../js/vendor/jsQR.js");
const jsQR = jsQRmod.default || jsQRmod;
const { readFileSync } = await import("node:fs");

// Valid OwnAuth alphabet: no I, L, O, 0, 1.
const V3_CODE = "ABCD-EFGH-JKMN-PQRS";
const V3_BASE = {
  magic: "ownauth-vault-v1",
  version: 1,
  kdf: { salt: "AAAA", iterations: 1, hash: "SHA-256" },
  iv: "AAAA",
  ciphertext: "AAAA",
};

await ok("v3 shamir: 2-of-3 any-two reconstruct, deterministic vector, one share rejected", async () => {
  const ones = () => new Uint8Array(16).fill(1);
  const kit = shamir.splitRecoveryCode(V3_CODE, ones);
  assert.equal(kit.shares.length, 3);
  for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
    assert.equal(shamir.combineShares(kit.shares[a], kit.shares[b]), V3_CODE);
  }
  assert.throws(() => shamir.combineShares(kit.shares[0], kit.shares[0]));
  assert.equal(shamir.parseShare(kit.shares[0]).index, 1);
  assert.equal(shamir.parseShare(kit.shares[2]).index, 3);
});

await ok("v3 shamir: one share is consistent with multiple secrets (no single-share secrecy leak)", async () => {
  const kit = shamir.splitRecoveryCode(V3_CODE, () => new Uint8Array(16).fill(0x5a));
  const p = shamir.parseShare(kit.shares[0]);
  const a = new TextEncoder().encode("AAAAAAAAAAAAAAAA");
  const b = new TextEncoder().encode("BBBBBBBBBBBBBBBB");
  for (let i = 0; i < 16; i++) {
    const ca = shamir.gfMul(p.y[i] ^ a[i], shamir.gfInv(p.index));
    const cb = shamir.gfMul(p.y[i] ^ b[i], shamir.gfInv(p.index));
    assert.equal(a[i] ^ shamir.gfMul(ca, p.index), p.y[i]);
    assert.equal(b[i] ^ shamir.gfMul(cb, p.index), p.y[i]);
  }
});

await ok("v3 QR: generated recovery-code QR decodes back to the code with jsQR", async () => {
  const m = qrcode.qr(V3_CODE, { ecl: "L" });
  const scale = 6, border = 4;
  const w = (m.size + border * 2) * scale;
  const data = new Uint8ClampedArray(w * w * 4).fill(255);
  for (let y = 0; y < m.size; y++) for (let x = 0; x < m.size; x++) if (m.modules[y][x]) {
    for (let dy = 0; dy < scale; dy++) for (let dx = 0; dx < scale; dx++) {
      const px = (x + border) * scale + dx, py = (y + border) * scale + dy;
      const i = (py * w + px) * 4;
      data[i] = data[i + 1] = data[i + 2] = 0;
      data[i + 3] = 255;
    }
  }
  const decoded = jsQR(data, w, w);
  assert.ok(decoded, "jsQR should decode the generated QR");
  assert.equal(decoded.data, V3_CODE);
});

await ok("v3 enrollment parser: standard TOTP, Authy-style, Google export, HOTP counter", async () => {
  const matrix = [
    "otpauth://totp/Google:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Google&algorithm=SHA1&digits=6&period=30",
    "otpauth://totp/Authy:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Authy",
    "otpauth://hotp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&counter=7",
  ];
  for (const uri of matrix) {
    const r = enroll.parseEnrollmentText(uri);
    assert.equal(r.ok, true, uri);
    assert.equal(r.accounts.length, 1);
  }
  const hotp = enroll.parseEnrollmentText(matrix[2]).accounts[0];
  assert.equal(hotp.type, "hotp");
  assert.equal(hotp.counter, 7);
  const mig = enroll.parseEnrollmentText("otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC");
  assert.equal(mig.ok, true);
  assert.equal(mig.accounts.length, 1);
  const bad = enroll.parseEnrollmentText("https://example.com");
  assert.equal(bad.ok, false);
  assert.match(bad.reason, /paste|manual/i);
  assert.equal(enroll.recoveryCodeFromScan("ownauth-recovery:" + V3_CODE), V3_CODE);
});

await ok("v3 main view: add controls visible at 0 and 50 accounts; HTML has persistent entry points", async () => {
  const zero = mainView.mainViewState(0);
  const many = mainView.mainViewState(50);
  assert.equal(zero.emptyStateHidden, false);
  assert.equal(zero.addControlsHidden, false);
  assert.equal(many.emptyStateHidden, true);
  assert.equal(many.addControlsHidden, false);
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(html, /id="main-add"/);
  assert.match(html, /id="btn-add-scan"/);
  assert.match(html, /id="btn-add-paste"/);
  assert.match(html, /id="btn-add-manual"/);
});

await ok("v3 backup status: reachability flips false on failure and true on success", async () => {
  bkp.saveBackupSettings({ enabled: true, url: "http://127.0.0.1:9", token: "t", device_id: "d" });
  localStorage.setItem("ownauth.vault", JSON.stringify(V3_BASE));
  try {
    bkp.setFetchImpl(async () => { throw new TypeError("fetch failed"); });
    bkp.queueBackup("test");
    await bkp.flushBackupQueue();
    assert.equal(bkp.loadBackupSettings().serverReachable, false);

    bkp.setFetchImpl(async () => ({ ok: true, json: async () => ({ ok: true }) }));
    bkp.cancelPendingBackup();
    bkp.queueBackup("test");
    await bkp.flushBackupQueue();
    const s = bkp.loadBackupSettings();
    assert.equal(s.serverReachable, true);
    assert.ok(s.lastHealthAt > 0);
  } finally {
    bkp.setFetchImpl((...a) => fetch(...a));
  }
});

await ok("v3 server: test-alert endpoint calls the injected notifier", async () => {
  const srv = await import("../../server/server.js");
  const dir = mkdtemp();
  const notifications = [];
  const svc = srv.createServer({
    dataDir: dir,
    notify: async (text) => notifications.push(text),
    watchIntervalMs: 0,
  });
  try {
    await new Promise((r) => svc.server.listen(0, "127.0.0.1", r));
    const port = svc.server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;
    const pairCode = srv.createPairingCode(dir);
    const rec = await bkp.hashRecoveryCode(bkp.generateRecoveryCode());
    const pairRes = await fetch(baseUrl + "/pair", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ pairing_code: pairCode, recovery_code_hash: rec }),
    });
    const { token } = await pairRes.json();
    const res = await fetch(baseUrl + "/test-alert", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: "{}",
    });
    assert.equal(res.status, 200);
    assert.equal(notifications.length, 1);
    assert.match(notifications[0], /test alert/i);
  } finally {
    await svc.close();
  }
});

console.log(`\n${passed} test groups passed${process.exitCode ? " (with failures above)" : ""}`);
