/*
 * OwnAuth core — TOTP, otpauth parsing, Google Authenticator migration
 * decoding, and the encrypted vault. No DOM access; runs in the browser
 * and under Bun for tests. All crypto uses the platform WebCrypto API.
 */

const ALGO_MAP = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };
const ALGO_NAMES = { "SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-512": "SHA512" };

/* ---------- Base32 (RFC 4648, no padding required on input) ---------- */

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes) {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const clean = str.toUpperCase().replace(/[\s\-_]/g, "").replace(/=+$/, "");
  if (!clean) throw new Error("Empty base32 secret");
  const out = [];
  let bits = 0, value = 0;
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error("Invalid base32 character: " + ch);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bits >= 5 || (value & ((1 << bits) - 1)) !== 0) {
    // Stray bits that cannot form a byte are only allowed if zero
    if (bits > 0) throw new Error("Invalid base32 padding");
  }
  return new Uint8Array(out);
}

/* ---------- HMAC / HOTP / TOTP (RFC 4226, RFC 6238) ---------- */

export async function hotp(secretBytes, counter, { algorithm = "SHA1", digits = 6 } = {}) {
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const big = typeof counter === "bigint" ? counter : BigInt(counter);
  view.setBigUint64(0, big);
  const hashName = ALGO_MAP[algorithm] || algorithm;
  const key = await crypto.subtle.importKey("raw", secretBytes, { name: "HMAC", hash: hashName }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBuf));
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  return String(bin % 10 ** digits).padStart(digits, "0");
}

export async function totp(secretBytes, timestampMs, { algorithm = "SHA1", digits = 6, period = 30 } = {}) {
  const counter = BigInt(Math.floor(timestampMs / 1000)) / BigInt(period);
  return hotp(secretBytes, counter, { algorithm, digits });
}

export function totpRemainingSeconds(period = 30, now = Date.now()) {
  return period - Math.floor(now / 1000) % period;
}

/* ---------- otpauth:// URI parsing ---------- */

export function parseOtpauthUri(uri) {
  let u;
  try {
    u = new URL(uri);
  } catch {
    throw new Error("Not a valid URI");
  }
  if (u.protocol !== "otpauth:") throw new Error("Unsupported protocol: " + u.protocol);
  const params = u.searchParams;
  const secretB32 = params.get("secret");
  if (!secretB32) throw new Error("otpauth URI has no secret");
  const secretBytes = base32Decode(secretB32);
  let label = decodeURIComponent(u.pathname.replace(/^\/+/, ""));
  let issuer = params.get("issuer") || "";
  const colon = label.indexOf(":");
  let labelIssuer = "";
  if (colon > 0) {
    labelIssuer = label.slice(0, colon).trim();
    label = label.slice(colon + 1).trim();
  }
  const algorithmRaw = (params.get("algorithm") || "SHA1").toUpperCase().replace("-", "");
  const algorithm = ["SHA1", "SHA256", "SHA512"].includes(algorithmRaw) ? algorithmRaw : "SHA1";
  let digits = parseInt(params.get("digits") || "6", 10);
  if (![6, 8].includes(digits)) digits = 6;
  let period = parseInt(params.get("period") || "30", 10);
  if (!Number.isFinite(period) || period < 1) period = 30;
  return {
    type: u.host === "hotp" ? "hotp" : "totp",
    label,
    issuer: issuer || labelIssuer,
    secretBytes,
    algorithm,
    digits,
    period,
    counter: parseInt(params.get("counter") || "0", 10) || 0,
  };
}

/* ---------- Minimal protobuf reader (for Google Authenticator migration) ---------- */

function readVarint(bytes, pos) {
  let result = 0n, shift = 0n;
  while (true) {
    if (pos >= bytes.length) throw new Error("Truncated varint");
    const b = bytes[pos++];
    result |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) break;
    shift += 7n;
    if (shift > 70n) throw new Error("Varint too long");
  }
  return { value: result, pos };
}

function pbFields(bytes) {
  const fields = [];
  let pos = 0;
  while (pos < bytes.length) {
    const tag = readVarint(bytes, pos);
    pos = tag.pos;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (field === 0) throw new Error("Invalid protobuf field 0");
    if (wire === 0) {
      const v = readVarint(bytes, pos);
      pos = v.pos;
      fields.push({ field, wire, varint: v.value });
    } else if (wire === 2) {
      const len = readVarint(bytes, pos);
      pos = len.pos;
      const n = Number(len.value);
      if (pos + n > bytes.length) throw new Error("Truncated protobuf message");
      fields.push({ field, wire, bytes: bytes.slice(pos, pos + n) });
      pos += n;
    } else {
      throw new Error("Unsupported protobuf wire type " + wire);
    }
  }
  return fields;
}

const MIG_ALGO = { 1: "SHA1", 2: "SHA256", 3: "SHA512" };
const MIG_DIGITS = { 1: 6, 2: 8 };

function utf8(bytes) {
  return new TextDecoder().decode(bytes);
}

export function decodeMigrationPayload(bytes) {
  const accounts = [];
  for (const f of pbFields(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes))) {
    if (f.field !== 1 || f.wire !== 2) continue; // otp_parameters
    let a = { algorithm: "SHA1", digits: 6, period: 30, type: "totp", counter: 0, issuer: "", label: "" };
    for (const g of pbFields(f.bytes)) {
      if (g.field === 1 && g.wire === 2) a.secretBytes = g.bytes;
      else if (g.field === 2 && g.wire === 2) a.label = utf8(g.bytes);
      else if (g.field === 3 && g.wire === 2) a.issuer = utf8(g.bytes);
      else if (g.field === 4 && g.wire === 0) a.algorithm = MIG_ALGO[Number(g.varint)] || "SHA1";
      else if (g.field === 5 && g.wire === 0) a.digits = MIG_DIGITS[Number(g.varint)] || 6;
      else if (g.field === 6 && g.wire === 0) a.type = Number(g.varint) === 1 ? "hotp" : "totp";
      else if (g.field === 7 && g.wire === 0) a.counter = Number(g.varint);
    }
    // GA stores the label as "Issuer:account"; keep only the account part
    if (a.issuer && a.label.startsWith(a.issuer + ":")) a.label = a.label.slice(a.issuer.length + 1).trim();
    if (a.secretBytes && a.secretBytes.length > 0) accounts.push(a);
  }
  return accounts;
}

function b64ToBytes(b64) {
  const norm = b64.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "");
  const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function decodeMigrationUri(uri) {
  let raw = uri.trim();
  if (!/^otpauth-migration:\/\/(?:\/)?offline\??/i.test(raw)) {
    throw new Error("Not a Google Authenticator export URI");
  }
  let q = raw.slice(raw.indexOf("?") + 1);
  let dataB64 = null;
  for (const part of q.split("&")) {
    const eq = part.indexOf("=");
    if (eq !== -1 && part.slice(0, eq).toLowerCase() === "data") dataB64 = part.slice(eq + 1);
  }
  if (!dataB64) throw new Error("Export URI has no data parameter");
  try {
    dataB64 = decodeURIComponent(dataB64);
  } catch {
    /* already plain base64 */
  }
  return decodeMigrationPayload(b64ToBytes(dataB64));
}

/* ---------- Encrypted vault ---------- */

const KDF_ITERATIONS = 310000;
const VAULT_MAGIC = "ownauth-vault-v1";

export function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

export function bytesToB64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export async function deriveKey(password, saltBytes, iterations = KDF_ITERATIONS) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function seal(key, plaintextString) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintextString))
  );
  return { iv, ct };
}

async function unseal(key, ivBytes, ctBytes) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: ivBytes }, key, ctBytes);
  return new TextDecoder().decode(pt);
}

/*
 * Vault envelope (stored unencrypted in localStorage — contains no secrets):
 * { magic, kdf: {salt, iterations}, iv, ct }
 * ct = AES-GCM(JSON {accounts, updatedAt})
 * Wrong password => AES-GCM tag check fails => generic error, no content hint.
 */
export async function createVaultEnvelope(password, accounts, iterations = KDF_ITERATIONS) {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt, iterations);
  const plaintext = JSON.stringify({ accounts, updatedAt: Date.now() });
  const { iv, ct } = await seal(key, plaintext);
  return {
    magic: VAULT_MAGIC,
    kdf: { name: "PBKDF2", hash: "SHA-256", iterations, salt: bytesToB64(salt) },
    cipher: "AES-GCM",
    iv: bytesToB64(iv),
    ct: bytesToB64(ct),
  };
}

export async function openVaultEnvelope(envelope, password) {
  if (!envelope || envelope.magic !== VAULT_MAGIC) throw new Error("Not an OwnAuth vault");
  let key;
  try {
    key = await deriveKey(password, b64ToBytes(envelope.kdf.salt), envelope.kdf.iterations);
    return JSON.parse(await unseal(key, b64ToBytes(envelope.iv), b64ToBytes(envelope.ct)));
  } catch {
    throw new Error("Wrong password or corrupted vault");
  }
}

export function emptyAccounts() {
  return [];
}

// Re-encrypt updated contents with the same KDF salt (fast update path).
export async function resealEnvelope(envelope, password, accounts) {
  if (!envelope || envelope.magic !== VAULT_MAGIC) throw new Error("Not an OwnAuth vault");
  const salt = b64ToBytes(envelope.kdf.salt);
  const iterations = envelope.kdf.iterations || KDF_ITERATIONS;
  const key = await deriveKey(password, salt, iterations);
  const { iv, ct } = await seal(key, JSON.stringify({ accounts, updatedAt: Date.now() }));
  return { ...envelope, iv: bytesToB64(iv), ct: bytesToB64(ct) };
}



// Re-encrypt with an already-derived key (used on every vault save).
export async function resealWithKey(envelope, key, accounts) {
  if (!envelope || envelope.magic !== VAULT_MAGIC) throw new Error("Not an OwnAuth vault");
  const { iv, ct } = await seal(key, JSON.stringify({ accounts, updatedAt: Date.now() }));
  return { ...envelope, iv: bytesToB64(iv), ct: bytesToB64(ct) };
}
