/* OwnAuth recovery kit — 2-of-3 Shamir over GF(256).
 * Share format: OA1-<index>-<base32(y)>, index 1..3, y = 16 bytes.
 * Any two shares reconstruct the normalized recovery code.
 */
import { base32Encode, base32Decode, randomBytes } from "./totp.js";
import { isValidRecoveryCode, normalizeRecoveryCode } from "./backup.js";

export const SHARE_THRESHOLD = 2;
export const SHARE_COUNT = 3;
const SHARE_PREFIX = "OA1";

export function gfMul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p & 0xff;
}

export function gfInv(a) {
  if (a === 0) throw new Error("divide by zero");
  let r = 1;
  for (let i = 0; i < 254; i++) r = gfMul(r, a);
  return r;
}

export function formatShare(index, yBytes) {
  if (!Number.isInteger(index) || index < 1 || index > SHARE_COUNT) {
    throw new Error("share index must be 1..3");
  }
  if (!yBytes || yBytes.length !== 16) throw new Error("share body must be 16 bytes");
  const body = base32Encode(yBytes).replace(/=+$/, "").match(/.{1,4}/g).join("-");
  return `${SHARE_PREFIX}-${index}-${body}`;
}

export function parseShare(text) {
  const s = String(text ?? "").trim().toUpperCase();
  const m = /^OA1-([1-3])-([A-Z2-7-]+)$/.exec(s);
  if (!m) throw new Error("not an OwnAuth recovery share");
  const body = m[2].replace(/-/g, "");
  const y = base32Decode(body);
  if (y.length !== 16) throw new Error("share body must be 16 bytes");
  return { index: Number(m[1]), y };
}

export function isShare(text) {
  try {
    parseShare(text);
    return true;
  } catch {
    return false;
  }
}

export function splitRecoveryCode(code, rand = randomBytes) {
  const normalized = normalizeRecoveryCode(code);
  if (!isValidRecoveryCode(normalized)) throw new Error("invalid recovery code");
  const secret = new TextEncoder().encode(normalized.replace(/-/g, ""));
  if (secret.length !== 16) throw new Error("recovery code must be 16 characters");
  const coeffs = rand(16);
  if (!coeffs || coeffs.length !== 16) throw new Error("rand must return 16 bytes");
  const shares = [];
  for (let x = 1; x <= SHARE_COUNT; x++) {
    const y = new Uint8Array(16);
    for (let i = 0; i < 16; i++) y[i] = secret[i] ^ gfMul(coeffs[i], x);
    shares.push(formatShare(x, y));
  }
  return { code: normalized, shares };
}

export function combineShares(a, b) {
  const s1 = parseShare(a);
  const s2 = parseShare(b);
  if (s1.index === s2.index) throw new Error("two different shares are required");
  const out = new Uint8Array(16);
  const inv = gfInv(s1.index ^ s2.index);
  for (let i = 0; i < 16; i++) {
    const numerator = gfMul(s1.y[i], s2.index) ^ gfMul(s2.y[i], s1.index);
    out[i] = gfMul(numerator, inv);
  }
  return normalizeRecoveryCode(new TextDecoder().decode(out));
}
