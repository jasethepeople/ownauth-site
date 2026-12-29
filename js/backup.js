/*
 * OwnAuth automatic backup — talks to the owner's own Foundry service over
 * the tailnet. The only network calls in the app besides the manual clock
 * check live here, and every URL comes from the user's settings field:
 * there is no hardcoded remote endpoint in this file.
 *
 * The server only ever receives the already-encrypted vault envelope plus
 * a device token. Nothing readable ever leaves the phone.
 */
import { randomBytes } from "./totp.js";

const LS_BACKUP = "ownauth.backup";

export const RECOVERY_ITERATIONS = 120000; // PBKDF2-SHA-256; slow-hash choice for the recovery code
const UNAMBIGUOUS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no I, L, O, 0, 1

let fetchImpl = (...args) => fetch(...args);
export function setFetchImpl(fn) { fetchImpl = fn; }

/* ---------- settings (localStorage, never inside the vault) ---------- */
export function loadBackupSettings() {
  try {
    const raw = JSON.parse(localStorage.getItem(LS_BACKUP));
    return raw && typeof raw === "object" ? raw : { enabled: false, url: "" };
  } catch {
    return { enabled: false, url: "" };
  }
}
export function saveBackupSettings(settings) {
  localStorage.setItem(LS_BACKUP, JSON.stringify(settings));
}

/* ---------- recovery code (shown once; only its hash is stored anywhere) ---------- */
export function generateRecoveryCode() {
  const bytes = randomBytes(16);
  let out = "";
  for (let g = 0; g < 4; g++) {
    let group = "";
    for (let i = 0; i < 4; i++) group += UNAMBIGUOUS[bytes[g * 4 + i] % UNAMBIGUOUS.length];
    out += (g ? "-" : "") + group;
  }
  return out;
}
export function isValidRecoveryCode(code) {
  return /^[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}$/.test(code);
}
export async function hashRecoveryCode(code) {
  const enc = new TextEncoder();
  const salt = randomBytes(16);
  const key = await crypto.subtle.importKey("raw", enc.encode(code.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: RECOVERY_ITERATIONS }, key, 256
  );
  const toB64 = (u8) => btoa(String.fromCharCode(...u8));
  return { alg: "PBKDF2-SHA-256", iterations: RECOVERY_ITERATIONS, salt: toB64(salt), hash: toB64(new Uint8Array(bits)) };
}
export function normalizeRecoveryCode(code) {
  return code.toUpperCase().replace(/[\s-]/g, "").replace(/(.{4})(?=.)/g, "$1-");
}

/* ---------- server calls (tailnet URL from settings) ---------- */
function apiError(res, body) {
  return new Error((body && body.error) || `server error ${res.status}`);
}
async function postJson(url, path, body, token) {
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetchImpl(url.replace(/\/+$/, "") + path, {
    method: "POST", headers, body: JSON.stringify(body),
  });
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON body */ }
  if (!res.ok) throw apiError(res, data);
  return data;
}
export async function pairDevice(baseUrl, pairingCode, recoveryHash) {
  const data = await postJson(baseUrl, "/pair", {
    pairing_code: pairingCode.trim(),
    recovery_code_hash: recoveryHash,
  });
  return data; // { device_id, token }
}
export async function uploadEnvelope(baseUrl, token, envelope) {
  await postJson(baseUrl, "/backup", envelope, token);
}
export async function requestRestore(baseUrl, recoveryCode, deviceId) {
  const data = await postJson(baseUrl, "/restore", {
    recovery_code: recoveryCode.trim(),
    device_id: deviceId || undefined,
  });
  return data; // { blob, device_id, token } — token present when the server rebinds the device
}

export async function pingServer(baseUrl) {
  const res = await fetchImpl(baseUrl.replace(/\/+$/, "") + "/health", { method: "GET" });
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok) throw apiError(res, data);
  return data;
}

export async function sendTestAlert(baseUrl, token) {
  return postJson(baseUrl, "/test-alert", {}, token);
}

/* ---------- queued upload with quiet retry/backoff ---------- */
const DEBOUNCE_MS = 5000;
const BACKOFF_MS = [5000, 10000, 20000, 40000, 80000, 160000, 320000, 600000];
const BACKOFF_CAP_MS = 600000;

let debounceTimer = null;
let retryTimer = null;
let attempts = 0;
let inFlight = false;
let pendingReasons = new Set();

export function queueBackup(reason = "mutation") {
  const settings = loadBackupSettings();
  if (!settings.enabled || !settings.url || !settings.token) return;
  pendingReasons.add(reason);
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(flushBackupQueue, DEBOUNCE_MS);
}
export function pendingBackupCount() { return pendingReasons.size; }
export function cancelPendingBackup() {
  clearTimeout(debounceTimer); clearTimeout(retryTimer);
  debounceTimer = retryTimer = null; attempts = 0; pendingReasons.clear();
}

export async function flushBackupQueue() {
  if (inFlight || !pendingReasons.size) return;
  const settings = loadBackupSettings();
  if (!settings.enabled || !settings.url || !settings.token) return;
  const envelope = JSON.parse(localStorage.getItem("ownauth.vault") || "null");
  if (!envelope) return;
  inFlight = true;
  try {
    await uploadEnvelope(settings.url, settings.token, envelope);
    attempts = 0;
    pendingReasons.clear();
    settings.lastBackupAt = Date.now();
    settings.lastBackupStatus = "ok";
    settings.serverReachable = true;
    settings.lastHealthAt = Date.now();
    saveBackupSettings(settings);
  } catch {
    inFlight = false;
    attempts += 1;
    settings.lastBackupStatus = "queued";
    settings.serverReachable = false;
    settings.lastHealthAt = Date.now();
    settings.lastBackupErrorAt = Date.now();
    saveBackupSettings(settings);
    if (attempts <= BACKOFF_MS.length) {
      const wait = Math.min(BACKOFF_MS[attempts - 1] || BACKOFF_CAP_MS, BACKOFF_CAP_MS);
      clearTimeout(retryTimer);
      retryTimer = setTimeout(flushBackupQueue, wait);
    }
    // stayed silent: no popup, no toast — the retry loop keeps trying quietly
    return;
  }
  inFlight = false;
}

export function backoffForAttempt(n) {
  return Math.min(BACKOFF_MS[Math.min(n, BACKOFF_MS.length) - 1] || BACKOFF_CAP_MS, BACKOFF_CAP_MS);
}
