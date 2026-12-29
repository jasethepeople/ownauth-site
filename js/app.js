/*
 * OwnAuth UI — all rendering and interaction. Imports only local modules.
 * All user-supplied strings reach the DOM via textContent, never innerHTML.
 */
import {
  base32Decode, base32Encode, bytesToB64, createVaultEnvelope, decodeMigrationUri,
  deriveKey, emptyAccounts, hotp, openVaultEnvelope, parseOtpauthUri,
  randomBytes, resealWithKey, totp, totpRemainingSeconds,
} from "./totp.js";
import { checkClockDrift } from "./clockcheck.js";
import {
  cancelPendingBackup, flushBackupQueue, generateRecoveryCode, hashRecoveryCode,
  isValidRecoveryCode, loadBackupSettings, normalizeRecoveryCode, pairDevice,
  pingServer, queueBackup, requestRestore, saveBackupSettings, sendTestAlert,
} from "./backup.js";
import { combineShares, isShare } from "./shamir.js";
import { parseEnrollmentText, recoveryCodeFromScan } from "./enroll.js";
import { buildRecoveryKit, kitQrSvg } from "./recovery-kit.js";
import { mainViewState } from "./main-view.js";
import "./vendor/jsQR.js";
const jsQR = globalThis.jsQR; // UMD bundle attaches itself to globalThis when loaded as an ES module

const LS_VAULT = "ownauth.vault";
const LS_SORT = "ownauth.sort";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

let vaultKey = null;   // CryptoKey, memory only, cleared on lock
let envelope = null;   // ciphertext envelope (localStorage)
let accounts = [];
let sortMode = localStorage.getItem(LS_SORT) || "custom";
let filter = "";
let manageMode = false;
let lockTimer = null;
let scanStream = null;
let scanStop = null;
let currentCodes = {}; // id -> code
let lastCounter = -1;

/* ---------- modal helper (returns {clicked, values}) ---------- */
function modal({ title, body, warn, buttons, inputs = [], typedConfirm }) {
  return new Promise((resolve) => {
    const wrap = el("div", "modal-backdrop");
    const box = el("div", "modal");
    box.appendChild(el("h2", "", title));
    if (body) box.appendChild(el("p", "modal-body", body));
    if (warn) box.appendChild(el("p", "modal-warn", warn));
    const fieldEls = {};
    for (const f of inputs) {
      const label = el("label", "modal-label", f.label || "");
      const input = el("input", "modal-input");
      input.type = f.type || "text";
      input.value = f.value || "";
      input.placeholder = f.placeholder || "";
      input.autocomplete = "off";
      input.spellcheck = false;
      label.appendChild(input);
      box.appendChild(label);
      fieldEls[f.name] = input;
    }
    let typed = null;
    if (typedConfirm) {
      typed = el("input", "modal-input");
      typed.placeholder = `Type ${typedConfirm} to confirm`;
      box.appendChild(typed);
    }
    const row = el("div", "modal-buttons");
    for (const b of buttons) {
      const btn = el("button", "btn" + (b.primary ? " btn-primary" : "") + (b.danger ? " btn-danger" : ""), b.label);
      btn.onclick = () => {
        if (typedConfirm && b.value !== "cancel" && typed.value !== typedConfirm) return;
        const values = {};
        for (const k in fieldEls) values[k] = fieldEls[k].value;
        document.body.removeChild(wrap);
        resolve({ clicked: b.value, values });
      };
      row.appendChild(btn);
    }
    if (typedConfirm) {
      const primary = row.querySelector(".btn-primary, .btn-danger");
      primary.disabled = true;
      typed.addEventListener("input", () => { primary.disabled = typed.value !== typedConfirm; });
    }
    box.appendChild(row);
    wrap.appendChild(box);
    document.body.appendChild(wrap);
    const first = Object.values(fieldEls)[0];
    if (first) first.focus();
  });
}

/* ---------- locking ---------- */
function resetLockTimer() {
  clearTimeout(lockTimer);
  lockTimer = setTimeout(lockNow, 5 * 60 * 1000);
}
function lockNow() {
  vaultKey = null;
  accounts = [];
  clearTimeout(lockTimer);
  stopScan();
  showLock();
}
["click", "keydown", "touchstart"].forEach((ev) =>
  document.addEventListener(ev, () => { if (vaultKey) resetLockTimer(); }, { passive: true })
);

/* ---------- views ---------- */
function show(view) {
  for (const v of document.querySelectorAll(".view")) v.classList.add("hidden");
  $(view).classList.remove("hidden");
  if (view === "view-main") renderList();
}
function showLock() {
  $("lock-title").textContent = envelope ? "Unlock your vault" : "Create your vault";
  $("lock-hint").textContent = envelope
    ? "Enter your vault password to show your codes."
    : "Choose a vault password. It encrypts everything on this device and never leaves it. There is no recovery: if you forget the password, the saved codes are gone (so write it down or use a password manager).";
  $("lock-confirm-row").classList.toggle("hidden", !!envelope);
  $("lock-btn").textContent = envelope ? "Unlock" : "Create vault";
  $("lock-error").textContent = "";
  $("lock-password").value = "";
  $("lock-password2").value = "";
  show("view-lock");
  setTimeout(() => $("lock-password").focus(), 50);
}

/* ---------- vault lifecycle ---------- */
function loadEnvelope() {
  const raw = localStorage.getItem(LS_VAULT);
  envelope = raw ? JSON.parse(raw) : null;
}

async function onUnlockSubmit(ev) {
  ev.preventDefault();
  const pw = $("lock-password").value;
  const err = $("lock-error");
  err.textContent = "";
  if (!envelope) {
    const pw2 = $("lock-password2").value;
    if (pw.length < 8) { err.textContent = "Use at least 8 characters."; return; }
    if (pw !== pw2) { err.textContent = "Passwords do not match."; return; }
    try {
      envelope = await createVaultEnvelope(pw, emptyAccounts());
      localStorage.setItem(LS_VAULT, JSON.stringify(envelope));
      vaultKey = await deriveKey(pw, base64ToBytes(envelope.kdf.salt), envelope.kdf.iterations);
      accounts = [];
      enterMain();
    } catch {
      err.textContent = "Could not create the vault. Open OwnAuth over HTTPS (or localhost) so the browser allows encryption.";
    }
  } else {
    try {
      const opened = await openVaultEnvelope(envelope, pw);
      vaultKey = await deriveKey(pw, base64ToBytes(envelope.kdf.salt), envelope.kdf.iterations);
      accounts = opened.accounts;
      enterMain();
    } catch {
      err.textContent = "Wrong password.";
      $("lock-password").value = "";
      $("lock-password").focus();
    }
  }
}
async function enterMain() {
  resetLockTimer();
  await refreshCodes();
  show("view-main");
}
async function saveVault() {
  envelope = await resealWithKey(envelope, vaultKey, accounts);
  localStorage.setItem(LS_VAULT, JSON.stringify(envelope));
}

/* ---------- account list ---------- */
function visibleAccounts() {
  let list = accounts.slice();
  if (filter) {
    const f = filter.toLowerCase();
    list = list.filter((a) => (a.label + " " + a.issuer).toLowerCase().includes(f));
  }
  if (sortMode === "name") {
    list.sort((x, y) =>
      ((x.issuer || "") + " " + x.label).toLowerCase()
        .localeCompare(((y.issuer || "") + " " + y.label).toLowerCase()));
  }
  return list;
}
function fmt(code) {
  if (code.length === 6) return code.slice(0, 3) + " " + code.slice(3);
  if (code.length === 8) return code.slice(0, 4) + " " + code.slice(4);
  return code;
}
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = el("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch { /* ignore */ }
    document.body.removeChild(ta);
  }
}
function toast(msg) {
  const t = el("div", "toast", msg);
  document.body.appendChild(t);
  setTimeout(() => t.classList.add("show"), 10);
  setTimeout(() => { t.classList.remove("show"); setTimeout(() => t.remove(), 400); }, 1800);
}

async function refreshCodes(now = Date.now()) {
  for (const a of accounts) {
    if (a.type === "hotp") { currentCodes[a.id] = null; continue; }
    try {
      currentCodes[a.id] = await totp(base32Decode(a.secret), now, a);
    } catch { currentCodes[a.id] = "------"; }
  }
  lastCounter = Math.floor(now / 1000 / 30);
}

async function tick() {
  if (!vaultKey || document.hidden) return;
  const now = Date.now();
  const remaining = totpRemainingSeconds(30, now);
  const counter = Math.floor(now / 1000 / 30);
  if (counter !== lastCounter) {
    lastCounter = counter;
    await refreshCodes(now);
    renderList();
  }
  document.querySelectorAll(".acct-card").forEach((card) => {
    const id = card.dataset.id;
    const codeEl = card.querySelector(".acct-code");
    if (codeEl && currentCodes[id]) codeEl.textContent = fmt(currentCodes[id]);
    const ring = card.querySelector(".ring-fg");
    if (ring) {
      ring.style.strokeDashoffset = String((1 - remaining / 30) * 100);
      ring.classList.toggle("ring-low", remaining <= 5);
    }
    const rem = card.querySelector(".acct-remaining");
    if (rem) rem.textContent = remaining + "s";
  });
}

function renderList() {
  const listEl = $("acct-list");
  listEl.textContent = "";
  const mv = mainViewState(accounts.length);
  $("empty-state").classList.toggle("hidden", mv.emptyStateHidden);
  $("main-add").classList.toggle("hidden", mv.addControlsHidden);
  $("main-tools").classList.toggle("hidden", accounts.length === 0);
  $("manage-btn").textContent = manageMode ? "Done" : "Manage";
  for (const a of visibleAccounts()) {
    const card = el("div", "acct-card");
    card.dataset.id = a.id;
    const head = el("div", "acct-head");
    const meta = el("div", "acct-meta");
    if (a.issuer) meta.appendChild(el("div", "acct-issuer", a.issuer));
    meta.appendChild(el("div", "acct-label", a.label));
    head.appendChild(meta);
    if (manageMode && sortMode === "custom") {
      const mv = el("div", "acct-move");
      const idx = accounts.findIndex((x) => x.id === a.id);
      const up = el("button", "icon-btn", "↑");
      const down = el("button", "icon-btn", "↓");
      up.disabled = idx === 0;
      down.disabled = idx === accounts.length - 1;
      up.onclick = () => { [accounts[idx - 1], accounts[idx]] = [accounts[idx], accounts[idx - 1]]; saveVault(); renderList(); };
      down.onclick = () => { [accounts[idx + 1], accounts[idx]] = [accounts[idx], accounts[idx + 1]]; saveVault(); renderList(); };
      mv.appendChild(up); mv.appendChild(down);
      head.appendChild(mv);
    }
    card.appendChild(head);

    const row = el("div", "acct-row");
    const code = el("div", "acct-code", currentCodes[a.id] ? fmt(currentCodes[a.id]) : (a.type === "hotp" ? "—" : "••••••"));
    code.title = "Tap to copy";
    row.appendChild(code);

    if (a.type === "hotp") {
      const next = el("button", "btn btn-small", "Next code");
      next.onclick = async () => {
        try {
          const c = await hotp(base32Decode(a.secret), a.counter, a);
          currentCodes[a.id] = c;
          a.counter += 1;
          await saveVault();
          queueBackup("hotp-counter");
          code.textContent = fmt(c);
          await copyText(c);
          toast("Next code copied; counter advanced");
        } catch { toast("Bad secret"); }
      };
      row.appendChild(next);
    } else {
      const side = el("div", "acct-side");
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", "0 0 36 36");
      svg.setAttribute("class", "ring");
      const ringBg = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      ringBg.setAttribute("cx", "18"); ringBg.setAttribute("cy", "18"); ringBg.setAttribute("r", "15.5");
      ringBg.setAttribute("class", "ring-bg");
      const ringFg = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      ringFg.setAttribute("cx", "18"); ringFg.setAttribute("cy", "18"); ringFg.setAttribute("r", "15.5");
      ringFg.setAttribute("class", "ring-fg");
      ringFg.style.strokeDasharray = "100";
      ringFg.style.strokeDashoffset = "0";
      svg.appendChild(ringBg); svg.appendChild(ringFg);
      side.appendChild(svg);
      side.appendChild(el("div", "acct-remaining", ""));
      row.appendChild(side);
    }
    card.appendChild(row);
    code.onclick = async () => {
      if (!currentCodes[a.id]) return;
      await copyText(currentCodes[a.id].replace(/\s/g, ""));
      toast("Code copied");
    };

    if (manageMode) {
      const tools = el("div", "acct-tools");
      const edit = el("button", "btn btn-small", "Edit");
      edit.onclick = () => editAccount(a);
      const del = el("button", "btn btn-small btn-danger", "Delete");
      del.onclick = () => deleteAccount(a);
      tools.appendChild(edit); tools.appendChild(del);
      card.appendChild(tools);
    }
    listEl.appendChild(card);
  }
}

async function editAccount(a) {
  const res = await modal({
    title: "Edit account",
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Save", value: "ok", primary: true }],
    inputs: [
      { name: "label", label: "Account name", value: a.label },
      { name: "issuer", label: "Issuer (service)", value: a.issuer },
    ],
  });
  if (res.clicked !== "ok") return;
  a.label = res.values.label.trim() || a.label;
  a.issuer = res.values.issuer.trim();
  await saveVault();
  queueBackup("edit");
  renderList();
}

async function deleteAccount(a) {
  const res = await modal({
    title: `Delete ${a.issuer ? a.issuer + " " : ""}${a.label}?`,
    body: "The secret will be removed from this device. You cannot undo this — make sure the code still works from somewhere else, or that you have a backup.",
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Delete", value: "ok", danger: true, primary: true }],
  });
  if (res.clicked !== "ok") return;
  accounts = accounts.filter((x) => x.id !== a.id);
  await saveVault();
  queueBackup("delete");
  renderList();
  toast("Deleted");
}

/* ---------- adding accounts ---------- */
function normalizeSecret(s) {
  return s.replace(/[\s-]/g, "").toUpperCase();
}
async function addMany(parsedList) {
  let added = 0;
  for (const p of parsedList) {
    const acct = {
      id: bytesToB64(randomBytes(8)),
      type: p.type || "totp",
      label: p.label || "Unnamed",
      issuer: p.issuer || "",
      secret: base32Encode(p.secretBytes).replace(/=+$/, ""),
      algorithm: p.algorithm || "SHA1",
      digits: p.digits || 6,
      period: p.period || 30,
      counter: p.counter || 0,
    };
    if (accounts.some((x) => x.secret === acct.secret && x.issuer === acct.issuer && x.label === acct.label)) continue;
    accounts.push(acct);
    added++;
  }
  if (added > 0) { await saveVault(); queueBackup("add"); }
  return added;
}

/* ---------- manual add ---------- */
function openAddManual() {
  $("add-error").textContent = "";
  $("f-label").value = "";
  $("f-issuer").value = "";
  $("f-secret").value = "";
  $("f-algorithm").value = "SHA1";
  $("f-digits").value = "6";
  $("f-period").value = "30";
  $("f-type").value = "totp";
  $("f-counter").value = "0";
  $("f-counter-row").classList.add("hidden");
  show("view-add");
}
async function onAddManual(ev) {
  ev.preventDefault();
  const err = $("add-error");
  err.textContent = "";
  const secret = normalizeSecret($("f-secret").value);
  if (!secret) { err.textContent = "Secret is required."; return; }
  let secretBytes;
  try { secretBytes = base32Decode(secret); } catch { err.textContent = "That is not valid Base32 — copy the secret exactly as the service shows it."; return; }
  if (secretBytes.length < 4) { err.textContent = "Secret is too short."; return; }
  const added = await addMany([{
    type: $("f-type").value,
    label: $("f-label").value.trim() || "Unnamed",
    issuer: $("f-issuer").value.trim(),
    secretBytes,
    algorithm: $("f-algorithm").value,
    digits: parseInt($("f-digits").value, 10),
    period: parseInt($("f-period").value, 10) || 30,
    counter: parseInt($("f-counter").value, 10) || 0,
  }]);
  if (!added) { err.textContent = "That account is already in your vault."; return; }
  enterMain();
  toast("Account added");
}

/* ---------- paste / import ---------- */
function openPaste() {
  $("paste-area").value = "";
  $("paste-result").textContent = "";
  show("view-paste");
}
async function onPasteImport() {
  const res = $("paste-result");
  res.textContent = "";
  const text = $("paste-area").value.trim();
  if (!text) { res.textContent = "Nothing to import."; return; }
  const parsedList = [];
  let bad = 0;
  for (const line of text.split(/\s+/)) {
    if (!line) continue;
    try {
      if (line.startsWith("otpauth-migration://")) parsedList.push(...decodeMigrationUri(line));
      else parsedList.push(parseOtpauthUri(line));
    } catch { bad++; }
  }
  if (!parsedList.length) { res.textContent = "No valid otpauth URIs or Google Authenticator export links found."; return; }
  const added = await addMany(parsedList);
  res.textContent = `Added ${added} account${added === 1 ? "" : "s"}` +
    (bad ? ` — ${bad} line${bad === 1 ? "" : "s"} could not be read` : "") + ".";
  if (added) setTimeout(enterMain, 900);
}

/* ---------- camera scanning ---------- */
function scanFallback(reason) {
  stopScan();
  const msg = reason || "The scan did not produce an account. Use paste or manual entry.";
  $("scan-status").textContent = msg;
  $("scan-fallback-reason").textContent = msg;
  $("scan-fallback").classList.remove("hidden");
}

function openScan() {
  $("scan-fallback").classList.add("hidden");
  show("view-scan");
  $("scan-status").textContent = "Starting camera…";
  startScan().catch((e) => {
    scanFallback("Camera unavailable: " + e.message + ". Use paste or manual entry.");
  });
}
async function startScan() {
  const video = $("scan-video");
  scanStream = await navigator.mediaDevices.getUserMedia({
    video: { facingMode: "environment", width: { ideal: 1280 }, height: { ideal: 720 } },
    audio: false,
  });
  video.srcObject = scanStream;
  await video.play();
  $("scan-status").textContent = "Point the camera at the QR code.";
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  let stopped = false;
  scanStop = () => { stopped = true; };
  const tickScan = () => {
    if (stopped) return;
    if (video.readyState >= 2 && video.videoWidth) {
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0);
      const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(img.data, img.width, img.height, { inversionAttempts: "dontInvert" });
      if (code && code.data) {
        handleScanned(code.data).then((handled) => { if (handled) return; setTimeout(tickScan, 400); });
        return;
      }
    }
    setTimeout(tickScan, 150);
  };
  tickScan();
}
function stopScan() {
  if (scanStop) { scanStop(); scanStop = null; }
  if (scanStream) {
    for (const t of scanStream.getTracks()) t.stop();
    scanStream = null;
  }
  const video = $("scan-video");
  if (video) video.srcObject = null;
}
async function handleScanned(data) {
  const result = parseEnrollmentText(data);
  if (!result.ok) {
    scanFallback(result.reason);
    return true;
  }
  stopScan();
  const added = await addMany(result.accounts);
  if (added) {
    toast(`Added ${added} account${added === 1 ? "" : "s"}`);
    enterMain();
  } else {
    toast("Already in vault");
    show("view-main");
  }
  return true;
}
function scanFromImage(file) {
  const img = new Image();
  img.onload = async () => {
    const canvas = el("canvas");
    canvas.width = img.width; canvas.height = img.height;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(img, 0, 0);
    const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(data.data, data.width, data.height);
    if (code && code.data) await handleScanned(code.data);
    else scanFallback("No QR code found in that image. Use paste or manual entry.");
    URL.revokeObjectURL(img.src);
  };
  img.src = URL.createObjectURL(file);
}

/* ---------- backup / restore ---------- */
function download(name, text) {
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  URL.revokeObjectURL(a.href);
  a.remove();
}
const dateStamp = () => new Date().toISOString().slice(0, 10);

async function exportEncrypted() {
  const res = await modal({
    title: "Encrypted backup",
    body: "Choose a password for the backup file. It can be the same as your vault password or different. The file stays encrypted at rest.",
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Save backup file", value: "ok", primary: true }],
    inputs: [{ name: "pw", label: "Backup password (min 8 chars)", type: "password" }],
  });
  if (res.clicked !== "ok") return;
  if (res.values.pw.length < 8) { toast("Backup password too short"); return; }
  const inner = await createVaultEnvelope(res.values.pw, accounts);
  download(`ownauth-backup-${dateStamp()}.json`, JSON.stringify({
    format: "ownauth-backup", version: 1, created: new Date().toISOString(),
    accounts: accounts.length, vault: inner,
  }, null, 2));
  toast("Backup saved to downloads");
}

async function exportPlaintext() {
  const res = await modal({
    title: "Export as plain text",
    warn: "This file will contain ALL your secrets, readable by anyone who gets it. Keep it safe or delete it right after use.",
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Export anyway", value: "ok", danger: true, primary: true }],
    typedConfirm: "EXPORT",
  });
  if (res.clicked !== "ok") return;
  const out = accounts.map((a) =>
    `otpauth://${a.type}/${encodeURIComponent((a.issuer ? a.issuer + ":" : "") + a.label)}?secret=${a.secret}&issuer=${encodeURIComponent(a.issuer)}&algorithm=${a.algorithm}&digits=${a.digits}&period=${a.period}${a.type === "hotp" ? "&counter=" + a.counter : ""}`
  ).join("\n") + "\n";
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([out], { type: "text/plain" }));
  a.download = `ownauth-PLAINTEXT-${dateStamp()}.txt`;
  document.body.appendChild(a);
  a.click();
  URL.revokeObjectURL(a.href);
  a.remove();
  toast("Plain text export saved");
}

async function importBackupFile(file) {
  let data;
  try { data = JSON.parse(await file.text()); } catch { toast("That file is not valid JSON"); return; }
  if (!data || data.format !== "ownauth-backup" || !data.vault) { toast("Not an OwnAuth backup file"); return; }
  const res = await modal({
    title: "Restore backup",
    body: `Backup from ${data.created ? data.created.slice(0, 10) : "unknown date"} (${data.accounts ?? "?"} accounts). Enter the password this backup was encrypted with.`,
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Restore", value: "ok", primary: true }],
    inputs: [{ name: "pw", label: "Backup password", type: "password" }],
  });
  if (res.clicked !== "ok") return;
  let opened;
  try { opened = await openVaultEnvelope(data.vault, res.values.pw); }
  catch { toast("Wrong password for that backup"); return; }
  const res2 = await modal({
    title: "Replace or merge?",
    body: "Replace wipes your current vault and uses the backup. Merge keeps what you have and adds the backup's accounts.",
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Merge", value: "merge" }, { label: "Replace", value: "replace", danger: true, primary: true }],
  });
  if (res2.clicked === "replace") {
    accounts = opened.accounts;
  } else if (res2.clicked === "merge") {
    let added = 0;
    for (const a of opened.accounts) {
      if (!accounts.some((x) => x.secret === a.secret && x.label === a.label && x.issuer === a.issuer)) {
        accounts.push({ ...a, id: bytesToB64(randomBytes(8)) });
        added++;
      }
    }
    toast(`Merged ${added} new account${added === 1 ? "" : "s"}`);
  } else return;
  await saveVault();
  queueBackup("file-restore");
  enterMain();
}
/* ---------- automatic backup (own server, tailnet) ---------- */
function fmtWhen(ts) {
  if (!ts) return "";
  const d = new Date(ts);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
function renderBackupStatus() {
  const s = loadBackupSettings();
  const out = $("bkp-status");
  const last = s.lastBackupAt ? fmtWhen(s.lastBackupAt) : "never";
  const reach = s.serverReachable === true
    ? "reachable"
    : s.serverReachable === false
      ? `unreachable${s.lastHealthAt ? " (checked " + fmtWhen(s.lastHealthAt) + ")" : ""}`
      : "not checked yet";
  if (!s.token) {
    out.textContent = "Not paired yet. Run the pairing command on your server, then tap Pair this device.";
  } else if (!s.enabled) {
    out.textContent = `Paired, automatic backup is off. Last successful backup: ${last}. Server: ${reach}.`;
  } else if (s.lastBackupStatus === "queued") {
    out.textContent = `Last successful backup: ${last}. Server: ${reach}. Waiting to reach it — retrying quietly.`;
  } else if (s.lastBackupAt) {
    out.textContent = `Last successful backup: ${last}. Server: ${reach}.`;
  } else {
    out.textContent = `Paired. No successful backup yet. Server: ${reach}.`;
  }
  $("bkp-enabled").checked = !!s.enabled;
  $("bkp-url").value = s.url || "";
}

async function refreshBackupHealth() {
  const s = loadBackupSettings();
  if (!s.url) return;
  try {
    await pingServer(s.url);
    const cur = loadBackupSettings();
    cur.serverReachable = true;
    cur.lastHealthAt = Date.now();
    saveBackupSettings(cur);
  } catch {
    const cur = loadBackupSettings();
    cur.serverReachable = false;
    cur.lastHealthAt = Date.now();
    saveBackupSettings(cur);
  }
  renderBackupStatus();
}

async function onTestAlert() {
  const s = loadBackupSettings();
  if (!s.url || !s.token) { toast("Pair this device first"); return; }
  try {
    await sendTestAlert(s.url, s.token);
    const cur = loadBackupSettings();
    cur.serverReachable = true;
    cur.lastHealthAt = Date.now();
    saveBackupSettings(cur);
    renderBackupStatus();
    toast("Test alert dispatched — check your alert channel");
  } catch {
    const cur = loadBackupSettings();
    cur.serverReachable = false;
    cur.lastHealthAt = Date.now();
    saveBackupSettings(cur);
    renderBackupStatus();
    toast("Could not reach the server to send a test alert");
  }
}

let pendingPair = null;

function showRecoveryKit(code) {
  const kit = buildRecoveryKit(code);
  const img = document.createElement("img");
  img.alt = "Recovery code QR";
  img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(kitQrSvg(kit.code));
  $("kit-qr").replaceChildren(img);
  $("kit-code").textContent = kit.code;
  $("kit-shares").textContent = kit.shares.join("\n");
  show("view-kit");
}

async function completePairing() {
  if (!pendingPair) return;
  const { url, pairingCode, recoveryHash } = pendingPair;
  pendingPair = null;
  try {
    const paired = await pairDevice(url, pairingCode, recoveryHash);
    saveBackupSettings({
      ...loadBackupSettings(), url, enabled: true,
      device_id: paired.device_id, token: paired.token,
      recovery_hash: recoveryHash, lastBackupStatus: "",
    });
    renderBackupStatus();
    toast("Paired — automatic backup is on");
    queueBackup("pair");
  } catch (e) {
    await modal({
      title: "Pairing failed",
      body: e && e.message === "invalid or expired pairing code"
        ? "The server did not accept that pairing code. Codes expire after 10 minutes and work once — generate a fresh one on the server and try again."
        : "Could not reach the backup server. Check the URL and that you are on your home network, then try again.",
      buttons: [{ label: "OK", value: "ok", primary: true }],
    });
  }
}

async function onPairDevice() {
  const s = loadBackupSettings();
  const res = await modal({
    title: "Pair this device",
    body: "Step 1: on your server, run the pairing command. It prints a pairing code valid for 10 minutes.",
    inputs: [
      { name: "url", label: "Backup server URL", value: s.url || "", placeholder: "your-server:8940" },
      { name: "code", label: "Pairing code", placeholder: "XXXXX-XXXXX" },
    ],
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Next", value: "ok", primary: true }],
  });
  if (res.clicked !== "ok") return;
  const url = res.values.url.trim().replace(/\/+$/, "");
  if (!url) { toast("Enter your server URL first"); return; }
  if (!res.values.code.trim()) { toast("Enter the pairing code"); return; }
  const code = generateRecoveryCode();
  const hash = await hashRecoveryCode(code);
  const res2 = await modal({
    title: "Your recovery code",
    body: "Write this down and keep it with your important papers. It is shown only this once. Optional: print a recovery kit with a QR code and a 2-of-3 split of this code.",
    inputs: [{ name: "recovery", label: "Recovery code — copy it now", value: code }],
    buttons: [
      { label: "I wrote it down", value: "ok", primary: true },
      { label: "Print recovery kit", value: "kit" },
    ],
  });
  pendingPair = { url, pairingCode: res.values.code, recoveryHash: hash };
  if (res2.clicked === "kit") { showRecoveryKit(code); return; }
  await completePairing();
}

async function onRestoreFromServer() {
  const s = loadBackupSettings();
  const res = await modal({
    title: "Restore from backup server",
    warn: "This replaces the accounts on this device with the ones from your backup.",
    inputs: [
      { name: "url", label: "Backup server URL", value: s.url || "", placeholder: "your-server:8940" },
      { name: "code", label: "Recovery code OR share 1", placeholder: "XXXX-XXXX-XXXX-XXXX or OA1-1-…" },
      { name: "share2", label: "Share 2 (only if using shares)", placeholder: "OA1-2-…" },
      { name: "password", label: "Vault password (the one the backup was made with)", type: "password" },
    ],
    buttons: [{ label: "Cancel", value: "cancel" }, { label: "Restore", value: "ok", danger: true, primary: true }],
  });
  if (res.clicked !== "ok") return;
  const url = res.values.url.trim().replace(/\/+$/, "");
  const raw1 = res.values.code.trim();
  let code;
  if (isShare(raw1)) {
    const raw2 = res.values.share2.trim();
    if (!isShare(raw2)) { toast("Enter a second recovery share (OA1-…)"); return; }
    try { code = combineShares(raw1, raw2); }
    catch { toast("Those shares could not be combined"); return; }
  } else {
    code = normalizeRecoveryCode(recoveryCodeFromScan(raw1) || raw1);
  }
  if (!isValidRecoveryCode(code)) { toast("That recovery code does not look right"); return; }
  let data;
  try {
    data = await requestRestore(url, code, s.device_id);
  } catch {
    await modal({ title: "Restore failed", body: "The server did not accept that recovery code, or it could not be reached. Your current accounts are untouched.", buttons: [{ label: "OK", value: "ok", primary: true }] });
    return;
  }
  const blob = data && data.blob;
  if (!blob || blob.magic !== "ownauth-vault-v1") {
    await modal({ title: "Restore failed", body: "The backup on the server is not a valid OwnAuth vault. Nothing was changed on this device.", buttons: [{ label: "OK", value: "ok", primary: true }] });
    return;
  }
  try {
    const opened = await openVaultEnvelope(blob, res.values.password);
    envelope = blob;
    localStorage.setItem(LS_VAULT, JSON.stringify(blob));
    vaultKey = await deriveKey(res.values.password, base64ToBytes(blob.kdf.salt), blob.kdf.iterations);
    accounts = opened.accounts;
    if (data.token) {
      saveBackupSettings({ ...loadBackupSettings(), url, device_id: data.device_id, token: data.token, enabled: true });
    }
    renderBackupStatus();
    await enterMain();
    toast(`Restored ${accounts.length} account${accounts.length === 1 ? "" : "s"}`);
  } catch {
    await modal({ title: "Restore failed", body: "Wrong password for this backup. Your current accounts are untouched.", buttons: [{ label: "OK", value: "ok", primary: true }] });
  }
}

function onBackupToggle() {
  const s = loadBackupSettings();
  const on = $("bkp-enabled").checked;
  if (on && !s.token) {
    $("bkp-enabled").checked = false;
    toast("Pair this device with your server first");
    return;
  }
  if (!$("bkp-url").value.trim() && on) {
    $("bkp-enabled").checked = false;
    toast("Enter your backup server URL first");
    return;
  }
  s.enabled = on;
  s.url = $("bkp-url").value.trim().replace(/\/+$/, "") || s.url;
  saveBackupSettings(s);
  renderBackupStatus();
  if (on) queueBackup("toggle");
  else cancelPendingBackup();
}


/* ---------- clock check (manual, opt-in) ---------- */
async function runClockCheck() {
  const out = $("clock-status");
  out.textContent = "Checking…";
  const drift = await checkClockDrift();
  if (drift === null) {
    out.textContent = "Could not reach the time server (no network?). TOTP only needs a correct device clock.";
  } else if (Math.abs(drift) <= 30) {
    out.textContent = `Clock looks good (off by about ${Math.round(drift)}s).`;
  } else {
    out.textContent = `WARNING: your device clock is off by about ${Math.round(drift)}s. Codes will be rejected until you fix it (Settings → System → Date & time → use network time).`;
  }
}

/* ---------- wiring ---------- */
function wire() {
  $("lock-form").addEventListener("submit", onUnlockSubmit);
  $("add-form").addEventListener("submit", onAddManual);
  $("f-type").addEventListener("change", () => {
    $("f-counter-row").classList.toggle("hidden", $("f-type").value !== "hotp");
  });
  $("add-cancel").onclick = enterMain;
  $("btn-add-manual").onclick = openAddManual;
  $("btn-add-scan").onclick = openScan;
  $("btn-add-paste").onclick = openPaste;
  $("scan-cancel").onclick = () => { stopScan(); show("view-main"); };
  $("scan-image").addEventListener("change", (e) => {
    if (e.target.files[0]) scanFromImage(e.target.files[0]);
    e.target.value = "";
  });
  $("paste-import").onclick = onPasteImport;
  $("paste-cancel").onclick = enterMain;
  $("search-input").addEventListener("input", (e) => { filter = e.target.value; renderList(); });
  $("sort-select").value = sortMode;
  $("sort-select").addEventListener("change", (e) => {
    sortMode = e.target.value;
    localStorage.setItem(LS_SORT, sortMode);
    renderList();
  });
  $("manage-btn").onclick = () => { manageMode = !manageMode; renderList(); };
  $("lock-btn-menu").onclick = lockNow;
  $("menu-btn").onclick = () => { renderBackupStatus(); refreshBackupHealth(); show("view-menu"); };
  $("scan-fallback-paste").onclick = () => { $("scan-fallback").classList.add("hidden"); openPaste(); };
  $("scan-fallback-manual").onclick = () => { $("scan-fallback").classList.add("hidden"); openAddManual(); };
  $("kit-print").onclick = () => window.print();
  $("kit-done").onclick = () => { show("view-main"); completePairing(); };
  $("kit-cancel").onclick = () => { pendingPair = null; enterMain(); };
  $("kit-back").onclick = () => { pendingPair = null; enterMain(); };
  $("bkp-test-alert").onclick = onTestAlert;
  $("menu-back").onclick = enterMain;
  $("bkp-enabled").addEventListener("change", onBackupToggle);
  $("bkp-url").addEventListener("change", () => {
    const s = loadBackupSettings();
    s.url = $("bkp-url").value.trim().replace(/\/+$/, "");
    saveBackupSettings(s);
  });
  $("bkp-pair").onclick = onPairDevice;
  $("bkp-restore-cloud").onclick = onRestoreFromServer;
  $("menu-export-enc").onclick = exportEncrypted;
  $("menu-export-plain").onclick = exportPlaintext;
  $("menu-clock").onclick = runClockCheck;  $("bkp-enabled").addEventListener("change", onBackupToggle);
  $("bkp-pair").onclick = onPairDevice;
  $("bkp-restore-cloud").onclick = onRestoreFromServer;
  $("menu-import-file").addEventListener("change", (e) => {
    if (e.target.files[0]) importBackupFile(e.target.files[0]);
    e.target.value = "";
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("view-scan").classList.contains("hidden")) { stopScan(); show("view-main"); }
  });
}

/* ---------- boot ---------- */
async function boot() {
  if (!window.crypto || !crypto.subtle) {
    const n = el("div", "boot-error");
    n.textContent = "OwnAuth needs a secure context (HTTPS or localhost) for its encryption. Open the app over HTTPS.";
    document.body.appendChild(n);
    return;
  }
  wire();
  loadEnvelope();
  showLock();
  { // catch up on any backup that was queued when the app last closed
    const s = loadBackupSettings();
    if (s.enabled && s.url && s.token && localStorage.getItem(LS_VAULT)) queueBackup("boot");
  }
  if ("serviceWorker" in navigator) {
    try { await navigator.serviceWorker.register("./sw.js"); } catch { /* app still works once cached */ }
  }
  setInterval(tick, 1000);
}
boot();
