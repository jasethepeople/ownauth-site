import { decodeMigrationUri, parseOtpauthUri } from "./totp.js";

export function parseEnrollmentText(data) {
  const text = String(data ?? "").trim();
  if (!text) return { ok: false, reason: "The scan was empty. Use paste or manual entry." };
  try {
    if (/^otpauth-migration:\/\//i.test(text)) {
      const accounts = decodeMigrationUri(text);
      if (!accounts.length) {
        return { ok: false, reason: "Google Authenticator export contained no accounts. Use paste or manual entry." };
      }
      return { ok: true, accounts };
    }
    if (/^otpauth:\/\//i.test(text)) {
      return { ok: true, accounts: [parseOtpauthUri(text)] };
    }
    if (/^ownauth-recovery:/i.test(text)) {
      return {
        ok: false,
        reason: "That is a recovery-code QR, not an account QR. Open Backup & settings → Restore and use the recovery code there.",
      };
    }
    return { ok: false, reason: "That QR code is not an otpauth:// link. Use paste or manual entry." };
  } catch (e) {
    return { ok: false, reason: `Could not read that QR code: ${e.message}. Use paste or manual entry.` };
  }
}

export function recoveryCodeFromScan(text) {
  const m = /^ownauth-recovery:(.+)$/i.exec(String(text ?? "").trim());
  return m ? m[1].trim() : null;
}
