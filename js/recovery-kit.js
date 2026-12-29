import { qr } from "./qrcode.js";
import { splitRecoveryCode } from "./shamir.js";
import { normalizeRecoveryCode } from "./backup.js";

export function buildRecoveryKit(code) {
  const normalized = normalizeRecoveryCode(code);
  const { shares } = splitRecoveryCode(normalized);
  return { code: normalized, shares, qr: qr(normalized, { ecl: "L" }) };
}

export function kitQrSvg(code, { scale = 8, border = 4 } = {}) {
  const { size, modules } = qr(normalizeRecoveryCode(code), { ecl: "L" });
  const dim = (size + border * 2) * scale;
  let d = "";
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (!modules[y][x]) continue;
      const px = (x + border) * scale;
      const py = (y + border) * scale;
      d += `M${px},${py}h${scale}v${scale}h-${scale}z`;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" role="img" aria-label="Recovery code QR"><rect width="100%" height="100%" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
