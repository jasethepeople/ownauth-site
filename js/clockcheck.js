/*
 * Manual, user-initiated clock check only. Nothing here runs automatically;
 * the app makes zero network requests unless the user taps "Check clock".
 * We read the HTTP Date header from a stable URL — that header is set by
 * the origin server's clock and does not require any API or account.
 */
export async function checkClockDrift() {
  try {
    const started = Date.now();
    const res = await fetch("https://www.cloudflare.com/cdn-cgi/trace", {
      method: "GET",
      cache: "no-store",
      mode: "cors",
    });
    if (!res.ok) return null;
    const ended = Date.now();
    const text = await res.text();
    const m = text.match(/^ts=([0-9.]+)$/m);
    if (!m) return null;
    const serverSec = parseFloat(m[1]);
    // Correct for the fraction of the round-trip spent before the response:
    const rttHalf = (ended - started) / 2;
    const localSec = (started + rttHalf) / 1000;
    return localSec - serverSec;
  } catch {
    return null;
  }
}
