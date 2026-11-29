import { errnoOf, errorText, ok, skipped, warn, type CheckResult, type DoctorContext } from "../types.js";

/**
 * "Large upload to relay" — the one leg that SENDS full-size TCP segments.
 *
 * Every other connectivity check sends a request that fits in one small packet,
 * so a Path-MTU black hole on the client→server direction (full-size segments
 * silently dropped, ICMP "fragmentation needed" filtered) passes all of them —
 * and then the relay WebSocket dies with 1006 the first time the agent sends
 * something large. On Windows that is ~19 s of retransmissions ending in
 * WSAECONNABORTED. A RESET mid-upload is reported separately: that is a device
 * (proxy, firewall, antivirus/TLS inspection) cutting larger uploads, not MTU. This check uploads UPLOAD_BYTES and requires the relay's
 * answer inside a budget below that give-up, so it reports instead of hanging.
 *
 * The relay route (`POST /api/v1/diag/upload`, worker/src/index.ts) reads the
 * WHOLE body before it answers — a server that replied early would make a
 * black-holed upload look healthy — and stores nothing: no session, no DO, no
 * rate-limit counter. Plain `fetch`, exactly like the sibling checks, so the
 * same proxy (none — Node ignores HTTP(S)_PROXY) and TLS behaviour apply.
 */

export const UPLOAD_BYTES = 16 * 1024;
/** Below Windows' ~19 s retransmission give-up, so the check reports, not hangs. */
const MAX_UPLOAD_TIMEOUT_MS = 9_000;

const MTU_DETAIL =
  "Small requests reach the relay but a 16 KiB upload does not — typical of a Path-MTU black hole on this network";

const MTU_REMEDY =
  "Find the largest packet that passes unfragmented, stepping the size down from 1472 until a ping succeeds: " +
  "Windows `ping -f -l 1472 aicommander.dev`, macOS `ping -D -s 1472 aicommander.dev`, Linux " +
  "`ping -M do -s 1472 aicommander.dev`. Lower this interface's MTU to (largest passing size + 28). Ask the " +
  "network or VPS provider to fix the MTU on the path, or to allow ICMP \"fragmentation needed\" through.";

const RESET_CODES = new Set(["ECONNRESET", "ECONNABORTED", "EPIPE"]);

const RESET_DETAIL =
  "the connection was reset during a 16 KiB upload while small requests succeed — typically a proxy, firewall, " +
  "or antivirus/TLS-inspection product on this machine or network dropping larger uploads";

const RESET_REMEDY =
  "Check security software, the firewall and any HTTPS/TLS inspection on this machine or network for rules " +
  "affecting aicommander.dev (allow it, or exclude it from inspection), then try from another network.";

export async function checkLargeUpload(ctx: DoctorContext, relayReachable: boolean): Promise<CheckResult> {
  const id = "net.upload";
  const title = "Large upload to relay";
  if (!relayReachable) {
    return skipped(id, title, "the relay is not reachable over HTTPS at all (see above), so a large upload cannot be told apart.");
  }
  const url = `${ctx.serverUrl}/api/v1/diag/upload`;
  const timeoutMs = Math.min(ctx.networkTimeoutMs, MAX_UPLOAD_TIMEOUT_MS);
  const started = Date.now();
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: "x".repeat(UPLOAD_BYTES),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await response.text();
    const durationMs = Date.now() - started;
    let bytes: unknown;
    try {
      bytes = (JSON.parse(text) as { bytes?: unknown } | null)?.bytes;
    } catch {
      bytes = undefined;
    }
    if (response.ok && bytes === UPLOAD_BYTES) {
      return ok(id, title, `the relay received all ${UPLOAD_BYTES} bytes in ${durationMs}ms.`, {
        bytes: UPLOAD_BYTES,
        durationMs,
      });
    }
    return warn(
      id,
      title,
      `the upload was answered with HTTP ${response.status}, but not with the relay's confirmation of ${UPLOAD_BYTES} bytes.`,
      "Something between this machine and the relay answered the upload itself (an older relay, a proxy or a " +
        "captive portal). This says nothing about the MTU either way.",
      { status: response.status, durationMs },
    );
  } catch (err) {
    const durationMs = Date.now() - started;
    const name = (err as { name?: string } | null)?.name;
    const timedOut = name === "TimeoutError" || name === "AbortError";
    const cause = timedOut ? `no answer within ${timeoutMs}ms` : errorText(err);
    const code = errnoOf(err) ?? errnoOf((err as { cause?: unknown } | null)?.cause);
    const facts = {
      url,
      bytes: UPLOAD_BYTES,
      durationMs,
      ...(timedOut ? { timeoutMs } : {}),
      ...(code ? { code } : {}),
    };
    // Only a stall is the Path-MTU signature; a reset means something actively cut the upload.
    if (timedOut) return warn(id, title, `${MTU_DETAIL} (${cause}).`, MTU_REMEDY, facts);
    if (code && RESET_CODES.has(code)) return warn(id, title, `${RESET_DETAIL} (${cause}).`, RESET_REMEDY, facts);
    return warn(
      id,
      title,
      `the 16 KiB upload failed while small requests succeed (${cause}).`,
      "Re-run the doctor; if it persists, try from another network to tell this machine apart from the network.",
      facts,
    );
  }
}
