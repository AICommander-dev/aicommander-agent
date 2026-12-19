import https from "node:https";
import { errorText, ok, skipped, warn, type CheckResult, type DoctorCheckGroup, type DoctorContext, type DoctorFacts } from "../types.js";

/**
 * "Post-quantum key exchange" — which TLS key-exchange group this runtime
 * actually negotiates with the relay.
 *
 * The relay sits behind Cloudflare, whose `GET /cdn-cgi/trace` answers plain
 * `key=value` lines including `kex=` — the group the edge negotiated for THIS
 * connection (`X25519MLKEM768` = hybrid X25519 + ML-KEM-768, FIPS 203; classical
 * shows `X25519` or similar). The request goes through `node:https`, the same TLS
 * stack the `ws` relay socket uses (not undici `fetch`), so the answer describes
 * the real connection in Node, Electron and Bun alike.
 *
 * Never a `fail`: a network problem is the connectivity group's to report, and a
 * server without the trace endpoint (a dev relay) is simply not checked. No
 * credential is sent and nothing is stored.
 */

const ID = "net.pq";
const TITLE = "Post-quantum key exchange";
/** The trace body is a few hundred bytes; anything far larger is not it. */
const MAX_BODY_BYTES = 8 * 1024;
/** Known classical groups; anything neither PQ nor in this list is left unclassified. */
const CLASSICAL_KEX = /^(X25519|X448|P-?256|P-?384|P-?521|secp(256|384|521)r1)$/i;

export type TraceFetcher = (url: string, timeoutMs: number) => Promise<{ status: number; body: string }>;

const fetchTrace: TraceFetcher = (url, timeoutMs) =>
  new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: timeoutMs, headers: { Accept: "text/plain" } }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        body += chunk;
        if (body.length > MAX_BODY_BYTES) req.destroy(new Error("response too large"));
      });
      res.on("end", () => {
        clearTimeout(deadline);
        resolve({ status: res.statusCode ?? 0, body });
      });
      res.on("error", reject);
    });
    // `timeout` above only bounds socket inactivity; this bounds the whole request.
    const deadline = setTimeout(() => req.destroy(new Error("timed out")), timeoutMs);
    req.on("timeout", () => req.destroy(new Error("timed out")));
    req.on("error", (err) => {
      clearTimeout(deadline);
      reject(err);
    });
  });

/** The runtime that negotiated, so support can see why a connection is classical. */
export function runtimeFacts(): DoctorFacts {
  const v = process.versions as Record<string, string | undefined>;
  return { node: v["node"] ?? null, electron: v["electron"] ?? null, bun: v["bun"] ?? null, openssl: v["openssl"] ?? null };
}

function runtimeText(facts: DoctorFacts): string {
  return Object.entries(facts)
    .filter(([, value]) => value)
    .map(([key, value]) => `${key} ${String(value)}`)
    .join(", ");
}

export async function checkPostQuantum(ctx: DoctorContext, fetcher: TraceFetcher = fetchTrace): Promise<CheckResult> {
  const facts = runtimeFacts();
  let status: number;
  let body: string;
  try {
    ({ status, body } = await fetcher(new URL("/cdn-cgi/trace", ctx.serverUrl).toString(), ctx.networkTimeoutMs));
  } catch (err) {
    return skipped(ID, TITLE, `the relay's TLS trace could not be fetched (${errorText(err)}); see the connectivity checks.`, facts);
  }
  if (status !== 200) {
    return skipped(ID, TITLE, `the relay's TLS trace answered HTTP ${status}, so the key exchange is unknown.`, { ...facts, status });
  }
  const kex = /^kex=(.+)$/m.exec(body)?.[1]?.trim();
  if (!kex) {
    return skipped(ID, TITLE, "this server does not report its TLS key exchange (no Cloudflare trace), so it was not checked.", facts);
  }
  if (/MLKEM/i.test(kex)) {
    return ok(ID, TITLE, `post-quantum key exchange: ${kex}`, { ...facts, kex });
  }
  if (CLASSICAL_KEX.test(kex)) {
    return warn(
      ID,
      TITLE,
      `the connection to the relay uses classical key exchange (${kex}), not post-quantum; runtime: ${runtimeText(facts)}.`,
      "Update the runtime: for an npm install, run the agent on a current Node.js 22 or 24 release (OpenSSL 3.5 or newer); otherwise update AI Commander.",
      { ...facts, kex },
    );
  }
  return skipped(ID, TITLE, `unrecognized key-exchange group (${kex}), not classified.`, { ...facts, kex });
}

export const pqKexChecks: DoctorCheckGroup = {
  id: "pq",
  title: TITLE,
  async run(ctx) {
    if (ctx.offline) return [skipped(ID, TITLE, "skipped: --offline was requested.")];
    return [await checkPostQuantum(ctx)];
  },
};
