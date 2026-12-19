// The post-quantum key-exchange check reads Cloudflare's /cdn-cgi/trace `kex=`
// line. It may report ok or warn, but never fail: network trouble belongs to
// the connectivity group and a non-Cloudflare server is simply not checked.

import { describe, it, expect } from "vitest";
import { checkPostQuantum, pqKexChecks, type TraceFetcher } from "../doctor/checks/pq-kex.js";
import type { DoctorContext } from "../doctor/types.js";

function ctx(overrides: Partial<DoctorContext> = {}): DoctorContext {
  return { serverUrl: "https://relay.example", offline: false, networkTimeoutMs: 500, probeDelayMs: 0, ...overrides };
}

const trace = (body: string, status = 200): TraceFetcher => async () => ({ status, body });

describe("post-quantum key exchange check", () => {
  it("is ok and names the group when the edge negotiated ML-KEM", async () => {
    const urls: string[] = [];
    const result = await checkPostQuantum(ctx(), async (url) => {
      urls.push(url);
      return { status: 200, body: "fl=1\ntls=TLSv1.3\nkex=X25519MLKEM768\n" };
    });
    expect(urls).toEqual(["https://relay.example/cdn-cgi/trace"]);
    expect(result.verdict).toBe("ok");
    expect(result.detail).toContain("X25519MLKEM768");
    expect(result.facts?.["kex"]).toBe("X25519MLKEM768");
  });

  it("warns on classical key exchange, naming the runtime and the remedy", async () => {
    const result = await checkPostQuantum(ctx(), trace("tls=TLSv1.3\nkex=X25519\n"));
    expect(result.verdict).toBe("warn");
    expect(result.detail).toContain("X25519");
    expect(result.detail).toContain(`node ${process.versions.node}`);
    expect(result.remedy).toContain("Node.js 22 or 24");
    expect(result.facts?.["node"]).toBe(process.versions.node);
  });

  it("leaves a pre-standard Kyber draft group unclassified", async () => {
    const result = await checkPostQuantum(ctx(), trace("kex=X25519Kyber768Draft00\n"));
    expect(result.verdict).toBe("skipped");
    expect(result.facts?.["kex"]).toBe("X25519Kyber768Draft00");
  });

  it("leaves an unrecognized group unclassified", async () => {
    const result = await checkPostQuantum(ctx(), trace("kex=FutureGroup9\n"));
    expect(result.verdict).toBe("skipped");
    expect(result.detail).toContain("FutureGroup9");
    expect(result.facts?.["kex"]).toBe("FutureGroup9");
  });

  it("is skipped when the server reports no kex line", async () => {
    const result = await checkPostQuantum(ctx(), trace("<html>not found</html>"));
    expect(result.verdict).toBe("skipped");
  });

  it("is skipped on a non-200 answer", async () => {
    const result = await checkPostQuantum(ctx(), trace("kex=X25519MLKEM768", 404));
    expect(result.verdict).toBe("skipped");
  });

  it("is skipped, not failed, on a network error", async () => {
    const result = await checkPostQuantum(ctx(), async () => {
      throw new Error("ECONNREFUSED");
    });
    expect(result.verdict).toBe("skipped");
    expect(result.detail).toContain("ECONNREFUSED");
  });

  it("makes no request with --offline", async () => {
    const results = await pqKexChecks.run(ctx({ offline: true }));
    expect(results).toHaveLength(1);
    expect(results[0]!.verdict).toBe("skipped");
  });
});
