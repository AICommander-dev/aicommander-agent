import { describe, it, expect, vi, afterEach } from "vitest";
import { answerUpdateRequest, createLinuxRemoteUpdate, newerReleaseOrRefusal } from "../remote-update.js";
import { selfUpdatePreflight } from "../self-update.js";

function mockLatest(version: string | null, ok = true) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => ({ ok, json: async () => ({ version }) })),
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("answerUpdateRequest", () => {
  it("is unavailable without a handler, or when the handler says so", async () => {
    expect(await answerUpdateRequest(undefined)).toEqual({ ok: false, reason: "unavailable" });
    const start = vi.fn();
    expect(await answerUpdateRequest({ available: () => false, start })).toEqual({
      ok: false,
      reason: "unavailable",
    });
    expect(start).not.toHaveBeenCalled();
  });

  it("returns start()'s result", async () => {
    const r = await answerUpdateRequest({ available: () => true, start: async () => ({ ok: true, targetVersion: "2.0.0" }) });
    expect(r).toEqual({ ok: true, targetVersion: "2.0.0" });
  });

  it("refuses a second request while the first is still starting", async () => {
    let release!: () => void;
    const handler = {
      available: () => true,
      start: vi.fn(() => new Promise<{ ok: true }>((r) => { release = () => r({ ok: true }); })),
    };
    const first = answerUpdateRequest(handler);
    expect(await answerUpdateRequest(handler)).toEqual({ ok: false, reason: "in_progress" });
    release();
    expect(await first).toEqual({ ok: true });
    expect(handler.start).toHaveBeenCalledTimes(1);
  });

  it("maps a throwing start() to failed without leaking the error text", async () => {
    const r = await answerUpdateRequest({
      available: () => true,
      start: async () => { throw new Error("/secret/path token=abc"); },
    });
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r)).not.toContain("secret");
    expect(r).toMatchObject({ reason: "failed" });
  });
});

describe("newerReleaseOrRefusal", () => {
  it("is up_to_date when latest is not newer", async () => {
    mockLatest("1.0.0");
    expect(await newerReleaseOrRefusal("https://x.test", "1.0.0")).toEqual({ refusal: { ok: false, reason: "up_to_date" } });
  });
  it("returns the target when newer", async () => {
    mockLatest("1.2.0");
    expect(await newerReleaseOrRefusal("https://x.test", "1.0.0")).toEqual({ target: "1.2.0" });
  });
  it("fails when the feed cannot be read", async () => {
    mockLatest(null, false);
    expect(await newerReleaseOrRefusal("https://x.test", "1.0.0")).toMatchObject({ refusal: { reason: "failed" } });
  });
});

describe("createLinuxRemoteUpdate", () => {
  it("availability follows the self-update preflight inputs", () => {
    const base = { platform: "linux" as const, uid: 0, execName: "aicommander-agent", hasSystemd: true };
    expect(selfUpdatePreflight(base)).toBeNull();
    for (const bad of [{ uid: 1000 }, { execName: "node" }, { hasSystemd: false }, { platform: "darwin" as const }]) {
      expect(selfUpdatePreflight({ ...base, ...bad })).not.toBeNull();
    }
    expect(createLinuxRemoteUpdate({ serverUrl: "https://x.test", preflightOk: false }).available()).toBe(false);
    expect(createLinuxRemoteUpdate({ serverUrl: "https://x.test", preflightOk: true }).available()).toBe(true);
  });

  it("does not launch when already up to date", async () => {
    mockLatest("0.0.1");
    const launch = vi.fn(async () => 0);
    const h = createLinuxRemoteUpdate({ serverUrl: "https://x.test", preflightOk: true, launch });
    expect(await h.start()).toEqual({ ok: false, reason: "up_to_date" });
    expect(launch).not.toHaveBeenCalled();
  });

  it("is ok once the launcher exits 0, failed otherwise", async () => {
    mockLatest("999.0.0");
    const ok = createLinuxRemoteUpdate({ serverUrl: "https://x.test", preflightOk: true, launch: async () => 0 });
    expect(await ok.start()).toEqual({ ok: true, targetVersion: "999.0.0" });
    const bad = createLinuxRemoteUpdate({ serverUrl: "https://x.test", preflightOk: true, launch: async () => 1 });
    expect(await bad.start()).toMatchObject({ ok: false, reason: "failed" });
  });
});
