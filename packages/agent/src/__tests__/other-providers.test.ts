import { beforeEach, describe, expect, it, vi } from "vitest";
import { providerCli } from "../provider-cli.js";
import { discoverOthers, nativeHistory } from "../other-providers.js";
import { agyHistory, agySessions, agyState } from "../agy-history.js";
import { agyTranscriptHistory, hasAgyTranscript, localHistory, storedMetadata, storedSessions } from "../provider-session-storage.js";

vi.mock("../provider-cli.js", () => ({ providerCli: vi.fn() }));
vi.mock("../agy-history.js", () => ({ agyHistory: vi.fn(), agySessions: vi.fn(), agyState: vi.fn() }));
vi.mock("../provider-session-storage.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../provider-session-storage.js")>(),
  storedSessions: vi.fn(),
  storedMetadata: vi.fn(),
  localHistory: vi.fn(),
  agyTranscriptHistory: vi.fn(),
  hasAgyTranscript: vi.fn(),
}));
const cli = vi.mocked(providerCli);
const stored = vi.mocked(storedSessions);
const metadata = vi.mocked(storedMetadata);
const sessionId = "01234567-aaaa-bbbb-cccc-0123456789ab";
const secondId = "11234567-aaaa-bbbb-cccc-0123456789ab";
const claude = { op: "list", provider: "claude" } as const;

beforeEach(() => {
  cli.mockReset().mockResolvedValue({ status: "missing", stdout: "" });
  stored.mockReset().mockResolvedValue({ entries: [], truncated: false });
  metadata.mockReset().mockResolvedValue(null);
  vi.mocked(agySessions).mockReset().mockResolvedValue(null);
  vi.mocked(agyState).mockReset().mockResolvedValue(new Map());
  vi.mocked(agyHistory).mockReset().mockResolvedValue(null);
  vi.mocked(agyTranscriptHistory).mockReset().mockResolvedValue(null);
  vi.mocked(hasAgyTranscript).mockReset().mockResolvedValue(false);
  vi.mocked(localHistory).mockReset().mockResolvedValue(null);
});

function mockListing(rows: unknown[]) {
  cli.mockResolvedValueOnce({ status: "ok", stdout: "agents --json --all" })
    .mockResolvedValueOnce({ status: "ok", stdout: JSON.stringify(rows) });
}

function mockSaved(finished: boolean) {
  stored.mockResolvedValueOnce({ entries: [{ id: sessionId, path: "/local/test", mtime: 0 }], truncated: false });
  metadata.mockResolvedValueOnce({ cwd: "/tmp", updated_at: null, finished });
}

describe("provider discovery", () => {
  it("returns provider availability when the local stores and ACP are unavailable", async () => {
    const result = await discoverOthers({ op: "list", provider: "all" });
    expect(cli.mock.calls).toEqual([
      ["claude", ["agents", "--help"]],
      ["grok", ["--version"]],
    ]);
    expect(result.sessions).toEqual([]);
    expect(result.providers).toMatchObject({
      claude: { available: false },
      grok: { available: false },
      agy: { available: false },
    });
  });

  it("filters by session before returning only allowlisted metadata", async () => {
    mockListing([
      { sessionId: "invalid" },
      { sessionId: sessionId.replace("0", "1") },
      { sessionId, status: "busy", cwd: "/tmp", pid: 123, waitingFor: "private", name: "secret" },
    ]);
    const result = await discoverOthers({ op: "list", provider: "all", active_only: true, session_id: "claude:" + sessionId });
    expect(cli.mock.calls).toEqual([["claude", ["agents", "--help"]], ["claude", ["agents", "--json"]]]);
    expect(result.sessions).toEqual([{
      session_id: "claude:" + sessionId, provider: "claude", status: "running", cwd: "/tmp", updated_at: null,
      capabilities: { read: true, queue: false, steer: false, resume: false, new: false, interrupt: false },
    }]);
  });

  it("includes inactive sessions and drops unusable directories and statuses", async () => {
    mockListing([{ sessionId, cwd: "relative", state: "failed" }, { sessionId: secondId, cwd: "/x\n", status: "secret" }]);
    const result = await discoverOthers(claude);
    expect(cli).toHaveBeenLastCalledWith("claude", ["agents", "--json", "--all"]);
    expect(result.sessions).toMatchObject([{ cwd: null, status: "failed" }, { cwd: null, status: "unknown" }]);
  });

  it("fails closed on absent flags or malformed JSON", async () => {
    cli.mockResolvedValueOnce({ status: "ok", stdout: "--json" });
    expect((await discoverOthers(claude)).sessions).toEqual([]);
    expect(cli).toHaveBeenCalledTimes(1);
    cli.mockResolvedValueOnce({ status: "ok", stdout: "--json --all" })
      .mockResolvedValueOnce({ status: "ok", stdout: "sensitive output" });
    const result = await discoverOthers(claude);
    expect(result.sessions).toEqual([]);
    expect(JSON.stringify(result)).not.toContain("sensitive");
  });

  it("bounds serialized output in bytes", async () => {
    mockListing(Array.from({ length: 60 }, (_, i) => ({
      sessionId: i.toString().padStart(8, "0") + sessionId.slice(8), cwd: "/" + "🧪".repeat(220),
    })));
    const result = await discoverOthers(claude);
    expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThan(32768);
    expect(result.providers.claude).toMatchObject({ truncated: true });
  });

  it("offers resume for a completed local Claude session absent from the full live registry", async () => {
    mockSaved(true);
    mockListing([]);
    const result = await discoverOthers(claude);
    expect(result.sessions).toMatchObject([{ session_id: "claude:" + sessionId, status: "done", capabilities: { resume: true } }]);
    expect(result.sessions[0]).not.toHaveProperty("finished");
  });

  it("disables resume when the Claude session is currently attached or the registry is unavailable", async () => {
    mockSaved(true);
    mockListing([{ sessionId, kind: "interactive", cwd: "/tmp", pid: 123, status: "idle" }]);
    expect((await discoverOthers(claude)).sessions).toMatchObject([{ status: "idle", capabilities: { resume: false } }]);
    mockSaved(true);
    expect((await discoverOthers(claude)).sessions).toMatchObject([{ capabilities: { resume: false } }]);
  });

  it("uses Grok's local metadata and only offers resume after a completed headless turn", async () => {
    const request = { op: "list", provider: "grok" } as const;
    mockSaved(true);
    expect((await discoverOthers(request)).sessions).toMatchObject([{ status: "done", capabilities: { resume: true } }]);
    mockSaved(false);
    expect((await discoverOthers(request)).sessions).toMatchObject([{ status: "unknown", capabilities: { resume: false } }]);
    expect(cli.mock.calls).toEqual([["grok", ["--version"]], ["grok", ["--version"]]]);
  });

  it("keeps Antigravity's active sessions out of detached read and resume", async () => {
    vi.mocked(agySessions).mockResolvedValue({ sessions: [
      { sessionId, cwd: "/tmp", updatedAt: "2026-12-01T10:00:00Z", title: "hidden" },
      { sessionId: secondId, cwd: "/tmp" },
    ], truncated: false, read: true });
    vi.mocked(agyState).mockResolvedValue(new Map([[sessionId, "active"], [secondId, "idle"]]));
    const result = await discoverOthers({ op: "list", provider: "agy" });
    expect(result.sessions).toMatchObject([
      { status: "running", capabilities: { read: false, resume: false } },
      { status: "idle", capabilities: { read: true, resume: true } },
    ]);
    expect(JSON.stringify(result)).not.toContain("hidden");
    const active = await discoverOthers({ op: "list", provider: "agy", active_only: true });
    expect(active.sessions).toHaveLength(1);
    expect(active.sessions[0]?.session_id).toBe("agy:" + sessionId);
  });

  it("routes validated IDs to native history providers", async () => {
    vi.mocked(localHistory).mockResolvedValue(["assistant text"]);
    vi.mocked(agyHistory).mockResolvedValue(["agy response"]);
    await expect(nativeHistory("grok:../../settings")).resolves.toBeNull();
    expect(localHistory).not.toHaveBeenCalled();
    await expect(nativeHistory("grok:" + sessionId)).resolves.toEqual(["assistant text"]);
    expect(localHistory).toHaveBeenCalledWith("grok", sessionId);
    await expect(nativeHistory("agy:" + sessionId)).resolves.toEqual(["agy response"]);
    expect(agyHistory).toHaveBeenCalledWith(sessionId);
  });

  it("uses a local transcript for active Antigravity conversations without loading them through ACP", async () => {
    vi.mocked(agySessions).mockResolvedValue({ sessions: [{ sessionId, cwd: "/tmp" }], truncated: false, read: true });
    vi.mocked(agyState).mockResolvedValue(new Map([[sessionId, "active"]]));
    vi.mocked(hasAgyTranscript).mockResolvedValue(true);
    vi.mocked(agyTranscriptHistory).mockResolvedValue(["active session reply"]);
    const result = await discoverOthers({ op: "list", provider: "agy", active_only: true });
    expect(result.sessions).toMatchObject([{ capabilities: { read: true, resume: false }, status: "running" }]);
    await expect(nativeHistory("agy:" + sessionId)).resolves.toEqual(["active session reply"]);
    expect(agyHistory).not.toHaveBeenCalled();
  });
});
