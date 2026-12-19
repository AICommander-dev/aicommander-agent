import { beforeEach, describe, expect, it, vi } from "vitest";
import { getCodingAgentDetails, liveCodingSessionCounts } from "../coding-agent-details.js";
import { providerCli } from "../provider-cli.js";

vi.mock("../provider-cli.js", () => ({ providerCli: vi.fn() }));
const cli = vi.mocked(providerCli);

beforeEach(() => {
  cli.mockReset().mockResolvedValue({ status: "failed", stdout: "" });
});

describe("coding agent details", () => {
  it("reports parsed CLI versions and only the Claude authentication boolean", async () => {
    cli.mockImplementation(async (_provider, args) => args.includes("--version")
      ? { status: "ok", stdout: "2.1.347 (Claude Code)\n" }
      : { status: "ok", stdout: JSON.stringify({ loggedIn: false, token: "secret", email: "private" }) });
    await expect(getCodingAgentDetails("claude")).resolves.toEqual({ version: "2.1.347", authenticated: false });
    expect(cli).toHaveBeenCalledWith("claude", ["auth", "status", "--json"], 1500, 1);
  });

  it("leaves unsupported or failed authentication unknown", async () => {
    cli.mockImplementation(async (_provider, args) => args.includes("--version")
      ? { status: "ok", stdout: "1.5.31\n" }
      : { status: "ok", stdout: "Usage: agy login [--no-browser]" });
    await expect(getCodingAgentDetails("agy")).resolves.toEqual({ version: "1.5.31" });
    expect(cli).not.toHaveBeenCalledWith("agy", ["login", "--status"]);
    cli.mockResolvedValue({ status: "failed", stdout: "" });
    await expect(getCodingAgentDetails("codex")).resolves.toEqual({});
  });

  it("reports a supported status check and rejects extraneous version output", async () => {
    cli.mockImplementation(async (_provider, args) => ({
      status: "ok",
      stdout: args.includes("--help") ? "  --status  Check authentication" : "1.5.31\nsecret",
    }));
    await expect(getCodingAgentDetails("agy")).resolves.toEqual({ authenticated: true });
    expect(cli).toHaveBeenCalledWith("agy", ["login", "--status"]);
    cli.mockClear();
    await expect(getCodingAgentDetails("agy", AbortSignal.abort())).resolves.toEqual({});
    expect(cli).not.toHaveBeenCalled();
  });

  it("counts a managed alias and its native conversation once, and preserves known zero", () => {
    const native = [
      { session_id: "claude:native", provider: "claude", status: "running" },
      { session_id: "claude:waiting", provider: "claude", status: "waiting" },
      { session_id: "agy:native", provider: "agy", status: "running" },
      { session_id: "agy:saved", provider: "agy", status: "idle" },
      { session_id: "codex:unknown", provider: "codex", status: "unknown" },
    ];
    const managed = [
      { session_id: "claude:alias", native_session_id: "claude:native", provider: "claude", status: "running" },
      { session_id: "claude:new", provider: "claude", status: "running" },
    ];
    expect(liveCodingSessionCounts("claude", native, managed, true)).toEqual({ active_sessions: 3, busy_sessions: 2 });
    expect(liveCodingSessionCounts("claude", [], [], true)).toEqual({ active_sessions: 0, busy_sessions: 0 });
    expect(liveCodingSessionCounts("codex", native, managed, false)).toEqual({});
    expect(liveCodingSessionCounts("agy", native, managed, false)).toEqual({ active_sessions: 1 });
  });
});
