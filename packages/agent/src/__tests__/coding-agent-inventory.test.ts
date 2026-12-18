import { access, realpath, stat } from "node:fs/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { CodingAgents } from "@aicommander/protocol";
import { getAgentHookConfig } from "../agent-hook-config.js";
import { CODING_AGENT_POLL_INTERVAL_MS, detectCodingAgents, startCodingAgentInventory } from "../coding-agent-inventory.js";

vi.mock("node:fs/promises", () => ({ access: vi.fn(), realpath: vi.fn(), stat: vi.fn() }));
vi.mock("node:os", () => ({ homedir: () => "/test/user" }));
vi.mock("../login-shell-path.js", () => ({
  applyLoginShellPath: (env: NodeJS.ProcessEnv) => { env.PATH = "/login/bin:" + env.PATH; },
  pendingLoginShellPath: () => null,
}));
vi.mock("../agent-hook-config.js", () => ({ getAgentHookConfig: vi.fn() }));
vi.mock("../agent-hook-launch.js", () => ({ getAgentHookLaunchArgv: () => ["/agent"] }));

const platform = Object.getOwnPropertyDescriptor(process, "platform")!;

afterEach(() => {
  Object.defineProperty(process, "platform", platform);
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("coding agent discovery", () => {
  it("uses the CLI environment, executable files, and recognized release paths", async () => {
    Object.defineProperty(process, "platform", { value: "darwin" });
    vi.stubEnv("PATH", ":relative:/bin");
    const files: Record<string, string> = {
      "/login/bin/codex": "/test/user/.codex/packages/standalone/releases/0.177.4-aarch64-apple-darwin/bin/codex",
      "/login/bin/claude": "/test/user/.local/share/claude/versions/bundles/2.1.347@868551ef31b5.8efbaf80/claude.app/Contents/MacOS/claude",
      "/bin/grok": "/test/user/.grok/downloads/grok-1.0.112-macos-aarch64",
      "/bin/agy": "/other/directory/1.2.3/agy",
    };
    vi.mocked(stat).mockImplementation(async (path) => {
      if (String(path) in files) return { isFile: () => true } as Awaited<ReturnType<typeof stat>>;
      throw Object.assign(new Error("not found"), { code: "ENOENT" });
    });
    vi.mocked(access).mockResolvedValue(undefined);
    vi.mocked(realpath).mockImplementation(async path => files[String(path)]);
    vi.mocked(getAgentHookConfig).mockImplementation(async provider => ({
      type: "hook", installed: provider === "claude",
      state: { claude: "installed", grok: "missing", agy: "disabled" }[provider] as "installed" | "missing" | "disabled",
    }));

    await expect(detectCodingAgents()).resolves.toEqual({
      codex: { installed: true, version: "0.177.4" },
      claude: { installed: true, version: "2.1.347", integration: "installed" },
      grok: { installed: true, version: "1.0.112", integration: "auto" },
      agy: { installed: true, integration: "disabled" },
    });
    expect(vi.mocked(stat).mock.calls.every(([path]) => String(path).startsWith("/"))).toBe(true);
    expect(getAgentHookConfig).toHaveBeenCalledWith("claude", ["/agent"]);
  });

  it("distinguishes confirmed absence from probe failure", async () => {
    Object.defineProperty(process, "platform", { value: "linux" });
    vi.stubEnv("PATH", "/bin");
    vi.mocked(stat).mockImplementation(async (path) => {
      if (String(path) === "/bin/claude") return { isFile: () => true } as Awaited<ReturnType<typeof stat>>;
      throw Object.assign(new Error("probe error"), { code: String(path).endsWith("/agy") ? "EIO" : "ENOENT" });
    });
    vi.mocked(access).mockRejectedValue(Object.assign(new Error("not executable"), { code: "EACCES", syscall: "access" }));
    await expect(detectCodingAgents()).resolves.toEqual({
      codex: { installed: false },
      claude: { installed: false },
      grok: { installed: false },
    });
  });
});

describe("coding agent inventory reporting", () => {
  it("publishes the first snapshot and changes, and stops on disconnect", async () => {
    vi.useFakeTimers();
    const first = { codex: { installed: true } };
    const changed = { codex: { installed: false } };
    const send = vi.fn();
    const probe = vi.fn<() => Promise<CodingAgents>>()
      .mockResolvedValueOnce(first)
      .mockResolvedValueOnce({ codex: { installed: true } })
      .mockRejectedValueOnce(new Error("probe failed"))
      .mockResolvedValue(changed);
    const disconnect = new AbortController();
    const snapshot = startCodingAgentInventory(disconnect.signal, send, probe);
    expect(snapshot()).toBeUndefined();
    await vi.advanceTimersByTimeAsync(CODING_AGENT_POLL_INTERVAL_MS * 2);
    expect(send.mock.calls).toEqual([[first]]);
    expect(snapshot()).toEqual(first);
    await vi.advanceTimersByTimeAsync(CODING_AGENT_POLL_INTERVAL_MS);
    expect(send.mock.calls).toEqual([[first], [changed]]);
    expect(snapshot()).toEqual(changed);
    disconnect.abort();
    await vi.advanceTimersByTimeAsync(CODING_AGENT_POLL_INTERVAL_MS);
    expect(probe).toHaveBeenCalledTimes(4);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("ignores a late probe after disconnect and does not overlap probes", async () => {
    vi.useFakeTimers();
    const disconnect = new AbortController();
    let finish!: (value: CodingAgents) => void;
    const probe = vi.fn(() => new Promise<CodingAgents>(resolve => { finish = resolve; }));
    const send = vi.fn();
    const snapshot = startCodingAgentInventory(disconnect.signal, send, probe);
    await vi.advanceTimersByTimeAsync(CODING_AGENT_POLL_INTERVAL_MS);
    expect(probe).toHaveBeenCalledTimes(1);
    disconnect.abort();
    finish({ grok: { installed: true } });
    await vi.advanceTimersByTimeAsync(0);
    expect(send).not.toHaveBeenCalled();
    expect(snapshot()).toBeUndefined();
  });
});
