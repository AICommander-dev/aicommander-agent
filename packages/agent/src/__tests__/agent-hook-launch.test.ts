import { Readable } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { enableAgentHookConfig, removeAgentHookConfig } from "../agent-hook-config.js";
import {
  getAgentHookLaunchArgv, isAgentHookCommand, registerCliAgentHookLaunch,
  runAgentHookCommand, setAgentHookLaunchArgv,
} from "../agent-hook-launch.js";
import { agentHookReply } from "../agent-hook.js";

vi.mock("../agent-hook-config.js", () => ({
  enableAgentHookConfig: vi.fn(),
  removeAgentHookConfig: vi.fn(),
}));
vi.mock("../agent-hook.js", () => ({ agentHookReply: vi.fn() }));

afterEach(() => {
  setAgentHookLaunchArgv([]);
  vi.resetAllMocks();
  vi.restoreAllMocks();
});

describe("provider hook launcher", () => {
  it("uses the absolute Node executable and published CLI path for npm", () => {
    const node = "/opt/homebrew/bin/node";
    const script = "/opt/homebrew/lib/node_modules/@aicommander/agent/dist/bin/agent.js";
    registerCliAgentHookLaunch(node, [node, script, "run"]);
    expect(getAgentHookLaunchArgv()).toEqual([node, script]);
  });

  it("uses only the compiled executable for the Bun agent", () => {
    const binary = "/usr/local/bin/aicommander-agent";
    registerCliAgentHookLaunch(binary, [binary, "/$bunfs/root/agent"]);
    expect(getAgentHookLaunchArgv()).toEqual([binary]);
  });

  it("preserves spaces in the packaged app path and rejects non-absolute or development launch paths", () => {
    const executable = "/Applications/AI Commander.app/Contents/MacOS/AI Commander";
    setAgentHookLaunchArgv([executable]);
    expect(getAgentHookLaunchArgv()).toEqual([executable]);
    setAgentHookLaunchArgv(["aicommander-agent"]);
    expect(getAgentHookLaunchArgv()).toBeUndefined();
    registerCliAgentHookLaunch("/opt/local/bin/node", ["/opt/local/bin/node", "/project/bin/agent.ts"]);
    expect(getAgentHookLaunchArgv()).toBeUndefined();
  });
});

describe("provider hook commands", () => {
  it("routes a hook invocation to stdin and emits the provider response", async () => {
    const input = Readable.from(["{}"]);
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    expect(isAgentHookCommand("agent-hook")).toBe(true);
    expect(isAgentHookCommand("agent-hooks")).toBe(true);
    expect(isAgentHookCommand("run")).toBe(false);
    vi.mocked(agentHookReply).mockResolvedValue({ decision: "block", reason: "follow up" });
    expect(await runAgentHookCommand(["agent-hook", "claude"], input)).toBe(0);
    expect(agentHookReply).toHaveBeenCalledExactlyOnceWith("claude", input);
    expect(log).toHaveBeenCalledWith(JSON.stringify({ decision: "block", reason: "follow up" }));
  });

  it("removes integrations for one user and reports a refused operation", async () => {
    const input = Readable.from([]);
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    vi.mocked(removeAgentHookConfig).mockResolvedValue({ type: "hook", installed: false, state: "blocked" });
    expect(await runAgentHookCommand(["agent-hooks", "remove", "grok"], input)).toBe(1);
    expect(removeAgentHookConfig).toHaveBeenCalledExactlyOnceWith("grok");
    expect(log).toHaveBeenCalledWith(JSON.stringify([
      { provider: "grok", type: "hook", installed: false, state: "blocked" },
    ]));
  });

  it("can re-enable all three providers and rejects invalid commands without modifying settings", async () => {
    const input = Readable.from([]);
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.mocked(enableAgentHookConfig).mockResolvedValue({ type: "hook", installed: false, state: "missing" });
    expect(await runAgentHookCommand(["agent-hooks", "enable", "codex"], input)).toBe(1);
    expect(enableAgentHookConfig).not.toHaveBeenCalled();
    expect(await runAgentHookCommand(["agent-hooks", "enable"], input)).toBe(0);
    expect(vi.mocked(enableAgentHookConfig).mock.calls).toEqual([["claude"], ["grok"], ["agy"]]);
  });
});
