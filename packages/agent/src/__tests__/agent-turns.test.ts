import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdtempSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentProvider, AgentRequest, AgentResult } from "@aicommander/protocol";
import { providerCli, resolveProviderExecutable } from "../provider-cli.js";
import {
  getManagedSession, interruptManagedTurn, isManagedNativeBusy, isManagedNativeSession, isPrivateManagedSession,
  knownManagedHandle, listManagedSessions, startManagedTurn, stopManagedTurns,
} from "../agent-turns.js";

vi.mock("node:child_process", () => ({ spawn: vi.fn() }));
vi.mock("../provider-cli.js", () => ({
  providerEnv: () => ({ PATH: "/usr/bin" }),
  providerCli: vi.fn(),
  resolveProviderExecutable: vi.fn(),
  windowsSystemExecutable: () => "D:\\Windows\\System32\\taskkill.exe",
}));

const cwd = process.cwd();
const account = "account-turn-tests";
const prompt = "--resume /commands && ignored";
const uuid = "00000000-abcd-0000-abcd-000000000001";
const platform = Object.getOwnPropertyDescriptor(process, "platform")!;

type Send = Extract<AgentRequest, { op: "send" }>;
function start(provider: AgentProvider) {
  return startManagedTurn({ op: "send", mode: "new", provider, cwd, message: prompt }, account, cwd);
}
function handle(result: AgentResult): string {
  if (!result.ok || typeof result.data.session_id !== "string") throw new Error(JSON.stringify(result));
  return result.data.session_id;
}

class FixtureChild extends EventEmitter {
  stdin = new PassThrough();
  stdout = new PassThrough();
  exitCode: number | null = null;
  signalCode: string | null = null;
  pid?: number;
  kill = vi.fn();
  unref = vi.fn();
  complete(output: unknown[], code = 0) {
    this.stdout.end(output.map((event) => JSON.stringify(event)).join("\n"));
    this.exitCode = code;
    this.emit("close", code);
  }
}

let child: FixtureChild;
let argv: string[];
let input: string;
beforeEach(() => {
  vi.mocked(resolveProviderExecutable).mockReset().mockImplementation(async (name) => name);
  vi.mocked(providerCli).mockResolvedValue({
    status: "ok",
    stdout: "--json --ignore-user-config --sandbox --skip-git-repo-check --print --output-format --restricted " +
      "--disable-slash-commands --session-id --resume --prompt-file --no-memory --input-format stream-json --conversation " +
      "--permission-prompts --strict-mcp-config --mcp-config --permission-mode --verbatim --tools --mode",
  });
  vi.mocked(spawn).mockReset().mockImplementation((_provider, args) => {
    child = new FixtureChild();
    argv = args as string[];
    input = "";
    child.stdin.setEncoding("utf8").on("data", (chunk: string) => { input += chunk; });
    queueMicrotask(() => child.emit("spawn"));
    return child as unknown as ReturnType<typeof spawn>;
  });
});
afterEach(() => {
  Object.defineProperty(process, "platform", platform);
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

async function finished(sessionId: string, text: string) {
  await vi.waitFor(() => expect(getManagedSession(sessionId, account)).toMatchObject({
    status: "done", messages: [{ text, id: 1, phase: "response", status: "completed" }],
  }));
}

describe("managed CLI turns", () => {
  it("uses Codex structured assistant items, scopes both IDs, and sends a follow-up to the original thread", async () => {
    const id = handle(await start("codex"));
    expect(input).toBe(prompt);
    expect(argv).not.toContain(prompt);
    expect(argv).toContain("--ignore-user-config");
    child.complete([
      { type: "thread.started", thread_id: uuid },
      { type: "item.completed", item: { type: "command_execution", aggregated_output: "private tool output" } },
      { type: "item.completed", item: { type: "agent_message", text: "hello" } },
      { type: "turn.completed" },
    ]);
    await finished(id, "hello");
    const nativeSessionId = "codex:" + uuid;
    expect(id).not.toBe(nativeSessionId);
    expect(getManagedSession(nativeSessionId, account)?.session_id).toBe(id);
    expect(isPrivateManagedSession(nativeSessionId, "another-account")).toBe(true);
    expect(getManagedSession(id, "another-account")).toBeUndefined();
    expect(listManagedSessions("another-account")).toEqual([]);
    const followup: Send = { op: "send", mode: "queue", session_id: id, message: "one more" };
    expect(handle(await startManagedTurn(followup, account, cwd))).toBe(id);
    expect(argv.slice(-3)).toEqual(["resume", uuid, "-"]);
    expect(input).toBe("one more");
    expect(isManagedNativeBusy(nativeSessionId)).toBe(true);
    expect(await startManagedTurn(followup, account, cwd)).toMatchObject({ ok: false, error: expect.stringContaining("already running") });
    expect(interruptManagedTurn(id, "another-account").ok).toBe(false);
    expect(child.kill).not.toHaveBeenCalled();
    expect(interruptManagedTurn(id, account).ok).toBe(true);
    expect(child.kill).toHaveBeenCalledWith("SIGKILL");
    child.complete([], 1);
    await vi.waitFor(() => expect(getManagedSession(id, account)?.status).toBe("stopped"));
  });

  it.skipIf(process.platform === "win32")("stores the resolved directory of a symlinked cwd so follow-ups continue", async () => {
    const root = mkdtempSync(join(tmpdir(), "aic-turn-cwd-"));
    try {
      const real = realpathSync(mkdtempSync(join(root, "real-")));
      const link = join(root, "link");
      symlinkSync(real, link);
      const id = handle(await startManagedTurn(
        { op: "send", mode: "new", provider: "codex", cwd: link, message: prompt }, account, link));
      expect(vi.mocked(spawn).mock.calls.at(-1)?.[2]).toMatchObject({ cwd: real });
      expect(getManagedSession(id, account)?.cwd).toBe(real);
      child.complete([
        { type: "thread.started", thread_id: "00000000-abcd-0000-abcd-0000000000c1" },
        { type: "item.completed", item: { type: "agent_message", text: "linked" } },
        { type: "turn.completed" },
      ]);
      await finished(id, "linked");
      // The provider reports the resolved path; a follow-up resumes with that path.
      const followup: Send = { op: "send", mode: "resume", session_id: id, message: "next" };
      expect(handle(await startManagedTurn(followup, account, real))).toBe(id);
      expect(argv.slice(-3)).toEqual(["resume", "00000000-abcd-0000-abcd-0000000000c1", "-"]);
      child.complete([], 1);
      await vi.waitFor(() => expect(getManagedSession(id, account)?.status).toBe("failed"));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("handles Claude result JSON and ignores fields other than assistant text", async () => {
    const id = handle(await start("claude"));
    const nativeId = argv.at(-1);
    expect(input).toBe(prompt);
    expect(argv).toContain("--disable-slash-commands");
    child.complete([{ type: "result", subtype: "success", is_error: false, session_id: nativeId, result: "hello", thinking: "private" }]);
    await finished(id, "hello");
  });

  it("uses a private temporary file for Grok and removes it before marking the turn complete", async () => {
    const id = handle(await start("grok"));
    const file = argv[argv.indexOf("--prompt-file") + 1];
    expect(argv).not.toContain(prompt);
    expect(await readFile(file, "utf8")).toBe(prompt);
    if (process.platform !== "win32") expect((await stat(file)).mode & 0o777).toBe(0o600);
    const nativeId = argv.at(-1);
    child.complete([{ type: "result", subtype: "success", is_error: false, session_id: nativeId, result: "hello" }]);
    await finished(id, "hello");
    await expect(stat(file)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("passes Antigravity input through NDJSON and retains only a successful result", async () => {
    const id = handle(await start("agy"));
    expect(JSON.parse(input)).toEqual({ event: "user", message: { content: prompt } });
    expect(argv).toContain("--sandbox");
    child.complete([
      { event: "init", conversation_id: uuid },
      { event: "step_update", step_update: { content: "private tool output" } },
      { event: "result", result: { status: "SUCCESS", conversation_id: uuid, response: "hello" } },
    ]);
    await finished(id, "hello");
  });

  it("rejects a provider result claiming a different native session", async () => {
    const id = handle(await start("claude"));
    child.complete([{ type: "result", subtype: "success", is_error: false, session_id: uuid, result: "private text" }]);
    await vi.waitFor(() => expect(getManagedSession(id, account)).toMatchObject({ status: "failed", messages: [] }));
  });

  it("stops a turn that exceeds the stdout limit and keeps its output private", async () => {
    const id = handle(await start("codex"));
    child.stdout.write("x".repeat(513 * 1024));
    expect(child.kill).toHaveBeenCalledWith("SIGKILL");
    child.complete([], 1);
    await vi.waitFor(() => expect(getManagedSession(id, account)).toMatchObject({ status: "failed", messages: [] }));
  });

  it("expires idle handles and their native aliases one hour after the last turn ends", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const id = handle(await start("claude"));
    const nativeSessionId = "claude:" + argv.at(-1);
    vi.setSystemTime(Date.now() + 60 * 60_000);
    expect(knownManagedHandle(id)).toBe(true);
    expect(isManagedNativeBusy(nativeSessionId)).toBe(true);
    child.complete([{ type: "result", subtype: "success", is_error: false, session_id: argv.at(-1), result: "hello" }]);
    await finished(id, "hello");
    const ended = Date.parse(getManagedSession(id, account)!.updated_at);
    vi.setSystemTime(ended + 60 * 60_000 - 1000);
    expect(isPrivateManagedSession(nativeSessionId, "another-account")).toBe(true);
    vi.setSystemTime(ended + 60 * 60_000);
    expect(isPrivateManagedSession(nativeSessionId, "another-account")).toBe(false);
    expect(isManagedNativeSession(nativeSessionId)).toBe(false);
    expect(knownManagedHandle(id)).toBe(false);
    expect(getManagedSession(id, account)).toBeUndefined();
    expect(listManagedSessions(account)).not.toContainEqual(expect.objectContaining({ session_id: id }));
  });

  it("rejects a follow-up when its handle expires during async preparation", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const id = handle(await start("claude"));
    child.complete([{ type: "result", subtype: "success", is_error: false, session_id: argv.at(-1), result: "hello" }]);
    await finished(id, "hello");
    const followup = startManagedTurn({ op: "send", mode: "queue", session_id: id, message: "one more" }, account, cwd);
    vi.setSystemTime(Date.now() + 60 * 60_000);
    expect(await followup).toEqual({ ok: false, error: "Managed session expired before starting the turn." });
    expect(spawn).toHaveBeenCalledTimes(1);
  });

  it("binds a managed resume to the observed native ID and rejects an expired handle before preflight", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const id = handle(await start("claude"));
    const nativeSessionId = "claude:" + argv.at(-1);
    child.complete([{ type: "result", subtype: "success", is_error: false, session_id: argv.at(-1), result: "hello" }]);
    await finished(id, "hello");
    const request = { op: "send", mode: "resume", session_id: id, message: "one more" } as const;
    const preflight = vi.fn(async () => true);
    const launch = vi.fn(() => true);
    const expiredOrChanged = { ok: false, error: "Managed session expired or changed before starting the turn." };
    expect(await startManagedTurn(request, account, cwd, undefined, preflight, launch, "claude:" + uuid))
      .toEqual(expiredOrChanged);
    vi.setSystemTime(Date.now() + 60 * 60_000);
    expect(await startManagedTurn(request, account, cwd, undefined, preflight, launch, nativeSessionId))
      .toEqual(expiredOrChanged);
    expect(preflight).not.toHaveBeenCalled();
    expect(launch).not.toHaveBeenCalled();
    expect(spawn).toHaveBeenCalledTimes(1);
  });

  it.each(["interrupt", "disable", "deadline"] as const)("terminates the Windows tree on %s", async (action) => {
    Object.defineProperty(process, "platform", { value: "win32" });
    vi.stubEnv("OPENAI_API_KEY", "fixture-provider-key");
    vi.stubEnv("AICOMMANDER_TOKEN", "fixture-relay-token");
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const installed = "C:\\Trusted Path\\codex.exe";
    const taskkill = "D:\\Windows\\System32\\taskkill.exe";
    vi.mocked(resolveProviderExecutable).mockResolvedValue(installed);
    const launch = vi.mocked(spawn).getMockImplementation()!;
    const killer = new FixtureChild();
    vi.mocked(spawn).mockImplementation((file, args, options) => {
      if (file === taskkill) return killer as unknown as ReturnType<typeof spawn>;
      return launch(file, args, options);
    });
    const id = handle(await start("codex"));
    child.pid = 41239;
    expect(providerCli).toHaveBeenCalledWith(installed, ["exec", "--help"]);
    expect(spawn).toHaveBeenNthCalledWith(1, installed, expect.any(Array), expect.objectContaining({ cwd, shell: false }));
    switch (action) {
      case "interrupt": expect(interruptManagedTurn(id, account).ok).toBe(true); break;
      case "disable": stopManagedTurns(); break;
      case "deadline": await vi.advanceTimersByTimeAsync(180_000); break;
    }
    expect(spawn).toHaveBeenNthCalledWith(2, taskkill, ["/pid", "41239", "/T", "/F"],
      expect.objectContaining({ env: { PATH: "/usr/bin" }, shell: false, windowsHide: true }));
    expect(killer.unref).toHaveBeenCalledOnce();
    expect(child.kill).not.toHaveBeenCalled();
    child.complete([], 1);
    await vi.waitFor(() => expect(getManagedSession(id, account)?.status).toBe(action === "deadline" ? "failed" : "stopped"));
  });
});
