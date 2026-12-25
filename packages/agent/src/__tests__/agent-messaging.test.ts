import { EventEmitter } from "node:events";
import { PassThrough, Writable } from "node:stream";
import { homedir } from "node:os";
import { join, win32 } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { answerAgentRequest as answer } from "../agent-messaging.js";
import { supportsScopedList } from "../codex-history.js";
import {
  getManagedSession, hasManagedProvider, interruptManagedTurn, isManagedNativeBusy,
  isPrivateManagedSession, listManagedSessions, startManagedTurn,
} from "../agent-turns.js";
import { discoverOthers, nativeHistory } from "../other-providers.js";
import { ensureAgentHookServer } from "../agent-hook.js";
import { getAgentHookConfig, installAgentHookConfig } from "../agent-hook-config.js";
import { claimAgentHookMessage } from "../agent-queue.js";

const answerAgentRequest = (
  request: Parameters<typeof answer>[0], accountId: string, signal?: AbortSignal,
  authorizeDelivery = async (): Promise<boolean> => true,
) => answer(request, accountId, signal, authorizeDelivery);

const { spawn, execFile, stat } = vi.hoisted(() => ({ spawn: vi.fn(), execFile: vi.fn(), stat: vi.fn() }));
vi.mock("node:child_process", () => ({ spawn, execFile }));
vi.mock("node:fs/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:fs/promises")>(),
  stat,
}));
vi.mock("../login-shell-path.js", () => ({ pendingLoginShellPath: () => null, applyLoginShellPath: () => {} }));
vi.mock("../agent-turns.js", () => ({
  getManagedSession: vi.fn(), hasManagedProvider: vi.fn(), interruptManagedTurn: vi.fn(),
  isManagedNativeBusy: vi.fn(), isPrivateManagedSession: vi.fn(), listManagedSessions: vi.fn(),
  startManagedTurn: vi.fn(),
}));
vi.mock("../other-providers.js", () => ({ discoverOthers: vi.fn(), nativeHistory: vi.fn() }));
vi.mock("../agent-hook.js", () => ({
  ensureAgentHookServer: vi.fn(async () => true), isAgentHookSupported: () => true, stopAgentHookServer: vi.fn(),
}));
vi.mock("../agent-hook-config.js", () => ({ getAgentHookConfig: vi.fn(), installAgentHookConfig: vi.fn() }));
vi.mock("../agent-hook-launch.js", () => ({ getAgentHookLaunchArgv: () => ["/bin/aicommander-agent"] }));

const id = "01912345-1234-1234-1234-123456789abc";
const windows = process.platform === "win32";
const windowsBin = "C:\\aic-test-bin";
const windowsRoot = "C:\\Windows";
const codexExecutable = windows ? win32.join(windowsBin, "codex.exe") : "codex";
const whoamiExecutable = win32.join(windowsRoot, "System32", "whoami.exe");
const session_id = "codex:" + id;
const thread = { id, cwd: join(homedir(), "test"), status: { type: "active" }, preview: "private" };
const list = { op: "list", provider: "codex" } as const;
const read = { op: "read", session_id, limit: 1, wait_seconds: 0 } as const;
const send = { op: "send", session_id, mode: "queue", message: '--resume $(echo test) "abc"\nnext' } as const;
const nativeSession = (provider: "claude" | "grok" | "agy") => ({
  session_id: provider + ":" + id, provider, cwd: thread.cwd, status: "unknown" as const, updated_at: null,
  capabilities: { resume: false, read: true, queue: false, steer: false, interrupt: false, new: false },
});
const queueCalls = () => execFile.mock.calls.filter(([, args]) => args.includes("--thread"));
let version: string;
let threads: unknown[];
let pages: { data: unknown[]; nextCursor?: string }[];
let rpc: { method: string; params: Record<string, unknown> }[];
let queueFailed: boolean;
let socket: AbortController;

beforeEach(() => {
  vi.clearAllMocks();
  socket = new AbortController();
  stat.mockReset().mockImplementation(async (path: string) => {
    if (path !== codexExecutable) throw new Error("Missing test executable");
    return { isFile: () => true };
  });
  if (windows) {
    vi.stubEnv("PATH", windowsBin);
    vi.stubEnv("SystemRoot", windowsRoot);
  }
  vi.mocked(discoverOthers).mockResolvedValue({ sessions: [], providers: {} });
  vi.mocked(getAgentHookConfig).mockResolvedValue({ type: "hook", installed: false, state: "missing" });
  vi.mocked(installAgentHookConfig).mockResolvedValue({
    type: "hook", installed: true, state: "installed", installed_now: true, reload_required: true,
  });
  vi.mocked(nativeHistory).mockResolvedValue(null);
  vi.mocked(getManagedSession).mockReturnValue(undefined);
  vi.mocked(listManagedSessions).mockReturnValue([]);
  vi.mocked(hasManagedProvider).mockResolvedValue(false);
  vi.mocked(isPrivateManagedSession).mockReturnValue(false);
  vi.mocked(isManagedNativeBusy).mockReturnValue(false);
  vi.mocked(startManagedTurn).mockResolvedValue({ ok: true, data: {} });
  vi.mocked(interruptManagedTurn).mockReturnValue({ ok: true, data: {} });
  vi.stubEnv("OPENAI_API_KEY", "private");
  vi.stubEnv("AICOMMANDER_TOKEN", "private");
  if (process.geteuid) vi.spyOn(process, "geteuid").mockReturnValue(501);
  if (process.getuid) vi.spyOn(process, "getuid").mockReturnValue(501);
  version = "0.177.3";
  threads = [thread, thread];
  pages = [];
  rpc = [];
  queueFailed = false;
  execFile.mockImplementation((name, args, _opts, callback) => {
    if (name === whoamiExecutable) callback(null, '"S-1-16-8192"');
    else if (name !== codexExecutable) callback({ code: "ENOENT" });
    else if (args[0] === "--version") callback(null, "codex-cli " + version);
    else if (args.includes("--help")) callback(null, "codex queue --thread <THREAD> --message <TEXT>");
    else callback(queueFailed ? { code: 1, message: "private" } : null, "private");
    return {};
  });
  spawn.mockImplementation(() => {
    const stdout = new PassThrough();
    const stdin = new Writable({ write(chunk, _, done) {
      const request = JSON.parse(String(chunk));
      rpc.push(request);
      if (request.id) {
        const result = request.method === "initialize" ? { userAgent: "aicommander/" + version } :
          request.method === "thread/list" ? { data: threads } : pages.shift();
        stdout.write(JSON.stringify({ id: request.id, result }) + "\n");
      }
      done();
    } });
    return Object.assign(new EventEmitter(), { stdout, stdin, kill: vi.fn(), exitCode: null });
  });
});
afterEach(() => {
  socket.abort();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("agent messaging", () => {
  it.each(["codex", "claude", "grok", "agy"] as const)("starts requested %s turns once per idempotency key", async (provider) => {
    const request = { op: "send", mode: "new", provider, cwd: thread.cwd, message: "hello",
      idempotency_key: "new-" + provider } as const;
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: true });
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: true });
    expect(startManagedTurn).toHaveBeenCalledExactlyOnceWith(request, "a", thread.cwd, undefined);
    await expect(answerAgentRequest({ ...request, cwd: "relative", idempotency_key: "invalid" }, "a"))
      .resolves.toMatchObject({ ok: false });
  });

  it("only resumes a discovered native session with an eligible status and an absolute project path", async () => {
    const target = "claude:" + id;
    const request = { op: "send", mode: "resume", session_id: target, message: "hello" } as const;
    const saved = nativeSession("claude");
    const row = { ...saved, status: "done" as const, capabilities: { ...saved.capabilities, resume: true } };
    vi.mocked(discoverOthers).mockResolvedValueOnce({ sessions: [{ ...row, capabilities: { ...row.capabilities, resume: false } }],
      providers: {} }).mockResolvedValue({ sessions: [row], providers: {} });
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: false });
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: true });
    expect(startManagedTurn).toHaveBeenCalledExactlyOnceWith(request, "a", thread.cwd, undefined, expect.any(Function));
    vi.mocked(isManagedNativeBusy).mockReturnValue(true);
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: false });
    expect(startManagedTurn).toHaveBeenCalledTimes(1);
  });

  it("rechecks the original native session on managed follow-ups and on exact alias listing", async () => {
    const saved = nativeSession("claude");
    const managedId = "claude:" + id.replace(/c$/, "d");
    const session = {
      session_id: managedId, native_session_id: saved.session_id, native_origin: "external",
      provider: "claude", cwd: saved.cwd, status: "done", updated_at: "2026-12-15T00:00:00Z", messages: [],
    } as const;
    vi.mocked(getManagedSession).mockReturnValue(session);
    vi.mocked(listManagedSessions).mockReturnValue([session]);
    vi.mocked(hasManagedProvider).mockResolvedValue(true);
    vi.mocked(startManagedTurn).mockImplementation(async (_request, _account, _cwd, _signal, verifyResume) =>
      await verifyResume?.() ? { ok: true, data: {} } : { ok: false, error: "Unsafe resume" });
    const provider = "claude";
    const request = { ...send, session_id: managedId, mode: "resume" as const };
    const check = { op: "list", provider, session_id: saved.session_id } as const;
    const eligible = { ...saved, status: "done" as const, capabilities: { ...saved.capabilities, resume: true } };
    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [eligible], providers: {} });

    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: true });
    expect(discoverOthers).toHaveBeenLastCalledWith(check);

    // Another client has opened the conversation, but the managed turn still
    // shows its last completion. An idle Claude process holds the session open.
    const attached = { ...saved, status: "idle" as const };
    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [attached], providers: {} });
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: false });
    const aliasList = await answerAgentRequest({ op: "list", provider, session_id: managedId }, "a");
    expect(aliasList).toMatchObject({ ok: true, data: { sessions: [
      { session_id: managedId, capabilities: { queue: true, resume: false, interrupt: false } },
    ] } });
    expect(aliasList.ok && aliasList.data.sessions).toHaveLength(1);
    expect(discoverOthers).toHaveBeenLastCalledWith({ ...check, active_only: false });

    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [], providers: {} });
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: false });
  });

  it("requires a fresh exact native match before continuing a newly managed session", async () => {
    const saved = nativeSession("agy");
    const managedId = "agy:" + id.replace(/c$/, "d");
    const session = {
      session_id: managedId, native_session_id: saved.session_id, native_origin: "new",
      provider: "agy", cwd: saved.cwd, status: "done", updated_at: "2026-12-15T00:00:00Z", messages: [],
    } as const;
    vi.mocked(getManagedSession).mockReturnValue(session);
    vi.mocked(listManagedSessions).mockReturnValue([session]);
    vi.mocked(hasManagedProvider).mockResolvedValue(true);
    vi.mocked(startManagedTurn).mockImplementation(async (_request, _account, _cwd, _signal, verifyResume) =>
      await verifyResume?.() ? { ok: true, data: {} } : { ok: false, error: "Unsafe resume" });
    const request = { ...send, session_id: managedId, mode: "resume" as const };
    const aliasList = { op: "list", provider: "agy", session_id: managedId } as const;
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: false });
    await expect(answerAgentRequest(aliasList, "a")).resolves.toMatchObject({ ok: true, data: { sessions: [
      { session_id: managedId, capabilities: { queue: true, resume: false } },
    ] } });

    const eligible = { ...saved, status: "idle" as const, capabilities: { ...saved.capabilities, resume: true } };
    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [eligible], providers: {} });
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: true });
    await expect(answerAgentRequest(aliasList, "a")).resolves.toMatchObject({ ok: true, data: { sessions: [
      { session_id: managedId, capabilities: { queue: true, resume: true } },
    ] } });

    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [{ ...saved, status: "running" }], providers: {} });
    await expect(answerAgentRequest(request, "a")).resolves.toMatchObject({ ok: false });
    await expect(answerAgentRequest(aliasList, "a")).resolves.toMatchObject({ ok: true, data: { sessions: [
      { session_id: managedId, capabilities: { queue: true, resume: false } },
    ] } });
  });

  it("paginates bounded native replies and redacts text before returning it", async () => {
    const target = "grok:" + id;
    vi.mocked(nativeHistory).mockResolvedValue(["Bearer private", "older"]);
    const request = { ...read, session_id: target };
    const page = await answerAgentRequest(request, "a");
    expect(page).toMatchObject({ ok: true, data: { messages: [{ text: "[redacted]" }] } });
    if (!page.ok || typeof page.data.next_cursor !== "string") throw new Error("Missing cursor");
    const cursor = page.data.next_cursor;
    vi.mocked(nativeHistory).mockResolvedValue(["new reply", "Bearer private", "older"]);
    await expect(answerAgentRequest({ ...request, cursor }, "a"))
      .resolves.toMatchObject({ ok: true, data: { messages: [{ text: "older" }], next_cursor: null } });
    await expect(answerAgentRequest({ ...request, cursor: "agy:" + cursor }, "a"))
      .resolves.toMatchObject({ ok: false });
  });

  it("does not discover or read another account's managed identifiers", async () => {
    const target = "agy:" + id;
    vi.mocked(isPrivateManagedSession).mockImplementation((id, account) => id === target && account === "other");
    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [nativeSession("agy")], providers: {} });
    await expect(answerAgentRequest({ ...list, provider: "agy" }, "other"))
      .resolves.toMatchObject({ ok: true, data: { sessions: [] } });
    await expect(answerAgentRequest({ ...read, session_id: target }, "other"))
      .resolves.toMatchObject({ ok: false });
    expect(nativeHistory).not.toHaveBeenCalled();
  });

  it("uses the managed ID for replies and interrupts, preserving the original native history", async () => {
    const managedId = "agy:" + id;
    const originalId = "agy:" + id.replace(/c$/, "d");
    const session = {
      session_id: managedId, native_session_id: originalId, provider: "agy", cwd: thread.cwd,
      native_origin: "external",
      status: "running", updated_at: "2026-12-15T00:00:00Z",
      messages: [{ id: 1, text: "Bearer private", timestamp: "2026-12-15T00:00:00Z",
        truncated: false, status: "completed", phase: "response" }],
    } as const;
    vi.mocked(getManagedSession).mockImplementation((id) =>
      id === originalId || id === managedId ? session : undefined);
    vi.mocked(listManagedSessions).mockReturnValue([session]);
    vi.mocked(nativeHistory).mockResolvedValue(["original history"]);
    await expect(answerAgentRequest({ ...list, provider: "agy", active_only: true }, "a"))
      .resolves.toMatchObject({ ok: true, data: { sessions: [
        { session_id: managedId, managed: true, capabilities: { interrupt: true, resume: false, queue: true } },
      ] } });
    const managed = await answerAgentRequest({ ...read, session_id: managedId }, "a");
    expect(managed).toMatchObject({ ok: true, data: { status: "running", messages: [{ text: "[redacted]" }] } });
    expect(JSON.stringify(managed)).not.toContain("private");
    await expect(answerAgentRequest({ ...read, session_id: originalId }, "a"))
      .resolves.toMatchObject({ ok: true, data: { messages: [{ text: "original history" }] } });
    await expect(answerAgentRequest({ op: "send", mode: "interrupt", session_id: originalId }, "a"))
      .resolves.toMatchObject({ ok: false });
    await expect(answerAgentRequest({ op: "send", mode: "interrupt", session_id: managedId }, "a"))
      .resolves.toMatchObject({ ok: true });
    expect(interruptManagedTurn).toHaveBeenCalledExactlyOnceWith(managedId, "a");
  });

  it("uses only scoped, indexed metadata and deduplicates active sessions", async () => {
    threads.push({ ...thread, id: id.slice(0, -1) + "d", status: { type: "notLoaded" } });
    const result = await answerAgentRequest({ ...list, active_only: true }, "a");
    expect(result).toMatchObject({ ok: true, data: { sessions: [
      { session_id, status: "running", cwd: thread.cwd, capabilities: { read: true, queue: true, steer: false } },
    ] } });
    expect(JSON.stringify(result)).not.toContain("private");
    expect(rpc[2]).toMatchObject({ method: "thread/list", params: {
      currentAccountOnly: true, useStateDbOnly: true, sourceKinds: expect.arrayContaining(["cli", "exec"]),
    } });
  });

  it("probes version, sign-in, and live counts only on an explicit machine status request", async () => {
    const idleId = id.replace(/c$/, "d");
    threads = [thread, { ...thread, id: idleId, status: { type: "idle" } }];
    const activeList = { ...list, active_only: true };
    const normal = await answerAgentRequest(activeList, "a");
    expect(normal).toMatchObject({ ok: true, data: { sessions: [{ session_id }] } });
    expect(execFile.mock.calls.some(([, args]) => args.includes("login"))).toBe(false);
    expect(JSON.stringify(normal)).not.toContain("busy_sessions");

    const detail = await answerAgentRequest({ ...activeList, include_cli_details: true }, "a");
    expect(detail).toMatchObject({ ok: true, data: {
      sessions: [{ session_id }],
      providers: { codex: { version: "0.177.3", authenticated: true, active_sessions: 2, busy_sessions: 1 } },
      pending_by_provider: { codex: 0 },
    } });
    expect(execFile.mock.calls.some(([, args]) => args.join(" ") === "login status")).toBe(true);
    expect(JSON.stringify(detail)).not.toContain("private");
  });

  it("sends a native message through the hook without opening a new turn or exposing queue state to another account", async () => {
    const target = nativeSession("claude");
    vi.mocked(discoverOthers).mockResolvedValue({
      sessions: [{ ...target, status: "running" }],
      providers: { claude: { available: true } },
    } as Awaited<ReturnType<typeof discoverOthers>>);
    const request = { op: "send", mode: "queue", session_id: target.session_id, message: "After this turn" } as const;
    await expect(answerAgentRequest(request, "a", socket.signal)).resolves.toMatchObject({
      ok: true, data: { session_id: target.session_id, status: "queued", delivery: "pending",
        integration: { installed: true, installed_now: true, reload_required: true, active: null } },
    });
    expect(installAgentHookConfig).toHaveBeenCalledExactlyOnceWith("claude", ["/bin/aicommander-agent"], socket.signal);
    const queueList = { op: "list", provider: "claude", active_only: true } as const;
    await expect(answerAgentRequest(queueList, "a")).resolves.toMatchObject({
      ok: true, data: { pending_by_provider: { claude: 1 } },
    });
    await expect(answerAgentRequest(queueList, "b")).resolves.toMatchObject({
      ok: true, data: { pending_by_provider: { claude: 0 } },
    });
    expect(ensureAgentHookServer).toHaveBeenCalledExactlyOnceWith(claimAgentHookMessage);
    const history = { ...read, session_id: target.session_id };
    await expect(answerAgentRequest(history, "a")).resolves.toMatchObject({
      ok: true, data: { pending_messages: 1, history_unavailable: true },
    });
    await expect(answerAgentRequest(history, "b")).resolves.toMatchObject({ ok: false });
    expect(await claimAgentHookMessage(target.session_id)).toBe(request.message);
    expect(await claimAgentHookMessage(target.session_id)).toBeUndefined();
    await expect(answerAgentRequest(history, "a")).resolves.toMatchObject({
      ok: true, data: { pending_messages: 0, last_queued_message: { status: "accepted" } },
    });
    expect(startManagedTurn).not.toHaveBeenCalled();
    vi.mocked(getAgentHookConfig).mockResolvedValue({ type: "hook", installed: true, state: "installed" });
    await expect(answerAgentRequest({ ...request, message: "Another follow-up" }, "a", socket.signal))
      .resolves.toMatchObject({ ok: true, data: { integration: { installed: true, active: null } } });
    expect(installAgentHookConfig).toHaveBeenCalledTimes(1);
  });

  it("reports a blocked hook install while preserving the pending message and keeping list read-only", async () => {
    const target = nativeSession("agy");
    vi.mocked(discoverOthers).mockResolvedValue({
      sessions: [target], providers: { agy: { available: true } },
    } as Awaited<ReturnType<typeof discoverOthers>>);
    const integration = { type: "hook", installed: false, state: "blocked" } as const;
    vi.mocked(installAgentHookConfig).mockResolvedValue(integration);
    await expect(answerAgentRequest({ ...send, session_id: target.session_id }, "a", socket.signal))
      .resolves.toMatchObject({ ok: true, data: { status: "queued", integration } });
    vi.mocked(getAgentHookConfig).mockResolvedValue(integration);
    await expect(answerAgentRequest({ op: "list", provider: "agy" }, "a"))
      .resolves.toMatchObject({ ok: true, data: {
        providers: { agy: { integration: { ...integration, active: null } } },
        sessions: [{ pending_messages: 1 }],
      } });
    expect(installAgentHookConfig).toHaveBeenCalledTimes(1);
  });

  it("reports an unavailable hook listener and installs the hook only after the listener recovers", async () => {
    vi.useFakeTimers();
    const target = nativeSession("claude");
    const request = { ...send, session_id: target.session_id };
    vi.mocked(discoverOthers).mockResolvedValue({
      sessions: [{ ...target, status: "running" }],
      providers: { claude: { available: true } },
    } as Awaited<ReturnType<typeof discoverOthers>>);
    vi.mocked(ensureAgentHookServer).mockResolvedValueOnce(false);

    await expect(answerAgentRequest(request, "a", socket.signal)).resolves.toMatchObject({
      ok: true, data: { status: "queued", integration: {
        state: "missing", listener_available: false, active: false, warning: expect.any(String),
      } },
    });
    expect(installAgentHookConfig).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(ensureAgentHookServer).toHaveBeenCalledTimes(2);
    expect(installAgentHookConfig).toHaveBeenCalledExactlyOnceWith(
      "claude", ["/bin/aicommander-agent"], expect.any(AbortSignal),
    );
    expect(await claimAgentHookMessage(target.session_id)).toBe(request.message);
    expect(await claimAgentHookMessage(target.session_id)).toBeUndefined();
    expect(startManagedTurn).not.toHaveBeenCalled();
  });

  it("does not retry hook installation after machine access is revoked", async () => {
    vi.useFakeTimers();
    const target = nativeSession("claude");
    const request = { ...send, session_id: target.session_id };
    vi.mocked(discoverOthers).mockResolvedValue({
      sessions: [{ ...target, status: "running" }],
      providers: { claude: { available: true } },
    } as Awaited<ReturnType<typeof discoverOthers>>);
    vi.mocked(ensureAgentHookServer).mockResolvedValueOnce(false);

    await expect(answerAgentRequest(request, "a", socket.signal, async () => false))
      .resolves.toMatchObject({ ok: true, data: { status: "queued" } });
    await vi.advanceTimersByTimeAsync(1);
    expect(ensureAgentHookServer).toHaveBeenCalledTimes(1);
    expect(installAgentHookConfig).not.toHaveBeenCalled();
    expect(await claimAgentHookMessage(target.session_id)).toBeUndefined();
  });

  it("preserves the queue while skipping hook installation if the CLI is unavailable or integration is disabled", async () => {
    const target = nativeSession("grok");
    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [target], providers: {} });
    await expect(answerAgentRequest({ ...send, session_id: target.session_id }, "a", socket.signal))
      .resolves.toMatchObject({ ok: true, data: { status: "queued" } });
    vi.mocked(getAgentHookConfig).mockResolvedValue({ type: "hook", installed: false, state: "disabled" });
    await expect(answerAgentRequest({ ...send, session_id: target.session_id }, "a", socket.signal))
      .resolves.toMatchObject({ ok: true, data: { integration: { state: "disabled", active: false } } });
    expect(installAgentHookConfig).not.toHaveBeenCalled();
  });

  it("uses the native queue and reports the native ID when a managed Codex conversation is reopened", async () => {
    vi.useFakeTimers();
    const managedId = "codex:" + id.replace(/c$/, "e");
    const session = {
      session_id: managedId, native_session_id: session_id, native_origin: "new", provider: "codex",
      cwd: thread.cwd, status: "done", updated_at: "2026-12-15T00:00:00Z", messages: [],
    } as const;
    vi.mocked(getManagedSession).mockReturnValue(session);
    await expect(answerAgentRequest({ ...send, session_id: managedId }, "a", socket.signal))
      .resolves.toMatchObject({ ok: true, data: { status: "queued" } });
    await vi.advanceTimersByTimeAsync(1);
    expect(queueCalls()).toHaveLength(1);
    expect(queueCalls()[0][1]).toEqual(["queue", "--thread", id, "--message=" + send.message]);
    expect(startManagedTurn).not.toHaveBeenCalled();
    await expect(answerAgentRequest({ ...read, session_id: managedId }, "a"))
      .resolves.toMatchObject({ ok: true, data: { last_queued_message: { status: "accepted", session_id } } });

    // When unloaded, continue via the managed runner and keep its reply stream.
    threads = [{ ...thread, status: { type: "notLoaded" } }];
    vi.mocked(startManagedTurn).mockImplementation(async (_request, _account, _cwd, _signal, verifyResume, commit) => {
      if (!await verifyResume?.() || !commit?.()) return { ok: false, error: "Unsafe resume" };
      return { ok: true, data: { status: "accepted", session_id: managedId } };
    });
    await answerAgentRequest({ ...send, session_id: managedId }, "a", socket.signal);
    await vi.advanceTimersByTimeAsync(1);
    expect(queueCalls()).toHaveLength(1);
    expect(startManagedTurn).toHaveBeenCalledExactlyOnceWith(
      { ...send, session_id: managedId, mode: "resume" }, "a", thread.cwd,
      expect.any(AbortSignal), expect.any(Function), expect.any(Function), session_id,
    );
  });

  it("offers a reopened managed Claude conversation's follow-up to its Stop hook", async () => {
    const target = nativeSession("claude");
    const managedId = "claude:" + id.replace(/c$/, "e");
    vi.mocked(getManagedSession).mockReturnValue({
      session_id: managedId, native_session_id: target.session_id, native_origin: "new", provider: "claude",
      cwd: target.cwd, status: "done", updated_at: "2026-12-15T00:00:00Z", messages: [],
    });
    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [{ ...target, status: "idle" }], providers: {} });
    await expect(answerAgentRequest({ ...send, session_id: managedId }, "a", socket.signal))
      .resolves.toMatchObject({ ok: true, data: { status: "queued" } });
    expect(ensureAgentHookServer).toHaveBeenCalledExactlyOnceWith(claimAgentHookMessage);
    expect(await claimAgentHookMessage(target.session_id)).toBe(send.message);
    await expect(answerAgentRequest({ ...read, session_id: managedId }, "a")).resolves.toMatchObject({
      ok: true, data: { last_queued_message: { status: "accepted", session_id: target.session_id } },
    });
    vi.mocked(nativeHistory).mockResolvedValue(["Reply from the reopened conversation"]);
    await expect(answerAgentRequest({ ...read, session_id: target.session_id }, "a")).resolves.toMatchObject({
      ok: true, data: { messages: [{ text: "Reply from the reopened conversation" }] },
    });
    expect(startManagedTurn).not.toHaveBeenCalled();
  });

  it("waits instead of resuming a managed Grok conversation with a known incomplete provider turn", async () => {
    vi.useFakeTimers();
    const target = nativeSession("grok");
    const managedId = "grok:" + id.replace(/c$/, "f");
    vi.mocked(getManagedSession).mockReturnValue({
      session_id: managedId, native_session_id: target.session_id, native_origin: "new", provider: "grok",
      cwd: target.cwd, status: "done", updated_at: "2026-12-15T00:00:00Z", messages: [],
    });
    vi.mocked(discoverOthers).mockResolvedValue({ sessions: [target], providers: {} });
    await answerAgentRequest({ ...send, session_id: managedId }, "a", socket.signal);
    await vi.advanceTimersByTimeAsync(1);
    expect(startManagedTurn).not.toHaveBeenCalled();
    expect(await claimAgentHookMessage(target.session_id)).toBe(send.message);
  });

  it("rechecks machine access immediately before resuming a queued turn", async () => {
    vi.useFakeTimers();
    const target = nativeSession("grok");
    const managedId = "grok:" + id.replace(/c$/, "e");
    const running = {
      session_id: managedId, native_origin: "new", provider: "grok", cwd: target.cwd,
      status: "running", updated_at: "2026-12-15T00:00:00Z", messages: [],
    } as const;
    vi.mocked(getManagedSession).mockReturnValue(running);
    const authorizeDelivery = vi.fn(async () => false);
    await expect(answerAgentRequest({ ...send, session_id: managedId }, "a", socket.signal, authorizeDelivery))
      .resolves.toMatchObject({ ok: true, data: { status: "queued" } });
    await vi.advanceTimersByTimeAsync(1);
    expect(authorizeDelivery).not.toHaveBeenCalled();
    vi.mocked(getManagedSession).mockReturnValue({ ...running, native_session_id: target.session_id, status: "done" });
    vi.mocked(discoverOthers).mockResolvedValue({
      sessions: [{ ...target, status: "done", capabilities: { ...target.capabilities, resume: true } }],
      providers: {},
    });
    const launch = vi.fn();
    vi.mocked(startManagedTurn).mockImplementation(async (_request, _account, _cwd, _signal, verifyResume, commit) => {
      if (!await verifyResume?.() || !commit?.()) return { ok: false, error: "Unsafe resume" };
      launch();
      return { ok: true, data: { status: "accepted" } };
    });
    await vi.advanceTimersByTimeAsync(15_001);
    expect(authorizeDelivery).toHaveBeenCalledTimes(1);
    expect(launch).not.toHaveBeenCalled();
    await expect(answerAgentRequest({ ...read, session_id: managedId }, "a")).resolves.toMatchObject({
      ok: true, data: { pending_messages: 0, last_queued_message: { status: "failed" } },
    });
  });

  it("waits for a busy managed handle, launches the next turn with the same handle, and preserves FIFO", async () => {
    vi.useFakeTimers();
    const managedId = "grok:" + id.replace(/c$/, "e");
    const target = nativeSession("grok");
    const running = {
      session_id: managedId, native_origin: "new", provider: "grok", cwd: target.cwd,
      status: "running", updated_at: "2026-12-15T00:00:00Z", messages: [],
    } as const;
    vi.mocked(getManagedSession).mockReturnValue(running);
    for (const message of ["first", "second"]) {
      await expect(answerAgentRequest({ op: "send", mode: "queue", session_id: managedId, message }, "a", socket.signal))
        .resolves.toMatchObject({ ok: true, data: { status: "queued" } });
    }
    await vi.advanceTimersByTimeAsync(1);
    expect(startManagedTurn).not.toHaveBeenCalled();
    const done = { ...running, native_session_id: target.session_id, status: "done" } as const;
    vi.mocked(getManagedSession).mockReturnValue(done);
    vi.mocked(startManagedTurn).mockImplementation(async (request, _account, _cwd, _signal, verifyResume, commit) => {
      if (!await verifyResume?.() || !commit?.()) return { ok: false, error: "Unsafe resume" };
      if (request.message === "first") vi.mocked(getManagedSession).mockReturnValue({ ...done, status: "running" });
      return { ok: true, data: { status: "accepted", session_id: managedId } };
    });
    await vi.advanceTimersByTimeAsync(15_001);
    expect(startManagedTurn).not.toHaveBeenCalled();
    vi.mocked(discoverOthers).mockResolvedValue({
      sessions: [{ ...target, status: "done", capabilities: { ...target.capabilities, resume: true } }],
      providers: {},
    });
    await vi.advanceTimersByTimeAsync(15_001);
    expect(vi.mocked(startManagedTurn).mock.calls.map(([request]) => request)).toEqual([
      { op: "send", session_id: managedId, message: "first", mode: "resume" },
    ]);
    vi.mocked(getManagedSession).mockReturnValue(done);
    await vi.advanceTimersByTimeAsync(15_001);
    expect(vi.mocked(startManagedTurn).mock.calls.at(-1)?.[0]).toMatchObject({
      op: "send", session_id: managedId, mode: "resume", message: "second",
    });
  });

  it("allows explicit queue cancellation without interrupting the current local turn", async () => {
    const target = nativeSession("agy");
    const managedId = "agy:" + id.replace(/c$/, "e");
    vi.mocked(getManagedSession).mockReturnValue({
      session_id: managedId, native_session_id: target.session_id, native_origin: "new", provider: "agy",
      cwd: target.cwd, status: "running", updated_at: "2026-12-15T00:00:00Z", messages: [],
    });
    await answerAgentRequest({ op: "send", mode: "queue", session_id: managedId, message: "Wait" }, "a", socket.signal);
    await expect(answerAgentRequest({ op: "send", session_id: managedId, mode: "interrupt" }, "a"))
      .resolves.toMatchObject({ ok: true, data: { cancelled_messages: 1 } });
    expect(interruptManagedTurn).not.toHaveBeenCalled();
  });

  it("scopes retries by account and passes literal text as one non-shell argument", async () => {
    const input = { ...send, idempotency_key: "retry" };
    const [first, second] = await Promise.all([answerAgentRequest(input, "a"), answerAgentRequest(input, "a")]);
    expect(first).toMatchObject({ ok: true, data: { status: "accepted", delivery: "unknown" } });
    expect(first).toEqual(second);
    expect(await answerAgentRequest({ ...input, message: "changed" }, "a")).toMatchObject({ ok: false });
    expect(queueCalls()).toHaveLength(1);
    const [bin, args, opts] = queueCalls()[0];
    expect(bin).toBe(codexExecutable);
    expect(args).toEqual(["queue", "--thread", id, "--message=" + send.message]);
    expect(opts).toMatchObject({ shell: false, cwd: homedir(), timeout: 8000 });
    expect(JSON.stringify(opts.env)).not.toContain("private");
    expect(rpc[2].params.includedThreadIds).toEqual([id]);
    expect(rpc.filter(({ method }) => method === "thread/list")).toHaveLength(1);
    await answerAgentRequest(input, "b");
    expect(queueCalls()).toHaveLength(2);
  });

  it("requires a fresh access check before handing off to Codex's native queue", async () => {
    expect(await answerAgentRequest(send, "a", socket.signal, async () => false)).toMatchObject({ ok: false });
    expect(await answer(send, "a", socket.signal)).toMatchObject({ ok: false });
    expect(queueCalls()).toHaveLength(0);
  });

  it("does not imply delivery or expose provider diagnostics after a queue failure", async () => {
    queueFailed = true;
    const result = await answerAgentRequest(send, "a");
    expect(result).toMatchObject({ ok: true, data: { status: "unknown", delivery: "unknown" } });
    expect(JSON.stringify(result)).not.toContain("private");
  });

  it("rejects malformed, unsupported and out-of-scope targets without dispatch", async () => {
    const undiscovered = id.replace(/c$/, "7");
    for (const input of [{ ...send, session_id: "codex:--resume" }, { ...send, mode: "steer" as const },
      { ...send, session_id: "claude:" + undiscovered }, { ...read, session_id: "grok:" + undiscovered }]) {
      expect(await answerAgentRequest(input, "a")).toMatchObject({ ok: false });
    }
    expect(spawn).not.toHaveBeenCalled();
    threads = [];
    expect(await answerAgentRequest(send, "a")).toMatchObject({ ok: false });
    expect(await answerAgentRequest(read, "a")).toMatchObject({ ok: false });
    expect(queueCalls()).toHaveLength(0);
    expect(rpc.some(({ method }) => method === "thread/items/list")).toBe(false);
  });

  it("only exposes assistant items and uses a session-bound cursor for older pages", async () => {
    pages = [
      { data: [{ item: { type: "commandExecution", text: "private" } }], nextCursor: "second" },
      { data: [{ item: { type: "agentMessage", text: "done", phase: "final_answer" }, completedAtMs: 42 }], nextCursor: "older" },
      { data: [{ item: { type: "agentMessage", text: "Bearer private", phase: "commentary" } }] },
    ];
    const result = await answerAgentRequest(read, "a");
    expect(result).toMatchObject({ ok: true, data: { status: "running", next_cursor: id + ":older",
      messages: [{ text: "done", phase: "response", status: "completed" }] } });
    const older = await answerAgentRequest({ ...read, cursor: id + ":older" }, "a");
    expect(older).toMatchObject({ ok: true, data: { messages: [{ text: "[redacted]", phase: "progress" }] } });
    expect(rpc.at(-1)?.params).toEqual({ threadId: id, limit: 1, sortDirection: "desc", cursor: "older" });
    expect(await answerAgentRequest({ ...read, cursor: "unrelated" }, "a")).toMatchObject({ ok: false });
  });

  it("uses a private stdio reader only after proxy connection failure", async () => {
    const fakeSpawn = spawn.getMockImplementation()!;
    spawn.mockImplementationOnce(() => {
      const child = fakeSpawn();
      child.stdin = new PassThrough();
      queueMicrotask(() => child.emit("close"));
      return child;
    });
    expect(await answerAgentRequest(list, "a")).toMatchObject({ ok: true, data: { sessions: [{ session_id }] } });
    expect(spawn.mock.calls.map(([, argv]) => argv)).toEqual([
      ["app-server", "proxy"], ["app-server", "--listen", "stdio://"],
    ]);
  });

  it("does not repeat a message when provider pages overlap", async () => {
    const first = { item: { id: "m1", type: "agentMessage", text: "first" } };
    pages = [{ data: [first], nextCursor: "a" }, { data: [first], nextCursor: "b" },
      { data: [{ item: { id: "m2", type: "agentMessage", text: "older" } }] }];
    expect(await answerAgentRequest({ ...read, limit: 2 }, "a")).toMatchObject({
      ok: true, data: { messages: [{ text: "first" }, { text: "older" }] },
    });
  });

  it("waits for new responses with a bounded poll", async () => {
    pages = [{ data: [] }, { data: [{ item: { type: "agentMessage", text: "new" } }] }];
    expect(await answerAgentRequest({ ...read, wait_seconds: 1 }, "a")).toMatchObject({
      ok: true, data: { changed: true, messages: [{ text: "new", status: "unknown" }] },
    });
  });

  it("keeps a poll open across large snapshots with separate byte budgets", async () => {
    const ignored = { item: { type: "commandExecution", aggregatedOutput: "x".repeat(5 * 1024 * 1024) } };
    pages = [{ data: [ignored] }, { data: [ignored, { item: { type: "agentMessage", text: "new" } }] }];
    await expect(answerAgentRequest({ ...read, limit: 2, wait_seconds: 1 }, "a")).resolves.toMatchObject({
      ok: true, data: { changed: true, messages: [{ text: "new" }] },
    });
    expect(spawn).toHaveBeenCalledTimes(1);
  });

  it("rejects a single oversized Codex RPC response", async () => {
    pages = [{ data: [{ item: { type: "commandExecution", aggregatedOutput: "x".repeat(8 * 1024 * 1024) } }] }];
    await expect(answerAgentRequest(read, "a")).resolves.toMatchObject({ ok: false });
  });

  it("fails closed with an unsupported server", async () => {
    version = "0.177.2";
    expect(supportsScopedList("codex-cli 0.178.0")).toBe(true);
    expect(await answerAgentRequest(read, "a")).toMatchObject({ ok: false });
    expect(rpc.map((r) => r.method)).toEqual(["initialize"]);
  });

  it("fails closed when the Codex executable is missing", async () => {
    if (windows) {
      stat.mockRejectedValue(new Error("Missing test executable"));
    } else {
      execFile.mockImplementation((_name, _args, _options, callback) => {
        callback({ code: "ENOENT" });
        return {};
      });
    }
    expect(await answerAgentRequest(send, "a")).toMatchObject({ ok: false });
    expect(queueCalls()).toHaveLength(0);
    expect(spawn).not.toHaveBeenCalled();
    if (windows) {
      expect(stat).toHaveBeenCalledExactlyOnceWith(codexExecutable);
      expect(execFile.mock.calls.map(([name]) => name)).toEqual([whoamiExecutable]);
    } else {
      expect(execFile).toHaveBeenCalledExactlyOnceWith(codexExecutable, ["--version"], expect.any(Object), expect.any(Function));
    }
  });

  it.skipIf(process.platform === "win32")("refuses elevated execution", async () => {
    vi.spyOn(process, "geteuid").mockReturnValue(0);
    expect(await answerAgentRequest(send, "a")).toMatchObject({ ok: false });
    expect(spawn).not.toHaveBeenCalled();
    expect(execFile).not.toHaveBeenCalled();
  });
});
