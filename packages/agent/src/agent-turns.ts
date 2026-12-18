import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { unlinkSync } from "node:fs";
import { open, realpath, stat, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { AGENT_SESSION_ID_PATTERN, type AgentProvider, type AgentRequest, type AgentResult } from "@aicommander/protocol";
import { providerCli, providerEnv, resolveProviderExecutable, windowsSystemExecutable } from "./provider-cli.js";

type Send = Extract<AgentRequest, { op: "send" }>;
interface ManagedMessage {
  id: number;
  text: string;
  timestamp: string;
  truncated: boolean;
  phase: "response";
  status: "completed";
}
export interface ManagedSession {
  session_id: string;
  native_session_id?: string;
  native_origin: "new" | "external";
  provider: AgentProvider;
  cwd: string;
  status: "running" | "done" | "failed" | "stopped";
  updated_at: string;
  messages: readonly ManagedMessage[];
}
interface StoredSession extends Omit<ManagedSession, "native_origin"> {
  accountId: string;
  privateNative: boolean;
  stop?: () => void;
}

const SESSION_TTL_MS = 60 * 60_000;
const TURN_TIMEOUT_MS = 180_000;
const MAX_SESSIONS = 64;
const MAX_RUNNING = 4;
const MAX_STDOUT = 512 * 1024;
const MAX_MESSAGES = 32;
const MAX_TEXT = 3000;
const sessions = new Map<string, StoredSession>();
const error = (error: string): AgentResult => ({ ok: false, error });

function expireSessions(now = Date.now()): void {
  for (const [id, session] of sessions) {
    if (session.status !== "running" && now - Date.parse(session.updated_at) >= SESSION_TTL_MS) sessions.delete(id);
  }
}

function asPublic({ session_id, native_session_id, provider, cwd, status, updated_at, messages, privateNative }: StoredSession): ManagedSession {
  return { session_id, native_session_id, native_origin: privateNative ? "new" : "external", provider, cwd, status, updated_at, messages };
}

function findNative(sessionId: string, accountId?: string) {
  return [...sessions.values()].find((item) => item.native_session_id === sessionId &&
    (accountId === undefined || item.accountId === accountId));
}

export function getManagedSession(sessionId: string, accountId: string): ManagedSession | undefined {
  expireSessions();
  const session = sessions.get(sessionId) ?? findNative(sessionId, accountId);
  return session?.accountId === accountId ? asPublic(session) : undefined;
}

export function listManagedSessions(accountId: string): ManagedSession[] {
  expireSessions();
  return [...sessions.values()].filter((item) => item.accountId === accountId).map(asPublic);
}

export function knownManagedHandle(sessionId: string): boolean {
  expireSessions();
  return sessions.has(sessionId);
}

export function isManagedNativeSession(sessionId: string): boolean {
  expireSessions();
  return !!findNative(sessionId);
}

export function isManagedNativeBusy(sessionId: string): boolean {
  expireSessions();
  return [...sessions.values()].some((item) => item.native_session_id === sessionId && item.status === "running");
}

export function isPrivateManagedSession(sessionId: string, accountId: string): boolean {
  expireSessions();
  const handle = sessions.get(sessionId);
  if (handle) return handle.accountId !== accountId;
  return [...sessions.values()].some((item) => item.native_session_id === sessionId && item.privateNative &&
    item.accountId !== accountId);
}

export function interruptManagedTurn(sessionId: string, accountId: string): AgentResult {
  expireSessions();
  const session = sessions.get(sessionId) ?? findNative(sessionId, accountId);
  if (session?.accountId !== accountId || !session.stop) return error("No running managed turn for this session.");
  session.stop();
  return { ok: true, data: { session_id: session.session_id, mode: "interrupt", status: "accepted" } };
}

export function stopManagedTurns(): void {
  for (const session of sessions.values()) session.stop?.();
}

const helpTokens: Record<AgentProvider, string[]> = {
  codex: ["--json", "--ignore-user-config", "--sandbox", "--skip-git-repo-check"],
  claude: ["--print", "--output-format", "--restricted", "--disable-slash-commands", "--session-id", "--resume",
    "--permission-prompts", "--strict-mcp-config", "--mcp-config", "--permission-mode"],
  grok: ["--prompt-file", "--output-format", "--session-id", "--resume", "--no-memory", "--sandbox",
    "--verbatim", "--permission-mode", "--tools"],
  agy: ["--input-format", "--output-format", "stream-json", "--conversation", "--disable-slash-commands", "--sandbox", "--mode"],
};

async function managedExecutable(provider: AgentProvider): Promise<string | undefined> {
  const executable = await resolveProviderExecutable(provider);
  if (!executable) return undefined;
  const help = await providerCli(executable, provider === "codex" ? ["exec", "--help"] : ["--help"]);
  if (help.status === "ok" && helpTokens[provider].every((token) => help.stdout.includes(token))) return executable;
}

export async function hasManagedProvider(provider: AgentProvider): Promise<boolean> {
  return !!(await managedExecutable(provider));
}

interface Invocation {
  args: string[];
  input?: string;
  promptFile?: string;
}

async function removePrompt(file?: string): Promise<void> {
  if (file) await unlink(file).catch(() => undefined);
}

async function invocation(provider: AgentProvider, prompt: string, nativeId?: string, newSessionId?: string): Promise<Invocation> {
  switch (provider) {
    case "codex": {
      const args = ["exec", "--sandbox", "read-only", "--ignore-user-config", "--skip-git-repo-check", "--json"];
      if (nativeId) args.push("resume", nativeId);
      return { args: [...args, "-"], input: prompt };
    }
    case "claude":
      return {
        args: ["--print", "--output-format", "json", "--restricted", "--disable-slash-commands", "--permission-mode", "plan",
          "--permission-prompts", "none", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
          nativeId ? "--resume" : "--session-id", nativeId ?? newSessionId!],
        input: prompt,
      };
    case "grok": {
      // Grok headless reads a prompt file, not stdin. Keep the prompt off argv.
      const file = join(tmpdir(), "aic-agent-prompt-" + randomUUID());
      const handle = await open(file, "wx", 0o600);
      try {
        try { await handle.writeFile(prompt); } finally { await handle.close(); }
      } catch (error) {
        await removePrompt(file);
        throw error;
      }
      return {
        // The provider requires a resumed session to use its original sandbox profile.
        args: ["--prompt-file", file, "--output-format", "json", "--verbatim", "--no-memory",
          "--permission-mode", "plan", "--tools", "read_file,grep,list_dir",
          ...(nativeId ? [] : ["--sandbox", "read-only"]),
          nativeId ? "--resume" : "--session-id", nativeId ?? newSessionId!],
        promptFile: file,
      };
    }
    case "agy":
      return {
        args: ["--input-format", "stream-json", "--output-format", "stream-json", "--disable-slash-commands",
          "--sandbox", "--mode=plan", ...(nativeId ? ["--conversation=" + nativeId] : [])],
        input: JSON.stringify({ event: "user", message: { content: prompt } }) + "\n",
      };
  }
}

function json(line: string): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(line);
    if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch { /* Treat invalid provider response as absent. */ }
  return {};
}

interface Output {
  id?: unknown;
  text?: unknown;
  completed: boolean;
}

function parseOutput(provider: AgentProvider, stdout: string): Output {
  if (provider === "claude" || provider === "grok") {
    const result = json(stdout);
    return {
      id: result.session_id,
      text: result.result,
      completed: result.type === "result" && result.subtype === "success" && result.is_error === false,
    };
  }
  const result: Output = { completed: false };
  for (const line of stdout.split("\n")) {
    const event = json(line);
    if (provider === "agy" && event.event === "result") {
      const data = event.result as Record<string, unknown> | undefined;
      return { id: data?.conversation_id, text: data?.response, completed: data?.status === "SUCCESS" };
    }
    if (provider === "codex") {
      if (event.type === "thread.started") result.id = event.thread_id;
      if (event.type === "item.completed") {
        const item = event.item as Record<string, unknown> | undefined;
        if (item?.type === "agent_message") result.text = item.text;
      }
      if (event.type === "turn.completed") result.completed = true;
      if (event.type === "turn.failed") result.completed = false;
    }
  }
  return result;
}

function learnNativeId(session: StoredSession, id: unknown): boolean {
  if (typeof id !== "string") return false;
  const full = session.provider + ":" + id;
  if (!AGENT_SESSION_ID_PATTERN.test(full)) return false;
  if (session.native_session_id) return session.native_session_id === full;
  if (isManagedNativeSession(full)) return false;
  session.native_session_id = full;
  return true;
}

function launch(session: StoredSession, executable: string, command: Invocation, mode: Send["mode"]): Promise<AgentResult> {
  return new Promise((resolve) => {
    const detached = process.platform !== "win32";
    const env = providerEnv();
    if (session.provider === "grok") env.GROK_DISABLE_AUTOUPDATER = "1";
    const child = spawn(executable, command.args, {
      cwd: session.cwd, env, windowsHide: true, shell: false, detached,
      stdio: ["pipe", "pipe", "ignore"],
    });
    const stdout: string[] = [];
    let remaining = MAX_STDOUT;
    let pending = "";
    let stopReason: "stopped" | "failed" | undefined;
    let started = false;
    const stop = (reason: "stopped" | "failed") => {
      if (stopReason) return;
      stopReason = reason;
      if (child.exitCode === null && child.signalCode === null) {
        try {
          if (!detached && child.pid !== undefined) {
            const taskkill = windowsSystemExecutable("taskkill.exe") ?? "C:\\Windows\\System32\\taskkill.exe";
            const killer = spawn(taskkill, ["/pid", String(child.pid), "/T", "/F"], {
              env, shell: false, windowsHide: true, stdio: "ignore",
            });
            killer.on("error", () => {});
            killer.unref();
          } else if (child.pid !== undefined) {
            process.kill(-child.pid, "SIGKILL");
          } else {
            child.kill("SIGKILL");
          }
        } catch { /* Already exited. */ }
      }
      child.stdin.destroy();
      child.stdout.destroy();
    };
    session.stop = () => stop("stopped");
    const cleanupAtExit = () => {
      stop("stopped");
      if (command.promptFile) {
        try { unlinkSync(command.promptFile); } catch { /* Already removed. */ }
      }
    };
    process.once("exit", cleanupAtExit);
    const timer = setTimeout(() => stop("failed"), TURN_TIMEOUT_MS);
    timer.unref();
    child.stdin.on("error", () => stop("failed"));
    child.stdout.on("error", () => stop("failed"));
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      remaining -= Buffer.byteLength(chunk);
      if (remaining < 0) { stop("failed"); return; }
      stdout.push(chunk);
      if (session.native_session_id || (session.provider !== "agy" && session.provider !== "codex")) return;
      // Learn the provider ID as soon as the streaming CLI announces it.
      const lines = (pending + chunk).split("\n");
      pending = lines.pop() ?? "";
      for (const line of lines) {
        const event = json(line);
        if (event.type === "thread.started") learnNativeId(session, event.thread_id);
        if (event.event === "init") learnNativeId(session, event.conversation_id);
      }
    });
    child.once("spawn", () => {
      started = true;
      child.stdin.end(command.input);
      resolve({ ok: true, data: { session_id: session.session_id, mode, status: "accepted", delivery: "unknown" } });
    });
    child.once("error", () => {
      if (started) stop("failed");
    });
    child.once("close", async (code) => {
      clearTimeout(timer);
      await removePrompt(command.promptFile);
      process.removeListener("exit", cleanupAtExit);
      const result = parseOutput(session.provider, stdout.join(""));
      const completed = !stopReason && code === 0 && result.completed && learnNativeId(session, result.id);
      session.status = stopReason ?? (completed ? "done" : "failed");
      session.updated_at = new Date().toISOString();
      session.stop = undefined;
      if (completed && typeof result.text === "string" && result.text.trim()) {
        session.messages = [{
          id: (session.messages[0]?.id ?? 0) + 1,
          text: result.text.slice(0, MAX_TEXT),
          timestamp: session.updated_at,
          phase: "response",
          status: "completed",
          truncated: result.text.length > MAX_TEXT,
        }, ...session.messages.slice(0, MAX_MESSAGES - 1)];
      }
      if (!started) resolve(error("Could not start the provider CLI."));
    });
  });
}

export async function startManagedTurn(
  request: Send, accountId: string, cwd: string, signal?: AbortSignal, verifyResume?: () => Promise<boolean>,
  canLaunch?: () => boolean, expectedManagedNativeId?: string,
): Promise<AgentResult> {
  if (request.mode !== "new" && request.mode !== "resume" && request.mode !== "queue") {
    return error("This delivery mode is unsupported for managed sessions.");
  }
  if (!request.message || !isAbsolute(cwd) || cwd.length > 4096 || /[\x00-\x1f\x7f]/.test(cwd)) {
    return error("A message and a valid working directory are required.");
  }
  // Provider CLIs record the resolved directory (macOS /tmp is /private/tmp), so a new
  // session stores that path too; otherwise follow-ups see a different working directory.
  // Windows paths are left as given: resolving would turn mapped drives into UNC paths.
  if (request.mode === "new" && process.platform !== "win32") cwd = await realpath(cwd).catch(() => cwd);
  const target = request.session_id;
  if (target && (!AGENT_SESSION_ID_PATTERN.test(target) || isPrivateManagedSession(target, accountId))) {
    return error("Session unavailable.");
  }
  let old = target ? sessions.get(target) ?? findNative(target, accountId) : undefined;
  // An expired managed handle is never a native session ID.
  if (expectedManagedNativeId !== undefined &&
      (!old || old.session_id !== target || old.native_session_id !== expectedManagedNativeId)) {
    return error("Managed session expired or changed before starting the turn.");
  }
  if (old && (old.accountId !== accountId || old.cwd !== cwd || !old.native_session_id)) {
    return error("Managed session cannot be continued.");
  }
  if (request.mode === "queue" && !old) return error("Only a managed session accepts this delivery mode.");
  const provider = old?.provider ?? (target ? target.split(":")[0] as AgentProvider : request.provider);
  const executable = provider ? await managedExecutable(provider) : undefined;
  if (!provider || !executable) return error("Managed turns are unavailable for this provider CLI.");
  if (!(await stat(cwd).catch(() => undefined))?.isDirectory()) return error("Working directory is unavailable.");
  const nativeTarget = old?.native_session_id ?? target;
  const newNativeId = request.mode === "new" && (provider === "claude" || provider === "grok") ? randomUUID() : undefined;
  const command = await invocation(provider, request.message, nativeTarget?.split(":")[1], newNativeId);

  // Reserve after all async preparation so concurrent requests cannot start duplicate turns.
  const fail = async (reason: string) => {
    await removePrompt(command.promptFile);
    return error(reason);
  };
  if (verifyResume) {
    try {
      if (!(await verifyResume())) return fail("Session cannot be safely resumed. Check its current status.");
    } catch {
      return fail("Session cannot be safely resumed. Check its current status.");
    }
  }
  if (signal?.aborted) return fail("Connection closed before starting the turn.");
  const now = Date.now();
  expireSessions(now);
  if (nativeTarget) old ??= findNative(nativeTarget, accountId);
  if (old && old.cwd !== cwd) return fail("Managed session cannot be continued in a different working directory.");
  if ((old && old.status === "running") || (nativeTarget && isManagedNativeBusy(nativeTarget))) {
    return fail("A managed turn is already running for this session.");
  }
  if (nativeTarget && isPrivateManagedSession(nativeTarget, accountId)) return fail("Session unavailable.");
  if (old && sessions.get(old.session_id) !== old) {
    return fail("Managed session expired before starting the turn.");
  }
  if ((!old && sessions.size >= MAX_SESSIONS) || [...sessions.values()].filter((item) => item.status === "running").length >= MAX_RUNNING) {
    return fail("Managed turn capacity reached. Try again later.");
  }
  if (canLaunch && !canLaunch()) return fail("Queued message is no longer available for dispatch.");
  const session = old ?? {
    session_id: provider + ":" + randomUUID(),
    native_session_id: nativeTarget ?? (newNativeId ? provider + ":" + newNativeId : undefined),
    accountId, provider, cwd, privateNative: request.mode === "new",
    messages: [],
    status: "running",
    updated_at: new Date(now).toISOString(),
  };
  session.status = "running";
  session.updated_at = new Date(now).toISOString();
  sessions.set(session.session_id, session);
  try {
    return await launch(session, executable, command, request.mode);
  } catch {
    session.status = "failed";
    return fail("Could not start the provider CLI.");
  }
}
