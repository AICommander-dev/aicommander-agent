import { createHash } from "node:crypto";
import { isAbsolute } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import {
  AGENT_CURSOR_MAX_CHARS, AGENT_SESSION_ID_PATTERN, AGENT_PROVIDERS, parseAgentRequest, type AgentProvider,
  type AgentRequest, type AgentResult,
} from "@aicommander/protocol";
import { type CodexReader, supportsScopedList, withCodex } from "./codex-history.js";
import { ordinaryUser, providerCli } from "./provider-cli.js";
import { redactDiagText } from "./diag-log.js";
import { discoverOthers, nativeHistory } from "./other-providers.js";
import { ensureAgentHookServer, isAgentHookSupported, stopAgentHookServer } from "./agent-hook.js";
import { getAgentHookConfig, installAgentHookConfig } from "./agent-hook-config.js";
import { getAgentHookLaunchArgv } from "./agent-hook-launch.js";
import { getCodingAgentDetails, liveCodingSessionCounts } from "./coding-agent-details.js";
import {
  agentQueueStatus, cancelAgentMessages, claimAgentHookMessage, dispatchFirstAgentMessage, enqueueAgentMessage,
  hasPendingAgentHookMessages, hasQueuedAgentMessages, onAgentHookQueueDrained, pendingAgentMessagesByProvider,
  type AgentQueueAttempt,
} from "./agent-queue.js";
import {
  getManagedSession, hasManagedProvider, interruptManagedTurn, isManagedNativeBusy,
  isPrivateManagedSession, listManagedSessions, startManagedTurn, type ManagedSession,
} from "./agent-turns.js";

type List = Extract<AgentRequest, { op: "list" }>;
type Read = Extract<AgentRequest, { op: "read" }>;
type Send = Extract<AgentRequest, { op: "send" }>;
const error = (error: string): AgentResult => ({ ok: false, error });
const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("base64url");
const capabilities = (queue: boolean, read: boolean, resume = false, interrupt = false) => ({
  queue, read, steer: false, interrupt, new: false, resume,
});
const validCwd = (cwd: unknown): cwd is string =>
  typeof cwd === "string" && isAbsolute(cwd) && cwd.length <= 4096 && !/[\x00-\x1f\x7f]/.test(cwd);
onAgentHookQueueDrained(stopAgentHookServer);

async function probeQueue() {
  const version = await providerCli("codex", ["--version"]);
  const available = version.status === "ok";
  if (!available || !supportsScopedList(version.stdout)) return { available, queue: false };
  const { status, stdout } = await providerCli("codex", ["queue", "--help"]);
  return { available, queue: status === "ok" && /\bcodex queue\b/.test(stdout) &&
    stdout.includes("--thread") && stdout.includes("--message") };
}

function timestamp(ms: unknown) {
  return typeof ms === "number" && Number.isFinite(new Date(ms).getTime()) ? new Date(ms).toISOString() : null;
}

function statusOf(raw: unknown) {
  const state = (raw as { status?: { type?: string } })?.status?.type;
  return state === "active" ? "running" : state === "idle" ? "idle" : state === "systemError" ? "error" : "unknown";
}

type Session = {
  session_id: string; provider: string; status: string; cwd: string | null;
  updated_at: string | null; capabilities: ReturnType<typeof capabilities>;
};

async function listCodex(request: List) {
  const onlyId = request.session_id?.slice(6);
  const cli = await probeQueue();
  const page = cli.available ? await withCodex((reader) => reader.threads(onlyId)).catch(() => null) : null;
  const supported = capabilities(!!page && cli.queue, !!page);
  const sessions = new Map<string, Session>();
  for (const raw of page?.data ?? []) {
    const thread = raw as { id?: string; cwd?: string; updatedAt?: number; status?: { type?: string } };
    const id = thread?.id;
    if (typeof id !== "string" || !AGENT_SESSION_ID_PATTERN.test("codex:" + id) || (onlyId && id !== onlyId)) continue;
    const status = statusOf(thread);
    if (request.active_only && status !== "running" && !(request.include_cli_details && status === "idle")) continue;
    const cwd = validCwd(thread.cwd) && thread.cwd.length <= 512 ? thread.cwd : null;
    sessions.set(id, { session_id: "codex:" + id, provider: "codex", status, cwd,
      updated_at: timestamp((thread.updatedAt ?? NaN) * 1000),
      capabilities: { ...supported, resume: !!cwd && thread.status?.type === "notLoaded" } });
    if (sessions.size >= 100) break;
  }
  return { sessions: [...sessions.values()], providers: { codex: {
    available: cli.available, capabilities: { ...supported, resume: !!page }, truncated: !!page?.nextCursor,
    ...(!page && { reason: "Account-scoped Codex history unavailable. Check sign-in and Codex version (0.177.3+)." }),
  } } };
}

const listNative = (provider: AgentProvider, request: List) =>
  provider === "codex" ? listCodex(request) : discoverOthers(request);

function canContinueManaged(session: ManagedSession, native?: Session) {
  if (!session.native_session_id || !native || native.session_id !== session.native_session_id ||
      session.status === "running" || isManagedNativeBusy(session.native_session_id)) {
    return false;
  }
  const attachedWhenIdle = session.provider === "codex" || session.provider === "claude";
  if (native.status === "running" || native.status === "waiting" || native.status === "error" ||
      (native.status === "idle" && attachedWhenIdle)) return false;
  return native.capabilities.resume && native.cwd === session.cwd;
}

function managedMetadata(session: ManagedSession, ready: boolean, accountId: string) {
  const queueState = agentQueueStatus(accountId, session.session_id);
  return {
    session_id: session.session_id, provider: session.provider, cwd: session.cwd,
    status: session.status, updated_at: session.updated_at, managed: true,
    ...queueState,
    capabilities: capabilities(ready || session.status === "running" || !!session.native_session_id,
      true, ready, session.status === "running" || queueState.pending_messages > 0),
  };
}

async function integrationStatus(provider: AgentProvider) {
  if (provider === "codex") return undefined;
  return describeHookConfig(await getAgentHookConfig(provider, getAgentHookLaunchArgv()));
}

function describeHookConfig(status: Awaited<ReturnType<typeof getAgentHookConfig>>) {
  return { ...status, active: status.state === "disabled" || status.state === "unsupported" ? false : null };
}

async function list(request: List, accountId: string, signal?: AbortSignal): Promise<AgentResult> {
  const selected = request.session_id?.split(":")[0] ?? request.provider;
  const sessions = new Map<string, Session & { managed?: boolean }>();
  const nativeRows = new Map<string, Session>();
  const canStartProviders = new Set<AgentProvider>();
  const providers: Record<string, unknown> = {};
  const handle = request.session_id && getManagedSession(request.session_id, accountId);
  const alias = handle && handle.session_id === request.session_id ? handle : undefined;
  const includeDetails = request.include_cli_details === true && !request.session_id;
  const requestedProviders = AGENT_PROVIDERS.filter((provider) => selected === "all" || provider === selected);
  const responses = await Promise.all(requestedProviders
    .map(async (provider) => {
      const filter = alias?.native_session_id
        ? { ...request, provider, session_id: alias.native_session_id, active_only: false }
        : { ...request, provider };
      const [native, canStart, integration, details] = await Promise.all([
        listNative(provider, filter), hasManagedProvider(provider), integrationStatus(provider),
        includeDetails ? getCodingAgentDetails(provider, signal).catch(() => undefined) : undefined,
      ]);
      return { provider, native, canStart, integration, details };
    }));
  const managed = listManagedSessions(accountId);
  for (const { provider, native, canStart, integration, details } of responses) {
    if (canStart) canStartProviders.add(provider);
    const report = (native.providers as Record<string, unknown>)[provider] as
      { available?: boolean; capabilities?: ReturnType<typeof capabilities>; reason?: string; truncated?: boolean } | undefined;
    const visibleNative = native.sessions.filter((session) => !isPrivateManagedSession(session.session_id, accountId));
    const hookAvailable = !!integration && isAgentHookSupported() &&
      integration.state !== "disabled" && integration.state !== "unsupported";
    providers[provider] = {
      ...report, available: !!report?.available || canStart,
      ...details,
      ...(includeDetails && liveCodingSessionCounts(provider, visibleNative, managed,
        provider === "claude" && report?.available === true && report.truncated === false && !report.reason)),
      integration: integration ?? {
        type: "native", installed: !!report?.capabilities?.queue, active: !!report?.capabilities?.queue,
      },
      capabilities: {
        ...capabilities(false, false), ...report?.capabilities,
        new: canStart, resume: canStart && !!report?.capabilities?.resume,
        queue: !!report?.capabilities?.queue || canStart || (hookAvailable && !!report?.available),
      },
    };
    for (const session of visibleNative) {
      nativeRows.set(session.session_id, session);
      if (request.session_id && request.session_id !== session.session_id) continue;
      if (request.active_only && provider === "codex" && session.status !== "running") continue;
      const busy = isManagedNativeBusy(session.session_id);
      const queueState = agentQueueStatus(accountId, session.session_id);
      sessions.set(session.session_id, {
        ...session,
        ...queueState,
        capabilities: {
          ...session.capabilities,
          queue: session.capabilities.queue || (validCwd(session.cwd) && (canStart || hookAvailable)),
          resume: canStart && !!session.capabilities.resume && !busy && !hasQueuedAgentMessages(session.session_id),
          interrupt: queueState.pending_messages > 0,
        },
      });
    }
  }
  for (const session of managed) {
    if (selected !== "all" && session.provider !== selected) continue;
    if (request.session_id && request.session_id !== session.session_id) continue;
    if (request.active_only && session.status !== "running") continue;
    const native = session.native_session_id ? nativeRows.get(session.native_session_id) : undefined;
    sessions.set(session.session_id, managedMetadata(session,
      canStartProviders.has(session.provider) && canContinueManaged(session, native) &&
      !hasQueuedAgentMessages(queueLane(session.session_id, session)), accountId));
  }
  return { ok: true, data: {
    sessions: [...sessions.values()], providers,
    ...(!request.session_id && { pending_by_provider: pendingAgentMessagesByProvider(accountId, requestedProviders) }),
  } };
}

type Reply = { text: string; status: "completed" | "unknown"; phase: "progress" | "response"; timestamp: string | null; truncated: boolean };

function boundedText(text: string) {
  const safe = text.slice(0, 4096)
    .replace(/\b(?:Bearer\s+|sk-|gh[pousr]_|github_pat_)[a-zA-Z0-9._~+\/-]+/gi, "[redacted]")
    .replace(/\b(?:[a-z0-9_]*(?:api_key|password|token|secret))\s*[:=]\s*\S+/gi, "[redacted]")
    .split("\n").map(redactDiagText).join("\n");
  return { text: safe.slice(0, 3000), truncated: safe.length > 3000 || text.length > 4096 };
}

async function visible(reader: CodexReader, id: string) {
  const { data } = await reader.threads(id);
  return data.find((row) => (row as { id?: unknown })?.id === id);
}

async function recent(request: Read, reader: CodexReader) {
  const id = request.session_id.slice(6);
  const prefix = id + ":";
  if (request.cursor && (!request.cursor.startsWith(prefix) || request.cursor === prefix)) return null;
  let next = request.cursor?.slice(prefix.length);
  const messages: Reply[] = [];
  const seen = new Set<string>();
  // Page over non-message items without returning tool calls, output,
  // prompts, reasoning or provider metadata. Bound sparse-history scans.
  for (let i = 0; i < 3; i++) {
    const page = await reader.items(id, request.limit - messages.length, next);
    for (const raw of page.data) {
      const entry = raw as { item?: { id?: string; type?: string; text?: string; phase?: string }; startedAtMs?: number; completedAtMs?: number };
      if (entry?.item?.type !== "agentMessage") continue;
      const text = entry.item.text;
      if (entry.item.id && seen.has(entry.item.id)) continue;
      if (entry.item.id) seen.add(entry.item.id);
      if (typeof text !== "string" || !text.trim()) continue;
      messages.push({ ...boundedText(text),
        phase: entry.item.phase === "commentary" ? "progress" : "response",
        status: entry.item.phase === "final_answer" && timestamp(entry.completedAtMs) ? "completed" : "unknown",
        timestamp: timestamp(entry.startedAtMs) });
      if (messages.length >= request.limit) break;
    }
    next = page.nextCursor ?? undefined;
    if (!next || messages.length >= request.limit) break;
  }
  const token = next ? prefix + next : null;
  const truncated = !!token && token.length > AGENT_CURSOR_MAX_CHARS;
  return { messages, next_cursor: truncated ? null : token, truncated };
}

async function read(request: Read, reader: CodexReader, signal?: AbortSignal): Promise<AgentResult> {
  const thread = await visible(reader, request.session_id.slice(6));
  if (!thread) return error("Codex session unavailable to the current account.");
  const end = Date.now() + request.wait_seconds * 1000;
  const initial = await recent(request, reader);
  if (!initial) return error("Invalid history cursor.");
  let page = initial;
  while (!request.cursor && Date.now() < end && !signal?.aborted) {
    await sleep(Math.min(700, end - Date.now()), undefined, { signal });
    const updated = await recent(request, reader);
    if (!updated) return error("Codex history unavailable.");
    if (hash(updated.messages) !== hash(initial.messages)) {
      page = updated;
      break;
    }
  }
  const current = request.wait_seconds && !request.cursor ? await visible(reader, request.session_id.slice(6)) : thread;
  if (!current) return error("Codex session unavailable to the current account.");
  return { ok: true, data: { session_id: request.session_id, status: statusOf(current), ...page,
    ...(request.wait_seconds && !request.cursor ? { changed: page !== initial } : {}) } };
}

async function queueCodex(message: string, sessionId: string, signal?: AbortSignal): Promise<AgentResult> {
  const id = sessionId.slice(6);
  if (signal?.aborted) return error("Connection closed before queueing.");
  const result = await providerCli("codex", ["queue", "--thread", id, "--message=" + message], 8000);
  if (result.status === "missing") return error("Codex executable unavailable.");
  if (result.status !== "ok") return { ok: true, data: {
    session_id: sessionId, mode: "queue", status: "unknown", delivery: "unknown",
    warning: "Codex did not confirm queueing. Check the session before retrying.",
  } };
  return { ok: true, data: { session_id: sessionId, mode: "queue", status: "accepted", delivery: "unknown" } };
}

type LocalHistory = { status: string; messages: (Reply & { id?: number })[] };

function localPage(request: Read, history: LocalHistory) {
  const { messages } = history;
  const prefix = request.session_id + ":local:";
  let start = 0;
  if (request.cursor) {
    if (!request.cursor.startsWith(prefix)) return null;
    const [remaining, anchor] = request.cursor.slice(prefix.length).split(":");
    if (!/^[1-9][0-9]{0,3}$/.test(remaining)) return null;
    start = messages.length - Number(remaining);
    if (start < 1 || hash(messages[start - 1]) !== anchor) return null;
  }
  const end = Math.min(start + request.limit, messages.length);
  return {
    messages: messages.slice(start, end).map(({ id: _id, ...message }) => message),
    next_cursor: end < messages.length ? prefix + (messages.length - end) + ":" + hash(messages[end - 1]) : null,
    truncated: false,
  };
}

async function readLocal(
  request: Read,
  snapshot: () => Promise<LocalHistory | null>,
  signal?: AbortSignal,
  native = false,
): Promise<AgentResult> {
  const started = Date.now();
  const initial = await snapshot();
  if (!initial) return error("Session history is unavailable.");
  // Reserve time for one bounded native history refresh and the relay reply.
  const end = native ? Math.min(Date.now() + request.wait_seconds * 1000, started + 13_000) :
    Date.now() + request.wait_seconds * 1000;
  const initialHash = hash(initial);
  let current = initial;
  while (!request.cursor && Date.now() < end && !signal?.aborted) {
    await sleep(Math.max(0, native ? end - Date.now() : Math.min(700, end - Date.now())), undefined, { signal });
    const updated = await snapshot();
    if (!updated) return error("Session history is unavailable.");
    if (hash(updated) !== initialHash) {
      current = updated;
      break;
    }
    if (native) break;
  }
  const page = localPage(request, current);
  if (!page) return error("Invalid or expired history cursor. Start reading from the newest page.");
  return { ok: true, data: { session_id: request.session_id, status: current.status, ...page,
    ...(request.wait_seconds && !request.cursor ? { changed: current !== initial } : {}) } };
}

function managedHistory(session: ManagedSession): LocalHistory {
  return {
    status: session.status,
    messages: session.messages.map(({ text, truncated, ...message }) => {
      const safe = boundedText(text);
      return { ...message, ...safe, truncated: truncated || safe.truncated };
    }),
  };
}

async function readNativeProvider(request: Read, accountId: string, signal?: AbortSignal) {
  return readLocal(request, async () => {
    if (isPrivateManagedSession(request.session_id, accountId)) return null;
    const texts = await nativeHistory(request.session_id);
    return texts && {
      status: "unknown",
      messages: texts.map((text) => ({ ...boundedText(text), timestamp: null, phase: "response", status: "unknown" })),
    };
  }, signal, true);
}

function queueLane(id: string, managed?: ManagedSession) {
  // Use the handle when a new session has not yet announced its provider ID.
  return managed?.native_origin === "new" ? managed.session_id : managed?.native_session_id ?? id;
}

async function lookupNative(provider: AgentProvider, id: string) {
  const { sessions, providers } = await listNative(provider, { op: "list", provider, session_id: id });
  const report = (providers as Record<string, { available?: boolean }>)[provider];
  return { session: sessions.find((row) => row.session_id === id), available: report?.available === true };
}

async function exactNative(provider: AgentProvider, id: string): Promise<Session | undefined> {
  return (await lookupNative(provider, id)).session;
}

const queueResult = (result: AgentResult): AgentQueueAttempt => ({ kind: "result", result });
const waitForSession = { kind: "wait" } as const;

async function startPendingHookListener(): Promise<boolean | undefined> {
  if (!hasPendingAgentHookMessages()) return undefined;
  const available = await ensureAgentHookServer(claimAgentHookMessage);
  if (!hasPendingAgentHookMessages()) {
    await stopAgentHookServer();
    return undefined;
  }
  return available;
}

async function enqueueSend(
  request: Send, provider: AgentProvider, accountId: string, managed: ManagedSession | undefined,
  authorizeDelivery: () => Promise<boolean>, signal?: AbortSignal,
): Promise<AgentResult> {
  const id = request.session_id!;
  const nativeId = managed?.native_session_id ?? (managed ? undefined : id);
  const hookProvider = provider !== "codex" && nativeId && isAgentHookSupported() &&
    (provider !== "grok" || request.message!.length <= 10_000) ? provider : undefined;
  const lookup = !managed || hookProvider ? await lookupNative(provider, nativeId ?? id) : undefined;
  const initial = lookup?.session;
  if (!managed && !initial) return error("Session unavailable to the current account.");
  if (signal?.aborted) return error("Connection closed before queueing.");
  if (!managed && !initial?.capabilities.queue && !validCwd(initial?.cwd)) {
    return error("A valid working directory or a native queue is required.");
  }
  const launch = hookProvider ? getAgentHookLaunchArgv() : undefined;
  let hookConfig = hookProvider ? await getAgentHookConfig(hookProvider, launch) : undefined;
  const hook = !!hookConfig && hookConfig.state !== "disabled" && hookConfig.state !== "unsupported";
  let listenerAvailable: boolean | undefined;
  async function prepareHook(pendingSignal?: AbortSignal) {
    listenerAvailable = await startPendingHookListener();
    if (listenerAvailable === true && hookProvider && hookConfig?.state === "missing" && launch &&
        initial && lookup?.available && !pendingSignal?.aborted) {
      hookConfig = await installAgentHookConfig(hookProvider, launch, pendingSignal);
    }
  }
  const enqueue = initial?.capabilities.queue && provider === "codex" ? dispatchFirstAgentMessage : enqueueAgentMessage;
  const deliveryDenied = queueResult(error("Machine access could not be verified before delivering the queued message."));
  const result = await enqueue({
    accountId, sessionId: id, nativeSessionId: nativeId, laneId: queueLane(id, managed),
    message: request.message!, hook, signal, authorizeDelivery,
    attempt: async (attemptSignal, commit, immediate) => {
      if (listenerAvailable === false && !attemptSignal.aborted) {
        if (!(await authorizeDelivery())) return deliveryDenied;
        await prepareHook(attemptSignal);
      }
      const current = getManagedSession(id, accountId);
      if (managed && current?.session_id !== managed.session_id) return queueResult(error("Managed session expired."));
      const target = current?.native_session_id ?? nativeId;
      if (!target || current?.status === "running" || isManagedNativeBusy(target)) return waitForSession;
      if (isPrivateManagedSession(target, accountId)) return queueResult(error("Session unavailable to the current account."));
      const found = immediate && initial?.session_id === target ? initial : await exactNative(provider, target);
      if (attemptSignal.aborted) return waitForSession;
      if (provider === "codex" && found?.capabilities.queue &&
          (target === id || found.status === "running" || found.status === "idle")) {
        if (!(await authorizeDelivery())) return deliveryDenied;
        if (isManagedNativeBusy(target)) return waitForSession;
        if (isPrivateManagedSession(target, accountId)) return queueResult(error("Session unavailable to the current account."));
        if (!commit()) return waitForSession;
        return queueResult(await queueCodex(request.message!, target, attemptSignal));
      }
      const cwd = current?.cwd ?? initial?.cwd;
      const ready = (session?: Session) => current
        ? canContinueManaged(current, session)
        : !!session?.capabilities.resume && session.cwd === cwd;
      if (!validCwd(cwd) || !ready(found)) return waitForSession;
      let denied = false;
      let committed = false;
      const resumed = await startManagedTurn(
        { ...request, mode: "resume", session_id: current?.session_id ?? target },
        accountId, cwd, attemptSignal, async () => {
          const session = await exactNative(provider, target);
          if (!ready(session) || attemptSignal.aborted || isPrivateManagedSession(target, accountId)) return false;
          denied = !(await authorizeDelivery());
          return !denied;
        }, () => (committed = commit()), current && target,
      );
      return committed ? queueResult(resumed) : denied ? deliveryDenied : waitForSession;
    },
  });
  if (!result.ok || !hookProvider || !hookConfig) return result;
  if (hook) await prepareHook(signal);
  return { ...result, data: { ...result.data, integration: {
    ...describeHookConfig(hookConfig),
    ...(listenerAvailable !== undefined && { listener_available: listenerAvailable }),
    ...(listenerAvailable === false && {
      active: false,
      warning: "The local Stop hook listener could not start. The message remains queued.",
    }),
  } } };
}

async function dispatchSend(
  request: Send, provider: AgentProvider, accountId: string, signal?: AbortSignal,
  authorizeDelivery?: () => Promise<boolean>,
): Promise<AgentResult> {
  if (request.mode === "steer") return error("Steering an active session is unsupported.");
  if (request.mode === "new") {
    if (!validCwd(request.cwd)) return error("An absolute working directory is required.");
    return startManagedTurn(request, accountId, request.cwd, signal);
  }
  const id = request.session_id!;
  const managed = getManagedSession(id, accountId);
  const lane = queueLane(id, managed);
  if (request.mode === "interrupt") {
    const cancelled = cancelAgentMessages(accountId, lane);
    if (cancelled > 0) return { ok: true, data: {
      session_id: id, mode: "interrupt", status: "accepted", cancelled_messages: cancelled,
    } };
    return managed?.session_id === id ? interruptManagedTurn(id, accountId) :
      error("Use the AI Commander session ID to interrupt its running turn.");
  }
  if (request.mode === "queue") return authorizeDelivery
    ? enqueueSend(request, provider, accountId, managed, authorizeDelivery, signal)
    : error("This relay cannot verify machine access at queue delivery.");
  if (hasQueuedAgentMessages(lane)) return error("Wait for queued messages or cancel them before resuming.");
  if (managed?.session_id === id) {
    if (!managed.native_session_id || managed.status === "running") {
      return error("Managed session cannot be continued while its current turn is active or starting.");
    }
    const nativeId = managed.native_session_id;
    return startManagedTurn(request, accountId, managed.cwd, signal, async () => {
      const found = await listNative(provider, { op: "list", provider, session_id: nativeId });
      return !hasQueuedAgentMessages(lane) &&
        canContinueManaged(managed, found.sessions.find((row) => row.session_id === nativeId));
    }, undefined, nativeId);
  }
  const found = await listNative(provider, { op: "list", provider, session_id: id });
  const session = found.sessions.find((row) => row.session_id === id);
  if (!session?.capabilities.resume || !validCwd(session.cwd) || isManagedNativeBusy(id)) {
    return error("This session cannot be safely resumed. Check the session's status and capabilities.");
  }
  if (isPrivateManagedSession(id, accountId)) return error("Session unavailable to the current account.");
  return startManagedTurn(request, accountId, session.cwd, signal, async () => {
    const fresh = await exactNative(provider, id);
    return !hasQueuedAgentMessages(lane) && !!fresh?.capabilities.resume && fresh.cwd === session.cwd;
  });
}

// Across socket reconnects, coalesce concurrent retries and keep the original
// outcome (including uncertainty). Never evict a live key to admit another.
const sends = new Map<string, { fingerprint: string; expires: number; reply: Promise<AgentResult> }>();
function send(request: Send, accountId: string, dispatch: () => Promise<AgentResult>): Promise<AgentResult> {
  if (!request.idempotency_key) return dispatch();
  const key = hash([accountId, request.idempotency_key]);
  const fingerprint = hash(request);
  const now = Date.now();
  for (const [k, item] of sends) if (item.expires <= now) sends.delete(k);
  const old = sends.get(key);
  if (old) return old.fingerprint === fingerprint ? old.reply : Promise.resolve(error("Idempotency key conflict."));
  if (sends.size >= 512) return Promise.resolve(error("Idempotency cache full. Try again later."));
  const reply = dispatch();
  sends.set(key, { fingerprint, expires: now + 10 * 60_000, reply });
  return reply;
}

async function route(
  request: AgentRequest, accountId: string, signal?: AbortSignal, authorizeDelivery?: () => Promise<boolean>,
): Promise<AgentResult> {
  if (request.op === "list") return list(request, accountId, signal);
  if (request.session_id && isPrivateManagedSession(request.session_id, accountId)) {
    return error("Session unavailable to the current account.");
  }
  const target = request.session_id?.split(":")[0] ?? (request.op === "send" && request.provider);
  const provider = AGENT_PROVIDERS.find((name) => name === target);
  if (!provider) return error("Invalid agent provider.");
  if (request.op === "send") {
    return send(request, accountId, () => dispatchSend(request, provider, accountId, signal, authorizeDelivery));
  }
  const managed = getManagedSession(request.session_id, accountId);
  const result = managed?.session_id === request.session_id
    ? await readLocal(request, async () => {
      const managed = getManagedSession(request.session_id, accountId);
      return managed ? managedHistory(managed) : null;
    }, signal)
    : provider === "codex" ? await withCodex((reader) => read(request, reader, signal))
      : await readNativeProvider(request, accountId, signal);
  const queue = agentQueueStatus(accountId, queueLane(request.session_id, managed));
  if (result.ok) return { ok: true, data: { ...result.data, ...queue } };
  if (provider !== "codex" && !request.cursor && (queue.pending_messages || queue.last_queued_message)) return { ok: true, data: {
    session_id: request.session_id, status: "unknown", messages: [], history_unavailable: true, ...queue,
  } };
  return result;
}

let inFlight = 0;
export async function answerAgentRequest(
  input: AgentRequest, accountId: string, signal?: AbortSignal, authorizeDelivery?: () => Promise<boolean>,
): Promise<AgentResult> {
  if (inFlight >= 8) return error("Too many concurrent agent requests.");
  inFlight++;
  try {
    const { op, ...args } = input ?? {};
    const request = parseAgentRequest(op, args, { allowCliDetails: true });
    if (!request || typeof accountId !== "string" || !accountId.trim()) return error("Invalid agent request.");
    if (!(await ordinaryUser())) return error("Agent messaging requires a non-elevated user account.");
    if (signal?.aborted) return error("Connection closed.");
    const verifyDelivery = authorizeDelivery && (() => authorizeDelivery().catch(() => false));
    const result = await route(request, accountId, signal, verifyDelivery);
    if (Buffer.byteLength(JSON.stringify(result)) > 250 * 1024) return error("Result too large. Narrow the request.");
    return result;
  } catch {
    return error("Agent operation failed. Check local provider availability, sign-in and version (Codex 0.177.3+).");
  } finally { inFlight--; }
}
