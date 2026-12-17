import { randomUUID } from "node:crypto";
import type { AgentProvider, AgentResult } from "@aicommander/protocol";

export type AgentQueueAttempt = { kind: "wait" } | { kind: "result"; result: AgentResult };
type MessageStatus = "accepted" | "unknown" | "failed" | "cancelled" | "expired";

interface QueueOptions {
  accountId: string;
  sessionId: string;
  nativeSessionId?: string;
  laneId?: string;
  message: string;
  hook?: boolean;
  authorizeDelivery: () => Promise<boolean>;
  signal?: AbortSignal;
  // Return wait only when this attempt definitely did not send the message.
  // Call commit immediately before handing the message to the provider.
  attempt: (signal: AbortSignal, commit: () => boolean, immediate: boolean) => Promise<AgentQueueAttempt>;
}

interface PendingMessage extends QueueOptions {
  id: string;
  lane: string;
  expires: number;
  due: number;
  controller: AbortController;
  dispatching: boolean;
  committed: boolean;
  claiming?: boolean;
  replyFirst?: (result: AgentResult) => void;
  termination?: "cancelled" | "expired";
}

interface LastMessage {
  message_id: string;
  status: MessageStatus;
  session_id?: string;
}

interface RetainedResult {
  accountId: string;
  lane: string;
  sessionIds: string[];
  expires: number;
  result: LastMessage;
}

const PENDING_TTL_MS = 5 * 60_000;
const RESULT_TTL_MS = 10 * 60_000;
const RETRY_MS = 15_000;
const MAX_PENDING = 64;
const MAX_PER_SESSION = 8;
const MAX_DISPATCHING = 2;
const MAX_RESULTS = 128;
const lanes = new Map<string, PendingMessage[]>();
const results = new Map<string, RetainedResult>();
const signals = new Map<AbortSignal, { messages: Set<PendingMessage>; abort: () => void }>();
const drainedListeners = new Set<() => void>();
let timer: ReturnType<typeof setTimeout> | undefined;
let dispatching = 0;

const pending = () => [...lanes.values()].flat();

function matches(item: PendingMessage, sessionId: string) {
  return item.lane === sessionId || item.sessionId === sessionId || item.nativeSessionId === sessionId;
}

function findLatestResult(accountId: string, sessionId: string) {
  const now = Date.now();
  let latest: RetainedResult | undefined;
  for (const [key, data] of results) {
    if (data.expires <= now) results.delete(key);
    else if (data.accountId === accountId && (data.lane === sessionId || data.sessionIds.includes(sessionId))) {
      latest = data;
    }
  }
  return latest;
}

function settle(item: PendingMessage, status: MessageStatus, returnedId?: string) {
  const lane = lanes.get(item.lane);
  if (!lane?.includes(item)) return;
  lane.splice(lane.indexOf(item), 1);
  if (!lane.length) lanes.delete(item.lane);
  if (item.signal) {
    const tracked = signals.get(item.signal);
    tracked?.messages.delete(item);
    if (tracked && !tracked.messages.size) {
      item.signal.removeEventListener("abort", tracked.abort);
      signals.delete(item.signal);
    }
  }
  const key = JSON.stringify([item.accountId, item.lane]);
  const previous = results.get(key);
  const sessionIds = [...new Set([
    ...(previous?.sessionIds ?? []), item.sessionId, item.nativeSessionId, returnedId,
  ].filter((id): id is string => !!id))].slice(-MAX_PER_SESSION);
  results.delete(key);
  if (results.size >= MAX_RESULTS) results.delete(results.keys().next().value!);
  results.set(key, {
    accountId: item.accountId, lane: item.lane, sessionIds,
    expires: Date.now() + RESULT_TTL_MS,
    result: { message_id: item.id, status, ...(returnedId && { session_id: returnedId }) },
  });
  if (item.hook && !hasPendingAgentHookMessages()) {
    queueMicrotask(() => {
      if (!hasPendingAgentHookMessages()) for (const listener of drainedListeners) listener();
    });
  }
}

function terminate(item: PendingMessage, reason: "cancelled" | "expired") {
  if (item.termination) return;
  item.termination = reason;
  item.controller.abort();
  // Keep the reservation until the callback reports whether it sent anything.
  if (!item.dispatching) settle(item, reason);
}

function trackSignal(item: PendingMessage, signal: AbortSignal) {
  let tracked = signals.get(signal);
  if (!tracked) {
    const messages = new Set<PendingMessage>();
    const abort = () => {
      for (const entry of messages) terminate(entry, "cancelled");
      schedule();
    };
    tracked = { messages, abort };
    signals.set(signal, tracked);
    signal.addEventListener("abort", abort, { once: true });
  }
  tracked.messages.add(item);
}

function schedule() {
  if (timer) clearTimeout(timer);
  timer = undefined;
  let next = Infinity;
  for (const lane of lanes.values()) {
    for (const item of lane) if (!item.termination) next = Math.min(next, item.expires);
    const [head] = lane;
    if (!head.dispatching && dispatching < MAX_DISPATCHING) next = Math.min(next, head.due);
  }
  if (next !== Infinity) {
    timer = setTimeout(tick, Math.max(0, next - Date.now()));
    timer.unref();
  }
}

function tick() {
  timer = undefined;
  const now = Date.now();
  for (const item of pending()) if (item.expires <= now) terminate(item, "expired");
  const heads = [...lanes.values()].map(([first]) => first)
    .filter((item) => !item.dispatching && item.due <= now)
    .sort((a, b) => a.due - b.due);
  for (const item of heads.slice(0, MAX_DISPATCHING - dispatching)) start(item);
  schedule();
}

function start(item: PendingMessage, immediate = false) {
  item.dispatching = true;
  dispatching++;
  void attempt(item, immediate);
}

function commit(item: PendingMessage): boolean {
  if (lanes.get(item.lane)?.[0] !== item || item.committed ||
      item.controller.signal.aborted || item.expires <= Date.now()) return false;
  item.committed = true;
  return true;
}

function queuedResult(item: PendingMessage): AgentResult {
  return { ok: true, data: {
    session_id: item.sessionId, mode: "queue", message_id: item.id, status: "queued", delivery: "pending",
  } };
}

function unknownResult(item: PendingMessage): AgentResult {
  return { ok: true, data: {
    session_id: item.sessionId, mode: "queue", message_id: item.id, status: "unknown", delivery: "unknown",
  } };
}

async function attempt(item: PendingMessage, immediate: boolean) {
  try {
    const response = await item.attempt(item.controller.signal, () => commit(item), immediate);
    if (response.kind === "wait" && !item.committed) {
      if (item.termination || item.expires <= Date.now()) {
        settle(item, item.termination ?? "expired");
        item.replyFirst?.({ ok: false, error: "The queued message expired or was cancelled before delivery." });
      } else {
        item.due = Date.now() + RETRY_MS;
        item.replyFirst?.(queuedResult(item));
      }
    } else if (response.kind === "wait") {
      settle(item, "unknown");
      item.replyFirst?.(unknownResult(item));
    } else if (response.result.ok) {
      const { status, session_id } = response.result.data;
      settle(item, status === "accepted" ? "accepted" : "unknown",
        typeof session_id === "string" ? session_id : undefined);
      item.replyFirst?.(response.result);
    } else {
      settle(item, item.termination ?? "failed");
      item.replyFirst?.(response.result);
    }
  } catch {
    // A thrown error can occur after dispatch, so do not retry it.
    settle(item, "unknown");
    item.replyFirst?.(unknownResult(item));
  } finally {
    item.replyFirst = undefined;
    item.dispatching = false;
    dispatching--;
    schedule();
  }
}

function enqueue(options: QueueOptions, replyFirst?: (result: AgentResult) => void): AgentResult | undefined {
  const allPending = pending();
  const existingLane = options.nativeSessionId && allPending.find((item) =>
    item.nativeSessionId === options.nativeSessionId)?.lane;
  const lane = existingLane || options.laneId || options.nativeSessionId || options.sessionId;
  const entries = lanes.get(lane) ?? [];
  if (options.signal?.aborted) return { ok: false, error: "Connection closed before queueing." };
  if (entries.length && entries[0].accountId !== options.accountId) {
    return { ok: false, error: "A queue is already active for this session." };
  }
  if (entries.length >= MAX_PER_SESSION || allPending.length >= MAX_PENDING) {
    return { ok: false, error: "The agent message queue is full. Try again after pending messages settle." };
  }
  const now = Date.now();
  const item: PendingMessage = {
    ...options, id: randomUUID(), lane, due: now, expires: now + PENDING_TTL_MS,
    controller: new AbortController(), dispatching: false, committed: false,
  };
  entries.push(item);
  lanes.set(lane, entries);
  if (item.signal) trackSignal(item, item.signal);
  if (replyFirst && entries.length === 1 && dispatching < MAX_DISPATCHING) {
    item.replyFirst = replyFirst;
    start(item, true);
    schedule();
    return;
  }
  schedule();
  return queuedResult(item);
}

export function enqueueAgentMessage(options: QueueOptions): AgentResult {
  return enqueue(options)!;
}

export function dispatchFirstAgentMessage(options: QueueOptions): Promise<AgentResult> {
  return new Promise((resolve) => {
    const result = enqueue(options, resolve);
    if (result) resolve(result);
  });
}

export function hasQueuedAgentMessages(sessionId: string): boolean {
  return pending().some((item) => matches(item, sessionId));
}

export function agentQueueStatus(accountId: string, sessionId: string) {
  const last = findLatestResult(accountId, sessionId);
  return {
    pending_messages: pending().filter((item) => item.accountId === accountId &&
      (matches(item, sessionId) || item.lane === last?.lane)).length,
    ...(last && { last_queued_message: last.result }),
  };
}

export function pendingAgentMessagesByProvider(accountId: string, providers: readonly AgentProvider[]) {
  const counts: Partial<Record<AgentProvider, number>> = {};
  for (const provider of providers) counts[provider] = 0;
  const now = Date.now();
  for (const item of pending()) {
    if (item.accountId !== accountId || item.termination || item.expires <= now) continue;
    const provider = providers.find((candidate) => item.sessionId.startsWith(candidate + ":"));
    if (provider) counts[provider] = (counts[provider] ?? 0) + 1;
  }
  return counts;
}

export function cancelAgentMessages(accountId: string, sessionId: string): number {
  const last = findLatestResult(accountId, sessionId);
  const targets = pending().filter((item) => item.accountId === accountId && !item.termination && !item.committed &&
    (matches(item, sessionId) || item.lane === last?.lane));
  for (const item of targets) terminate(item, "cancelled");
  schedule();
  return targets.length;
}

export function hasPendingAgentHookMessages(): boolean {
  return pending().some((item) => item.hook && item.expires > Date.now() && !item.controller.signal.aborted);
}

export function onAgentHookQueueDrained(listener: () => void): void {
  drainedListeners.add(listener);
}

export async function claimAgentHookMessage(
  nativeSessionId: string, connected: () => boolean = () => true,
): Promise<string | undefined> {
  for (const [item] of lanes.values()) {
    if (!item.hook || item.nativeSessionId !== nativeSessionId || item.claiming || item.committed ||
        item.expires <= Date.now() || item.controller.signal.aborted) continue;
    item.claiming = true;
    try {
      if (!(await item.authorizeDelivery().catch(() => false))) {
        if (lanes.get(item.lane)?.[0] === item && !item.committed) terminate(item, "cancelled");
        schedule();
        return;
      }
      if (!connected() || !commit(item)) return;
      item.controller.abort();
      settle(item, "accepted", item.sessionId !== nativeSessionId ? nativeSessionId : undefined);
      schedule();
      return item.message;
    } finally {
      item.claiming = false;
    }
  }
}
