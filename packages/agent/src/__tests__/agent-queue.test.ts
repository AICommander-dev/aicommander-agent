import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type Queue = typeof import("../agent-queue.js");
type Options = Parameters<Queue["enqueueAgentMessage"]>[0];
type AttemptResult = Awaited<ReturnType<Options["attempt"]>>;
const accountId = "account";
const sessionId = "claude:f5d73474-d906-4fb9-a8f2-8373c68b6f2e";
const handle = "claude:7ec5b0d7-471c-4f34-919f-4dcf0b3d4c38";
const otherSession = "claude:7ec5b0d7-471c-4f34-919f-4dcf0b3d4c39";
const wait = { kind: "wait" } as const;
const accepted = { kind: "result", result: { ok: true, data: { status: "accepted", session_id: handle } } } as const;
let queue: Queue;

function options(attempt: Options["attempt"], overrides?: Partial<Options>): Options {
  return { accountId, sessionId, message: "first", attempt, authorizeDelivery: async () => true, ...overrides };
}

function deferredAttempt() {
  let resolve!: (result: AttemptResult) => void;
  const promise = new Promise<AttemptResult>((settle) => { resolve = settle; });
  return { promise, resolve };
}

beforeEach(async () => {
  vi.useFakeTimers();
  vi.resetModules();
  queue = await import("../agent-queue.js");
});

afterEach(() => {
  vi.useRealTimers();
});

describe("agent message queue", () => {
  it("waits on the first message and dispatches messages in FIFO order", async () => {
    const sent: string[] = [];
    let ready = false;
    queue.enqueueAgentMessage(options(async (_signal, commit) => {
      if (!ready) return wait;
      expect(commit()).toBe(true);
      sent.push("first");
      return accepted;
    }, { sessionId: handle, laneId: sessionId }));
    queue.enqueueAgentMessage(options(async (_signal, commit) => {
      expect(commit()).toBe(true);
      sent.push("second");
      return accepted;
    }, { message: "second" }));
    await vi.advanceTimersByTimeAsync(14_999);
    expect(sent).toEqual([]);
    expect(queue.agentQueueStatus(accountId, sessionId).pending_messages).toBe(2);
    ready = true;
    await vi.advanceTimersByTimeAsync(2);
    expect(sent).toEqual(["first", "second"]);
    expect(queue.agentQueueStatus(accountId, handle)).toMatchObject({
      pending_messages: 0, last_queued_message: { status: "accepted", session_id: handle },
    });
  });

  it("scopes status and cancellation to one account and rejects additional lane owners", () => {
    const item = options(async () => wait);
    queue.enqueueAgentMessage({ ...item, nativeSessionId: sessionId });
    expect(queue.enqueueAgentMessage({
      ...item, accountId: "other", sessionId: handle, laneId: handle, nativeSessionId: sessionId,
    })).toMatchObject({ ok: false });
    expect(queue.agentQueueStatus("other", sessionId)).toEqual({ pending_messages: 0 });
    expect(queue.cancelAgentMessages("other", sessionId)).toBe(0);
    expect(queue.cancelAgentMessages(accountId, sessionId)).toBe(1);
    expect(queue.agentQueueStatus(accountId, sessionId)).toMatchObject({ pending_messages: 0, last_queued_message: { status: "cancelled" } });
  });

  it("keeps outcome unknown after an exception and does not retry", async () => {
    const send = vi.fn<Options["attempt"]>(async (_signal, commit) => {
      expect(commit()).toBe(true);
      throw new Error("transport lost");
    });
    queue.enqueueAgentMessage(options(send));
    await vi.advanceTimersByTimeAsync(90_000);
    expect(send).toHaveBeenCalledTimes(1);
    expect(queue.agentQueueStatus(accountId, sessionId)).toMatchObject({ pending_messages: 0, last_queued_message: { status: "unknown" } });
  });

  it("returns native acceptance immediately for a fresh lane", async () => {
    const nativeReply = await queue.dispatchFirstAgentMessage(options(async (_signal, commit, immediate) => {
      expect(immediate).toBe(true);
      expect(commit()).toBe(true);
      return accepted;
    }));
    expect(nativeReply).toEqual(accepted.result);
    expect(queue.agentQueueStatus(accountId, sessionId).pending_messages).toBe(0);
  });

  it("returns queued when the first immediate attempt has to wait", async () => {
    const attempt = vi.fn<Options["attempt"]>(async () => wait);
    const reply = await queue.dispatchFirstAgentMessage(options(attempt));
    expect(reply).toMatchObject({ ok: true, data: { status: "queued", delivery: "pending" } });
    expect(queue.agentQueueStatus(accountId, sessionId).pending_messages).toBe(1);
    const waiting = await queue.dispatchFirstAgentMessage(options(attempt));
    expect(waiting).toMatchObject({ ok: true, data: { status: "queued", delivery: "pending" } });
    expect(attempt.mock.calls.map(([, , immediate]) => immediate)).toEqual([true]);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(attempt.mock.calls.map(([, , immediate]) => immediate)).toEqual([true, false]);
  });

  it("limits both queued messages per session and concurrent preflights", async () => {
    const pending = deferredAttempt();
    const send = vi.fn<Options["attempt"]>(() => pending.promise);
    for (let index = 0; index < 8; index++) expect(queue.enqueueAgentMessage(options(send)).ok).toBe(true);
    expect(queue.enqueueAgentMessage(options(send)).ok).toBe(false);
    queue.enqueueAgentMessage(options(send, { sessionId: handle }));
    queue.enqueueAgentMessage(options(send, { sessionId: otherSession }));
    await vi.advanceTimersByTimeAsync(0);
    expect(send).toHaveBeenCalledTimes(2);
    expect(queue.cancelAgentMessages(accountId, otherSession)).toBe(1);
    pending.resolve(wait);
    await vi.advanceTimersByTimeAsync(0);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("does not allow expiry or connection abort to dispatch a pending head", async () => {
    let commit!: () => boolean;
    let runningSignal!: AbortSignal;
    const controller = new AbortController();
    const deferred = deferredAttempt();
    const running = vi.fn<Options["attempt"]>((signal, reserve) => {
      commit = reserve;
      runningSignal = signal;
      return deferred.promise;
    });
    queue.enqueueAgentMessage(options(running));
    queue.enqueueAgentMessage(options(async () => wait, {
      signal: controller.signal, sessionId: otherSession, nativeSessionId: otherSession, hook: true,
    }));
    await vi.advanceTimersByTimeAsync(0);
    controller.abort();
    expect(await queue.claimAgentHookMessage(otherSession)).toBeUndefined();
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(runningSignal.aborted).toBe(true);
    expect(commit()).toBe(false);
    deferred.resolve(wait);
    await vi.advanceTimersByTimeAsync(0);
    expect(queue.agentQueueStatus(accountId, sessionId)).toMatchObject({ pending_messages: 0, last_queued_message: { status: "expired" } });
    expect(queue.agentQueueStatus(accountId, otherSession)).toMatchObject({ pending_messages: 0, last_queued_message: { status: "cancelled" } });
    expect(running).toHaveBeenCalledTimes(1);
  });

  it("allows a matching hook to claim in-flight preflight once and blocks the provider launch", async () => {
    const drained = vi.fn();
    queue.onAgentHookQueueDrained(drained);
    const preflight = deferredAttempt();
    let reserve!: () => boolean;
    queue.enqueueAgentMessage(options((_signal, commit) => {
      reserve = commit;
      return preflight.promise;
    }, { nativeSessionId: sessionId, hook: true }));
    await vi.advanceTimersByTimeAsync(0);
    expect(await queue.claimAgentHookMessage(otherSession)).toBeUndefined();
    expect(await queue.claimAgentHookMessage(sessionId)).toBe("first");
    expect(await queue.claimAgentHookMessage(sessionId)).toBeUndefined();
    expect(reserve()).toBe(false);
    preflight.resolve(wait);
    await vi.advanceTimersByTimeAsync(0);
    expect(drained).toHaveBeenCalledTimes(1);
    expect(queue.agentQueueStatus(accountId, sessionId)).toMatchObject({ pending_messages: 0, last_queued_message: { status: "accepted" } });
  });

  it("gives a committed dispatch priority over the hook and settles it after an abort", async () => {
    const deferred = deferredAttempt();
    const controller = new AbortController();
    queue.enqueueAgentMessage(options((_signal, commit) => {
      expect(commit()).toBe(true);
      return deferred.promise;
    }, { nativeSessionId: sessionId, hook: true, signal: controller.signal }));
    await vi.advanceTimersByTimeAsync(0);
    expect(await queue.claimAgentHookMessage(sessionId)).toBeUndefined();
    expect(queue.cancelAgentMessages(accountId, sessionId)).toBe(0);
    controller.abort();
    expect(queue.hasQueuedAgentMessages(sessionId)).toBe(true);
    deferred.resolve(accepted);
    await vi.advanceTimersByTimeAsync(0);
    expect(queue.agentQueueStatus(accountId, sessionId)).toMatchObject({ pending_messages: 0, last_queued_message: { status: "accepted" } });
  });

  it("cancels a hook claim if access to its machine was revoked", async () => {
    queue.enqueueAgentMessage(options(async () => wait, {
      nativeSessionId: sessionId, hook: true, authorizeDelivery: async () => false,
    }));
    expect(await queue.claimAgentHookMessage(sessionId)).toBeUndefined();
    expect(queue.agentQueueStatus(accountId, sessionId)).toMatchObject({
      pending_messages: 0, last_queued_message: { status: "cancelled" },
    });
  });

  it("rechecks the same pending head after hook authorization", async () => {
    let authorize!: (allowed: boolean) => void;
    const authorizeDelivery = vi.fn(() => new Promise<boolean>((resolve) => { authorize = resolve; }));
    const attempt = async () => wait;
    queue.enqueueAgentMessage(options(attempt, { nativeSessionId: sessionId, hook: true, authorizeDelivery }));
    const claim = queue.claimAgentHookMessage(sessionId);
    expect(await queue.claimAgentHookMessage(sessionId)).toBeUndefined();
    expect(authorizeDelivery).toHaveBeenCalledTimes(1);
    expect(queue.cancelAgentMessages(accountId, sessionId)).toBe(1);
    queue.enqueueAgentMessage(options(attempt, { nativeSessionId: sessionId, hook: true, message: "replacement" }));
    authorize(true);
    expect(await claim).toBeUndefined();
    expect(await queue.claimAgentHookMessage(sessionId)).toBe("replacement");
  });

  it("discards a late hook authorization after dispatch denied and settled the same head", async () => {
    let authorizeHook!: (allowed: boolean) => void;
    const authorizeDelivery = vi.fn<Options["authorizeDelivery"]>()
      .mockImplementationOnce(() => new Promise<boolean>((resolve) => { authorizeHook = resolve; }))
      .mockResolvedValue(false);
    queue.enqueueAgentMessage(options(async (_signal, commit) => {
      if (await authorizeDelivery() && commit()) return accepted;
      return { kind: "result", result: { ok: false, error: "Access denied" } };
    }, { nativeSessionId: sessionId, hook: true, authorizeDelivery }));
    queue.enqueueAgentMessage(options(async () => wait, {
      nativeSessionId: sessionId, hook: true, message: "next",
    }));

    const claim = queue.claimAgentHookMessage(sessionId);
    await vi.advanceTimersByTimeAsync(0);
    expect(authorizeDelivery).toHaveBeenCalledTimes(2);
    const status = queue.agentQueueStatus(accountId, sessionId);
    expect(status).toMatchObject({ pending_messages: 1, last_queued_message: { status: "failed" } });
    authorizeHook(true);
    expect(await claim).toBeUndefined();
    expect(queue.agentQueueStatus(accountId, sessionId)).toEqual(status);
    expect(await queue.claimAgentHookMessage(sessionId)).toBe("next");
  });
});
