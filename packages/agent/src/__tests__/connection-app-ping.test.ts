// The agent half of the app-level heartbeat (AgentRegisterMsg.appPing): we
// advertise it, start pinging only once the relay acknowledges it with
// do:ping {heartbeat:"app"}, treat the auto-response pong as liveness, and
// reconnect when pongs stop. Against a relay that never acknowledges, the legacy
// do:ping/agent:pong heartbeat is untouched.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import os from "node:os";
import {
  APP_PING_FRAME,
  APP_PING_INTERVAL_MS,
  APP_PONG_FRAME,
  APP_PONG_TIMEOUT_MS,
  WS_KEEPALIVE_INTERVAL_MS,
} from "@aicommander/protocol";

interface MockWSInstance {
  sent: string[];
  wsPings: number;
  pingThrows: boolean;
  bufferedAmount?: number;
  terminated: boolean;
  _emit: (event: string, ...args: unknown[]) => void;
  close: (code: number, reason: string) => void;
  terminate: () => void;
}

vi.mock("ws", () => {
  const instances: unknown[] = [];
  class MockWS {
    _handlers: Record<string, ((...args: unknown[]) => void)[]> = {};
    sent: string[] = [];
    wsPings = 0;
    pingThrows = false;
    terminated = false;
    constructor() {
      instances.push(this);
    }
    on(event: string, cb: (...args: unknown[]) => void) {
      (this._handlers[event] ??= []).push(cb);
    }
    send(data: string) {
      this.sent.push(data);
    }
    ping() {
      this.wsPings++;
      if (this.pingThrows) throw new Error("socket gone");
    }
    terminate() {
      this.terminated = true;
      this._emit("close", 1006, Buffer.from("terminated"));
    }
    close(code: number, reason: string) {
      this._emit("close", code, Buffer.from(reason));
    }
    _emit(event: string, ...args: unknown[]) {
      for (const cb of this._handlers[event] ?? []) cb(...args);
    }
  }
  return { default: MockWS, __instances: instances };
});

vi.mock("../executor.js", () => ({ executeCommand: vi.fn() }));
vi.mock("../secure-executor.js", () => ({ executeSecureCommand: vi.fn() }));
vi.mock("../elevated-executor.js", () => ({ executeElevatedCommand: vi.fn() }));
vi.mock("../elevated-availability.js", () => ({
  resolveElevatedAvailability: vi.fn(async () => ({ available: false, reason: "platform_unsupported" })),
  staticElevatedUnavailableReason: vi.fn(() => "platform_unsupported"),
}));
// The CPU/RAM/disk probe (system-info.ts) spawns vm_stat and touches the disk;
// stubbed at the module boundary like the GPU probe — it has its own tests.
const probeSystemInfo = vi.hoisted(() => vi.fn(async () => ({ cpuCount: 8, memoryTotalMiB: 8192 })));
vi.mock("../system-info.js", () => ({
  probeSystemInfo,
  SystemTelemetry: class {
    async init(): Promise<void> {}
    registerField(): Record<string, never> { return {}; }
    async refresh(): Promise<void> {}
  },
}));

vi.mock("../gpu.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../gpu.js")>()),
  probeGpuState: vi.fn(async () => ({ certainty: "unknown" })),
}));
vi.mock("../login-shell-path.js", () => ({
  startLoginShellPathProbe: vi.fn(async () => null),
  pendingLoginShellPath: vi.fn(() => null),
}));
vi.mock("../installed-version.js", () => ({
  startInstalledVersionProbe: vi.fn(async () => undefined),
  installedVersionSnapshot: vi.fn(() => undefined),
}));
vi.mock("../job-scope.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../job-scope.js")>()),
  startJobScopeProbe: vi.fn(async () => null),
  pendingJobScope: vi.fn(() => null),
}));
vi.mock("../job-manager.js", () => ({
  JobError: class extends Error {},
  countRunningJobRecords: vi.fn(() => 0),
  getJobManager: vi.fn(() => ({
    setKnownGpus: vi.fn(),
    runningJobCount: vi.fn(() => 0),
    onJobEnded: vi.fn(() => () => undefined),
    settleEndedWebhookJobs: vi.fn(),
    onRunningJobsChange: vi.fn(() => () => undefined),
  })),
}));
vi.mock("../file-transfer.js", () => ({ pullFileToRelay: vi.fn(), pushFileFromRelay: vi.fn() }));
vi.mock("../coding-agent-inventory.js", async (importOriginal) => {
  const { startCodingAgentInventory } = await importOriginal<typeof import("../coding-agent-inventory.js")>();
  return {
    startCodingAgentInventory: (signal: AbortSignal, send: Parameters<typeof startCodingAgentInventory>[1]) =>
      startCodingAgentInventory(signal, send, async () => ({ claude: { installed: true } })),
  };
});

import * as WsMod from "ws";
import { createAppHeartbeat, createRelayLiveness, isAppPong, KEEPALIVE_MAX_MISSED } from "../app-heartbeat.js";
import { executeCommand } from "../executor.js";
import { pullFileToRelay } from "../file-transfer.js";
import { JOB_STATE_DEBOUNCE_MS } from "../job-state-reporter.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const wsInstances: MockWSInstance[] = (WsMod as any).__instances;

async function connect() {
  const { runConnectionLoop } = await import("../connection.js");
  const onHeartbeat = vi.fn();
  const stop = new AbortController();
  const promise = runConnectionLoop({
    signal: stop.signal,
    serverUrl: "https://aic-worker.test",
    sessionCode: "AIC-WOLF-1234",
    agentToken: "test-token",
    silent: true,
    onHeartbeat,
  });
  promise.catch(() => undefined);
  await new Promise((r) => setTimeout(r, 0));
  for (let i = 0; i < 8; i++) await Promise.resolve();
  return { stop, ws: wsInstances[wsInstances.length - 1]!, onHeartbeat };
}

const pings = (ws: MockWSInstance) => ws.sent.filter((s) => s === APP_PING_FRAME).length;

describe("app heartbeat — connection", () => {
  beforeEach(() => {
    wsInstances.length = 0;
    probeSystemInfo.mockClear();
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ ticket: "a".repeat(64) }) }) as Response),
    );
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("advertises appPing on register", async () => {
    const { ws } = await connect();
    ws._emit("open");
    const register = JSON.parse(ws.sent[0]!);
    expect(register.type).toBe("agent:register");
    expect(register.appPing).toBe(true);
    expect(register.monitorSnapshot).toBe(1);
    ws.close(1000, "ok");
  });

  it("stays on the legacy heartbeat when the relay does not acknowledge it", async () => {
    const { ws } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    ws._emit("message", JSON.stringify({ type: "do:ping", ts: 1 }));
    await vi.advanceTimersByTimeAsync(APP_PING_INTERVAL_MS * 2);
    expect(pings(ws)).toBe(0);
    expect(ws.sent.some((s) => s.includes('"agent:pong"'))).toBe(true);
    // The optional inventory frame requires no acknowledgement from a legacy relay.
    const sent = ws.sent.map((frame) => JSON.parse(frame));
    expect(sent[0]).toMatchObject({ type: "agent:register" });
    expect(sent).toContainEqual({ type: "agent:coding_agents", codingAgents: { claude: { installed: true } } });
    expect(sent.some((msg) => msg.type === "agent:monitor_snapshot")).toBe(false);
    expect(probeSystemInfo).not.toHaveBeenCalled();
    ws.close(1000, "ok");
  });

  it("pings every APP_PING_INTERVAL_MS once acknowledged, and pongs keep the link alive", async () => {
    const { ws, onHeartbeat, stop } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    ws._emit("message", JSON.stringify({ type: "do:ping", ts: 1, heartbeat: "app" }));
    // A repeated acknowledgement (re-register) must not stack timers.
    ws._emit("message", JSON.stringify({ type: "do:ping", ts: 2, heartbeat: "app" }));
    onHeartbeat.mockClear();
    for (let i = 1; i <= 6; i++) {
      await vi.advanceTimersByTimeAsync(APP_PING_INTERVAL_MS);
      expect(pings(ws)).toBe(i);
      ws._emit("message", Buffer.from(APP_PONG_FRAME));
    }
    // 3 minutes in, well past APP_PONG_TIMEOUT_MS, and still alive on pongs alone.
    expect(ws.terminated).toBe(false);
    expect(onHeartbeat).toHaveBeenCalledTimes(6);
    expect(ws.sent.some((frame) => frame.includes('"agent:monitor_snapshot"'))).toBe(false);
    expect(probeSystemInfo).not.toHaveBeenCalled();
    stop.abort();
  });

  it("answers only a valid bounded snapshot request", async () => {
    const { ws, stop } = await connect();
    ws._emit("open");
    const request = { type: "do:monitor_snapshot", v: 1, id: "health-01" };
    ws._emit("message", JSON.stringify({ ...request, interval: 300 }));
    ws._emit("message", " ".repeat(16 * 1024) + JSON.stringify(request));
    ws._emit("message", JSON.stringify(request));
    ws._emit("message", JSON.stringify({ ...request, id: "health-02" }));
    await vi.waitFor(() => {
      const replies = ws.sent.map((frame) => JSON.parse(frame)).filter((msg) => msg.type === "agent:monitor_snapshot");
      expect(replies).toEqual([{
        type: "agent:monitor_snapshot",
        v: 1,
        id: "health-01",
        system: { cpuCount: 8, memoryTotalMiB: 8192 },
        osUptimeSec: expect.any(Number),
        agentUptimeSec: expect.any(Number),
      }]);
    });
    expect(probeSystemInfo).toHaveBeenCalledTimes(1);
    stop.abort();
  });

  it("adds no frames or system probes over a simulated idle day", async () => {
    const { ws, stop } = await connect();
    vi.spyOn(os, "cpus").mockReturnValue([]);
    vi.useFakeTimers();
    ws._emit("open");
    ws._emit("message", JSON.stringify({ type: "do:ping", ts: 1, heartbeat: "app" }));
    // Let registration, coding-agent inventory and the initial job count settle.
    await vi.advanceTimersByTimeAsync(JOB_STATE_DEBOUNCE_MS);
    const sentAtStart = ws.sent.length;
    const keepalivesAtStart = ws.wsPings;
    const day = 86_400_000;
    for (let elapsed = 0; elapsed < day; elapsed += APP_PING_INTERVAL_MS) {
      vi.advanceTimersByTime(APP_PING_INTERVAL_MS);
      ws._emit("message", APP_PONG_FRAME);
    }
    const sent = ws.sent.slice(sentAtStart);
    expect(sent).toHaveLength(day / APP_PING_INTERVAL_MS);
    expect(sent.every((frame) => frame === APP_PING_FRAME)).toBe(true);
    expect(ws.wsPings - keepalivesAtStart).toBe(day / WS_KEEPALIVE_INTERVAL_MS);
    expect(probeSystemInfo).not.toHaveBeenCalled();
    expect(ws.terminated).toBe(false);
    stop.abort();
  });

  it("terminates and reports a ping timeout when pongs stop", async () => {
    const { ws, stop } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    ws._emit("message", JSON.stringify({ type: "do:ping", ts: 1, heartbeat: "app" }));
    await vi.advanceTimersByTimeAsync(APP_PONG_TIMEOUT_MS + 1);
    // Terminated → the loop reconnects (the link-dead path every ping timeout takes).
    expect(ws.terminated).toBe(true);
    // And the ping timer died with the socket.
    const sent = pings(ws);
    await vi.advanceTimersByTimeAsync(APP_PING_INTERVAL_MS * 3);
    expect(pings(ws)).toBe(sent);
    stop.abort();
  });
});

describe("protocol keepalive — connection", () => {
  beforeEach(() => {
    wsInstances.length = 0;
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ ticket: "a".repeat(64) }) }) as Response),
    );
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("pings every WS_KEEPALIVE_INTERVAL_MS from open, without the app ack", async () => {
    const { ws, stop } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    expect(ws.wsPings).toBe(0);
    for (let i = 1; i <= 3; i++) {
      await vi.advanceTimersByTimeAsync(WS_KEEPALIVE_INTERVAL_MS);
      expect(ws.wsPings).toBe(i);
    }
    // No app ack ⇒ no app pings: the keepalive is independent of it.
    expect(pings(ws)).toBe(0);
    stop.abort();
  });

  it("protocol pongs do NOT keep the link alive: terminated after APP_PONG_TIMEOUT_MS", async () => {
    const { ws, stop, onHeartbeat } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    ws._emit("message", JSON.stringify({ type: "do:ping", ts: 1, heartbeat: "app" }));
    const beats = onHeartbeat.mock.calls.length;
    const pongEvery = async (ms: number) => {
      for (let t = 0; t < ms; t += WS_KEEPALIVE_INTERVAL_MS) {
        await vi.advanceTimersByTimeAsync(WS_KEEPALIVE_INTERVAL_MS);
        ws._emit("pong", Buffer.alloc(0));
      }
    };
    await pongEvery(APP_PONG_TIMEOUT_MS - WS_KEEPALIVE_INTERVAL_MS);
    expect(ws.terminated).toBe(false);
    await pongEvery(WS_KEEPALIVE_INTERVAL_MS);
    expect(ws.terminated).toBe(true);
    // Pongs never counted as heartbeats.
    expect(onHeartbeat.mock.calls.length).toBe(beats);
    stop.abort();
  });

  const tick = (n = 1) => vi.advanceTimersByTimeAsync(WS_KEEPALIVE_INTERVAL_MS * n);
  /** Open a socket whose first protocol ping is answered, so missing pongs count. */
  async function connectAnswering() {
    const conn = await connect();
    vi.useFakeTimers();
    conn.ws._emit("open");
    await tick();
    conn.ws._emit("pong", Buffer.alloc(0));
    return conn;
  }

  it("terminates after KEEPALIVE_MAX_MISSED unanswered pings and reconnects", async () => {
    const { ws, stop } = await connectAnswering();
    await tick(); // the first ping that gets lost
    await tick(KEEPALIVE_MAX_MISSED - 1);
    expect(ws.terminated).toBe(false);
    const sent = ws.wsPings;
    await tick();
    expect(ws.terminated).toBe(true);
    expect(ws.wsPings).toBe(sent);
    await tick();
    expect(wsInstances.length).toBeGreaterThan(1);
    stop.abort();
  });

  it.each([
    ["a pong", (ws: MockWSInstance) => ws._emit("pong", Buffer.alloc(0))],
    ["an inbound frame", (ws: MockWSInstance) => ws._emit("message", JSON.stringify({ type: "do:unknown" }))],
  ])("%s after one missed pong clears the count", async (_name, answer) => {
    const { ws, stop, onHeartbeat } = await connectAnswering();
    const beats = onHeartbeat.mock.calls.length;
    await tick(2); // one missed
    answer(ws);
    await tick(2); // one missed again: not two in a row
    expect(ws.terminated).toBe(false);
    expect(onHeartbeat.mock.calls.length).toBe(beats);
    await tick();
    expect(ws.terminated).toBe(true);
    stop.abort();
  });

  it("leaves a connection that never delivered a pong to the 90 s timer", async () => {
    const { ws, stop } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    await vi.advanceTimersByTimeAsync(APP_PONG_TIMEOUT_MS - 1);
    expect(ws.terminated).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(ws.terminated).toBe(true);
    stop.abort();
  });

  it.each([
    ["a running command", (ws: MockWSInstance) => {
      vi.mocked(executeCommand).mockReturnValueOnce({ kill: vi.fn() } as never);
      ws._emit("message", JSON.stringify({ type: "do:exec", requestId: "r1", command: "sleep 60" }));
      expect(executeCommand).toHaveBeenCalled();
    }],
    ["a file transfer", (ws: MockWSInstance) => {
      vi.mocked(pullFileToRelay).mockReturnValueOnce(new Promise(() => undefined));
      ws._emit("message", JSON.stringify({ type: "do:file_pull", requestId: "r1", path: "/tmp/x", token: "t" }));
      expect(pullFileToRelay).toHaveBeenCalled();
    }],
    ["unsent data", (ws: MockWSInstance) => { ws.bufferedAmount = 1; }],
  ])("missing pongs do not kill a connection with %s; the 90 s timer does", async (_name, makeBusy) => {
    const { ws, stop } = await connectAnswering();
    makeBusy(ws);
    await tick(7);
    expect(ws.terminated).toBe(false);
    await tick(2);
    expect(ws.terminated).toBe(true);
    stop.abort();
  });

  it("a throwing ws.ping() is swallowed and the keepalive keeps running", async () => {
    const { ws, stop } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    ws.pingThrows = true;
    await vi.advanceTimersByTimeAsync(WS_KEEPALIVE_INTERVAL_MS);
    expect(ws.wsPings).toBe(1);
    await vi.advanceTimersByTimeAsync(WS_KEEPALIVE_INTERVAL_MS);
    expect(ws.wsPings).toBe(2);
    expect(ws.terminated).toBe(false);
    stop.abort();
  });

  it("legacy relay (do:ping without heartbeat:app): keepalive pings sent, app pings not", async () => {
    const { ws, stop } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    ws._emit("message", JSON.stringify({ type: "do:ping", ts: 1 }));
    await vi.advanceTimersByTimeAsync(APP_PING_INTERVAL_MS * 2);
    expect(ws.wsPings).toBe((APP_PING_INTERVAL_MS * 2) / WS_KEEPALIVE_INTERVAL_MS);
    expect(pings(ws)).toBe(0);
    stop.abort();
  });

  it("stops on close; after a reconnect only the new socket pings, once per interval", async () => {
    const { ws, stop } = await connect();
    vi.useFakeTimers();
    ws._emit("open");
    ws.terminate();
    const after = ws.wsPings;
    await vi.advanceTimersByTimeAsync(WS_KEEPALIVE_INTERVAL_MS * 3);
    expect(ws.wsPings).toBe(after);
    // The loop reconnects (backoff elapsed above or below).
    await vi.advanceTimersByTimeAsync(60_000);
    const next = wsInstances[wsInstances.length - 1]!;
    expect(next).not.toBe(ws);
    next._emit("open");
    await vi.advanceTimersByTimeAsync(WS_KEEPALIVE_INTERVAL_MS);
    expect(next.wsPings).toBe(1);
    expect(ws.wsPings).toBe(after);
    expect(ws.sent.filter((s) => s.includes('"agent:coding_agents"'))).toHaveLength(0);
    expect(next.sent.filter((s) => s.includes('"agent:coding_agents"'))).toHaveLength(1);
    stop.abort();
  });
});

describe("app heartbeat — module", () => {
  afterEach(() => vi.useRealTimers());

  it("restarts the missed-pong count once the connection stops being busy", () => {
    vi.useFakeTimers();
    let busy = false;
    const onDead = vi.fn();
    const liveness = createRelayLiveness({
      send: vi.fn(), onBeat: vi.fn(), onDead, wsPing: vi.fn(), isBusy: () => busy, keepaliveMs: 1_000,
    });
    liveness.start();
    liveness.notePong();
    vi.advanceTimersByTime(2_000); // one missed
    busy = true;
    vi.advanceTimersByTime(5_000);
    busy = false;
    // The first idle tick sends the first counted ping; two more must miss it.
    vi.advanceTimersByTime(2_000);
    expect(onDead).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1_000);
    expect(onDead).toHaveBeenCalledTimes(1);
    // Dead means stopped: neither the keepalive nor the 90 s timer fires again.
    vi.advanceTimersByTime(APP_PONG_TIMEOUT_MS * 2);
    expect(onDead).toHaveBeenCalledTimes(1);
  });

  it("start is idempotent and stop halts pinging", () => {
    vi.useFakeTimers();
    const send = vi.fn();
    const hb = createAppHeartbeat(send, 1_000);
    hb.start();
    hb.start();
    expect(hb.active).toBe(true);
    vi.advanceTimersByTime(3_000);
    expect(send).toHaveBeenCalledTimes(3);
    expect(send).toHaveBeenCalledWith(APP_PING_FRAME);
    hb.stop();
    expect(hb.active).toBe(false);
    vi.advanceTimersByTime(3_000);
    expect(send).toHaveBeenCalledTimes(3);
  });

  it("swallows a send on a dead socket", () => {
    vi.useFakeTimers();
    const hb = createAppHeartbeat(() => { throw new Error("closed"); }, 1_000);
    hb.start();
    expect(() => vi.advanceTimersByTime(1_000)).not.toThrow();
    hb.stop();
  });

  it("recognises only the exact pong frame", () => {
    expect(isAppPong(APP_PONG_FRAME)).toBe(true);
    expect(isAppPong(Buffer.from(APP_PONG_FRAME))).toBe(true);
    expect(isAppPong(APP_PING_FRAME)).toBe(false);
    expect(isAppPong(JSON.stringify({ type: "do:ping", ts: 1 }))).toBe(false);
  });
});
