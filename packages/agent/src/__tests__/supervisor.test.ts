import { describe, it, expect, vi, afterEach } from "vitest";
import { EventEmitter } from "node:events";
import fs from "fs";
import os from "os";
import path from "path";
import { runSupervisor } from "../supervisor.js";
import { closeDiagLog, flushDiagLog, initDiagLog } from "../diag-log.js";

// A stand-in for a spawned worker child: an EventEmitter with pid + kill.
interface FakeChild extends EventEmitter {
  pid: number;
  kill: ReturnType<typeof vi.fn>;
}

function makeChild(onKillEmitExit = false): FakeChild {
  const c = new EventEmitter() as FakeChild;
  c.pid = 4242;
  c.kill = vi.fn((sig?: NodeJS.Signals) => {
    if (onKillEmitExit) queueMicrotask(() => c.emit("exit", null, sig ?? "SIGTERM"));
    return true;
  });
  return c;
}

function tmpHeartbeat(): string {
  return path.join(fs.mkdtempSync(path.join(os.tmpdir(), "aic-sup-")), "heartbeat");
}

afterEach(() => {
  closeDiagLog();
  vi.useRealTimers();
});

describe("supervisor", () => {
  it("backs off after early exits and resets the delay after five minutes of worker uptime", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(0);
    const children: FakeChild[] = [];
    const spawnWorker = () => {
      const c = makeChild();
      children.push(c);
      return c as never;
    };

    const p = runSupervisor({ heartbeatPath: tmpHeartbeat(), spawnWorker, maxSpawns: 4, now: () => Date.now() });

    // First worker spawned synchronously on start.
    expect(children).toHaveLength(1);

    children[0]!.emit("exit", 1, null);
    await vi.advanceTimersByTimeAsync(9_999);
    expect(children).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(children).toHaveLength(2);

    children[1]!.emit("exit", 1, null);
    await vi.advanceTimersByTimeAsync(19_999);
    expect(children).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(children).toHaveLength(3);

    await vi.advanceTimersByTimeAsync(300_000);
    children[2]!.emit("exit", 1, null);
    await vi.advanceTimersByTimeAsync(9_999);
    expect(children).toHaveLength(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(children).toHaveLength(4);

    children[3]!.emit("exit", 0, null);
    await p;
    expect(children).toHaveLength(4);
  });

  it("passes AIC_ROLE=worker and the heartbeat path to the worker env", async () => {
    const hb = tmpHeartbeat();
    let seenEnv: NodeJS.ProcessEnv | null = null;
    const spawnWorker = (env: NodeJS.ProcessEnv) => {
      seenEnv = env;
      const c = makeChild();
      // Exit immediately so maxSpawns=1 resolves the supervisor.
      queueMicrotask(() => c.emit("exit", 0, null));
      return c as never;
    };
    await runSupervisor({ heartbeatPath: hb, spawnWorker, maxSpawns: 1 });
    expect(seenEnv).not.toBeNull();
    expect(seenEnv!["AIC_ROLE"]).toBe("worker");
    expect(seenEnv!["AIC_HEARTBEAT"]).toBe(hb);
  });

  it("force-restarts (SIGKILL) the worker when the heartbeat goes stale", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(0);

    const hb = tmpHeartbeat();
    // A stamp at t=0; we never advance it → it goes stale as fake time moves.
    fs.writeFileSync(hb, String(Date.now()));

    const children: FakeChild[] = [];
    const spawnWorker = () => {
      const c = makeChild();
      children.push(c);
      return c as never;
    };

    const p = runSupervisor({ heartbeatPath: hb, spawnWorker, now: () => Date.now() });

    // Within the post-spawn grace window: no kill yet (no false positive).
    await vi.advanceTimersByTimeAsync(25_000);
    expect(children[0]!.kill).not.toHaveBeenCalled();

    // Past the stall budget: the supervisor SIGKILLs the wedged worker.
    await vi.advanceTimersByTimeAsync(20_000);
    expect(children[0]!.kill).toHaveBeenCalledWith("SIGKILL");

    // Clean up the still-pending supervisor.
    const sigint = process.listeners("SIGINT").at(-1) as () => void;
    sigint();
    children.at(-1)!.emit("exit", null, "SIGINT");
    await p;
  });

  it("does not force-restart a worker whose heartbeat is fresh", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(0);

    const hb = tmpHeartbeat();
    const children: FakeChild[] = [];
    const spawnWorker = () => {
      const c = makeChild();
      children.push(c);
      return c as never;
    };

    const p = runSupervisor({ heartbeatPath: hb, spawnWorker, now: () => Date.now() });

    // Keep stamping a fresh heartbeat as time advances (a busy-but-alive worker).
    for (let i = 0; i < 6; i++) {
      fs.writeFileSync(hb, String(Date.now()));
      await vi.advanceTimersByTimeAsync(10_000);
    }
    expect(children[0]!.kill).not.toHaveBeenCalled();

    const sigint = process.listeners("SIGINT").at(-1) as () => void;
    sigint();
    children.at(-1)!.emit("exit", null, "SIGINT");
    await p;
  });

  it("does not kill after a VM pause/restore: a late watchdog tick resets the stall budget", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(0);

    const hb = tmpHeartbeat();
    fs.writeFileSync(hb, String(Date.now())); // frozen worker: never re-stamps

    const children: FakeChild[] = [];
    const spawnWorker = () => {
      const c = makeChild();
      children.push(c);
      return c as never;
    };

    const p = runSupervisor({ heartbeatPath: hb, spawnWorker, now: () => Date.now() });

    await vi.advanceTimersByTimeAsync(20_000);
    // The whole VM is suspended for 2 minutes: the clock moves, no tick runs.
    vi.setSystemTime(Date.now() + 120_000);
    // First tick after restore sees a 130 s gap → baseline reset, no SIGKILL,
    // even though the worker's stamp is now 140 s old.
    await vi.advanceTimersByTimeAsync(10_000);
    expect(children[0]!.kill).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(20_000);
    expect(children[0]!.kill).not.toHaveBeenCalled();

    // A worker that still never stamps after the restore IS wedged: full budget, then kill.
    await vi.advanceTimersByTimeAsync(20_000);
    expect(children[0]!.kill).toHaveBeenCalledWith("SIGKILL");

    const sigint = process.listeners("SIGINT").at(-1) as () => void;
    sigint();
    children.at(-1)!.emit("exit", null, "SIGINT");
    await p;
  });

  it("uses the default monotonic clock across wall-clock jumps and still detects a real stall", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_000_000);
    let monotonicMs = 0;
    const performanceNow = vi.spyOn(performance, "now").mockImplementation(() => monotonicMs);

    const hb = tmpHeartbeat();
    fs.writeFileSync(hb, String(Date.now()));
    const child = makeChild();
    const p = runSupervisor({ heartbeatPath: hb, spawnWorker: () => child as never });
    const tick = async () => {
      monotonicMs += 10_000;
      await vi.advanceTimersByTimeAsync(10_000);
    };

    try {
      // No `now` override: runSupervisor must read performance.now itself.
      expect(performanceNow).toHaveBeenCalled();
      await tick();
      await tick();

      // NTP can move the worker's wall-clock stamps in either direction without
      // advancing the supervisor's monotonic stall budget by the same amount.
      vi.setSystemTime(Date.now() + 3_600_000);
      await tick();
      expect(child.kill).not.toHaveBeenCalled();
      fs.writeFileSync(hb, String(Date.now()));
      await tick();

      vi.setSystemTime(Date.now() - 7_200_000);
      await tick();
      expect(child.kill).not.toHaveBeenCalled();
      fs.writeFileSync(hb, String(Date.now()));
      await tick();
      expect(child.kill).not.toHaveBeenCalled();

      // Once the stamp really stops changing, monotonic time still exhausts
      // the normal stall budget and restarts the wedged worker.
      for (let i = 0; i < 5; i++) await tick();
      expect(child.kill).toHaveBeenCalledWith("SIGKILL");
    } finally {
      const sigint = process.listeners("SIGINT").at(-1) as () => void;
      sigint();
      child.emit("exit", null, "SIGINT");
      await p;
      performanceNow.mockRestore();
    }
  });

  it("keeps the event loop alive while a respawn is pending (timers are not unref'd)", async () => {
    vi.useFakeTimers();
    const timeouts = vi.spyOn(globalThis, "setTimeout");
    const intervals = vi.spyOn(globalThis, "setInterval");
    try {
      const children: FakeChild[] = [];
      const spawnWorker = () => {
        const c = makeChild();
        children.push(c);
        return c as never;
      };
      const p = runSupervisor({ heartbeatPath: tmpHeartbeat(), spawnWorker, maxSpawns: 2 });

      const watchdog = intervals.mock.results.at(-1)!.value as NodeJS.Timeout;
      expect(watchdog.hasRef()).toBe(true);

      const before = timeouts.mock.results.length;
      children[0]!.emit("exit", null, "SIGKILL");
      // The respawn timer (the last timer the exit handler creates, after any
      // diag flush timer) must hold the process open: an unref'd one let the
      // supervisor exit here without respawning or flushing its log.
      expect(timeouts.mock.results.length).toBeGreaterThan(before);
      const respawn = timeouts.mock.results.at(-1)!.value as NodeJS.Timeout;
      expect(respawn.hasRef()).toBe(true);

      await vi.advanceTimersByTimeAsync(10_000);
      expect(children).toHaveLength(2);
      children[1]!.emit("exit", 0, null);
      await p;
    } finally {
      timeouts.mockRestore();
      intervals.mockRestore();
    }
  });

  it("respawns when the worker fails to spawn and never emits exit", async () => {
    vi.useFakeTimers();
    const logDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-sup-diag-"));
    initDiagLog({ dir: logDir, role: "supervisor" });
    const children: FakeChild[] = [];
    const spawnWorker = () => {
      const c = makeChild();
      if (children.length === 0) {
        // Spawn failure: no pid, "error" only — Node may never emit "exit".
        (c as { pid?: number }).pid = undefined;
        queueMicrotask(() => c.emit("error", Object.assign(
          new Error("spawn /Users/private/worker EAGAIN"),
          { code: "EAGAIN", syscall: "spawn /Users/private/worker" },
        )));
      } else {
        queueMicrotask(() => c.emit("exit", 0, null));
      }
      children.push(c);
      return c as never;
    };
    const p = runSupervisor({ heartbeatPath: tmpHeartbeat(), spawnWorker, maxSpawns: 2 });
    await vi.advanceTimersByTimeAsync(9_999);
    expect(children).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    await p;
    expect(children).toHaveLength(2);
    await flushDiagLog();
    const log = fs.readFileSync(path.join(logDir, "supervisor.log"), "utf8");
    expect(log).toContain("supervisor.worker_spawn_failed spawn=1 code=EAGAIN syscall=spawn");
    expect(log).not.toContain("/Users/private/worker");
  });

  it("retries an initial synchronous spawn failure without rejecting", async () => {
    vi.useFakeTimers();
    const logDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-sup-diag-"));
    initDiagLog({ dir: logDir, role: "supervisor" });
    let attempts = 0;
    const spawnWorker = () => {
      attempts++;
      if (attempts === 1) {
        throw Object.assign(new Error("spawn /Users/private/worker ENOMEM"), {
          code: "ENOMEM", syscall: "spawn /Users/private/worker",
        });
      }
      const child = makeChild();
      queueMicrotask(() => child.emit("exit", 0, null));
      return child as never;
    };

    const p = runSupervisor({ heartbeatPath: tmpHeartbeat(), spawnWorker, maxSpawns: 2 });
    expect(attempts).toBe(1);
    await vi.advanceTimersByTimeAsync(9_999);
    expect(attempts).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await p;
    expect(attempts).toBe(2);
    await flushDiagLog();
    const log = fs.readFileSync(path.join(logDir, "supervisor.log"), "utf8");
    expect(log).toContain("supervisor.worker_spawn_failed spawn=1 code=ENOMEM syscall=spawn");
    expect(log).not.toContain("/Users/private/worker");
  });

  it("retries a synchronous spawn failure during respawn and honors maxSpawns", async () => {
    vi.useFakeTimers();
    let attempts = 0;
    const spawnWorker = () => {
      attempts++;
      if (attempts === 2) {
        throw Object.assign(new Error("spawn failed"), { code: "E2BIG" });
      }
      const child = makeChild();
      queueMicrotask(() => child.emit("exit", attempts === 1 ? 1 : 0, null));
      return child as never;
    };

    const p = runSupervisor({ heartbeatPath: tmpHeartbeat(), spawnWorker, maxSpawns: 3 });
    await vi.advanceTimersByTimeAsync(9_999);
    expect(attempts).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(attempts).toBe(2);
    await vi.advanceTimersByTimeAsync(19_999);
    expect(attempts).toBe(2);
    await vi.advanceTimersByTimeAsync(1);
    await p;
    expect(attempts).toBe(3);
    await expect(runSupervisor({
      heartbeatPath: tmpHeartbeat(),
      spawnWorker: () => { throw Object.assign(new Error("spawn failed"), { code: "EPERM" }); },
      maxSpawns: 1,
    })).resolves.toBeUndefined();
  });

  it("shuts down on SIGTERM while spawns keep failing instead of hanging", async () => {
    vi.useFakeTimers();
    let spawns = 0;
    const spawnWorker = () => {
      spawns++;
      const c = makeChild();
      (c as { pid?: number }).pid = undefined;
      queueMicrotask(() => c.emit("error", new Error("spawn EAGAIN")));
      return c as never;
    };
    const p = runSupervisor({ heartbeatPath: tmpHeartbeat(), spawnWorker });
    // A foreground supervisor keeps retrying on a bounded cadence until stopped.
    await vi.advanceTimersByTimeAsync(9_999);
    expect(spawns).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(spawns).toBe(2);
    // Before the fix, `child` stayed set to the dead worker, so SIGTERM was
    // forwarded to nothing and runSupervisor() never resolved.
    const sigterm = process.listeners("SIGTERM").at(-1) as () => void;
    sigterm();
    await p;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(spawns).toBe(2);
  });

  it("doubles the respawn delay up to 15 minutes while the heartbeat stays stale", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(0);
    const heartbeatPath = tmpHeartbeat();
    fs.writeFileSync(heartbeatPath, String(Date.now()));
    const children: FakeChild[] = [];
    const spawnWorker = () => {
      const child = makeChild(true);
      children.push(child);
      return child as never;
    };
    const delays = [10_000, 20_000, 40_000, 80_000, 160_000, 320_000, 640_000, 900_000, 900_000];
    const p = runSupervisor({ heartbeatPath, spawnWorker, maxSpawns: delays.length + 1, now: () => Date.now() });

    for (const [index, delay] of delays.entries()) {
      await vi.advanceTimersByTimeAsync(40_000);
      expect(children[index]!.kill).toHaveBeenCalledWith("SIGKILL");
      await vi.advanceTimersByTimeAsync(delay - 1);
      expect(children).toHaveLength(index + 1);
      await vi.advanceTimersByTimeAsync(1);
      expect(children).toHaveLength(index + 2);
    }
    children.at(-1)!.emit("exit", 0, null);
    await p;
  });

  it("forwards SIGTERM to the worker and shuts down", async () => {
    const children: FakeChild[] = [];
    const spawnWorker = () => {
      const c = makeChild(true); // kill → emits exit
      children.push(c);
      return c as never;
    };

    const p = runSupervisor({ heartbeatPath: tmpHeartbeat(), spawnWorker });
    const sigterm = process.listeners("SIGTERM").at(-1) as () => void;
    sigterm();
    await p;
    expect(children[0]!.kill).toHaveBeenCalledWith("SIGTERM");
  });
});
