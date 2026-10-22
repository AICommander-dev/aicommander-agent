import { spawn, type ChildProcess } from "child_process";
import {
  WATCHDOG_CHECK_INTERVAL_MS,
  WATCHDOG_STALL_MS,
  WATCHDOG_MAX_RESTARTS,
  WATCHDOG_RESTART_WINDOW_MS,
  WATCHDOG_BACKOFF_MS,
} from "@aicommander/protocol";
import { defaultHeartbeatPath, readHeartbeat } from "./heartbeat.js";
import { diag, errorFields } from "./diag-log.js";

export interface SupervisorOptions {
  /** Override the heartbeat file location (defaults to the RuntimeDirectory). */
  heartbeatPath?: string;
  /** Override the data dir used to derive the default heartbeat path. */
  configDir?: string;
  /** Test seam: spawn a worker child. Defaults to re-execing this binary. */
  spawnWorker?: (env: NodeJS.ProcessEnv) => ChildProcess;
  /** Test seam: stop after the worker has been (re)spawned this many times. */
  maxSpawns?: number;
  /** Test seam: monotonic clock in ms. Defaults to `performance.now()`. */
  now?: () => number;
}

/**
 * A watchdog tick separated by this much monotonic time means the supervisor
 * did not check the worker during that interval (for example a VM pause or
 * SIGSTOP). The old heartbeat cannot prove the worker wedged, so reset the
 * stall baseline instead of killing. Some host suspends also stop the monotonic
 * clock; those pauses consume no stall budget and need no gap reset.
 */
const SUSPEND_GAP_MS = 2 * WATCHDOG_CHECK_INTERVAL_MS;
const MIN_RESPAWN_DELAY_MS = 10_000;

/**
 * Thin, long-lived parent that runs the real agent as a WORKER child and
 * force-restarts it when its heartbeat goes stale (a wedged event loop) or it
 * exits unexpectedly. The supervisor itself does no WebSocket or command work,
 * so it virtually cannot wedge; systemd's `Restart=always` covers the rare case
 * where the supervisor itself dies.
 */
export async function runSupervisor(opts: SupervisorOptions = {}): Promise<void> {
  const heartbeatPath = opts.heartbeatPath ?? defaultHeartbeatPath(opts.configDir);

  const spawnWorker =
    opts.spawnWorker ??
    ((env: NodeJS.ProcessEnv) =>
      spawn(process.execPath, process.argv.slice(1), { env, stdio: "inherit" }));

  // All stall arithmetic uses the supervisor's own monotonic clock. The worker's
  // stamp is wall-clock epoch-ms written by another process, so it is only ever
  // compared with its previous value ("did it change?"), never with our clock —
  // a wall-clock step (NTP sync after a VM restore) cannot fake a stall.
  const now = opts.now ?? (() => performance.now());

  let child: ChildProcess | null = null;
  let lastProgressAt = 0; // monotonic: last spawn, last observed stamp change, or last suspend reset
  let lastStamp: number | null = null;
  let lastTickAt = 0;
  let shuttingDown = false;
  let spawnCount = 0;
  let restartTimes: number[] = [];
  let watchdog: ReturnType<typeof setInterval> | null = null;
  let respawnTimer: ReturnType<typeof setTimeout> | null = null;

  await new Promise<void>((resolve) => {
    let sigintHandler: (() => void) | null = null;
    let sigtermHandler: (() => void) | null = null;

    const stopAll = () => {
      if (watchdog) { clearInterval(watchdog); watchdog = null; }
      if (respawnTimer) { clearTimeout(respawnTimer); respawnTimer = null; }
      if (sigintHandler) { process.removeListener("SIGINT", sigintHandler); sigintHandler = null; }
      if (sigtermHandler) { process.removeListener("SIGTERM", sigtermHandler); sigtermHandler = null; }
    };

    const finish = () => {
      stopAll();
      resolve();
    };

    const start = () => {
      // Grace window after each spawn: the fresh worker has a full stall budget
      // to stamp, and the previous worker's leftover stamp is the baseline.
      lastProgressAt = now();
      lastStamp = readHeartbeat(heartbeatPath);
      spawnCount++;
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        AIC_ROLE: "worker",
        AIC_HEARTBEAT: heartbeatPath,
      };
      // Runs once per worker, whether it exited or never started at all.
      let worker: ChildProcess | null = null;
      let gone = false;
      const onGone = (code: number | null, signal: NodeJS.Signals | null) => {
        if (gone) return;
        gone = true;
        if (child === worker) child = null;
        if (shuttingDown) {
          finish();
          return;
        }
        if (opts.maxSpawns != null && spawnCount >= opts.maxSpawns) {
          finish();
          return;
        }
        diag("supervisor.worker_exit", { code: code ?? null, signal: signal ?? null });
        scheduleRespawn(`worker exited (code=${code ?? "null"} signal=${signal ?? "null"})`);
      };

      try {
        worker = spawnWorker(env);
      } catch (err) {
        // Some Node spawn failures throw before a ChildProcess can emit error.
        // Node's errno syscall can include the executable path ("spawn /path").
        diag("supervisor.worker_spawn_failed", { spawn: spawnCount, ...errorFields(err), syscall: "spawn" });
        onGone(null, null);
        return;
      }
      child = worker;
      diag("supervisor.worker_spawned", { spawn: spawnCount, pid: worker.pid ?? null });

      worker.on("exit", onGone);
      worker.on("error", (err) => {
        // A worker that never started (ENOENT, EAGAIN, EMFILE…) emits "error"
        // and may never emit "exit". With the watchdog now holding the event
        // loop open, waiting for that "exit" would leave the supervisor alive
        // but idle forever, so a spawn failure goes down the same path. Any
        // error from a worker that did start is followed by its own "exit".
        if (worker.pid == null && !gone) {
          diag("supervisor.worker_spawn_failed", { spawn: spawnCount, ...errorFields(err), syscall: "spawn" });
          onGone(null, null);
        }
      });
    };

    const scheduleRespawn = (_reason: string) => {
      const at = now();
      restartTimes = restartTimes.filter((t) => at - t < WATCHDOG_RESTART_WINDOW_MS);
      restartTimes.push(at);

      // Every retry waits at least 10 s, including foreground startup failures.
      // Crash-loop guard backs off further so self-healing never hammers the
      // rate-limited /api/register endpoint.
      const delay = Math.max(
        MIN_RESPAWN_DELAY_MS,
        restartTimes.length > WATCHDOG_MAX_RESTARTS ? WATCHDOG_BACKOFF_MS : 0,
      );
      if (respawnTimer) clearTimeout(respawnTimer);
      respawnTimer = setTimeout(() => {
        respawnTimer = null;
        if (!shuttingDown) start();
      }, delay);
      // Deliberately NOT unref'd: between a worker's exit and its respawn this
      // timer is the only thing keeping the supervisor's event loop alive. An
      // unref'd timer let the loop drain, so the supervisor silently exited
      // without respawning or flushing its last diag lines.
    };

    const forceRestart = () => {
      if (!child) return;
      // SIGKILL — the worker is wedged and won't honor a graceful signal. Its
      // "exit" handler drives the respawn.
      try { child.kill("SIGKILL"); } catch { /* already gone */ }
    };

    lastTickAt = now();
    watchdog = setInterval(() => {
      const t = now();
      const tickGap = t - lastTickAt;
      lastTickAt = t;
      if (shuttingDown || !child) return;
      if (tickGap > SUSPEND_GAP_MS) {
        // We were frozen too (see SUSPEND_GAP_MS): restart the stall budget.
        diag("supervisor.clock_gap", { gapMs: Math.round(tickGap) });
        lastProgressAt = t;
        return;
      }
      const stamp = readHeartbeat(heartbeatPath);
      if (stamp == null) return; // no stamp yet — give it more time, don't false-trip
      if (stamp !== lastStamp) {
        lastStamp = stamp;
        lastProgressAt = t;
        return;
      }
      if (t - lastProgressAt > WATCHDOG_STALL_MS) {
        // A wedged event loop, which from outside is indistinguishable from a
        // healthy idle agent — the exact ambiguity this log exists to remove.
        // staleMs = time since the supervisor last SAW the stamp change (its own
        // monotonic clock), so up to one check interval above the stamp's age.
        diag("supervisor.worker_stalled", { staleMs: Math.round(t - lastProgressAt) });
        forceRestart();
      }
    }, WATCHDOG_CHECK_INTERVAL_MS);
    // Not unref'd either: the supervisor exists to stay up, and finish() clears it.

    const onSignal = (sig: NodeJS.Signals) => {
      shuttingDown = true;
      diag("shutdown", { signal: sig });
      if (watchdog) { clearInterval(watchdog); watchdog = null; }
      if (respawnTimer) { clearTimeout(respawnTimer); respawnTimer = null; }
      if (child) {
        // Forward the signal for a graceful worker shutdown; its "exit" handler
        // calls finish(). If it never exits, the unit's TimeoutStopSec applies.
        try { child.kill(sig); } catch { /* already gone */ }
      } else {
        finish();
      }
    };
    sigintHandler = () => onSignal("SIGINT");
    sigtermHandler = () => onSignal("SIGTERM");
    process.on("SIGINT", sigintHandler);
    process.on("SIGTERM", sigtermHandler);

    start();
  });
}
