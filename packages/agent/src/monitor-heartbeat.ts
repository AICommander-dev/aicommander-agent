import os from "node:os";
import {
  APP_PING_INTERVAL_MS,
  MONITOR_RTT_MAX_SAMPLES,
  type AgentMonitorSnapshotMsg,
} from "@aicommander/protocol";

type CpuTimes = ReturnType<typeof os.cpus>[number]["times"];
type Clock = { monotonic: number; wall: number };
type CpuTick = { at: number; times: CpuTimes[] };
type HeartbeatMetrics = Pick<AgentMonitorSnapshotMsg, "cpu" | "rtt">;

const CLOCK_DRIFT_LIMIT_MS = 1_000;
const TICK_DELAY_LIMIT_MS = APP_PING_INTERVAL_MS + 5_000;
const READING_MAX_AGE_MS = APP_PING_INTERVAL_MS * (MONITOR_RTT_MAX_SAMPLES - 1);
const CPU_COUNTERS = ["user", "nice", "sys", "idle", "irq"] as const;

function elapsed(before: Clock, after: Clock): number | undefined {
  const ms = after.monotonic - before.monotonic;
  const wallMs = after.wall - before.wall;
  if (ms < 0 || !Number.isFinite(ms) || Math.abs(wallMs - ms) > CLOCK_DRIFT_LIMIT_MS) return undefined;
  return ms;
}

function readCpuTimes(): CpuTimes[] {
  try { return os.cpus().map((cpu) => cpu.times); }
  catch { return []; }
}

function cpuUtilization(previous: CpuTick, next: CpuTick): HeartbeatMetrics["cpu"] {
  const windowSec = (next.at - previous.at) / 1000;
  if (windowSec <= 0 || next.times.length !== previous.times.length) return undefined;
  let total = 0;
  let idle = 0;
  for (let i = 0; i < next.times.length; i++) {
    for (const key of CPU_COUNTERS) {
      const delta = next.times[i]![key] - previous.times[i]![key];
      if (!Number.isFinite(delta) || delta < 0) return undefined;
      total += delta;
      if (key === "idle") idle += delta;
    }
  }
  if (total <= 0) return undefined;
  return { busyPct: Math.round(1000 * (total - idle) / total) / 10, windowSec };
}

/** Per socket. Uses the existing app heartbeat, with no scheduler of its own. */
export function createMonitorHeartbeat(
  now: () => Clock = () => ({ monotonic: performance.now(), wall: Date.now() }),
  cpuTimes: () => CpuTimes[] = readCpuTimes,
) {
  let tick: Clock | undefined;
  let outstanding = 0;
  let pending: Clock | undefined;
  let lastCpu: CpuTick | undefined;
  let cpu: HeartbeatMetrics["cpu"];
  const roundTrips: { at: number; ms: number }[] = [];

  function invalidateRoundTrips() {
    pending = undefined;
    roundTrips.length = 0;
  }

  return {
    sent(at = now()) {
      const sinceTick = tick && elapsed(tick, at);
      if (sinceTick === undefined || sinceTick > TICK_DELAY_LIMIT_MS) {
        invalidateRoundTrips();
        lastCpu = undefined;
      }
      tick = at;
      // Responses are ordered. Once two pings overlap, wait until all outstanding
      // replies have drained before measuring again. A missing reply keeps RTT
      // unavailable until reconnect, so a delayed pong cannot be misattributed.
      if (outstanding === 0) pending = at;
      else invalidateRoundTrips();
      outstanding++;
      const next = { at: at.monotonic, times: cpuTimes() };
      cpu = lastCpu && cpuUtilization(lastCpu, next);
      lastCpu = next;
    },
    received(at = now()) {
      if (outstanding === 0) return;
      outstanding--;
      if (!pending) return;
      const ms = elapsed(pending, at);
      pending = undefined;
      if (ms === undefined || ms >= APP_PING_INTERVAL_MS) {
        invalidateRoundTrips();
        return;
      }
      roundTrips.push({ at: at.monotonic, ms });
      if (roundTrips.length > MONITOR_RTT_MAX_SAMPLES) roundTrips.shift();
    },
    snapshot(at = now()): HeartbeatMetrics {
      const sinceTick = tick && elapsed(tick, at);
      if (sinceTick === undefined || sinceTick > TICK_DELAY_LIMIT_MS) return {};
      const recent = roundTrips.filter((sample) => at.monotonic - sample.at <= READING_MAX_AGE_MS);
      const latest = recent.at(-1);
      const sorted = recent.map((sample) => sample.ms).sort((a, b) => a - b);
      const middle = Math.floor(sorted.length / 2);
      return {
        ...(cpu ? { cpu } : {}),
        ...(latest ? {
          rtt: {
            medianMs: (sorted[middle]! + sorted[Math.floor((sorted.length - 1) / 2)]!) / 2,
            samples: sorted.length,
            ageSec: Math.floor((at.monotonic - latest.at) / 1000),
          },
        } : {}),
      };
    },
  };
}
