import { JOB_MAX_GPU_INDEX } from "./constants.js";
import { parseSystemInfo, type SystemInfo } from "./system-info.js";

export const MONITOR_SNAPSHOT_VERSION = 1;
export const MONITOR_SNAPSHOT_MAX_BYTES = 16 * 1024;
export const MONITOR_SNAPSHOT_MIN_INTERVAL_MS = 60_000;
export const MONITOR_RTT_MAX_SAMPLES = 5;

export interface DoMonitorSnapshotMsg {
  type: "do:monitor_snapshot";
  v: typeof MONITOR_SNAPSHOT_VERSION;
  id: string;
}

export interface AgentMonitorSnapshotMsg {
  type: "agent:monitor_snapshot";
  v: typeof MONITOR_SNAPSHOT_VERSION;
  id: string;
  osUptimeSec?: number;
  agentUptimeSec?: number;
  rtt?: { medianMs: number; samples: number; ageSec: number };
  cpu?: { busyPct: number; windowSec: number };
  system?: SystemInfo;
  gpuTemperatures?: { index: number; celsius: number }[];
}

const ID = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_GPU_READINGS = 64;

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function bounded(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= min && value <= max;
}

/** Callers must also enforce MONITOR_SNAPSHOT_MAX_BYTES on the raw frame. */
export function parseMonitorSnapshotRequest(raw: unknown): DoMonitorSnapshotMsg | undefined {
  const r = record(raw);
  if (!r || r.type !== "do:monitor_snapshot" || r.v !== MONITOR_SNAPSHOT_VERSION ||
      typeof r.id !== "string" || !ID.test(r.id) || Object.keys(r).length !== 3) return undefined;
  return { type: r.type, v: r.v, id: r.id };
}

/** Validate and project each reading independently. A bad optional field is omitted. */
export function parseMonitorSnapshotResponse(raw: unknown): AgentMonitorSnapshotMsg | undefined {
  const r = record(raw);
  if (!r || r.type !== "agent:monitor_snapshot" || r.v !== MONITOR_SNAPSHOT_VERSION ||
      typeof r.id !== "string" || !ID.test(r.id)) return undefined;
  const out: AgentMonitorSnapshotMsg = { type: r.type, v: r.v, id: r.id };
  if (bounded(r.osUptimeSec, 0, Number.MAX_SAFE_INTEGER)) out.osUptimeSec = r.osUptimeSec;
  if (bounded(r.agentUptimeSec, 0, Number.MAX_SAFE_INTEGER)) out.agentUptimeSec = r.agentUptimeSec;
  const rtt = record(r.rtt);
  if (rtt && bounded(rtt.medianMs, 0, 60_000) && bounded(rtt.samples, 1, MONITOR_RTT_MAX_SAMPLES) &&
      Number.isInteger(rtt.samples) && bounded(rtt.ageSec, 0, 120)) {
    out.rtt = { medianMs: rtt.medianMs, samples: rtt.samples, ageSec: rtt.ageSec };
  }
  const cpu = record(r.cpu);
  if (cpu && bounded(cpu.busyPct, 0, 100) && bounded(cpu.windowSec, 0.001, 120)) {
    out.cpu = { busyPct: cpu.busyPct, windowSec: cpu.windowSec };
  }
  const system = parseSystemInfo(r.system);
  if (system) out.system = system;
  if (Array.isArray(r.gpuTemperatures) && r.gpuTemperatures.length <= MAX_GPU_READINGS) {
    const readings = new Map<number, number>();
    for (const rawReading of r.gpuTemperatures) {
      const reading = record(rawReading);
      if (reading && bounded(reading.index, 0, JOB_MAX_GPU_INDEX) && Number.isInteger(reading.index) &&
          bounded(reading.celsius, -50, 150)) {
        readings.set(reading.index, reading.celsius);
      }
    }
    if (readings.size) out.gpuTemperatures = Array.from(readings, ([index, celsius]) => ({ index, celsius }));
  }
  return out;
}
