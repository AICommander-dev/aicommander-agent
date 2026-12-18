import os from "node:os";
import {
  MONITOR_SNAPSHOT_MAX_BYTES,
  MONITOR_SNAPSHOT_MIN_INTERVAL_MS,
  parseMonitorSnapshotRequest,
  parseMonitorSnapshotResponse,
  type AgentMonitorSnapshotMsg,
  type SystemInfo,
} from "@aicommander/protocol";

export function createMonitorSnapshotHandler(deps: {
  signal: AbortSignal;
  send: (frame: string) => void;
  heartbeat: () => Pick<AgentMonitorSnapshotMsg, "cpu" | "rtt">;
  probeSystem: () => Promise<SystemInfo | undefined>;
  gpuTemperatures: () => AgentMonitorSnapshotMsg["gpuTemperatures"];
  now?: () => number;
}) {
  let nextAllowed = -Infinity;
  let inFlight = false;
  const now = deps.now ?? (() => performance.now());

  return async (raw: unknown, frameBytes: number): Promise<void> => {
    if (frameBytes > MONITOR_SNAPSHOT_MAX_BYTES || inFlight || deps.signal.aborted) return;
    const request = parseMonitorSnapshotRequest(raw);
    if (!request) return;
    const started = now();
    if (started < nextAllowed) return;
    nextAllowed = started + MONITOR_SNAPSHOT_MIN_INTERVAL_MS;
    inFlight = true;
    try {
      // Production uses the existing timed system probe, shared with registration
      // and job/GPU refresh. A stuck underlying probe stays coalesced.
      const system = await deps.probeSystem().catch(() => undefined);
      if (deps.signal.aborted) return;
      const snapshot = parseMonitorSnapshotResponse({
        ...deps.heartbeat(),
        type: "agent:monitor_snapshot",
        v: request.v,
        id: request.id,
        osUptimeSec: Math.floor(os.uptime()),
        agentUptimeSec: Math.floor(process.uptime()),
        system,
        gpuTemperatures: deps.gpuTemperatures(),
      });
      if (!snapshot) return;
      const frame = JSON.stringify(snapshot);
      if (Buffer.byteLength(frame) <= MONITOR_SNAPSHOT_MAX_BYTES) deps.send(frame);
    } catch {
      // Sampling and delivery are best effort and must never fail the socket.
    } finally {
      inFlight = false;
    }
  };
}
