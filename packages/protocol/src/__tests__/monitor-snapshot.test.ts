import { describe, expect, it } from "vitest";
import { parseMonitorSnapshotRequest, parseMonitorSnapshotResponse } from "../monitor-snapshot.js";

describe("monitor snapshot v1", () => {
  const request = { type: "do:monitor_snapshot", v: 1, id: "request_1-2" };
  const response = { ...request, type: "agent:monitor_snapshot" };

  it("accepts only a supported request with a bounded ID and no other fields", () => {
    expect(parseMonitorSnapshotRequest(request)).toEqual(request);
    for (const bad of [
      null, [request], { ...request, type: response.type }, { ...request, v: 2 },
      { ...request, id: "x".repeat(65) }, { ...request, id: "bad\n" },
      { ...request, id: "a b" }, { ...request, command: "echo ignored" },
      { ...request, interval: 60 },
    ]) expect(parseMonitorSnapshotRequest(bad)).toBeUndefined();
  });

  it("whitelists finite, bounded measurements and reuses system data validation", () => {
    expect(parseMonitorSnapshotResponse({
      ...response,
      osUptimeSec: 7200,
      agentUptimeSec: Infinity,
      rtt: { medianMs: 20, samples: 3, ageSec: 1, host: "ignored" },
      cpu: { busyPct: 123, windowSec: 30 },
      system: { cpuCount: 8, memoryTotalMiB: 8192, memoryAvailableMiB: 9999 },
      gpuTemperatures: [{ index: 0, celsius: 65 }, { index: -1, celsius: 40 }],
      extra: "ignored",
    })).toEqual({
      ...response,
      osUptimeSec: 7200,
      rtt: { medianMs: 20, samples: 3, ageSec: 1 },
      gpuTemperatures: [{ index: 0, celsius: 65 }],
    });
    expect(parseMonitorSnapshotResponse({ ...response, v: 2 })).toBeUndefined();
  });
});
