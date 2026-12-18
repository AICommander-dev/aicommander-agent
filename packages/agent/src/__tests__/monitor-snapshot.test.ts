import { describe, expect, it, vi } from "vitest";
import { createMonitorHeartbeat } from "../monitor-heartbeat.js";
import { createMonitorSnapshotHandler } from "../monitor-snapshot.js";
import { type SystemInfo } from "@aicommander/protocol";

const clock = (monotonic: number, wall = monotonic) => ({ monotonic, wall });
const emptyCpu = () => [];
const request = { type: "do:monitor_snapshot", v: 1, id: "abc" };

describe("monitoring via app heartbeat", () => {
  it("ignores unsolicited pongs and reports median, sample count and age", () => {
    const hb = createMonitorHeartbeat(() => clock(0), emptyCpu);
    hb.received(clock(1));
    expect(hb.snapshot(clock(1))).toEqual({});
    hb.sent(clock(30_000));
    hb.received(clock(30_020));
    hb.sent(clock(60_000));
    hb.received(clock(60_040));
    expect(hb.snapshot(clock(62_000)).rtt).toEqual({ medianMs: 30, samples: 2, ageSec: 1 });
    expect(hb.snapshot(clock(120_000))).toEqual({});
    expect(createMonitorHeartbeat(() => clock(62_000), emptyCpu).snapshot()).toEqual({});
  });

  it("discards overlaps and suspend gaps before accepting a new sample", () => {
    const hb = createMonitorHeartbeat(() => clock(0), emptyCpu);
    hb.sent(clock(30_000));
    hb.sent(clock(60_000));
    hb.received(clock(60_010));
    hb.received(clock(60_020));
    expect(hb.snapshot(clock(60_021))).toEqual({});
    hb.sent(clock(90_000));
    hb.received(clock(90_020, 180_020)); // wall clock advanced during sleep
    expect(hb.snapshot(clock(90_025, 180_025))).toEqual({});
    hb.sent(clock(120_000, 210_000));
    hb.received(clock(120_030, 210_030));
    expect(hb.snapshot(clock(121_000, 211_000)).rtt?.medianMs).toBe(30);
  });

  it("reports CPU utilization only for valid counter differences", () => {
    let user = 10;
    let idle = 10;
    const hb = createMonitorHeartbeat(() => clock(0), () => [{ user, idle, sys: 0, nice: 0, irq: 0 }]);
    hb.sent(clock(30_000));
    expect(hb.snapshot(clock(31_000)).cpu).toBeUndefined();
    user += 25;
    idle += 75;
    hb.sent(clock(60_000));
    expect(hb.snapshot(clock(61_000)).cpu).toEqual({ busyPct: 25, windowSec: 30 });
    idle = 0;
    hb.sent(clock(90_000));
    expect(hb.snapshot(clock(91_000)).cpu).toBeUndefined();
    hb.sent(clock(180_000));
    expect(hb.snapshot(clock(181_000)).cpu).toBeUndefined();
  });
});

describe("on-demand agent snapshot", () => {
  it("collapses concurrent requests, enforces cooldown and cancels delivery on disconnect", async () => {
    let time = 0;
    const abort = new AbortController();
    const send = vi.fn();
    let finish!: (system?: SystemInfo) => void;
    const probeSystem = vi.fn(() => new Promise<SystemInfo | undefined>((resolve) => { finish = resolve; }));
    const handle = createMonitorSnapshotHandler({
      signal: abort.signal, send, probeSystem, heartbeat: () => ({}), gpuTemperatures: () => undefined,
      now: () => time,
    });
    const first = handle(request, 50);
    await Promise.all(Array.from({ length: 100 }, () => handle(request, 50)));
    finish();
    await first;
    expect(probeSystem).toHaveBeenCalledTimes(1);
    expect(send).toHaveBeenCalledTimes(1);
    time = 59_999;
    await handle(request, 50);
    expect(probeSystem).toHaveBeenCalledTimes(1);
    time++;
    const second = handle(request, 50);
    abort.abort();
    finish();
    await second;
    expect(probeSystem).toHaveBeenCalledTimes(2);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("returns available metrics even if a system probe fails", async () => {
    const send = vi.fn();
    const handle = createMonitorSnapshotHandler({
      signal: new AbortController().signal,
      send,
      probeSystem: async () => { throw new Error("unavailable"); },
      heartbeat: () => ({ rtt: { medianMs: 17, samples: 1, ageSec: 1 } }),
      gpuTemperatures: () => [{ index: 0, celsius: 55 }],
    });
    await handle(request, 50);
    expect(JSON.parse(send.mock.calls[0]![0])).toEqual({
      type: "agent:monitor_snapshot", id: request.id, v: request.v,
      rtt: { medianMs: 17, samples: 1, ageSec: 1 },
      gpuTemperatures: [{ index: 0, celsius: 55 }],
      osUptimeSec: expect.any(Number), agentUptimeSec: expect.any(Number),
    });
  });
});
