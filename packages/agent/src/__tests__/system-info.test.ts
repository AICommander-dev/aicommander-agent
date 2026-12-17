import { describe, it, expect, vi } from "vitest";
import type { SystemInfo } from "@aicommander/protocol";
import {
  SystemTelemetry,
  parseMeminfoAvailableMiB,
  parseVmStatAvailableMiB,
  probeSystemInfo,
  quantizeSystemInfo,
  singleFlightTimed,
} from "../system-info.js";

const MEMINFO = `MemTotal:       65843236 kB
MemFree:         1203456 kB
MemAvailable:   40123456 kB
Buffers:          123456 kB
`;

const VM_STAT = `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                            900000.
Pages inactive:                          200000.
Pages speculative:                         5000.
Pages throttled:                              0.
Pages wired down:                        300000.
Pages purgeable:                           1000.
`;

describe("parseMeminfoAvailableMiB", () => {
  it("reads MemAvailable in MiB", () => {
    expect(parseMeminfoAvailableMiB(MEMINFO)).toBe(Math.floor(40123456 / 1024));
  });
  it("is undefined without MemAvailable (very old kernels) or for garbage", () => {
    expect(parseMeminfoAvailableMiB("MemTotal: 1 kB\nMemFree: 1 kB\n")).toBeUndefined();
    expect(parseMeminfoAvailableMiB("")).toBeUndefined();
  });
});

describe("parseVmStatAvailableMiB", () => {
  it("sums free + inactive + speculative + purgeable pages", () => {
    expect(parseVmStatAvailableMiB(VM_STAT)).toBe(Math.floor((216000 * 16384) / (1024 * 1024)));
  });
  it("tolerates missing optional rows", () => {
    const minimal = VM_STAT.replace(/^Pages (speculative|purgeable):.*\n/gm, "");
    expect(parseVmStatAvailableMiB(minimal)).toBe(Math.floor((210000 * 16384) / (1024 * 1024)));
  });
  it("is undefined without a page size or the required rows", () => {
    expect(parseVmStatAvailableMiB(VM_STAT.replace(/page size of \d+ bytes/, ""))).toBeUndefined();
    expect(parseVmStatAvailableMiB(VM_STAT.replace(/^Pages inactive:.*\n/m, ""))).toBeUndefined();
    expect(parseVmStatAvailableMiB("vm_stat: command failed")).toBeUndefined();
  });
});

describe("quantizeSystemInfo", () => {
  it("rounds memory/disk DOWN to their steps and load to one decimal", () => {
    expect(
      quantizeSystemInfo({
        cpuCount: 8,
        memoryTotalMiB: 16384,
        memoryAvailableMiB: 9000,
        loadAvg1: 1.26,
        diskTotalMiB: 500_000,
        diskFreeMiB: 123_999,
      }),
    ).toEqual({
      cpuCount: 8,
      memoryTotalMiB: 16384,
      memoryAvailableMiB: 8960,
      loadAvg1: 1.3,
      diskTotalMiB: 500_000,
      diskFreeMiB: 123_904,
    });
  });
  it("leaves absent fields absent", () => {
    expect(quantizeSystemInfo({ cpuCount: 2, memoryTotalMiB: 2048 })).toEqual({ cpuCount: 2, memoryTotalMiB: 2048 });
  });
});

describe("probeSystemInfo (real host)", () => {
  it("returns a snapshot the relay would accept, without throwing", async () => {
    const info = await probeSystemInfo({ jobsRoot: "/definitely/not/here/aic-jobs" });
    expect(info).toBeDefined();
    expect(info!.cpuCount).toBeGreaterThan(0);
    expect(info!.memoryTotalMiB).toBeGreaterThan(0);
    if (info!.diskFreeMiB !== undefined) expect(info!.diskFreeMiB % 1024).toBe(0);
    if (process.platform === "win32") expect(info).not.toHaveProperty("loadAvg1");
  });
});

describe("singleFlightTimed (probe pile-up guard)", () => {
  it("during a stall every caller shares one call and one timed promise; a fresh call starts after it settles", async () => {
    vi.useFakeTimers();
    try {
      let calls = 0;
      let release!: (v: number) => void;
      const run = singleFlightTimed(() => {
        calls++;
        return new Promise<number>((r) => { release = r; });
      }, 5_000);
      const first = run();
      await vi.advanceTimersByTimeAsync(5_000);
      await expect(first).resolves.toBeUndefined(); // timed out, underlying still stuck
      expect(vi.getTimerCount()).toBe(0); // timer cleared
      for (let i = 0; i < 5; i++) expect(run()).toBe(first); // later ticks: same promise, no new race
      expect(calls).toBe(1);
      release(7);
      await vi.advanceTimersByTimeAsync(0);
      const next = run();
      expect(next).not.toBe(first);
      expect(calls).toBe(2);
      release(8);
      await expect(next).resolves.toBe(8);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("SystemTelemetry", () => {
  const A: SystemInfo = { cpuCount: 4, memoryTotalMiB: 8192, memoryAvailableMiB: 4096 };
  const B: SystemInfo = { cpuCount: 4, memoryTotalMiB: 8192, memoryAvailableMiB: 3840 };

  it("register carries the initial probe; refresh sends only changes", async () => {
    const readings: (SystemInfo | undefined)[] = [A, A, B, undefined, B];
    const t = new SystemTelemetry(async () => readings.shift());
    await t.init();
    expect(t.registerField()).toEqual({ system: A });
    const sent: SystemInfo[] = [];
    const send = (s: SystemInfo) => sent.push(s);
    await t.refresh(send); // A again — unchanged since the register
    await t.refresh(send); // B — changed
    await t.refresh(send); // failed probe — nothing retracted
    await t.refresh(send); // B again — unchanged
    expect(sent).toEqual([B]);
    expect(t.registerField()).toEqual({ system: B });
  });

  it("omits the field when the probe failed and never throws from refresh", async () => {
    const t = new SystemTelemetry(async () => {
      throw new Error("boom");
    });
    await t.init().catch(() => undefined);
    expect(t.registerField()).toEqual({});
    await expect(t.refresh(() => undefined)).resolves.toBeUndefined();
  });
});
