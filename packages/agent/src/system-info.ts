import { execFile } from "node:child_process";
import { readFile, statfs } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  GPU_PROBE_TIMEOUT_MS,
  SYSTEM_DISK_QUANTUM_MIB,
  SYSTEM_MEMORY_QUANTUM_MIB,
  parseSystemInfo,
  type SystemInfo,
} from "@aicommander/protocol";
import { resolveJobsRoot } from "./job-store.js";

/**
 * CPU / RAM / load / disk snapshot for machine metadata (see SystemInfo).
 *
 * Same three properties as the GPU probe (gpu.ts), for the same reasons: it must
 * NEVER throw (it runs on the registration path), NEVER stall (every sub-probe has
 * a hard timeout, and the whole probe is raced against one), and NEVER log. A
 * sub-probe that fails costs only its own field; a failure of the basics
 * (os.cpus / os.totalmem) costs the whole snapshot, which then goes unreported.
 *
 * Only APIs present in both the Bun-compiled Linux binary and Electron's Node:
 * `os`, `fs/promises` (statfs is optional — feature-tested, never assumed) and
 * `child_process.execFile` for macOS `vm_stat`.
 */

const MIB = 1024 * 1024;
const VM_STAT_TIMEOUT_MS = 2_000;

/** `MemAvailable` from /proc/meminfo text, in MiB; undefined when absent or unparseable. */
export function parseMeminfoAvailableMiB(text: string): number | undefined {
  const m = /^MemAvailable:\s+(\d+)\s+kB\s*$/m.exec(text);
  if (!m) return undefined;
  const kib = Number(m[1]);
  return Number.isSafeInteger(kib) ? Math.floor(kib / 1024) : undefined;
}

/**
 * Memory a new process can get on macOS, from `vm_stat` output: free + inactive +
 * speculative + purgeable pages × the page size the header states. os.freemem()
 * counts only "free" pages, which macOS keeps near zero by design — a 64 GiB Mac
 * would look like it has a few hundred MiB left.
 */
export function parseVmStatAvailableMiB(text: string): number | undefined {
  const pageSize = /page size of (\d+) bytes/.exec(text);
  if (!pageSize) return undefined;
  const bytesPerPage = Number(pageSize[1]);
  let pages = 0;
  for (const label of ["Pages free", "Pages inactive", "Pages speculative", "Pages purgeable"]) {
    const m = new RegExp(`^${label}:\\s+(\\d+)\\.?\\s*$`, "m").exec(text);
    if (!m) {
      // free and inactive are always printed; the other two are optional extras.
      if (label === "Pages free" || label === "Pages inactive") return undefined;
      continue;
    }
    pages += Number(m[1]);
  }
  const mib = Math.floor((pages * bytesPerPage) / MIB);
  return Number.isSafeInteger(mib) && mib >= 0 ? mib : undefined;
}

function runVmStat(): Promise<string | undefined> {
  return new Promise((resolve) => {
    try {
      execFile("/usr/bin/vm_stat", [], { timeout: VM_STAT_TIMEOUT_MS, maxBuffer: 64 * 1024 }, (err, stdout) => {
        resolve(err ? undefined : String(stdout));
      });
    } catch {
      resolve(undefined);
    }
  });
}

async function availableMemoryMiB(platform: NodeJS.Platform): Promise<number | undefined> {
  try {
    if (platform === "linux") return parseMeminfoAvailableMiB(await readFile("/proc/meminfo", "utf8"));
    if (platform === "darwin") {
      const out = await runVmStat();
      return out === undefined ? undefined : parseVmStatAvailableMiB(out);
    }
    if (platform === "win32") return Math.floor(os.freemem() / MIB);
  } catch {
    /* field omitted */
  }
  return undefined;
}

/**
 * Total and free space of the volume holding `dir`, walking up to the nearest
 * existing ancestor (the jobs root may not exist before the first job).
 */
async function diskMiB(dir: string): Promise<{ total: number; free: number } | undefined> {
  if (typeof statfs !== "function") return undefined;
  let current = dir;
  for (let i = 0; i < 32; i++) {
    try {
      const s = await statfs(current);
      const total = Math.floor((Number(s.blocks) * Number(s.bsize)) / MIB);
      const free = Math.floor((Number(s.bavail) * Number(s.bsize)) / MIB);
      if (!Number.isSafeInteger(total) || !Number.isSafeInteger(free) || total <= 0 || free < 0) return undefined;
      return { total, free: Math.min(free, total) };
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return undefined;
      current = parent;
    }
  }
  return undefined;
}

const floorTo = (v: number, step: number): number => Math.floor(v / step) * step;

/**
 * Coarse-grain the dynamic fields so jitter does not make every refresh a new
 * relay write: memory and disk rounded DOWN (never over-promise room), load to one
 * decimal.
 */
export function quantizeSystemInfo(info: SystemInfo): SystemInfo {
  return {
    ...info,
    ...(info.memoryAvailableMiB !== undefined
      ? { memoryAvailableMiB: floorTo(info.memoryAvailableMiB, SYSTEM_MEMORY_QUANTUM_MIB) }
      : {}),
    ...(info.loadAvg1 !== undefined ? { loadAvg1: Math.round(info.loadAvg1 * 10) / 10 } : {}),
    ...(info.diskFreeMiB !== undefined ? { diskFreeMiB: floorTo(info.diskFreeMiB, SYSTEM_DISK_QUANTUM_MIB) } : {}),
  };
}

export interface SystemProbeDeps {
  platform?: NodeJS.Platform;
  jobsRoot?: string;
}

async function probeUnbounded(deps: SystemProbeDeps): Promise<SystemInfo | undefined> {
  const platform = deps.platform ?? process.platform;
  const cpus = os.cpus();
  const cpuCount = cpus.length > 0 ? cpus.length : os.availableParallelism?.() ?? 0;
  const memoryTotalMiB = Math.floor(os.totalmem() / MIB);
  const cpuModel = cpus[0]?.model?.trim();
  const [available, disk] = await Promise.all([
    availableMemoryMiB(platform),
    diskMiB(deps.jobsRoot ?? resolveJobsRoot()),
  ]);
  const load = platform === "win32" ? undefined : os.loadavg()[0];
  const raw: SystemInfo = {
    ...(cpuModel ? { cpuModel } : {}),
    cpuCount,
    memoryTotalMiB,
    ...(available !== undefined ? { memoryAvailableMiB: Math.min(available, memoryTotalMiB) } : {}),
    ...(load !== undefined && Number.isFinite(load) ? { loadAvg1: load } : {}),
    ...(disk ? { diskTotalMiB: disk.total, diskFreeMiB: disk.free } : {}),
  };
  // Same narrowing the relay applies: never send what it would drop anyway.
  return parseSystemInfo(quantizeSystemInfo(raw));
}

/**
 * Share one in-flight call — AND its timed result — until the underlying call has
 * ACTUALLY settled. The timeout only stops callers waiting; a statfs stuck on a
 * dead network mount keeps its libuv thread, so starting a new probe per GPU tick
 * / job_state would pile them up and starve the agent's other file operations.
 * The timeout race is created once per underlying call, so a stall holds a
 * constant number of handlers however many refreshes arrive (later callers get
 * the already-resolved `undefined`).
 */
export function singleFlightTimed<T>(fn: () => Promise<T>, timeoutMs: number): () => Promise<T | undefined> {
  let shared: Promise<T | undefined> | null = null;
  return () => {
    if (shared) return shared;
    const underlying = fn();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<undefined>((resolve) => {
      timer = setTimeout(() => resolve(undefined), timeoutMs);
      timer.unref?.();
    });
    const result = Promise.race([underlying, timeout])
      .catch(() => undefined)
      .finally(() => clearTimeout(timer));
    shared = result;
    const release = () => { if (shared === result) shared = null; };
    underlying.then(release, release);
    return result;
  };
}

/** The production probe: one shared, collapsed instance (explicit deps are for tests). */
const defaultProbe = singleFlightTimed(() => probeUnbounded({}), GPU_PROBE_TIMEOUT_MS);

/** One quantized, validated snapshot, or undefined. Never throws; settles within GPU_PROBE_TIMEOUT_MS. */
export function probeSystemInfo(deps?: SystemProbeDeps): Promise<SystemInfo | undefined> {
  return deps ? singleFlightTimed(() => probeUnbounded(deps), GPU_PROBE_TIMEOUT_MS)() : defaultProbe();
}

/**
 * Per-connection system telemetry: holds the latest snapshot for agent:register
 * and pushes agent:system_state on `refresh()` — called ONLY from wakes that
 * already happen (GPU poll tick, agent:job_state), never from a timer of its own —
 * when the quantized snapshot differs from what this connection last sent.
 */
export class SystemTelemetry {
  private latest: SystemInfo | undefined;
  private lastSentJson: string | undefined;
  private inFlight = false;

  constructor(private readonly probe: () => Promise<SystemInfo | undefined> = () => probeSystemInfo()) {}

  /** Probe before the socket opens; the result rides on the first register. */
  async init(): Promise<void> {
    this.latest = await this.probe();
  }

  /** For agent:register; marks it as sent, since a register carries it to the relay. */
  registerField(): { system?: SystemInfo } {
    if (!this.latest) return {};
    this.lastSentJson = JSON.stringify(this.latest);
    return { system: this.latest };
  }

  /** Re-probe and hand a CHANGED snapshot to `send`. Never throws; overlapping calls collapse. */
  async refresh(send: (system: SystemInfo) => void): Promise<void> {
    if (this.inFlight) return;
    this.inFlight = true;
    try {
      const next = await this.probe();
      // A failed re-probe is not news: keep the last reading rather than retracting it.
      if (!next) return;
      this.latest = next;
      const json = JSON.stringify(next);
      if (json === this.lastSentJson) return;
      this.lastSentJson = json;
      send(next);
    } catch {
      /* never escapes into the caller's wake */
    } finally {
      this.inFlight = false;
    }
  }
}
