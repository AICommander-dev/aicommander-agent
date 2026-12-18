/**
 * System facts — CPU, memory, load and disk — that a machine reports about itself
 * so `list_machines` / `session_status` can tell an AI client which box has room
 * for work without a `remote_exec` per machine.
 *
 * DESCRIPTIVE machine metadata, exactly like `gpus`: never a capability, and a
 * point-in-time reading. The agent sends a fresh snapshot in every agent:register
 * and refreshes it only on wakes that already happen (the GPU poll tick, and each
 * agent:job_state), never on a timer of its own — every frame wakes the relay's
 * Durable Object, and DO duration is the relay bill. A machine without an NVIDIA
 * card and without job activity therefore keeps its connect-time reading; the
 * relay stamps when it stored the reading (`systemAt`) so readers can state its age.
 *
 * Absent means NOT REPORTED (an agent too old to probe, or a probe that threw) —
 * never a fact about the machine.
 */
export interface SystemInfo {
  /** First CPU's model string, trimmed (e.g. "Apple M4 Max"); omitted when empty. */
  cpuModel?: string;
  /** Logical CPUs. */
  cpuCount: number;
  memoryTotalMiB: number;
  /**
   * Memory available to new work: Linux `MemAvailable`, macOS free + inactive +
   * speculative + purgeable pages (os.freemem() badly under-reports there),
   * Windows os.freemem(). Rounded DOWN to SYSTEM_MEMORY_QUANTUM_MIB by the agent.
   * Omitted when the agent had no trustworthy reading.
   */
  memoryAvailableMiB?: number;
  /** 1-minute load average, one decimal. POSIX only — omitted on Windows (always 0 there). */
  loadAvg1?: number;
  /**
   * Size of the volume holding the agent's jobs root — where a job's default
   * working directory (its workspace) lives. Omitted when statfs is unavailable.
   */
  diskTotalMiB?: number;
  /** Free space on that volume for the agent's user, rounded DOWN to SYSTEM_DISK_QUANTUM_MIB. */
  diskFreeMiB?: number;
}

/**
 * Coarse steps for the dynamic fields, applied in the AGENT before sending so a
 * jittering reading does not turn every refresh into a new relay storage write
 * (the relay skips the write when the snapshot is unchanged).
 */
export const SYSTEM_MEMORY_QUANTUM_MIB = 256;
export const SYSTEM_DISK_QUANTUM_MIB = 1024;

/** Longest CPU model string kept. Real ones are ~20–60 characters. */
export const SYSTEM_CPU_MODEL_MAX_LENGTH = 80;

// Sanity ceilings. Anything past them is not a machine we know how to describe,
// so the snapshot is dropped rather than repeated as the relay's own words.
const MAX_CPU_COUNT = 4096;
const MAX_MEMORY_MIB = 64 * 1024 * 1024; // 64 TiB
const MAX_DISK_MIB = 1024 * 1024 * 1024; // 1 EiB
const MAX_LOAD = 100_000;

/**
 * The characters real CPU model strings use ("Intel(R) Core(TM) i9-14900K @ 3.20GHz",
 * "AMD Ryzen 9 7950X 16-Core Processor", "Apple M4 Max"). No quotes, backticks,
 * angle brackets or line breaks: this text reaches a model as relay prose.
 */
const CPU_MODEL_SHAPED = /^[A-Za-z0-9 ()@.,_/+:-]+$/;

/**
 * The CPU model as the relay may repeat it: runs of spaces collapsed, CPU-model
 * characters only (see CPU_MODEL_SHAPED), at most SYSTEM_CPU_MODEL_MAX_LENGTH characters. Anything else is DROPPED
 * (undefined), never repaired — the field is optional and its absence claims nothing.
 */
export function sanitizeCpuModel(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const model = raw.replace(/[ \t]+/g, " ").trim();
  if (model.length === 0 || model.length > SYSTEM_CPU_MODEL_MAX_LENGTH) return undefined;
  return CPU_MODEL_SHAPED.test(model) ? model : undefined;
}

function isInt(v: unknown, min: number, max: number): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
}

/**
 * Narrow an agent-supplied (or stored) snapshot to a SystemInfo the relay may
 * publish, or `undefined` to drop it. Used at ingest AND by every reader of the
 * stored copy, like parseRunningJobs.
 *
 * All-or-nothing for the numbers: a required field that is missing or insane, or
 * an optional one that is present but not a sane non-negative finite value (or is
 * inconsistent — more available than total, a free figure without its total),
 * drops the WHOLE snapshot. A half-trusted reading is how a box gets described
 * with confidence it has not earned. The one exception is `cpuModel`, a label:
 * an unusable one costs only that label (see sanitizeCpuModel).
 */
export function parseSystemInfo(raw: unknown): SystemInfo | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return undefined;
  const r = raw as Record<string, unknown>;
  if (!isInt(r["cpuCount"], 1, MAX_CPU_COUNT)) return undefined;
  if (!isInt(r["memoryTotalMiB"], 1, MAX_MEMORY_MIB)) return undefined;
  const cpuCount = r["cpuCount"];
  const memoryTotalMiB = r["memoryTotalMiB"];
  const memAvail = r["memoryAvailableMiB"];
  if (memAvail !== undefined && !isInt(memAvail, 0, memoryTotalMiB)) return undefined;
  const load = r["loadAvg1"];
  if (load !== undefined && !(typeof load === "number" && Number.isFinite(load) && load >= 0 && load <= MAX_LOAD)) {
    return undefined;
  }
  const diskTotal = r["diskTotalMiB"];
  const diskFree = r["diskFreeMiB"];
  if (diskTotal !== undefined && !isInt(diskTotal, 1, MAX_DISK_MIB)) return undefined;
  if (diskFree !== undefined && (diskTotal === undefined || !isInt(diskFree, 0, diskTotal))) return undefined;
  const cpuModel = sanitizeCpuModel(r["cpuModel"]);
  return {
    ...(cpuModel !== undefined ? { cpuModel } : {}),
    cpuCount,
    memoryTotalMiB,
    ...(memAvail !== undefined ? { memoryAvailableMiB: memAvail } : {}),
    ...(load !== undefined ? { loadAvg1: Math.round(load * 10) / 10 } : {}),
    ...(diskTotal !== undefined ? { diskTotalMiB: diskTotal } : {}),
    ...(diskFree !== undefined ? { diskFreeMiB: diskFree as number } : {}),
  };
}

/** The relay's receive stamp for a stored snapshot: a positive safe-integer ms epoch, or undefined. */
export function parseSystemAt(raw: unknown): number | undefined {
  return isInt(raw, 1, Number.MAX_SAFE_INTEGER) ? raw : undefined;
}

/**
 * `{ system, systemAt }` re-narrowed from a stored agentInfo, for spreading into a
 * reader's output: both keys absent unless the snapshot is valid, and the stamp
 * only alongside the snapshot it dates. Every surface uses this one helper so none
 * of them can repeat a stored value without passing the boundary again.
 */
export function systemFields(system: unknown, systemAt: unknown): { system?: SystemInfo; systemAt?: number } {
  const parsed = parseSystemInfo(system);
  if (!parsed) return {};
  const at = parseSystemAt(systemAt);
  return { system: parsed, ...(at !== undefined ? { systemAt: at } : {}) };
}
