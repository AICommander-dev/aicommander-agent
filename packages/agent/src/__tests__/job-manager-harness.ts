import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  gpuLockFileName,
  JOB_ID_PATTERN,
  JOB_MAX_LOG_BYTES,
} from "@aicommander/protocol";
import type { JobLogs, JobRpcResult, JobStatus, JobSummary } from "@aicommander/protocol";

/**
 * The only way to make a meta.json write fail on demand. Everything else in
 * atomic-file.ts stays real — the point is a disk that rejects OUR record, not a
 * different write path. `fail` returns true for the writes that should throw.
 */
const metaWrite = vi.hoisted(() => ({
  fail: null as null | ((dir: string, fileName: string) => boolean),
  /**
   * A side effect to run BEFORE a write, for the one thing no test can otherwise
   * reach: the window inside start() between the cwd check and the spawn. Both
   * happen in one synchronous call, so a test cannot get in between from outside
   * — but every job's script files are written in that window, which makes this
   * the real interception point rather than a simulation of one. Distinct from
   * `fail` on purpose: this observes and disturbs the world, it does not make the
   * write itself fail.
   */
  before: null as null | ((dir: string, fileName: string) => void),
}));
vi.mock("../atomic-file.js", async () => {
  const actual = await vi.importActual<typeof import("../atomic-file.js")>("../atomic-file.js");
  return {
    ...actual,
    atomicWriteUtf8: (dir: string, fileName: string, contents: string): void => {
      metaWrite.before?.(dir, fileName);
      if (metaWrite.fail?.(dir, fileName)) throw new Error("read-only file system");
      actual.atomicWriteUtf8(dir, fileName, contents);
    },
    // BOTH WRITERS, and the async one is not optional. The Windows job scripts
    // moved to `atomicWriteUtf8Async` so the write cannot block Electron's main
    // loop; a hook installed only on the sync twin then stopped firing for
    // `command.cmd`, and the Windows-only staging below silently did nothing.
    // CI caught it because the staging is asserted (`expect(removals).toBe(1)`)
    // rather than assumed — a mock that quietly stops matching its target is
    // indistinguishable from a passing test otherwise.
    atomicWriteUtf8Async: async (
      dir: string,
      fileName: string,
      contents: string,
      giveUp?: Parameters<typeof actual.atomicWriteUtf8Async>[3],
    ): Promise<void> => {
      metaWrite.before?.(dir, fileName);
      if (metaWrite.fail?.(dir, fileName)) throw new Error("read-only file system");
      await actual.atomicWriteUtf8Async(dir, fileName, contents, giveUp);
    },
  };
});

/**
 * The TERM fill, OBSERVED rather than inferred from what a job printed.
 *
 * Inferring it is impossible on this path, and the way it fails is a trap worth
 * naming: /bin/sh on macOS is bash, and bash sets `TERM=dumb` itself when it
 * starts with none — so a job asked what TERM it saw answers "dumb" whether or
 * not buildEnv filled anything, even with the runner's own TERM removed first.
 * (Under vitest it never is removed anyway: the runner exports TERM=dumb, and
 * the job inherits it.) The env HANDED TO THE SPAWN is the only place the
 * difference is visible, so that is what this wrapper captures: the real
 * function still runs, and the object it mutated — the same one `spawn` receives
 * — is kept for the assertion.
 *
 * The rest of login-shell-path.js stays real; PATH and locale are asserted
 * through actual jobs in the environment suite.
 */
const termFill = vi.hoisted(() => ({ envs: [] as NodeJS.ProcessEnv[] }));
vi.mock("../login-shell-path.js", async () => {
  const actual =
    await vi.importActual<typeof import("../login-shell-path.js")>("../login-shell-path.js");
  return {
    ...actual,
    applyNonInteractiveTerm: (env: NodeJS.ProcessEnv): void => {
      actual.applyNonInteractiveTerm(env);
      termFill.envs.push(env);
    },
  };
});

/**
 * The identity probe, with its two real-world failure shapes available on
 * demand: it can come back empty (a momentarily unreadable /proc, a `ps` that
 * could not fork) and it can take a while (a loaded box, or the timeout in
 * proc-identity.ts running out). Off by default, so every other test drives the
 * real probe unchanged.
 */
const procIdentity = vi.hoisted(() => ({
  fail: false,
  delayMs: 0,
  /**
   * A fixed answer for the probe, for tests that need a SPECIFIC token (the
   * errno-routing group compares against seeded identities on pids no real
   * probe could read). Null keeps the real/fail behaviour below.
   */
  override: null as null | ((pid: number) => string | null),
}));
vi.mock("../proc-identity.js", async () => {
  const actual = await vi.importActual<typeof import("../proc-identity.js")>("../proc-identity.js");
  return {
    ...actual,
    readProcIdentity: (pid: number): string | null => {
      // Synchronous on purpose: the real probe blocks the calling thread too.
      if (procIdentity.delayMs > 0) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, procIdentity.delayMs);
      }
      if (procIdentity.override) return procIdentity.override(pid);
      return procIdentity.fail ? null : actual.readProcIdentity(pid);
    },
  };
});

import { JobManager, resetJobManagerForTests } from "../job-manager.js";
import { signalProcessTree, verifyJobProcess } from "../job-process.js";

// Like executor.test.ts, the job tests drive a REAL shell: the wrapper script,
// the detached process group and the `exit` file are the feature, so mocking the
// process boundary away would test nothing. That makes the shell-dependent
// groups POSIX-only — buildJobScript is the POSIX wrapper and nothing else runs
// it, while Windows has a wrapper of its own (the WINDOWS_JOB_WRAPPER +
// WINDOWS_JOB_COMMAND_SCRIPT pair) and taskkill — so those groups are skipped
// with a reason rather than asserted falsely. Windows coverage belongs in
// the Windows capture suite, against that pair; buildJobScript is not the Windows
// implementation and asserting on it proves nothing about Windows.
const describeOnPosix: ReturnType<typeof describe.skipIf> = describe.skipIf(process.platform === "win32");
/**
 * The mirror of describeOnPosix, for the assertions that are only meaningful
 * when the Windows wrapper actually RUNS: nested `cmd.exe`, a detached start and
 * the shell's own `>>` redirect are the mechanism under test, and none of them
 * can be exercised by comparing a built command string.
 *
 * Stated plainly because it matters: this block is SKIPPED on macOS and Linux,
 * so a green macOS run says NOTHING about it. What executes it is the
 * `test-windows` job in .github/workflows/ci.yml, which runs every suite split
 * from the old job-manager.test.ts on windows-latest. Windows behaviour belongs
 * in the Windows suite
 * rather than under a string assertion that would pass
 * on any platform. The first Windows defect survived exactly that mistake: its
 * assertions sat in a POSIX-gated group and never ran anywhere.
 */
const describeOnWindows: ReturnType<typeof describe.runIf> = describe.runIf(process.platform === "win32");
// For a single assertion inside an otherwise platform-neutral group — POSIX
// process-group signalling is the one that has no Windows equivalent to assert.
const itOnPosix: ReturnType<typeof it.skipIf> = it.skipIf(process.platform === "win32");
// resolveJobHome only decides anything for a ROOT agent; a suite running as root
// would take a different branch than the one these tests describe.
const itUnlessRoot: ReturnType<typeof it.skipIf> = it.skipIf(typeof process.getuid === "function" && process.getuid() === 0);

/**
 * A pid that can never name a live process: Linux caps pid_max at 2^22
 * (4,194,304) and macOS stops far lower, so `process.kill(DEAD_PID, 0)` always
 * throws. Using a constant out-of-range pid instead of a recently-exited one
 * keeps the "process is gone" branch free of any pid-reuse race.
 */
const DEAD_PID = 4_194_305;

/** A job that stays alive for the whole test but costs one sleeping process. */
const LONG_RUNNING = "sleep 30";

/** Mirrors the private on-disk record so tests can seed state without spawning. */
interface SeededMeta {
  v: 1;
  jobId: string;
  name: string;
  command: string;
  cwd: string;
  status: JobStatus;
  exitCode: number | null;
  startedAt: number;
  endedAt: number | null;
  gpuIndex: number | null;
  pid: number | null;
  procIdentity: string | null;
  /** Agent-local; absent on every ordinary job. See JobMeta.retiring. */
  retiring?: boolean;
  truncatedAt: number | null;
}

const ENV_DIR_VAR = "AICOMMANDER_CONFIG_DIR";
let savedEnvDir: string | undefined;
let tmpBase: string;
let jobsRoot: string;
let manager: JobManager;

function currentJobFixture(): { tmpBase: string; jobsRoot: string; manager: JobManager } {
  return { tmpBase, jobsRoot, manager };
}

beforeEach(() => {
  metaWrite.fail = null;
  metaWrite.before = null;
  procIdentity.fail = false;
  procIdentity.delayMs = 0;
  procIdentity.override = null;
  // resolveJobsRoot() consults AICOMMANDER_CONFIG_DIR, so a value inherited from
  // the developer's shell would silently redirect the default-path tests.
  savedEnvDir = process.env[ENV_DIR_VAR];
  delete process.env[ENV_DIR_VAR];
  tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "aic-jobs-"));
  jobsRoot = path.join(tmpBase, "jobs");
  manager = new JobManager({ jobsRoot });
});

afterEach(async () => {
  metaWrite.fail = null;
  metaWrite.before = null;
  procIdentity.fail = false;
  procIdentity.delayMs = 0;
  procIdentity.override = null;
  vi.useRealTimers();
  vi.restoreAllMocks();
  resetJobManagerForTests();
  try {
    await killAllJobProcesses(jobsRoot);
  } finally {
    if (savedEnvDir === undefined) delete process.env[ENV_DIR_VAR];
    else process.env[ENV_DIR_VAR] = savedEnvDir;
  }
  // A dying job's exit handler can still rewrite meta.json on its last tick.
  await new Promise((resolve) => setTimeout(resolve, 25));
  try {
    await fs.promises.rm(tmpBase, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (process.platform !== "win32" || !["EBUSY", "EPERM", "ENOTEMPTY"].includes(code ?? "")) {
      throw err;
    }
    // Windows may hold a released file briefly after every owned job exited.
    // Preserve the test result and make the leftover visible in CI logs.
    console.warn(`job test temp cleanup left ${tmpBase}: ${code}`);
  }
}, 40_000);

// ── Helpers ──────────────────────────────────────────────────────────────────

function expectJob(result: JobRpcResult): JobSummary {
  if (!result.ok || result.kind !== "job") {
    throw new Error(`expected a job result, got ${JSON.stringify(result)}`);
  }
  return result.job;
}

function expectJobs(result: JobRpcResult): JobSummary[] {
  if (!result.ok || result.kind !== "jobs") {
    throw new Error(`expected a jobs result, got ${JSON.stringify(result)}`);
  }
  return result.jobs;
}

function expectLogs(result: JobRpcResult): JobLogs {
  if (!result.ok || result.kind !== "logs") {
    throw new Error(`expected a logs result, got ${JSON.stringify(result)}`);
  }
  return result.logs;
}

function expectRefusal(result: JobRpcResult): Extract<JobRpcResult, { ok: false }> {
  if (result.ok) throw new Error(`expected a refusal, got ${JSON.stringify(result)}`);
  return result;
}

async function startJob(req: Parameters<JobManager["start"]>[0]): Promise<JobSummary> {
  return expectJob(await manager.start(req));
}

function jobDir(jobId: string): string {
  return path.join(jobsRoot, jobId);
}

/**
 * A syntactically VALID identity token that names a DIFFERENT process: same
 * canonical kind as the real one, different value. Recycled-pid tests must use
 * this rather than an arbitrary string — an unparseable token is the LEGACY
 * case, which deliberately reads "unverifiable" (hold), not "gone".
 */
function foreignIdentity(token: string): string {
  const instant = /^(epoch|utc):(\d+)$/.exec(token);
  if (instant) return `${instant[1]}:${Number(instant[2]) + 1}`;
  if (/^\d+$/.test(token)) return String(Number(token) + 1);
  throw new Error(`unrecognised canonical identity token: ${token}`);
}

function readMetaFile(jobId: string): SeededMeta {
  return JSON.parse(fs.readFileSync(path.join(jobDir(jobId), "meta.json"), "utf8")) as SeededMeta;
}

function logPath(jobId: string): string {
  return path.join(jobDir(jobId), "output.log");
}

function exitPath(jobId: string): string {
  return path.join(jobDir(jobId), "exit");
}

function readLog(jobId: string): string {
  try {
    return fs.readFileSync(logPath(jobId), "utf8");
  } catch {
    return "";
  }
}

/** Read a window of a file without pulling the whole (possibly huge) thing in. */
function readAt(target: string, position: number, length: number): string {
  const fd = fs.openSync(target, "r");
  try {
    const buffer = Buffer.alloc(length);
    const read = fs.readSync(fd, buffer, 0, length, position);
    return buffer.subarray(0, read).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

function fileSize(target: string): number {
  try {
    return fs.statSync(target).size;
  } catch {
    return 0;
  }
}

/**
 * Reach a log size the cap cares about without writing that many bytes:
 * ftruncate extends the file SPARSELY, so `statSync().size` — the only thing the
 * cap check looks at — is where we want it while no blocks are allocated.
 */
function inflateLog(jobId: string, bytes: number): void {
  fs.truncateSync(logPath(jobId), bytes);
  expect(fileSize(logPath(jobId))).toBe(bytes);
}

/**
 * Longest the truncation notice may be. The cut-off is the cap plus that one
 * notice, and the tests assert the bound rather than duplicating the exact
 * wording — the promise is "never materially past 256 MiB", not a byte count.
 */
const MAX_NOTICE_BYTES = 512;

/** What a caller may ever page through: the cap, plus at most the notice. */
function expectServedWithinCap(logBytes: number): void {
  expect(logBytes).toBeGreaterThan(JOB_MAX_LOG_BYTES);
  expect(logBytes).toBeLessThanOrEqual(JOB_MAX_LOG_BYTES + MAX_NOTICE_BYTES);
}

/** Poll a synchronous condition instead of sleeping for a fixed worst case. */
async function waitFor(what: string, predicate: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (predicate()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/**
 * Waits for an exit file the manager will actually ACCEPT, not merely one that
 * exists: the wrapper's `> "$exit"` creates the file empty and only then writes
 * the code into it, so existence alone leaves a window in which readExitFile
 * still returns null and refresh keeps calling the job `running`. Narrow, but a
 * loaded CI box widens it — matching the same shape readExitFile requires closes
 * it for every caller here.
 */
function waitForExit(jobId: string): Promise<void> {
  return waitFor(`job ${jobId} to write its exit file`, () =>
    /^-?\d{1,5}$/.test(readTrimmed(exitPath(jobId))),
  );
}

/** File contents with surrounding whitespace gone; "" when it is not readable. */
function readTrimmed(target: string): string {
  try {
    return fs.readFileSync(target, "utf8").trim();
  } catch {
    return "";
  }
}

/** Write a job directory directly, so recovery/limit branches need no processes. */
function seedJob(overrides: Partial<SeededMeta> & { log?: string | Buffer; exit?: string } = {}): string {
  const { log, exit, ...metaOverrides } = overrides;
  const jobId = metaOverrides.jobId ?? randomBytes(8).toString("hex");
  const dir = jobDir(jobId);
  fs.mkdirSync(path.join(dir, "workspace"), { recursive: true });
  const meta: SeededMeta = {
    v: 1,
    jobId,
    name: `seeded-${jobId.slice(0, 6)}`,
    command: "seeded-command",
    cwd: path.join(dir, "workspace"),
    status: "running",
    exitCode: null,
    startedAt: Date.now() - 1_000,
    endedAt: null,
    gpuIndex: null,
    pid: DEAD_PID,
    procIdentity: null,
    truncatedAt: null,
    ...metaOverrides,
  };
  // The directory name is the id, whatever an override said.
  meta.jobId = jobId;
  fs.writeFileSync(path.join(dir, "meta.json"), JSON.stringify(meta, null, 2));
  if (log !== undefined) fs.writeFileSync(logPath(jobId), log);
  if (exit !== undefined) fs.writeFileSync(exitPath(jobId), exit);
  return jobId;
}

/** Stop only processes still proven to be this fixture's jobs. */
async function killAllJobProcesses(root: string): Promise<void> {
  let entries: string[];
  try {
    entries = fs.readdirSync(root);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  let firstError: Error | null = null;
  for (const entry of entries) {
    let meta: SeededMeta;
    try {
      meta = JSON.parse(
        fs.readFileSync(path.join(root, entry, "meta.json"), "utf8"),
      ) as SeededMeta;
    } catch {
      // Not a job directory.
      continue;
    }
    if (typeof meta.pid !== "number" || meta.pid === DEAD_PID || meta.pid === process.pid) continue;
    try {
      const verdict = verifyJobProcess(meta);
      if (verdict === "ours") {
        signalProcessTree(meta.pid, "SIGKILL");
        await waitFor(`job ${meta.jobId} process to exit`, () => verifyJobProcess(meta) === "gone", 15_000);
      } else if (verdict === "unverifiable") {
        try {
          process.kill(meta.pid, 0);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "ESRCH") continue;
          throw err;
        }
        throw new Error(`cannot safely clean up live job process ${meta.pid}: identity unverified`);
      }
    } catch (err) {
      // Still stop every other proven job before reporting the first failure.
      firstError ??= err instanceof Error ? err : new Error(String(err));
    }
  }
  if (firstError) throw firstError;
}

// Built with the protocol's own name builder, not a `gpu-${index}.lock` template:
// gpuLockFileName is documented as the ONLY place a lock name is built, and a
// test that mints lock names its own way stops testing the names the agent mints.
function gpuLockPath(index: number): string {
  return path.join(jobsRoot, gpuLockFileName(index));
}

/** Every job directory currently in the jobs root, ignoring locks and `home`. */
function jobDirNames(): string[] {
  try {
    return fs.readdirSync(jobsRoot).filter((entry) => JOB_ID_PATTERN.test(entry));
  } catch {
    return [];
  }
}

export {
  metaWrite, termFill, procIdentity, describeOnPosix, describeOnWindows,
  itOnPosix, itUnlessRoot, DEAD_PID, LONG_RUNNING, ENV_DIR_VAR,
  expectJob, expectJobs, expectLogs, expectRefusal,
  startJob, jobDir, foreignIdentity, readMetaFile, logPath, exitPath,
  readLog, readAt, fileSize, inflateLog, expectServedWithinCap,
  waitFor, waitForExit, seedJob, gpuLockPath, jobDirNames, currentJobFixture,
};
export type { SeededMeta };
