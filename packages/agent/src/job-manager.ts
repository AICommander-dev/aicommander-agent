import type { ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import path from "node:path";
import {
  isJobOpsName,
  isOperationKey,
  JOB_ID_PATTERN,
  JOB_LOCKS_MAX,
  JOB_MAX_CONCURRENT,
  JOB_RETENTION_MS,
  JOB_SCRIPT_REMOVED_ERROR,
  isWebhookId,
  KILL_ESCALATION_MS,
} from "@aicommander/protocol";
import type {
  GpuDevice,
  JobRpcResult,
  JobStatus,
  JobSummary,
  JobUnknownReason,
} from "@aicommander/protocol";
import { diag } from "./diag-log.js";
import { markEndedUnacked, settleEndedWebhookRecords, type WebhookScan } from "./job-ended-settle.js";
import { decideGpuIndex, type KnownGpus } from "./job-gpu-index.js";
import {
  acquireLockFile,
  acquireNamedLocks,
  listNamedLockPaths,
  reapLockFiles,
  releaseLockFile,
  releaseNamedLocks,
} from "./job-locks.js";
import { createOpIndex, readOpIndex, reapOpIndexes, removeOpIndex, startFingerprint } from "./job-ops.js";
import { cancelReason, markCancelRequested } from "./job-local.js";
import { countRunningJobRecords, runningJobRecords } from "./job-running.js";
export { countRunningJobRecords };
import { boundedJobOperator } from "./job-notice.js";
import { pendingLoginShellPath } from "./login-shell-path.js";
import { checkLogCap, clampListLimit, normalizeName, readJobLogs, toSummary } from "./job-output.js";
import {
  captureProcIdentity,
  signalProcessTree,
  signalSpawned,
  spawnJob,
  verifyJobProcess,
} from "./job-process.js";
import {
  jobScopeLauncher,
  killJobScope,
  pendingJobScope,
  reapLeftoverJobScope,
  type JobScopeLauncher,
} from "./job-scope.js";
import { COMMAND_FILE, WRAPPER_FILE } from "./job-scripts.js";
import { isDirectory, isWindows, JobStore, LOG_FILE, resolveJobsRoot } from "./job-store.js";
import { errText, invalidRequest, JobError, notFound, StartAborted } from "./job-types.js";
import type {
  JobCancelRequest,
  JobListRequest,
  JobLogsRequest,
  JobMeta,
  JobStartRequest,
  JobStatusRequest,
  StartWindow,
} from "./job-types.js";

/** What an abandoned start must give back: its directory, locks and op index. */
type StartHolds = Pick<JobMeta, "jobId" | "gpuIndex" | "operationKey" | "locks">;

const MAX_COMMAND_BYTES = 65_536;
const PRUNE_INTERVAL_MS = 60 * 60 * 1000;
export {
  buildJobScript,
  buildWindowsJobCommandScript,
  JOB_COMMAND_ENV,
  JOB_CWD_ENV,
  JOB_EXIT_PATH_ENV,
  JOB_LOG_PATH_ENV,
  WINDOWS_JOB_WRAPPER,
} from "./job-scripts.js";
export { JobError, resolveJobsRoot };
export type {
  JobCancelRequest,
  JobListRequest,
  JobLogsRequest,
  JobStartRequest,
  JobStatusRequest,
};

/**
 * Coordinates job lifecycle. Disk is authoritative; memory only guards active
 * start/retirement windows and avoids repeated work on settled records.
 */
export class JobManager {
  readonly jobsRoot: string;

  private lastPruneAt = 0;
  /** Terminal observations used only to avoid repeat work, never to answer status. */
  private readonly settledJobs = new Set<string>();
  /** Failed starts whose spawned process is still being stopped. */
  private readonly retiringJobs = new Set<string>();
  /** GPU reservations retained while a late-started cancelled process dies. */
  private readonly cardsHeldByDyingProcess = new Map<number, string>();
  /**
   * Jobs cancelled during spawn: settle keeps their named lock files, released
   * once the child exits (or at once when no process came up).
   */
  private readonly locksHeldUntilExit = new Set<string>();
  /** Interruptible record-to-process windows; readers must not settle them. */
  private readonly startingJobs = new Map<string, StartWindow>();
  /** In-memory companion to the durable cancelRequestedAt marker. */
  private readonly cancelledJobs = new Set<string>();
  /** In-memory companion to cancelledLocally, so a failed meta write keeps the reason. */
  private readonly locallyCancelledJobs = new Set<string>();
  /** Signal evidence consumed by the exit classification callback. */
  private readonly signalledJobs = new Set<string>();

  private knownGpus: KnownGpus = null;

  /** Told (never with the count) that the running set may have changed. */
  private readonly runningChangeListeners = new Set<() => void>();
  /** Told about each settle of a job carrying a webhookId (agent:job_ended). */
  private readonly jobEndedListeners = new Set<(settled: JobMeta) => void>();

  private readonly store: JobStore;

  private readonly scopeLauncher: () => JobScopeLauncher | null;

  /** Desktop-only explicit path of the signed Windows launcher (hidden job console). */
  windowsLauncherPath: string | undefined;

  constructor(opts?: {
    jobsRoot?: string;
    configDir?: string;
    scopeLauncher?: () => JobScopeLauncher | null;
    windowsLauncherPath?: string;
  }) {
    this.jobsRoot = opts?.jobsRoot ?? resolveJobsRoot(opts?.configDir);
    this.store = new JobStore(this.jobsRoot);
    this.scopeLauncher = opts?.scopeLauncher ?? jobScopeLauncher;
    this.windowsLauncherPath = opts?.windowsLauncherPath;
  }

  setKnownGpus(gpus: readonly GpuDevice[] | undefined): void {
    this.knownGpus = gpus === undefined ? null : gpus.slice();
  }

  /**
   * Subscribe to "the running-job count may have changed". Listeners must only
   * SCHEDULE a recount (runningJobCount re-enters refresh/settle); returns the
   * unsubscribe function. Used for the agent:job_state telemetry only.
   */
  onRunningJobsChange(listener: () => void): () => void {
    this.runningChangeListeners.add(listener);
    return () => this.runningChangeListeners.delete(listener);
  }

  /**
   * Jobs currently running, for the agent:job_state telemetry ONLY. Unlike
   * countRunningJobs (job_start's limit check) it never calls refresh(), so it
   * never runs a synchronous process-identity probe (`ps` / wmic / PowerShell
   * via execFileSync) — this runs on the main loop from a 30 s poll, and a
   * blocked loop starves the WS heartbeat. It only reads records and uses two
   * cheap checks: an exit marker on disk, or `kill(pid, 0)` answering ESRCH.
   * It settles nothing; explicit job RPCs still do that. Convergence: a job
   * that exits is dropped from the count at the next recount (settle notifies;
   * a recovered job with no exit callback is caught by the next poll, i.e.
   * within JOB_STATE_POLL_INTERVAL_MS). A dead job whose pid was REUSED by
   * another process keeps counting until the next job RPC refreshes it.
   */
  runningJobCount(): number {
    return countRunningJobRecords(this.store, {
      skip: (jobId) => this.settledJobs.has(jobId),
      live: (jobId) => this.startingJobs.has(jobId) || this.retiringJobs.has(jobId),
    });
  }

  /**
   * Subscribe to "a webhook job just settled" (its terminal meta, endedUnacked
   * already on disk). Listeners must only SCHEDULE work; returns the unsubscribe.
   */
  onJobEnded(listener: (settled: JobMeta) => void): () => void {
    this.jobEndedListeners.add(listener);
    return () => this.jobEndedListeners.delete(listener);
  }

  /**
   * The cheap, non-probing settle for webhook jobs (see job-ended-settle.ts):
   * exit marker or ESRCH evidence only, never verifyJobProcess. Settles through
   * settle(), so the GPU lock, scope kill and listeners all run as usual. The
   * same pass reports what is still owed to the relay.
   */
  settleEndedWebhookJobs(): WebhookScan {
    return settleEndedWebhookRecords(this.store, {
      skip: (jobId) => this.settledJobs.has(jobId),
      live: (jobId) => this.startingJobs.has(jobId) || this.retiringJobs.has(jobId),
      settle: (meta, end) => {
        if (end.kind === "marker") return this.settleFromExitMarker(meta, end.marker);
        return this.settle(meta, "unknown", null, this.estimateVanishedEndedAt(meta), true, this.classifyVanishedJob(meta));
      },
    });
  }

  private notifyRunningChange(): void {
    for (const listener of this.runningChangeListeners) {
      try {
        listener();
      } catch {
        // Telemetry must never break a lifecycle transition.
      }
    }
  }

  recover(): void {
    void pendingLoginShellPath();
    void pendingJobScope();
    try {
      this.store.ensureRoot();
    } catch {
      // Job RPCs fail individually; recovery must not keep the agent offline.
      return;
    }
    for (const jobId of this.store.listJobIds()) {
      try {
        const meta = this.store.readMeta(jobId);
        if (meta) this.refresh(meta);
      } catch {
        // One damaged job directory must not abort recovery of the rest.
      }
    }
    this.pruneExpired(Date.now());
    this.reapGpuLocks();
    reapLockFiles(this.store, listNamedLockPaths(this.jobsRoot), (jobId) => this.gpuHolderState(jobId));
    reapOpIndexes(this.jobsRoot, (jobId) => this.store.jobDirMtime(jobId) !== null);
  }

  private pruneExpired(now: number): void {
    this.lastPruneAt = now;
    for (const jobId of this.store.listJobIds()) {
      try {
        const meta = this.store.readMeta(jobId);
        if (!meta) {
          this.pruneUnreadable(jobId, now);
          continue;
        }
        if (meta.endedAt !== null && now - meta.endedAt > JOB_RETENTION_MS) {
          this.removeJobDir(jobId);
          removeOpIndex(this.jobsRoot, meta.operationKey, jobId);
        }
      } catch {
        // One damaged job directory must not abort the retention sweep.
      }
    }
  }

  private maybePrune(): void {
    const now = Date.now();
    if (now - this.lastPruneAt < PRUNE_INTERVAL_MS) return;
    this.pruneExpired(now);
  }

  async start(req: JobStartRequest): Promise<JobRpcResult> {
    // Validate request-only fields before changing disk state.
    const command = req.command;
    if (typeof command !== "string" || command.trim() === "") {
      return invalidRequest("A job requires a non-empty command.");
    }
    if (Buffer.byteLength(command, "utf8") > MAX_COMMAND_BYTES) {
      return invalidRequest("The command is too long to run as a job.");
    }
    if (isWindows && /[\r\n]/.test(command)) {
      return invalidRequest(
        "A job command cannot contain a line break on Windows: it would be read as further lines of the wrapper script. Join the steps with `&&` instead.",
      );
    }
    // The relay validated these already; re-checked because they become paths.
    const opKey = req.operationKey;
    if (opKey !== undefined && (!isOperationKey(opKey) || !isJobOpsName(req.operationId))) {
      return invalidRequest("The operation key or operationId is malformed.");
    }
    const locks = req.locks === undefined ? undefined : [...new Set(req.locks)].sort();
    if (locks !== undefined && (locks.length > JOB_LOCKS_MAX || !locks.every(isJobOpsName))) {
      return invalidRequest(`\`locks\` must be at most ${JOB_LOCKS_MAX} valid resource names.`);
    }

    // Runs alongside the setup below; spawnJob awaits it (bounded) in the start window.
    const operator = req.resolveOperator ? boundedJobOperator(req.resolveOperator) : undefined;
    try {
      this.store.ensureRoot();
    } catch (err) {
      throw new JobError(`The jobs directory is not usable: ${errText(err)}`);
    }

    // Dedup comes first: a retry is answered even when the machine is now full.
    const fingerprint = startFingerprint({ command, cwd: req.cwd, gpuIndex: req.gpuIndex, locks });
    if (opKey !== undefined) {
      const existing = this.existingOperation(opKey, fingerprint);
      if (existing !== null) return existing;
    }

    // Retention and capacity policy stay coordinated with fresh disk state.
    this.maybePrune();
    const running = this.countRunningJobs();
    if (running >= JOB_MAX_CONCURRENT) {
      return {
        ok: false,
        reason: "too_many_jobs",
        message: `This machine already has ${running} jobs running (limit ${JOB_MAX_CONCURRENT}).`,
      };
    }
    // After dedup: a retry is answered even if the card has since disappeared.
    const gpu = decideGpuIndex(req.gpuIndex, this.knownGpus);
    if ("invalid" in gpu) return invalidRequest(gpu.invalid);
    const gpuIndex = gpu.gpuIndex;

    const jobId = randomBytes(8).toString("hex");
    const holds: StartHolds = {
      jobId,
      gpuIndex,
      ...(opKey !== undefined ? { operationKey: opKey } : {}),
      ...(locks !== undefined ? { locks } : {}),
    };
    // Claimed before anything else exists: a racing start sees it and waits.
    if (opKey !== undefined) {
      let created: "created" | "exists";
      try {
        created = createOpIndex(this.jobsRoot, opKey, { jobId, fingerprint });
      } catch (err) {
        throw new JobError(`Could not record the operation: ${errText(err)}`);
      }
      if (created === "exists") return operationInProgress();
    }
    const workspace = this.store.workspaceDir(jobId);
    try {
      this.store.ensureJobDirs(jobId);
    } catch (err) {
      this.abandonStart(holds);
      throw new JobError(`Could not create the job directory: ${errText(err)}`);
    }
    let cwd = workspace;
    if (req.cwd !== undefined) {
      if (typeof req.cwd !== "string" || !path.isAbsolute(req.cwd)) {
        this.abandonStart(holds);
        return invalidRequest("cwd must be an absolute path.");
      }
      if (!isDirectory(req.cwd)) {
        this.abandonStart(holds);
        throw new JobError("cwd does not exist on this machine.");
      }
      cwd = req.cwd;
    }

    // Named locks, then the GPU, before exposing a running record.
    if (locks !== undefined) {
      let busy: { lock: string; heldBy: string } | null;
      try {
        busy = acquireNamedLocks(this.store, locks, jobId, (holder) => this.gpuHolderState(holder));
      } catch (err) {
        this.abandonStart(holds);
        throw new JobError(`Could not take the job's locks: ${errText(err)}`);
      }
      if (busy !== null) {
        this.abandonStart(holds);
        return {
          ok: false,
          reason: "resource_busy",
          lock: busy.lock,
          ...(JOB_ID_PATTERN.test(busy.heldBy) ? { heldBy: busy.heldBy } : {}),
          message: `Resource "${busy.lock}" is locked by ${JOB_ID_PATTERN.test(busy.heldBy) ? `job ${busy.heldBy}` : "another job"}.`,
        };
      }
    }
    if (gpuIndex !== null) {
      let heldBy: string | null;
      try {
        heldBy = this.acquireGpuLock(gpuIndex, jobId);
      } catch (err) {
        this.abandonStart(holds);
        throw err;
      }
      if (heldBy !== null) {
        this.abandonStart(holds);
        return {
          ok: false,
          reason: "gpu_busy",
          heldBy,
          message: `GPU ${gpuIndex} is reserved by job ${heldBy}.`,
        };
      }
    }

    const meta: JobMeta = {
      v: 1,
      jobId,
      name: normalizeName(req.name, jobId),
      command,
      cwd,
      status: "running",
      exitCode: null,
      startedAt: Date.now(),
      endedAt: null,
      gpuIndex,
      pid: null,
      procIdentity: null,
      truncatedAt: null,
      // An invalid key is dropped, never trusted: such a job simply sends no events.
      ...(isWebhookId(req.webhookId) ? { webhookId: req.webhookId } : {}),
      ...(opKey !== undefined ? { operationKey: opKey, operationId: req.operationId } : {}),
      ...(locks !== undefined ? { locks } : {}),
    };

    // The record precedes spawn; startingJobs protects the pid-less await window.
    if (!this.store.writeMeta(meta)) {
      this.abandonStart(holds);
      throw new JobError("Could not record the job on disk.");
    }
    const window: StartWindow = { abort: null, erasing: false };
    this.startingJobs.set(jobId, window);
    this.notifyRunningChange();
    let child: ChildProcess;
    let pid: number;
    let scope: string | undefined;
    try {
      ({ child, pid, scope } = await spawnJob({
        jobsRoot: this.jobsRoot,
        meta,
        callerEnv: req.env,
        ...(operator ? { operator } : {}),
        scopeLauncher: this.scopeLauncher,
        ...(this.windowsLauncherPath ? { windowsLauncherPath: this.windowsLauncherPath } : {}),
        abortedStart: () => window.abort ?? (req.signal?.aborted === true ? "abandoned" : null),
        onExit: (code, signal) => this.handleChildExit(meta.jobId, code, signal),
      }));
    } catch (err) {
      if (window.abort === "cancelled") {
        this.startingJobs.delete(jobId);
        this.releaseLocksHeldUntilExit(jobId, locks);
        if (err instanceof StartAborted && err.reason === "cancelled") {
          const settled = this.store.readMeta(jobId) ?? {
            ...meta,
            status: "unknown",
            exitCode: null,
            endedAt: Date.now(),
          };
          return { ok: true, kind: "job", job: toSummary(this.store, settled, false) };
        }
        throw err instanceof JobError ? err : new JobError(`Could not start the job: ${errText(err)}`);
      }
      window.erasing = true;
      await this.abandonStartAsync(holds);
      this.startingJobs.delete(jobId);
      if (err instanceof StartAborted) {
        throw new JobError("The connection was lost before the job could be started, so nothing was started.");
      }
      throw err instanceof JobError ? err : new JobError(`Could not start the job: ${errText(err)}`);
    }

    meta.pid = pid;
    if (scope !== undefined) meta.scope = scope;
    const raced = window.abort ?? (req.signal?.aborted === true ? "abandoned" : null);
    if (raced !== null) {
      this.startingJobs.delete(jobId);
      if (raced === "cancelled") {
        this.holdCardUntilExit(meta, child);
        child.once("exit", () => this.releaseLocksHeldUntilExit(jobId, locks));
        this.cancelledJobs.add(jobId);
        child.once("exit", () => this.cancelledJobs.delete(jobId));
        signalSpawned(child, pid, "SIGTERM");
        const escalation = setTimeout(() => {
          signalSpawned(child, pid, "SIGKILL");
          if (meta.scope !== undefined) killJobScope(meta.scope);
        }, KILL_ESCALATION_MS);
        escalation.unref?.();
        throw new JobError("The job was cancelled while it was being started; its process is being stopped.");
      }
      this.retireStartedProcess(meta, child);
      throw new JobError("The connection was lost while the job was being started; the process is being stopped.");
    }

    // Persist the pid before the slower identity probe to reduce the crash window.
    const pidRecorded = this.store.writeMeta(meta);
    meta.procIdentity = captureProcIdentity(pid);
    const recorded = pidRecorded && (meta.procIdentity === null || this.store.writeMeta(meta));
    this.startingJobs.delete(jobId);
    const verdict = verifyJobProcess(meta);
    // Windows may lack an identity probe; POSIX starts require a verifiable owner.
    const unidentified = verdict === "unverifiable" && !isWindows;
    if (!recorded || unidentified) {
      this.retireStartedProcess(meta, child);
      throw new JobError(
        recorded
          ? "Could not identify the job's process; it is being stopped."
          : "Could not record the job on disk; the process is being stopped.",
      );
    }
    return { ok: true, kind: "job", job: toSummary(this.store, meta, false) };
  }

  /**
   * The answer for a start whose operation index already exists, or null when
   * the index is stale (no job behind it) and the start may proceed.
   */
  private existingOperation(opKey: string, fingerprint: string): JobRpcResult | null {
    const read = readOpIndex(this.jobsRoot, opKey);
    if (read.kind === "absent") return null;
    if (read.kind === "unreadable") throw new JobError("Could not read the operation index.");
    if (read.kind === "garbage") {
      removeOpIndex(this.jobsRoot, opKey);
      return null;
    }
    const { jobId } = read.entry;
    if (this.startingJobs.has(jobId) || this.retiringJobs.has(jobId)) return operationInProgress();
    const state = this.store.readMetaState(jobId);
    if (state.kind === "unreadable") return operationInProgress();
    if (state.kind === "ok") this.refresh(state.meta);
    // Refresh may discard a retired start; either way no job means a stale index.
    const current = this.store.readMetaState(jobId);
    if (current.kind === "absent") {
      removeOpIndex(this.jobsRoot, opKey, jobId);
      return null;
    }
    if (current.kind !== "ok") return operationInProgress();
    if (read.entry.fingerprint !== fingerprint) {
      return {
        ok: false,
        reason: "operation_conflict",
        jobId,
        message: `This operationId already started job ${jobId} with a different command, cwd, GPU or locks.`,
      };
    }
    return { ok: true, kind: "job", job: { ...toSummary(this.store, current.meta, false), deduplicated: true } };
  }

  private abandonStart(holds: StartHolds): void {
    this.releaseStartHolds(holds);
    this.removeJobDir(holds.jobId);
    this.notifyRunningChange();
  }

  private async abandonStartAsync(holds: StartHolds): Promise<void> {
    this.releaseStartHolds(holds);
    await this.removeJobDirAsync(holds.jobId);
    this.notifyRunningChange();
  }

  /** Each release checks the holder, so this is safe for holds never taken. */
  private releaseStartHolds(holds: StartHolds): void {
    if (holds.gpuIndex !== null) this.releaseGpuLock(holds.gpuIndex, holds.jobId);
    releaseNamedLocks(this.store, holds.locks, holds.jobId);
    removeOpIndex(this.jobsRoot, holds.operationKey, holds.jobId);
  }

  private retireStartedProcess(meta: JobMeta, child: ChildProcess): void {
    const { jobId, pid } = meta;
    this.retiringJobs.add(jobId);
    this.store.writeMeta({ ...meta, retiring: true });
    child.once("exit", () => {
      this.retiringJobs.delete(jobId);
      this.abandonStart(meta);
    });
    if (pid === null) return;
    signalSpawned(child, pid, "SIGTERM");
    const escalation = setTimeout(() => {
      signalSpawned(child, pid, "SIGKILL");
      // Scope cleanup catches descendants that escaped the wrapper process.
      if (meta.scope !== undefined) killJobScope(meta.scope);
    }, KILL_ESCALATION_MS);
    escalation.unref?.();
  }

  private holdCardUntilExit(meta: JobMeta, child: ChildProcess): void {
    const { jobId, gpuIndex } = meta;
    if (gpuIndex === null) return;
    this.cardsHeldByDyingProcess.set(gpuIndex, jobId);
    try {
      this.acquireGpuLock(gpuIndex, jobId);
    } catch {
      // The RAM hold still protects this dying process until its exit callback.
    }
    child.once("exit", () => {
      if (this.cardsHeldByDyingProcess.get(gpuIndex) === jobId) {
        this.cardsHeldByDyingProcess.delete(gpuIndex);
      }
      this.releaseGpuLock(gpuIndex, jobId);
    });
  }

  private releaseLocksHeldUntilExit(jobId: string, locks: string[] | undefined): void {
    if (!this.locksHeldUntilExit.delete(jobId)) return;
    releaseNamedLocks(this.store, locks, jobId);
  }

  private countRunningJobs(): number {
    let running = 0;
    for (const jobId of this.store.listJobIds()) {
      if (this.settledJobs.has(jobId)) continue;
      const meta = this.store.readMeta(jobId);
      if (!meta) continue;
      if (this.refresh(meta).status === "running") running++;
    }
    return running;
  }

  list(req: JobListRequest): JobRpcResult {
    this.maybePrune();
    const stored = this.store.listMetas()
      .filter((meta) => !this.retiringJobs.has(meta.jobId))
      .sort((a, b) => b.startedAt - a.startedAt);
    const limit = clampListLimit(req.limit);
    const jobs: JobSummary[] = [];
    let walked = 0;
    for (const entry of stored) {
      if (jobs.length >= limit) break;
      walked++;
      const meta = this.refresh(entry);
      if (req.status && meta.status !== req.status) continue;
      jobs.push(toSummary(this.store, meta, req.includeCommand === true));
    }
    const omitted = stored.length - walked;
    return { ok: true, kind: "jobs", jobs, ...(omitted > 0 ? { omitted } : {}) };
  }

  status(req: JobStatusRequest): JobRpcResult {
    let jobId: unknown = req.jobId;
    if (req.operationKey !== undefined) {
      const read = readOpIndex(this.jobsRoot, req.operationKey);
      // not_found promises "never accepted": only a genuinely absent index says so.
      if (read.kind === "absent") return notFound();
      if (read.kind !== "ok") throw new JobError("Could not read the operation index.");
      jobId = read.entry.jobId;
      if (this.startingJobs.has(read.entry.jobId) || this.retiringJobs.has(read.entry.jobId)) {
        return operationInProgress();
      }
      const state = this.store.readMetaState(read.entry.jobId);
      if (state.kind === "unreadable") throw new JobError("Could not read the job's record.");
      if (state.kind === "absent") {
        // Stale index (as in start): nothing runs under it, so it is forgotten.
        removeOpIndex(this.jobsRoot, req.operationKey, read.entry.jobId);
        return notFound();
      }
    }
    const meta = this.loadForRequest(jobId);
    if (!meta) return notFound();
    return { ok: true, kind: "job", job: toSummary(this.store, meta, req.includeCommand === true) };
  }

  /**
   * Running records for the desktop's local view (job-local.ts), newest first.
   * Polled on the Electron main loop, so like runningJobCount it NEVER refreshes:
   * no identity probe (execFileSync), no settle; start-window jobs included.
   */
  runningJobs(): JobMeta[] {
    return runningJobRecords(this.store, {
      skip: (jobId) => this.settledJobs.has(jobId) || this.retiringJobs.has(jobId),
      live: (jobId) => this.startingJobs.has(jobId),
    }).sort((a, b) => b.startedAt - a.startedAt);
  }

  /** Desktop Stop (job-local.ts): no leading refresh; signalJob's ownership probe is the only one. */
  cancelLocally(jobId: string): "stopped" | "not_running" | "not_durable" {
    const meta = this.loadForRequest(jobId, false);
    if (!meta || meta.status !== "running") return "not_running";
    if (this.startingJobs.has(jobId)) return this.cancel({ jobId }, { local: true }).ok ? "stopped" : "not_running";
    if (meta.pid === null) return "not_running";
    // Already exited (no exit callback seen yet): keep its real code, never mark a cancel.
    const exited = this.store.readExit(jobId);
    if (exited) {
      this.settleFromExitMarker(meta, exited);
      return "not_running";
    }
    return this.signalJob(meta, true) ? "stopped" : "not_durable";
  }

  /** The log tail for the desktop's local view: reads the record only, never refresh()/probes. */
  logsWithoutRefresh(req: JobLogsRequest): JobRpcResult {
    const meta = this.loadForRequest(req.jobId, false);
    return meta ? readJobLogs(this.store, meta, req) : notFound();
  }

  logs(req: JobLogsRequest): JobRpcResult {
    const meta = this.loadForRequest(req.jobId);
    if (!meta) return notFound();
    return readJobLogs(this.store, meta, req);
  }

  /** `local` (desktop Stop, never set from a relay message) is recorded as cancelled_locally. */
  cancel(req: JobCancelRequest, opts?: { local?: boolean }): JobRpcResult {
    const meta = this.loadForRequest(req.jobId);
    if (!meta) return notFound();
    const window = this.startingJobs.get(meta.jobId);
    if (window?.erasing === true) return notFound();
    if (this.retiringJobs.has(meta.jobId)) return notFound();
    if (window) {
      window.abort = "cancelled";
      this.cancelledJobs.add(meta.jobId);
      // The child may still come up: its named locks go only when it is gone.
      if (meta.locks !== undefined) this.locksHeldUntilExit.add(meta.jobId);
      this.startingJobs.delete(meta.jobId);
      markCancelRequested(meta, opts?.local === true);
      const ended = this.settle(meta, "unknown", null, Date.now(), false, this.cancelReason(meta));
      return { ok: true, kind: "job", job: toSummary(this.store, ended, false) };
    }
    if (meta.status === "running" && meta.pid !== null) {
      this.signalJob(meta, opts?.local === true);
    }
    return { ok: true, kind: "job", job: toSummary(this.store, meta, false) };
  }

  private handleChildExit(
    jobId: string,
    code: number | null,
    signal: NodeJS.Signals | null,
  ): void {
    try {
      // Cancellation knowledge outranks a normal-looking shell exit code.
      if (code !== null && signal === null && !this.cancelledJobs.has(jobId)) {
        this.store.recordExitCode(jobId, code);
      }
      // Record signal evidence before refresh consumes it while classifying.
      if (signal !== null) this.signalledJobs.add(jobId);
      const current = this.store.readMeta(jobId);
      if (current) this.refresh(current);
    } catch {
      // Prompt settlement is optional; recovery reaches the same disk state.
    }
  }

  /** False when the cancel marker is not durably on disk (a repeat call rewrites it). */
  private signalJob(meta: JobMeta, local: boolean): boolean {
    const pid = meta.pid;
    if (pid === null) return false;
    // First cancel wins: on disk (cancelRequestedAt) or in memory (cancelledJobs).
    const first = meta.cancelRequestedAt === undefined && !this.cancelledJobs.has(meta.jobId);
    if (first && local) this.locallyCancelledJobs.add(meta.jobId);
    this.cancelledJobs.add(meta.jobId);
    // meta is fresh from disk: no cancelRequestedAt there means never durably written.
    const durable = !markCancelRequested(meta, this.locallyCancelledJobs.has(meta.jobId)) || this.store.writeMeta(meta);
    const send = (signal: "SIGTERM" | "SIGKILL") => {
      // Signals require confirmed ownership; inconclusive identity is a hold.
      if (verifyJobProcess(meta) === "ours") signalProcessTree(pid, signal);
    };
    send("SIGTERM");
    const escalation = setTimeout(() => {
      send("SIGKILL");
      // Scope cleanup catches descendants that escaped the wrapper process.
      if (meta.scope !== undefined) killJobScope(meta.scope);
    }, KILL_ESCALATION_MS);
    escalation.unref?.();
    return durable;
  }

  private refresh(meta: JobMeta): JobMeta {
    if (this.retiringJobs.has(meta.jobId)) return meta;
    if (this.startingJobs.has(meta.jobId)) return meta;
    if (meta.status !== "running") {
      if (!this.settledJobs.has(meta.jobId)) this.checkLogCap(meta);
      this.markSettled(meta, false);
      return meta;
    }
    const observed = this.store.readExit(meta.jobId);
    if (observed) return this.settleFromExitMarker(meta, observed);
    // Reads hold the job unless the process is proven gone.
    if (verifyJobProcess(meta) !== "gone") {
      this.checkLogCap(meta);
      return meta;
    }
    // Re-read after proving the pid gone: the wrapper writes the marker first.
    const late = this.store.readExit(meta.jobId);
    if (late) return this.settleFromExitMarker(meta, late);
    return this.settle(
      meta,
      "unknown",
      null,
      this.estimateVanishedEndedAt(meta),
      true,
      this.classifyVanishedJob(meta),
    );
  }

  private settleFromExitMarker(meta: JobMeta, marker: { code: number; at: number }): JobMeta {
    // Both marker reads honor durable cancellation, including after restart.
    if (this.cancelWasRequested(meta)) {
      return this.settle(meta, "unknown", null, marker.at, false, this.cancelReason(meta));
    }
    return this.settle(meta, "exited", marker.code, marker.at);
  }

  private classifyVanishedJob(meta: JobMeta): JobUnknownReason {
    if (this.cancelWasRequested(meta)) return this.cancelReason(meta);
    if (this.signalledJobs.has(meta.jobId)) return "killed_by_signal";
    const log = this.store.fileStat(meta.jobId, LOG_FILE);
    if (!log || !Number.isFinite(log.size)) return "undetermined";
    if (isWindows) {
      for (const file of [WRAPPER_FILE, COMMAND_FILE]) {
        const state = this.store.fileExistsState(meta.jobId, file);
        if (state === "unreadable") return "undetermined";
        if (state === "absent") return JOB_SCRIPT_REMOVED_ERROR;
      }
    }
    if (log.size === 0) {
      return isWindows ? "vanished_no_output_windows" : "vanished_no_output_posix";
    }
    return isWindows ? "vanished_with_output_windows" : "vanished_with_output_posix";
  }

  private cancelReason(meta: JobMeta): JobUnknownReason {
    return this.locallyCancelledJobs.has(meta.jobId) ? "cancelled_locally" : cancelReason(meta);
  }

  private cancelWasRequested(meta: JobMeta): boolean {
    return meta.cancelRequestedAt !== undefined || this.cancelledJobs.has(meta.jobId);
  }

  private estimateVanishedEndedAt(meta: JobMeta): number {
    const now = Date.now();
    const log = this.store.fileStat(meta.jobId, LOG_FILE);
    if (!log || log.size === 0 || !Number.isFinite(log.mtimeMs)) return now;
    const ended = Math.round(log.mtimeMs);
    if (!Number.isSafeInteger(ended)) return now;
    const floor = Number.isSafeInteger(meta.startedAt) ? meta.startedAt : 0;
    return Math.min(Math.max(ended, floor), now);
  }

  private settle(
    meta: JobMeta,
    status: JobStatus,
    exitCode: number | null,
    endedAt: number,
    approximate = false,
    unknownReason?: JobUnknownReason,
  ): JobMeta {
    if (meta.retiring === true) return this.discardRetired(meta, endedAt);
    const settled: JobMeta = { ...meta, status, exitCode, endedAt, endedAtApproximate: approximate };
    if (unknownReason !== undefined) settled.unknownReason = unknownReason;
    else delete settled.unknownReason;
    this.checkLogCap(settled, false);
    // Same write as the terminal state: a crash in between cannot lose the event.
    markEndedUnacked(settled);
    if (settled.gpuIndex !== null) this.releaseGpuLock(settled.gpuIndex, settled.jobId);
    if (!this.locksHeldUntilExit.has(settled.jobId)) releaseNamedLocks(this.store, settled.locks, settled.jobId);
    this.store.writeMeta(settled);
    this.markSettled(settled, true);
    this.cancelledJobs.delete(settled.jobId);
    this.locallyCancelledJobs.delete(settled.jobId);
    this.signalledJobs.delete(settled.jobId);
    diag("job.exit", {
      jobId: settled.jobId,
      status,
      exitCode,
      ...(approximate ? { endedAtApproximate: true } : {}),
      ...(unknownReason !== undefined ? { unknownReason } : {}),
    });
    this.notifyRunningChange();
    if (settled.webhookId !== undefined) {
      for (const listener of this.jobEndedListeners) {
        try {
          listener(settled);
        } catch {
          // Reporting must never break a lifecycle transition.
        }
      }
    }
    return settled;
  }

  private markSettled(meta: JobMeta, transition: boolean): void {
    if (this.settledJobs.has(meta.jobId)) return;
    this.settledJobs.add(meta.jobId);
    if (meta.scope === undefined) return;
    // New transitions kill immediately; recovered terminal records use batched reap.
    if (transition) killJobScope(meta.scope);
    else reapLeftoverJobScope(meta.scope);
  }

  private discardRetired(meta: JobMeta, endedAt: number): JobMeta {
    this.abandonStart(meta);
    return { ...meta, status: "unknown", exitCode: null, endedAt };
  }

  private checkLogCap(meta: JobMeta, persist = true): void {
    checkLogCap(this.store, meta, (next) => {
      if (persist) this.store.writeMeta(next);
    });
  }

  private acquireGpuLock(index: number, jobId: string): string | null {
    // A dying process can still occupy a card after its record became terminal.
    const dying = this.cardsHeldByDyingProcess.get(index);
    if (dying !== undefined && dying !== jobId) return dying;
    try {
      return acquireLockFile(this.store, this.store.gpuLockPath(index), jobId, jobId, (holder) =>
        this.gpuHolderState(holder));
    } catch (err) {
      throw new JobError(`Could not reserve GPU ${index}: ${errText(err)}`);
    }
  }

  private releaseGpuLock(index: number, jobId: string): void {
    releaseLockFile(this.store, this.store.gpuLockPath(index), jobId);
  }

  private reapGpuLocks(): void {
    reapLockFiles(this.store, this.store.listGpuLockPaths(), (jobId) => this.gpuHolderState(jobId));
  }

  /** Also the holder test for named locks (job-locks.ts). */
  private gpuHolderState(jobId: string): "running" | "gone" | "unknown" {
    // A cancelled process still dying keeps its named lock files held.
    if (this.locksHeldUntilExit.has(jobId)) return "running";
    const read = this.store.readMetaState(jobId);
    // Absence releases a stale lock; unreadable state holds it and retries later.
    if (read.kind === "absent") return "gone";
    if (read.kind === "unreadable") return "unknown";
    return this.refresh(read.meta).status === "running" ? "running" : "gone";
  }

  private loadForRequest(jobId: unknown, refresh = true): JobMeta | null {
    if (typeof jobId !== "string" || !JOB_ID_PATTERN.test(jobId)) return null;
    if (this.retiringJobs.has(jobId)) return null;
    const meta = this.store.readMeta(jobId);
    if (!meta) return null;
    return refresh ? this.refresh(meta) : meta;
  }

  private removeJobDir(jobId: string): void {
    if (!JOB_ID_PATTERN.test(jobId)) return;
    // Forget first: no in-memory qualifier may outlive its disk record.
    this.forgetJob(jobId);
    this.store.removeJobDir(jobId);
  }

  private async removeJobDirAsync(jobId: string): Promise<void> {
    if (!JOB_ID_PATTERN.test(jobId)) return;
    this.forgetJob(jobId);
    await this.store.removeJobDirAsync(jobId);
  }

  private forgetJob(jobId: string): void {
    this.settledJobs.delete(jobId);
    this.cancelledJobs.delete(jobId);
    this.locallyCancelledJobs.delete(jobId);
    this.signalledJobs.delete(jobId);
  }

  private pruneUnreadable(jobId: string, now: number): void {
    const mtime = this.store.jobDirMtime(jobId);
    if (mtime !== null && now - mtime > JOB_RETENTION_MS) this.removeJobDir(jobId);
  }
}

let cached: { root: string; manager: JobManager } | null = null;

export function getJobManager(configDir?: string): JobManager {
  const root = resolveJobsRoot(configDir);
  if (cached && cached.root === root) return cached.manager;
  const manager = new JobManager({ jobsRoot: root });
  manager.recover();
  cached = { root, manager };
  return manager;
}

/**
 * The process-wide manager when one already exists, WITHOUT creating it (creation
 * runs recover() and its synchronous process probe). Outlives every connection.
 */
export function peekJobManager(configDir?: string): JobManager | null {
  return cached && cached.root === resolveJobsRoot(configDir) ? cached.manager : null;
}

function operationInProgress(): JobRpcResult {
  return {
    ok: false,
    reason: "operation_in_progress",
    message: "A start with this operationId is still being set up on this machine. Retry the same call in a few seconds.",
  };
}

export function resetJobManagerForTests(): void {
  cached = null;
}
