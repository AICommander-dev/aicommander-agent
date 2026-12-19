import type { JobUnknownReason } from "@aicommander/protocol";
import type { JobManager } from "./job-manager.js";
import { errText, type JobMeta } from "./job-types.js";

/**
 * The desktop app's local view of jobs on THIS machine (tray "Running jobs"
 * window). Nothing here is sent to the relay; the operator stays local.
 * The list is polled on the Electron main loop, so it uses runningJobs()'s
 * non-probing evidence only (no execFileSync identity probe); the log tail reads
 * the record only; Stop costs exactly one remote job_cancel.
 */
export interface LocalJobView {
  jobId: string;
  name: string;
  /** JobMeta.operator; null for records written by older agents. */
  operator: string | null;
  /** Epoch ms. */
  startedAt: number;
  /** Full command; the UI truncates. */
  command: string;
  gpuIndex: number | null;
  /** [] when none. */
  locks: string[];
  operationId: string | null;
  /** A cancel was requested and the process is still dying. */
  stopping: boolean;
}

export type LocalJobAction = { ok: true } | { ok: false; error: string };
export type LocalJobLog = { ok: true; text: string; partial: boolean } | { ok: false; error: string };

const NOT_RUNNING = "This job is no longer running.";
const NOT_DURABLE = "The job was signalled to stop, but the stop could not be recorded on disk. Press Stop again.";

/**
 * Records the FIRST cancel request (remote or local) on meta; a later request
 * never flips it. Returns whether meta changed and must be persisted.
 */
export function markCancelRequested(meta: JobMeta, local: boolean): boolean {
  if (meta.cancelRequestedAt !== undefined) return false;
  meta.cancelRequestedAt = Date.now();
  if (local) meta.cancelledLocally = true;
  return true;
}

export function cancelReason(meta: JobMeta): JobUnknownReason {
  return meta.cancelledLocally === true ? "cancelled_locally" : "cancelled";
}

export function toLocalJobView(meta: JobMeta): LocalJobView {
  return {
    jobId: meta.jobId,
    name: meta.name,
    operator: typeof meta.operator === "string" ? meta.operator : null,
    startedAt: meta.startedAt,
    command: meta.command,
    gpuIndex: meta.gpuIndex,
    locks: Array.isArray(meta.locks) ? [...meta.locks] : [],
    operationId: meta.operationId ?? null,
    stopping: meta.cancelRequestedAt !== undefined,
  };
}

export function listRunningJobsLocally(jobs: JobManager): LocalJobView[] {
  try {
    return jobs.runningJobs().map(toLocalJobView);
  } catch {
    return [];
  }
}

/**
 * Same kill path as a remote job_cancel, recorded as cancelled_locally, without
 * its leading refresh: the record is read as is. The one remaining synchronous
 * identity probe is signalJob's ownership check before signalling — the required
 * PID-reuse gate, bounded by PROC_PROBE_TIMEOUT_MS (plus the escalation check
 * later, as for a remote cancel). A process already gone is not signalled; the
 * next refresh settles it with the durable reason. A repeat Stop re-signals,
 * keeps the first reason and rewrites a marker an earlier write failed to store.
 */
export function stopJobLocally(jobs: JobManager, jobId: string): LocalJobAction {
  try {
    const outcome = jobs.cancelLocally(jobId);
    if (outcome === "stopped") return { ok: true };
    if (outcome === "not_durable") return { ok: false, error: NOT_DURABLE };
    return { ok: false, error: NOT_RUNNING };
  } catch (err) {
    return { ok: false, error: `Could not stop the job: ${errText(err)}` };
  }
}

/** Log reading needs no process state, so it never refreshes or probes. */
export function readJobLogTailLocally(jobs: JobManager, jobId: string, lines = 200): LocalJobLog {
  try {
    const result = jobs.logsWithoutRefresh({ jobId, tailLines: lines });
    if (!result.ok || result.kind !== "logs") return { ok: false, error: "This job's log is no longer available." };
    const { chunk, offsetBytes, truncated } = result.logs;
    return { ok: true, text: Buffer.from(chunk, "base64").toString("utf8"), partial: offsetBytes > 0 || truncated };
  } catch (err) {
    return { ok: false, error: `Could not read the job's log: ${errText(err)}` };
  }
}
