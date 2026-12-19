import { pidIsGone } from "./job-ended-settle.js";
import type { JobStore } from "./job-store.js";
import type { JobMeta } from "./job-types.js";

/**
 * The runningJobCount rules as a standalone function, usable with NO JobManager
 * (the telemetry count before any job RPC created one must not run recover()).
 * Records with status "running", no exit marker and a pid not answering ESRCH to
 * kill(pid, 0). `skip` / `live` add the manager's in-memory knowledge.
 */
export function countRunningJobRecords(
  store: JobStore,
  opts: { skip?: (jobId: string) => boolean; live?: (jobId: string) => boolean } = {},
): number {
  return runningJobRecords(store, opts).length;
}

/** The records countRunningJobRecords counts; reads and kill(pid, 0) only, never a probe. */
export function runningJobRecords(
  store: JobStore,
  opts: { skip?: (jobId: string) => boolean; live?: (jobId: string) => boolean } = {},
): JobMeta[] {
  const running: JobMeta[] = [];
  for (const jobId of store.listJobIds()) {
    if (opts.skip?.(jobId)) continue;
    const meta = store.readMeta(jobId);
    if (!meta || meta.status !== "running") continue;
    if (opts.live?.(jobId)) {
      running.push(meta);
      continue;
    }
    if (store.readExit(jobId)) continue;
    if (meta.pid === null || pidIsGone(meta.pid)) continue;
    running.push(meta);
  }
  return running;
}
