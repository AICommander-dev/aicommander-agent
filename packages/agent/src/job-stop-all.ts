import { setTimeout as sleep } from "node:timers/promises";
import { markCancelRequested } from "./job-local.js";
import type { JobManager } from "./job-manager.js";
import { signalProcessTree } from "./job-process.js";
import { runningJobRecords } from "./job-running.js";
import type { JobStore } from "./job-store.js";
import { compareProcIdentity, readProcIdentities } from "./proc-identity.js";

/** How long a job may take to end after SIGTERM before it gets SIGKILL. */
const TERM_GRACE_MS = 1_000;
/** After the last signal; taskkill has to finish before the app exits. */
const KILL_WAIT_MS = 500;
const POLL_MS = 50;

/**
 * Stops every detached job on this machine, for an app that is about to be
 * uninstalled: no later timer could escalate, so it waits for the processes to
 * end. Recorded as cancelled_locally, like Stop in the "Running jobs" window.
 *
 * Unlike that Stop it never blocks: the PID-reuse check is one asynchronous
 * query for all jobs, where stopJobLocally makes a synchronous one per job (a
 * second or more each on Windows). A process that is not provably ours is left alone.
 * `manager` is null when the agent has not been started in this process.
 */
export async function stopAllJobs(store: JobStore, manager: JobManager | null): Promise<void> {
  const pids: number[] = [];
  const running = manager ? manager.runningJobs() : runningJobRecords(store);
  // Still being started: there is no process to verify, only a start to abort.
  for (const meta of running) if (meta.pid === null) manager?.cancelLocally(meta.jobId);

  const started = running.filter((meta) => meta.pid !== null);
  if (started.length === 0) return;
  const identities = await readProcIdentities(started.map((meta) => meta.pid!));
  for (const { jobId, pid, procIdentity } of started) {
    const identity = identities.get(pid!);
    if (!identity || !procIdentity || compareProcIdentity(procIdentity, identity) !== "match") continue;
    // Read again: the record may have changed while the query ran.
    const meta = store.readMeta(jobId);
    if (!meta || meta.status !== "running") continue;
    if (markCancelRequested(meta, true)) store.writeMeta(meta);
    signalProcessTree(pid!, "SIGTERM");
    pids.push(pid!);
  }

  const survivors = await waitUntilGone(pids, TERM_GRACE_MS);
  // POSIX needs no second check: a process group's id is not reused while the
  // group exists, and it was seen alive on every poll. Windows pids are reused
  // quickly, and taskkill /F was already the strongest signal there.
  if (process.platform !== "win32") {
    for (const pid of survivors) signalProcessTree(pid, "SIGKILL");
  }
  await waitUntilGone(survivors, KILL_WAIT_MS);
}

async function waitUntilGone(pids: number[], timeoutMs: number): Promise<number[]> {
  const deadline = Date.now() + timeoutMs;
  let alive = pids.filter(treeAlive);
  while (alive.length > 0 && Date.now() < deadline) {
    await sleep(POLL_MS);
    alive = alive.filter(treeAlive);
  }
  return alive;
}

/** POSIX: any member of the job's group. Windows: the root, which taskkill /T ends last. */
function treeAlive(pid: number): boolean {
  try {
    process.kill(process.platform === "win32" ? pid : -pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ESRCH";
  }
}
