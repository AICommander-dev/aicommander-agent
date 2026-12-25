// Uninstall's "stop every job": real processes, and no synchronous identity probe.
import {
  describeOnPosix, procIdentity, LONG_RUNNING, expectJob, foreignIdentity, readMetaFile, seedJob,
  currentJobFixture, waitFor,
} from "./job-manager-harness.js";
import { it, expect, beforeEach, vi } from "vitest";
import { JobManager } from "../job-manager.js";
import { pidIsGone } from "../job-ended-settle.js";
import { stopAllJobs } from "../job-stop-all.js";
import { JobStore } from "../job-store.js";

let store: JobStore;
let manager: JobManager;
beforeEach(() => {
  const fixture = currentJobFixture();
  manager = fixture.manager;
  store = new JobStore(fixture.jobsRoot);
});

const start = async (command = LONG_RUNNING) => expectJob(await manager.start({ command })).jobId;
const pidOf = (jobId: string) => readMetaFile(jobId).pid!;

describeOnPosix("stopAllJobs", () => {
  it("ends every job, records cancelled_locally and never probes synchronously", async () => {
    const jobs = [await start(), await start(), await start()];
    const syncProbe = vi.fn(() => null);
    procIdentity.override = syncProbe;
    await stopAllJobs(store, manager);
    if (process.platform === "darwin") expect(syncProbe).not.toHaveBeenCalled();
    procIdentity.override = null;
    for (const jobId of jobs) {
      expect(pidIsGone(pidOf(jobId))).toBe(true);
      await waitFor("the stop to settle", () => readMetaFile(jobId).status === "unknown");
      expect(expectJob(manager.status({ jobId })).unknownReason).toBe("cancelled_locally");
    }
  });

  it("kills jobs that ignore SIGTERM in parallel, within the uninstaller's bound", async () => {
    const jobs = [await start("trap '' TERM; sleep 30"), await start("trap '' TERM; sleep 30")];
    await new Promise((resolve) => setTimeout(resolve, 200));
    const began = Date.now();
    await stopAllJobs(store, manager);
    expect(Date.now() - began).toBeLessThan(2_000);
    for (const jobId of jobs) expect(pidIsGone(pidOf(jobId))).toBe(true);
  });

  it("finds jobs of an earlier agent when none was started in this process", async () => {
    const jobId = await start();
    await stopAllJobs(store, null);
    expect(pidIsGone(pidOf(jobId))).toBe(true);
    expect(store.readMeta(jobId)?.cancelledLocally).toBe(true);
  });

  it("leaves a process alone whose identity does not match the record", async () => {
    const jobId = await start();
    const meta = store.readMeta(jobId)!;
    store.writeMeta({ ...meta, procIdentity: foreignIdentity(meta.procIdentity!) });
    await stopAllJobs(store, null);
    expect(pidIsGone(meta.pid!)).toBe(false);
    expect(store.readMeta(jobId)?.cancelRequestedAt).toBeUndefined();
    store.writeMeta(meta); // lets the harness clean the process up
  });

  it("aborts a job that is still being started", async () => {
    let entered!: () => void;
    const ready = new Promise<void>((resolve) => { entered = resolve; });
    const pending = manager.start({
      command: LONG_RUNNING, resolveOperator: () => { entered(); return new Promise<string>(() => undefined); },
    });
    await ready;
    await stopAllJobs(store, manager);
    expect(expectJob(await pending)).toMatchObject({ status: "unknown", unknownReason: "cancelled_locally" });
  });

  it("does nothing without running jobs", async () => {
    seedJob({ status: "exited" });
    await expect(stopAllJobs(store, manager)).resolves.toBeUndefined();
  });
});
