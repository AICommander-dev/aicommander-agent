// The desktop app's local jobs API (job-local.ts): the operator record, the
// running list, a local Stop recorded as cancelled_locally, and the log tail.
import {
  describeOnPosix, metaWrite, procIdentity, LONG_RUNNING, expectJob, readMetaFile, seedJob,
  gpuLockPath, waitFor, waitForExit, currentJobFixture,
} from "./job-manager-harness.js";
import { it, expect, beforeEach, vi } from "vitest";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { JobManager } from "../job-manager.js";
import { listRunningJobsLocally, readJobLogTailLocally, stopJobLocally } from "../job-local.js";
import { ANONYMOUS_OPERATOR, UNKNOWN_OPERATOR } from "../job-notice.js";
import { JobEndedReporter } from "../job-ended-reporter.js";

let jobsRoot: string;
let manager: JobManager;
beforeEach(() => {
  ({ jobsRoot, manager } = currentJobFixture());
});

/** The raw record, including fields the seeded-meta type does not name. */
const rec = (jobId: string): Record<string, unknown> => readMetaFile(jobId) as unknown as Record<string, unknown>;

function lockPath(name: string): string {
  return path.join(jobsRoot, ".locks", createHash("sha256").update(name).digest("hex"));
}

describeOnPosix("the operator record", () => {
  it("persists the masked account and the anonymous constant, never on the wire", async () => {
    const account = expectJob(await manager.start({ command: LONG_RUNNING, resolveOperator: async () => "u***@example.com" }));
    const anonymous = expectJob(await manager.start({ command: LONG_RUNNING, resolveOperator: async () => ANONYMOUS_OPERATOR }));
    expect(rec(account.jobId)["operator"]).toBe("u***@example.com");
    expect(rec(anonymous.jobId)["operator"]).toBe(ANONYMOUS_OPERATOR);
    expect(JSON.stringify([account, anonymous, manager.list({ includeCommand: true })])).not.toMatch(/example\.com|anonymous/);
  });

  it("stores UNKNOWN_OPERATOR after a bounded wait when the lookup hangs", async () => {
    const began = Date.now();
    const job = expectJob(await manager.start({ command: LONG_RUNNING, resolveOperator: () => new Promise<string>(() => undefined) }));
    expect(Date.now() - began).toBeLessThan(3_000);
    expect(rec(job.jobId)["operator"]).toBe(UNKNOWN_OPERATOR);
  });

  it("reads an old record without the field as operator null", () => {
    const jobId = seedJob({ status: "running", pid: process.pid });
    const view = listRunningJobsLocally(manager).find((entry) => entry.jobId === jobId);
    expect(view?.operator ?? null).toBeNull();
  });
});

describeOnPosix("listRunningJobs", () => {
  it("lists running jobs newest first with the local view's shape", async () => {
    const older = expectJob(await manager.start({ command: LONG_RUNNING, name: "older" }));
    await new Promise((resolve) => setTimeout(resolve, 5));
    const newer = expectJob(await manager.start({
      command: LONG_RUNNING, name: "newer", gpuIndex: 1, locks: ["b", "a"],
      operationKey: createHash("sha256").update("op-1").digest("hex"), operationId: "op-1",
      resolveOperator: async () => "u***@example.com",
    }));
    const done = expectJob(await manager.start({ command: "true" }));
    await waitForExit(done.jobId);
    const views = listRunningJobsLocally(manager);
    expect(views.map((view) => view.jobId)).toEqual([newer.jobId, older.jobId]);
    expect(views[0]).toEqual({
      jobId: newer.jobId, name: "newer", operator: "u***@example.com", startedAt: newer.startedAt,
      command: LONG_RUNNING, gpuIndex: 1, locks: ["a", "b"], operationId: "op-1", stopping: false,
    });
    expect(views[1]).toMatchObject({ gpuIndex: null, locks: [], operationId: null, operator: null });
  });
});

describeOnPosix("listRunningJobs never probes", () => {
  it("uses no identity probe and drops a dead-pid (ESRCH) record without settling it", async () => {
    const live = expectJob(await manager.start({ command: LONG_RUNNING }));
    const dead = seedJob({ status: "running" });
    const probe = vi.fn(() => null);
    procIdentity.override = probe;
    const views = listRunningJobsLocally(manager);
    expect(probe).not.toHaveBeenCalled();
    expect(views.map((view) => view.jobId)).toEqual([live.jobId]);
    expect(rec(dead)["status"]).toBe("running");
  });
});

/** Counts identity probes while keeping the real answer (ownership checks must still pass). */
async function countProbes(): Promise<{ calls: number }> {
  const actual = await vi.importActual<typeof import("../proc-identity.js")>("../proc-identity.js");
  const counter = { calls: 0 };
  procIdentity.override = (pid) => { counter.calls++; return actual.readProcIdentity(pid); };
  return counter;
}

describeOnPosix("local calls cost no more than a remote RPC", () => {
  it("reads the log tail without any identity probe", async () => {
    const job = expectJob(await manager.start({ command: LONG_RUNNING }));
    const counter = await countProbes();
    expect(readJobLogTailLocally(manager, job.jobId).ok).toBe(true);
    expect(counter.calls).toBe(0);
  });

  it("a job whose exit marker is already on disk keeps its exit code, with no probe", async () => {
    const jobId = seedJob({ status: "running", pid: process.pid, exit: "0" });
    const counter = await countProbes();
    expect(stopJobLocally(manager, jobId)).toEqual({ ok: false, error: "This job is no longer running." });
    expect(counter.calls).toBe(0);
    expect(rec(jobId)).toMatchObject({ status: "exited", exitCode: 0 });
    expect(rec(jobId)["cancelRequestedAt"]).toBeUndefined();
    expect(rec(jobId)["cancelledLocally"]).toBeUndefined();
  });

  it("a local Stop makes exactly one identity probe, fewer than a remote cancel", async () => {
    const remote = expectJob(await manager.start({ command: LONG_RUNNING }));
    const local = expectJob(await manager.start({ command: LONG_RUNNING }));
    const counter = await countProbes();
    manager.cancel({ jobId: remote.jobId });
    const remoteCalls = counter.calls;
    counter.calls = 0;
    expect(stopJobLocally(manager, local.jobId)).toEqual({ ok: true });
    expect(counter.calls).toBe(1);
    expect(counter.calls).toBeLessThan(remoteCalls);
  });
});

describeOnPosix("stopJobLocally", () => {
  it("surfaces a failed marker write, keeps the reason, and a repeat Stop makes it durable", async () => {
    const job = expectJob(await manager.start({ command: "trap '' TERM; sleep 30" }));
    await new Promise((resolve) => setTimeout(resolve, 200));
    let failed = 0;
    metaWrite.fail = (_dir, fileName) => fileName === "meta.json" && failed++ === 0;
    expect(stopJobLocally(manager, job.jobId)).toEqual({
      ok: false,
      error: "The job was signalled to stop, but the stop could not be recorded on disk. Press Stop again.",
    });
    metaWrite.fail = null;
    expect(rec(job.jobId)["cancelRequestedAt"]).toBeUndefined();
    expect(stopJobLocally(manager, job.jobId)).toEqual({ ok: true });
    expect(typeof rec(job.jobId)["cancelRequestedAt"]).toBe("number");
    expect(rec(job.jobId)["cancelledLocally"]).toBe(true);
    // An agent restart before settlement still knows it was a local Stop.
    const restarted = new JobManager({ jobsRoot });
    await waitFor("the escalated kill", () => expectJob(restarted.status({ jobId: job.jobId })).status === "unknown", 10_000);
    expect(expectJob(restarted.status({ jobId: job.jobId })).unknownReason).toBe("cancelled_locally");
  }, 15_000);

  it("a repeat Stop while stopping re-signals, answers ok and keeps the first reason", async () => {
    const job = expectJob(await manager.start({ command: "trap '' TERM; sleep 30" }));
    await new Promise((resolve) => setTimeout(resolve, 200));
    manager.cancel({ jobId: job.jobId });
    const kill = vi.spyOn(process, "kill");
    expect(stopJobLocally(manager, job.jobId)).toEqual({ ok: true });
    expect(kill.mock.calls.some(([, signal]) => signal === "SIGTERM")).toBe(true);
    expect(stopJobLocally(manager, job.jobId)).toEqual({ ok: true });
    expect(rec(job.jobId)["cancelledLocally"]).toBeUndefined();
    await waitFor("the escalated kill", () => expectJob(manager.status({ jobId: job.jobId })).status === "unknown", 10_000);
    expect(expectJob(manager.status({ jobId: job.jobId })).unknownReason).toBe("cancelled");
  }, 15_000);

  it("kills the job, records cancelled_locally and releases the GPU and named locks", async () => {
    const job = expectJob(await manager.start({ command: LONG_RUNNING, gpuIndex: 3, locks: ["res"] }));
    const changed = vi.fn();
    manager.onRunningJobsChange(changed);
    expect(stopJobLocally(manager, job.jobId)).toEqual({ ok: true });
    expect(rec(job.jobId)["cancelledLocally"]).toBe(true);
    expect(listRunningJobsLocally(manager).find((view) => view.jobId === job.jobId)?.stopping ?? true).toBe(true);
    await waitFor("the local stop to settle", () => manager.status({ jobId: job.jobId }).ok &&
      expectJob(manager.status({ jobId: job.jobId })).status === "unknown");
    expect(expectJob(manager.status({ jobId: job.jobId })).unknownReason).toBe("cancelled_locally");
    expect(fs.existsSync(gpuLockPath(3))).toBe(false);
    expect(fs.existsSync(lockPath("res"))).toBe(false);
    expect(changed).toHaveBeenCalled();
    expect(stopJobLocally(manager, job.jobId)).toEqual({ ok: false, error: "This job is no longer running." });
  });

  it("keeps `cancelled` when a remote cancel came first", async () => {
    const job = expectJob(await manager.start({ command: LONG_RUNNING }));
    manager.cancel({ jobId: job.jobId });
    stopJobLocally(manager, job.jobId);
    expect(rec(job.jobId)["cancelledLocally"]).toBeUndefined();
    await waitFor("the cancel to settle", () => expectJob(manager.status({ jobId: job.jobId })).status === "unknown");
    expect(expectJob(manager.status({ jobId: job.jobId })).unknownReason).toBe("cancelled");
  });

  it("survives an agent restart: a fresh manager still settles it as cancelled_locally", async () => {
    // A process that ignores SIGTERM keeps running past the first manager's life.
    const job = expectJob(await manager.start({ command: "trap '' TERM; sleep 30" }));
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(stopJobLocally(manager, job.jobId)).toEqual({ ok: true });
    const restarted = new JobManager({ jobsRoot });
    await waitFor("the escalated kill to end the job", () =>
      expectJob(restarted.status({ jobId: job.jobId })).status === "unknown", 10_000);
    expect(expectJob(restarted.status({ jobId: job.jobId })).unknownReason).toBe("cancelled_locally");
  }, 15_000);

  it("cancels in the start window as cancelled_locally, with nothing spawned", async () => {
    let entered!: () => void;
    const ready = new Promise<void>((done) => { entered = done; });
    const pending = manager.start({
      command: LONG_RUNNING, resolveOperator: () => { entered(); return new Promise<string>(() => undefined); },
    });
    await ready;
    const [view] = listRunningJobsLocally(manager);
    expect(view).toBeDefined();
    expect(stopJobLocally(manager, view!.jobId)).toEqual({ ok: true });
    const result = expectJob(await pending);
    expect(result).toMatchObject({ status: "unknown", unknownReason: "cancelled_locally" });
    expect(rec(view!.jobId)["pid"]).toBeNull();
  });

  it("sends the reason with a webhook job's end event", async () => {
    const sent: unknown[] = [];
    const reporter = new JobEndedReporter({ jobsRoot: () => jobsRoot, manager: () => manager, send: (msg) => sent.push(msg) });
    reporter.attach(manager);
    const job = expectJob(await manager.start({ command: LONG_RUNNING, webhookId: "a".repeat(32) }));
    stopJobLocally(manager, job.jobId);
    await waitFor("the end event", () => sent.length > 0);
    expect(sent[0]).toMatchObject({ type: "agent:job_ended", status: "unknown", unknownReason: "cancelled_locally" });
    expect(rec(job.jobId)["endedUnacked"]).toBe(true);
    reporter.stop();
  });
});

describeOnPosix("readJobLogTail", () => {
  it("returns the tail as text and says when it is partial", async () => {
    const job = expectJob(await manager.start({ command: "printf 'a\\nb\\nc\\nżółw\\n'" }));
    await waitForExit(job.jobId);
    expect(readJobLogTailLocally(manager, job.jobId)).toEqual({ ok: true, text: "a\nb\nc\nżółw\n", partial: false });
    expect(readJobLogTailLocally(manager, job.jobId, 2)).toEqual({ ok: true, text: "c\nżółw\n", partial: true });
    expect(readJobLogTailLocally(manager, "0".repeat(16)).ok).toBe(false);
  });
});
