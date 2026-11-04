import {
  describeOnPosix, itUnlessRoot, LONG_RUNNING,
  ENV_DIR_VAR, expectJob, expectJobs, expectRefusal,
  startJob, jobDir, foreignIdentity, readMetaFile,
  readLog, fileSize, waitFor, waitForExit,
  seedJob, gpuLockPath, currentJobFixture,
} from "./job-manager-harness.js";
import { describe, it, expect, beforeEach, vi } from "vitest";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { JOB_LIST_DEFAULT_ENTRIES, JOB_RETENTION_MS, JOB_WIRE_MAX_LIST_ENTRIES } from "@aicommander/protocol";
import {
  JOB_EXIT_PATH_ENV, JobError, JobManager, getJobManager,
  resetJobManagerForTests, resolveJobsRoot,
} from "../job-manager.js";

let tmpBase: string;
let jobsRoot: string;
let manager: JobManager;
beforeEach(() => {
  ({ tmpBase, jobsRoot, manager } = currentJobFixture());
});

describe("resolveJobsRoot", () => {
  it("puts jobs under an explicitly supplied config directory", async () => {
    expect(resolveJobsRoot("/opt/aic-data")).toBe(path.join("/opt/aic-data", "jobs"));
  });

  it("honours AICOMMANDER_CONFIG_DIR when no config directory is passed", async () => {
    const durable = path.join(tmpBase, "durable");
    process.env[ENV_DIR_VAR] = durable;
    expect(resolveJobsRoot()).toBe(path.join(durable, "jobs"));
  });

  it("returns an absolute per-machine path with no override at all", async () => {
    // The exact default differs per platform/uid; what matters is that it is
    // absolute and namespaced, since it is used verbatim in path joins.
    const root = resolveJobsRoot();
    expect(path.isAbsolute(root)).toBe(true);
    expect(root.endsWith(path.join("aicommander", "jobs"))).toBe(true);
  });
});

describe("getJobManager", () => {
  it("returns the same instance for the same root and a new one after reset", async () => {
    const configDir = path.join(tmpBase, "shared");
    const first = getJobManager(configDir);
    expect(getJobManager(configDir)).toBe(first);
    resetJobManagerForTests();
    expect(getJobManager(configDir)).not.toBe(first);
  });

  it("recovers the jobs root on first use", async () => {
    const configDir = path.join(tmpBase, "recovered");
    const created = getJobManager(configDir);
    expect(fs.statSync(created.jobsRoot).isDirectory()).toBe(true);
  });
});

// ── Lifecycle ────────────────────────────────────────────────────────────────

describeOnPosix("job lifecycle", () => {
  it("runs a job to completion and reports exit code 0", async () => {
    const started = await startJob({ command: "printf 'lifecycle-output'" });
    expect(started.status).toBe("running");
    expect(started.exitCode).toBeNull();
    expect(started.endedAt).toBeNull();

    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(0);
    expect(settled.endedAt).not.toBeNull();
    expect(readLog(started.jobId)).toContain("lifecycle-output");
  });

  it("reports a non-zero exit code", async () => {
    // `(exit 7)` runs in a subshell so the wrapper survives to record $?.
    const started = await startJob({ command: "printf 'failing' >&2; (exit 7)" });
    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(7);
  });

  it("interleaves stdout and stderr into one output.log", async () => {
    const started = await startJob({ command: "printf 'to-out'; printf 'to-err' >&2" });
    await waitForExit(started.jobId);
    const log = readLog(started.jobId);
    expect(log).toContain("to-out");
    expect(log).toContain("to-err");
  });

  it("runs in a per-job workspace when no cwd was given", async () => {
    const started = await startJob({ command: "pwd" });
    await waitForExit(started.jobId);
    // macOS resolves the temp dir through a symlink, so compare real paths.
    const workspace = fs.realpathSync(path.join(jobDir(started.jobId), "workspace"));
    expect(readLog(started.jobId).trim()).toBe(workspace);
  });

  it("runs in a caller-supplied cwd", async () => {
    const elsewhere = path.join(tmpBase, "elsewhere");
    fs.mkdirSync(elsewhere);
    const started = await startJob({ command: "pwd", cwd: elsewhere });
    await waitForExit(started.jobId);
    expect(readLog(started.jobId).trim()).toBe(fs.realpathSync(elsewhere));
  });

  it("passes caller environment through to the job", async () => {
    const started = await startJob({
      command: 'printf %s "$AIC_JOB_SENTINEL"',
      env: { AIC_JOB_SENTINEL: "job-env-value" },
    });
    await waitForExit(started.jobId);
    expect(readLog(started.jobId)).toBe("job-env-value");
  });

  it("lists jobs newest first and filters by status", async () => {
    const finished = await startJob({ command: "printf done" });
    await waitForExit(finished.jobId);
    const running = await startJob({ command: LONG_RUNNING });

    const all = expectJobs(manager.list({}));
    expect(all.map((job) => job.jobId)).toEqual([running.jobId, finished.jobId]);

    const exited = expectJobs(manager.list({ status: "exited" }));
    expect(exited.map((job) => job.jobId)).toEqual([finished.jobId]);
    expect(exited[0].exitCode).toBe(0);
  });

  it("reports logBytes so a caller can page without a probe read", async () => {
    const started = await startJob({ command: "printf '0123456789'" });
    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.logBytes).toBe(10);
    expect(settled.truncated).toBe(false);
  });

  it("normalizes the job name and falls back to a stable default", async () => {
    // A name is echoed back to the caller (and thence to an LLM), so control
    // characters are flattened to spaces rather than passed through verbatim.
    const named = await startJob({ command: "printf x", name: "\ttrain\nrun " });
    expect(named.name).toBe("train run");

    const long = await startJob({ command: "printf x", name: "n".repeat(200) });
    expect(long.name).toHaveLength(64);

    const unnamed = await startJob({ command: "printf x" });
    expect(unnamed.name).toBe(`job-${unnamed.jobId.slice(0, 8)}`);
  });

  it("refuses a request that is malformed IN ITSELF with invalid_request", async () => {
    // These faults are decided from the request alone — no machine state is
    // involved and no machine could accept them. They must therefore come back on
    // the REFUSAL channel (which the relay maps to 400 "fix the request"), not as
    // a JobError, which the relay can only report as "the machine failed" (502)
    // and which invites a retry that can never succeed.
    const cases: Array<[Parameters<JobManager["start"]>[0], RegExp]> = [
      [{ command: "   " }, /non-empty command/i],
      [{ command: "x".repeat(70_000) }, /too long/i],
      [{ command: "printf x", cwd: "relative/path" }, /absolute path/i],
    ];
    for (const [req, message] of cases) {
      const refusal = expectRefusal(await manager.start(req));
      expect(refusal.reason, JSON.stringify(Object.keys(req))).toBe("invalid_request");
      expect(refusal.message).toMatch(message);
    }
    // Every refusal above must clean up its half-created directory.
    expect(expectJobs(manager.list({}))).toHaveLength(0);
  });

  it("keeps a cwd that is missing on THIS machine a machine fault, not a caller fault", async () => {
    // Deliberately NOT invalid_request: the same request succeeds once the volume
    // is mounted, and the check also fails for a directory that exists but the
    // agent's user cannot stat. Calling that a malformed request would tell the
    // operator to fix a path that is already correct.
    await expect(
      manager.start({ command: "printf x", cwd: path.join(tmpBase, "nope") }),
    ).rejects.toThrow(JobError);
    expect(expectJobs(manager.list({}))).toHaveLength(0);
  });
});

// ── HOME ─────────────────────────────────────────────────────────────────────

describeOnPosix("job HOME", () => {
  itUnlessRoot("leaves HOME alone for a non-root agent, whatever cwd says", async () => {
    // The owner-derived HOME exists only for a ROOT agent putting model caches
    // somewhere a user can find them. A non-root agent already runs as the right
    // user, so a relay-supplied cwd must change nothing at all.
    const elsewhere = path.join(tmpBase, "someone-elses-tree");
    fs.mkdirSync(elsewhere);
    const started = await startJob({ command: 'printf %s "$HOME"', cwd: elsewhere });
    await waitForExit(started.jobId);
    expect(readLog(started.jobId)).toBe(process.env["HOME"]);
  });

  it("lets an explicit caller HOME win", async () => {
    const chosen = path.join(tmpBase, "chosen-home");
    fs.mkdirSync(chosen);
    const started = await startJob({ command: 'printf %s "$HOME"', env: { HOME: chosen } });
    await waitForExit(started.jobId);
    expect(readLog(started.jobId)).toBe(chosen);
  });

  it("keeps the exit-marker path out of a caller's reach", async () => {
    // A relay message must never steer where a root process writes: our value is
    // applied after the caller's, so the marker lands in the job directory.
    const decoy = path.join(tmpBase, "decoy-exit");
    const started = await startJob({ command: "exit 2", env: { [JOB_EXIT_PATH_ENV]: decoy } });
    await waitForExit(started.jobId);
    expect(fs.existsSync(decoy)).toBe(false);
    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(2);
  });
});

// ── Restart recovery ─────────────────────────────────────────────────────────

describeOnPosix("restart recovery", () => {
  it("(a) settles a job from its exit file when the agent was down", async () => {
    const jobId = seedJob({ status: "running", exit: "3" });

    const restarted = new JobManager({ jobsRoot });
    restarted.recover();

    expect(readMetaFile(jobId).status).toBe("exited");
    const summary = expectJob(restarted.status({ jobId }));
    expect(summary.status).toBe("exited");
    expect(summary.exitCode).toBe(3);
    expect(summary.endedAt).not.toBeNull();
  });

  it("(a) accepts a negative exit code and ignores a garbage exit file", async () => {
    const negative = seedJob({ status: "running", exit: "-1" });
    const garbage = seedJob({ status: "running", exit: "not-a-code" });

    const restarted = new JobManager({ jobsRoot });
    restarted.recover();

    expect(expectJob(restarted.status({ jobId: negative })).exitCode).toBe(-1);
    // An unparseable exit file is no evidence at all: the pid is gone, so the
    // job is `unknown`, never a fabricated success.
    const bad = expectJob(restarted.status({ jobId: garbage }));
    expect(bad.status).toBe("unknown");
    expect(bad.exitCode).toBeNull();
  });

  it("(b) adopts a job whose pid is still alive as running", async () => {
    const started = await startJob({ command: LONG_RUNNING });

    // A fresh manager on the same root is exactly what an agent restart sees.
    const restarted = new JobManager({ jobsRoot });
    restarted.recover();

    const adopted = expectJob(restarted.status({ jobId: started.jobId }));
    expect(adopted.status).toBe("running");
    expect(adopted.exitCode).toBeNull();
    expect(adopted.endedAt).toBeNull();
    // And it is genuinely the process we started, not a stale record.
    expect(() => process.kill(readMetaFile(started.jobId).pid as number, 0)).not.toThrow();
  });

  it("(c) reports a job with no exit file and a dead pid as unknown, never as success", async () => {
    const jobId = seedJob({ status: "running" }); // pid = DEAD_PID, no exit file

    const restarted = new JobManager({ jobsRoot });
    restarted.recover();

    const summary = expectJob(restarted.status({ jobId }));
    expect(summary.status).toBe("unknown");
    expect(summary.status).not.toBe("exited");
    expect(summary.exitCode).toBeNull();
    expect(summary.endedAt).not.toBeNull();
  });

  it("(b) rejects a recycled pid via the recorded process start time", async () => {
    // Every POSIX platform records an identity now: Linux from /proc, macOS from
    // `ps -o lstart=`. Before that, macOS accepted ANY live pid, so a recycled
    // one was adopted as the job.
    const started = await startJob({ command: LONG_RUNNING });
    const meta = readMetaFile(started.jobId);
    expect(meta.procIdentity).toBeTruthy();

    // Same live pid, a VALID start time that is not ours ⇒ someone else's
    // process. Valid on purpose: only a parseable token may ever mean "gone".
    fs.writeFileSync(
      path.join(jobDir(started.jobId), "meta.json"),
      JSON.stringify({ ...meta, procIdentity: foreignIdentity(meta.procIdentity as string) }, null, 2),
    );

    try {
      const restarted = new JobManager({ jobsRoot });
      const summary = expectJob(restarted.status({ jobId: started.jobId }));
      expect(summary.status).toBe("unknown");
      expect(summary.exitCode).toBeNull();
    } finally {
      fs.writeFileSync(path.join(jobDir(started.jobId), "meta.json"), JSON.stringify(meta, null, 2));
    }
  });

  it("(b) holds a live pid it cannot corroborate instead of declaring it finished", async () => {
    // A live pid we cannot corroborate must fail closed — and for a READ, failing
    // closed is holding, not settling: kill(pid, 0) succeeded, so a process IS
    // there, and calling that job finished would release its card and make it
    // uncancellable. The record keeps saying `running` until the pid is gone,
    // which is the one thing about it that is decidable.
    const started = await startJob({ command: LONG_RUNNING });
    const meta = readMetaFile(started.jobId);
    fs.writeFileSync(
      path.join(jobDir(started.jobId), "meta.json"),
      JSON.stringify({ ...meta, procIdentity: null }, null, 2),
    );
    try {
      const summary = expectJob(new JobManager({ jobsRoot }).status({ jobId: started.jobId }));
      expect(summary.status).toBe("running");
      // What it must never be is a success, or over: no exit code was observed.
      expect(summary.exitCode).toBeNull();
      expect(summary.endedAt).toBeNull();
    } finally {
      // Teardown needs the captured identity to stop only this test's process.
      fs.writeFileSync(path.join(jobDir(started.jobId), "meta.json"), JSON.stringify(meta, null, 2));
    }
  });

  it("(b) holds a live pid whose recorded identity is a LEGACY token, keeping its GPU lock", async () => {
    // Records written by the pre-canonical agent hold the probe's raw rendering
    // (macOS lstart text, wmic's CIM form). The current probe now answers in
    // the canonical form, so raw-string comparison reads "different process" —
    // a confident, false "gone" — for a job that is alive and on its card. A
    // legacy token must instead be the OPEN question it is: the job stays
    // running and the lock stays held until the pid itself dies.
    const gpuIndex = 3;
    const jobId = seedJob({
      status: "running",
      pid: process.pid, // provably alive, and the probe CAN describe it
      procIdentity: "Tue Aug 4 22:36:20 2026", // pre-canonical macOS rendering
      gpuIndex,
    });
    const lockPath = gpuLockPath(gpuIndex);
    fs.writeFileSync(lockPath, jobId);

    const summary = expectJob(new JobManager({ jobsRoot }).status({ jobId }));
    expect(summary.status).toBe("running");
    expect(summary.endedAt).toBeNull();
    // The defect's payload: settling on a format mismatch released the card
    // under a live training run, letting a second job collide onto it.
    expect(fs.existsSync(lockPath)).toBe(true);
  });

  it("(b) holds a live pid whose recorded identity is a locally-parsed epoch token, keeping its GPU lock", async () => {
    // Defect path 4's upgrade population. Every macOS record written before the
    // zone fix holds `epoch:<ms>` minted by inverting ps's LOCAL rendering with
    // the runtime's cached zone — a value that is shifted from the truth exactly
    // when a zone change or DST-ambiguous hour was in play. The probe now
    // answers in the zone-free `utc:` kind, so on macOS a fresh check of the
    // SAME live process can no longer confirm such a token — and before the
    // kind split it would have CONTRADICTED it: two parseable epochs, different
    // values, a confident "mismatch" → "gone" that settled every running job on
    // the first upgraded poll and released its card. The kind split makes it the
    // open question it is: held, lock kept, until the pid itself dies. (On
    // Linux the probe answers ticks, which lands in the same cross-kind hold;
    // the settle-on-mismatch half is exercised on macOS, where the probe mints
    // an instant token.)
    const gpuIndex = 13;
    const jobId = seedJob({
      status: "running",
      pid: process.pid, // provably alive, and the probe CAN describe it
      procIdentity: `epoch:${Date.UTC(2026, 0, 1)}`, // legacy local inversion; not this process's start
      gpuIndex,
    });
    const lockPath = gpuLockPath(gpuIndex);
    fs.writeFileSync(lockPath, jobId);

    const summary = expectJob(new JobManager({ jobsRoot }).status({ jobId }));
    expect(summary.status).toBe("running");
    expect(summary.exitCode).toBeNull();
    expect(summary.endedAt).toBeNull();
    // The payload assertion: the live job kept its reservation.
    expect(fs.existsSync(lockPath)).toBe(true);
    expect(fs.readFileSync(lockPath, "utf8")).toBe(jobId);
  });

  it("never signals a pid it cannot confirm is ours", async () => {
    // The dangerous half of pid reuse: cancel signals a process GROUP, as root.
    // A recycled pid must cost an uncancellable job, never a foreign process
    // tree. (Before the fix, macOS killed whatever now held the pid.)
    const tickFile = path.join(tmpBase, "ticks-foreign");
    fs.writeFileSync(tickFile, "");
    const started = await startJob({
      command: 'while :; do printf x >> "$AIC_JOB_TICK"; sleep 0.05; done',
      env: { AIC_JOB_TICK: tickFile },
    });
    await waitFor("the ticker to start writing", () => fileSize(tickFile) > 0);

    const meta = readMetaFile(started.jobId);
    fs.writeFileSync(
      path.join(jobDir(started.jobId), "meta.json"),
      JSON.stringify({ ...meta, procIdentity: foreignIdentity(meta.procIdentity as string) }, null, 2),
    );

    try {
      expect(expectJob(manager.cancel({ jobId: started.jobId })).status).toBe("unknown");

      // The process behind that pid is untouched — which is the point.
      await new Promise((resolve) => setTimeout(resolve, 250));
      const before = fileSize(tickFile);
      await new Promise((resolve) => setTimeout(resolve, 250));
      expect(fileSize(tickFile)).toBeGreaterThan(before);
    } finally {
      // Restore the identity before the shared teardown checks what it may kill.
      fs.writeFileSync(path.join(jobDir(started.jobId), "meta.json"), JSON.stringify(meta, null, 2));
    }
  });

  it("deletes job directories older than the retention window and keeps recent ones", async () => {
    const stale = seedJob({
      status: "exited",
      exitCode: 0,
      endedAt: Date.now() - JOB_RETENTION_MS - 60_000,
    });
    const recent = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });

    new JobManager({ jobsRoot }).recover();

    expect(fs.existsSync(jobDir(stale))).toBe(false);
    expect(fs.existsSync(jobDir(recent))).toBe(true);
  });

  it("keeps an unreadable job directory until it is older than the retention window", async () => {
    const fresh = randomBytes(8).toString("hex");
    const ancient = randomBytes(8).toString("hex");
    for (const id of [fresh, ancient]) {
      fs.mkdirSync(jobDir(id), { recursive: true });
      fs.writeFileSync(path.join(jobDir(id), "meta.json"), "{ truncated json");
    }
    const old = new Date(Date.now() - JOB_RETENTION_MS - 60_000);
    fs.utimesSync(jobDir(ancient), old, old);

    new JobManager({ jobsRoot }).recover();

    // A half-created directory cannot be classified, so it survives until it is
    // far too old to be a job still being set up.
    expect(fs.existsSync(jobDir(fresh))).toBe(true);
    expect(fs.existsSync(jobDir(ancient))).toBe(false);
  });

  it("ignores directories and files that are not job ids", async () => {
    fs.mkdirSync(path.join(jobsRoot, "not-a-job-id"), { recursive: true });
    fs.mkdirSync(path.join(jobsRoot, "home"), { recursive: true });
    const kept = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });

    const restarted = new JobManager({ jobsRoot });
    restarted.recover();

    expect(fs.existsSync(path.join(jobsRoot, "not-a-job-id"))).toBe(true);
    expect(expectJobs(restarted.list({})).map((job) => job.jobId)).toEqual([kept]);
  });

  it("never throws when the jobs root is unusable", async () => {
    const asFile = path.join(tmpBase, "root-is-a-file");
    fs.writeFileSync(asFile, "not a directory");
    const broken = new JobManager({ jobsRoot: asFile });
    expect(() => broken.recover()).not.toThrow();
    expect(expectJobs(broken.list({}))).toEqual([]);
  });
});

// ── Retention on a long-lived agent ──────────────────────────────────────────

describe("retention", () => {
  /** Pretend the agent has been up for `ms` — the NAS/GPU-box case. */
  function ageTheAgentBy(ms: number): void {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + ms });
  }

  const PAST_RETENTION = JOB_RETENTION_MS + 60 * 60 * 1000 + 60_000;

  it("reclaims expired jobs while it is running, not only at startup", async () => {
    const live = new JobManager({ jobsRoot });
    live.recover(); // the only prune the agent ever used to run
    const stale = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });

    ageTheAgentBy(PAST_RETENTION);
    // Seeded after the clock moved, so it is inside the window.
    const recent = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });

    expectJobs(live.list({}));

    expect(fs.existsSync(jobDir(stale))).toBe(false);
    expect(fs.existsSync(jobDir(recent))).toBe(true);
  });

  it("reclaims expired jobs when the next job starts", async () => {
    const live = new JobManager({ jobsRoot });
    live.recover();
    const stale = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });

    ageTheAgentBy(PAST_RETENTION);
    expectJob(await live.start({ command: "printf x" }));

    expect(fs.existsSync(jobDir(stale))).toBe(false);
  });

  it("keeps a job that ended but has not been settled yet", async () => {
    // endedAt is null until someone looks, and a prune must never guess: a job
    // whose meta still says "running" survives until a read settles it.
    const unsettled = seedJob({ status: "running", exit: "0" });
    fs.utimesSync(jobDir(unsettled), new Date(0), new Date(0));

    const live = new JobManager({ jobsRoot });
    ageTheAgentBy(PAST_RETENTION);
    expectJobs(live.list({}));

    expect(fs.existsSync(jobDir(unsettled))).toBe(true);
    expect(expectJob(live.status({ jobId: unsettled })).exitCode).toBe(0);
  });

  it("does not scan the jobs root at all on the polling calls", async () => {
    // status/logs/cancel are what a caller tailing a training run hits every few
    // seconds, on the thread that must still answer do:ping — so the retention
    // sweep must never land there.
    const jobId = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now(), log: "x" });
    const readdir = vi.spyOn(fs, "readdirSync");

    manager.status({ jobId });
    manager.logs({ jobId });
    manager.cancel({ jobId });

    expect(readdir).not.toHaveBeenCalled();
  });
});

// ── Scaling of the walking RPCs ──────────────────────────────────────────────

describeOnPosix("cost of a full jobs root", () => {
  it("refreshes at most the page it returns", async () => {
    // Liveness is the expensive part of a refresh (a stat, a kill(0) and a
    // start-time probe per job). A machine holding a retention window of jobs
    // must pay it for the entries it hands back, not for every directory.
    const overflow = 40;
    for (let i = 0; i < JOB_WIRE_MAX_LIST_ENTRIES + overflow; i++) {
      seedJob({ status: "running" }); // pid = DEAD_PID ⇒ each refresh probes it
    }
    const kill = vi.spyOn(process, "kill");

    // Asking for the largest page a caller may ask for; the clamp is what makes
    // that the wire cap and not the 240 seeded here (the DEFAULT page is far
    // smaller — see the paging tests in job-manager-paging.test.ts).
    expect(
      expectJobs(manager.list({ limit: JOB_WIRE_MAX_LIST_ENTRIES })),
    ).toHaveLength(JOB_WIRE_MAX_LIST_ENTRIES);

    expect(kill.mock.calls.length).toBeLessThanOrEqual(JOB_WIRE_MAX_LIST_ENTRIES);
  });

  it("refreshes at most the DEFAULT page when the caller named no limit", async () => {
    // The page a caller actually gets when it does not ask: `list({})` walks 20,
    // not the 240 on disk. This is the case the wire default exists for, so it
    // is the one measured here — the explicit-limit case above proves the clamp.
    const seeded = JOB_LIST_DEFAULT_ENTRIES + 40;
    for (let i = 0; i < seeded; i++) {
      seedJob({ status: "running" }); // pid = DEAD_PID ⇒ each refresh probes it
    }
    const kill = vi.spyOn(process, "kill");

    const reply = manager.list({});

    expect(expectJobs(reply)).toHaveLength(JOB_LIST_DEFAULT_ENTRIES);
    expect(reply.ok && reply.kind === "jobs" ? reply.omitted : undefined).toBe(
      seeded - JOB_LIST_DEFAULT_ENTRIES,
    );
    expect(kill.mock.calls.length).toBeLessThanOrEqual(JOB_LIST_DEFAULT_ENTRIES);
  });

  it("does not re-read finished jobs on every start once a walk has covered them", async () => {
    for (let i = 0; i < 50; i++) {
      seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });
    }
    // One walk observes them all as terminal; a terminal status is final, so the
    // concurrency count never needs to open those records again. The explicit
    // limit is what makes the walk cover all 50 — the default page stops at 20,
    // which is the case the test below measures.
    expectJobs(manager.list({ limit: JOB_WIRE_MAX_LIST_ENTRIES }));

    const readFileSync = vi.spyOn(fs, "readFileSync");
    await startJob({ command: "printf x" });

    const reread = readFileSync.mock.calls
      .map((args) => String(args[0]))
      .filter((target) => target.endsWith("meta.json"));
    expect(reread).toEqual([]);
  });

  it("re-opens exactly the records the default page left unsettled", async () => {
    // The honest cost of the 20-record default: records outside the page are
    // never settled by the walk, so the next start's concurrency count must open
    // them itself — every one of them, and on a fresh agent the whole retention
    // window. Asserted as an exact SET (not a bound) so a regression that either
    // re-opens the settled page or silently stops counting the rest is caught.
    const ids: string[] = [];
    for (let i = 0; i < JOB_LIST_DEFAULT_ENTRIES + 10; i++) {
      ids.push(seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() - (100 - i) }));
    }
    // Newest-first page ⇒ the tail of the series settles, the head does not.
    const paged = expectJobs(manager.list({})).map((job) => job.jobId);
    expect(paged).toHaveLength(JOB_LIST_DEFAULT_ENTRIES);
    const unsettled = ids.filter((jobId) => !paged.includes(jobId));
    expect(unsettled).toHaveLength(10);

    // Which of the SEEDED records a start had to open. (The jobs the test itself
    // starts are alive and legitimately counted, so they are not the subject.)
    const seedsReadBy = async (act: () => Promise<void>): Promise<string[]> => {
      const readFileSync = vi.spyOn(fs, "readFileSync");
      try {
        await act();
        const read = readFileSync.mock.calls
          .map((args) => String(args[0]))
          .filter((target) => target.endsWith("meta.json"))
          .map((target) => path.basename(path.dirname(target)))
          .filter((jobId) => ids.includes(jobId));
        // De-duplicated: a start may open one record twice (the retention sweep
        // and then the concurrency count). WHICH records it had to open is the
        // question here, not how many reads each cost.
        return [...new Set(read)].sort();
      } finally {
        readFileSync.mockRestore();
      }
    };

    // The first start after a default page pays for exactly the records the page
    // did not reach — no more (the 20 it settled are skipped) and no fewer.
    expect(await seedsReadBy(async () => void (await startJob({ command: "printf x" })))).toEqual(
      [...unsettled].sort(),
    );
    // That start settled them too (countRunningJobs refreshes what it opens), so
    // the cost is paid ONCE per manager, not per start — which is the invariant
    // the explicit-limit test above protects, reached here from the default path.
    expect(await seedsReadBy(async () => void (await startJob({ command: "printf x" })))).toEqual([]);

    // A fresh manager — an agent restart — starts from an empty in-memory note
    // and pays for the whole retention window again on its first start, whatever
    // any previous process had walked. That is the standing cost of the 20-record
    // default, and it is bounded by retention, not by the page.
    const restarted = new JobManager({ jobsRoot });
    const afterRestart = await seedsReadBy(async () => {
      expectJob(await restarted.start({ command: "printf x" }));
    });
    expect(afterRestart).toEqual([...ids].sort());
  });
});
