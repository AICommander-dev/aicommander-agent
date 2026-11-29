import {
  metaWrite, procIdentity, describeOnPosix, itOnPosix,
  DEAD_PID, LONG_RUNNING, expectJob, expectJobs,
  expectRefusal, startJob, jobDir, foreignIdentity,
  readMetaFile, readLog, fileSize, waitFor,
  waitForExit, seedJob, gpuLockPath, jobDirNames,
  currentJobFixture, type SeededMeta,
} from "./job-manager-harness.js";
import { describe, it, expect, beforeEach, vi } from "vitest";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { JobError, JobManager } from "../job-manager.js";
import { signalProcessTree } from "../job-process.js";
import { compareProcIdentity, readProcIdentity } from "../proc-identity.js";

let tmpBase: string;
let jobsRoot: string;
let manager: JobManager;
beforeEach(() => {
  ({ tmpBase, jobsRoot, manager } = currentJobFixture());
});

describeOnPosix("durable record", () => {
  it("starts nothing when the record cannot be written", async () => {
    const sentinel = path.join(tmpBase, "should-not-exist");
    metaWrite.fail = (_dir, fileName) => fileName === "meta.json";

    await expect(
      manager.start({ command: `printf x > ${sentinel}`, gpuIndex: 6 }),
    ).rejects.toThrow(JobError);

    // No process (so nothing invisible is running), no lock (so the card is not
    // wedged by a job that does not exist), no directory.
    await new Promise((resolve) => setTimeout(resolve, 250));
    expect(fs.existsSync(sentinel)).toBe(false);
    expect(fs.existsSync(gpuLockPath(6))).toBe(false);
    expect(jobDirNames()).toEqual([]);
  });

  it("stops a job whose pid it could not record", async () => {
    const tickFile = path.join(tmpBase, "ticks-unrecorded");
    fs.writeFileSync(tickFile, "");
    // The record lands, the pid update does not — the moment where a process
    // exists that nothing could ever find or cancel.
    let writes = 0;
    metaWrite.fail = (_dir, fileName) => fileName === "meta.json" && ++writes > 1;

    await expect(
      manager.start({
        command: 'while :; do printf x >> "$AIC_JOB_TICK"; sleep 0.05; done',
        env: { AIC_JOB_TICK: tickFile },
      }),
    ).rejects.toThrow(JobError);

    await new Promise((resolve) => setTimeout(resolve, 400));
    const settled = fileSize(tickFile);
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(fileSize(tickFile)).toBe(settled);
    const leftovers = jobDirNames().map(
      (entry) => `${entry}: ${fs.readdirSync(path.join(jobsRoot, entry)).join(",")}`,
    );
    expect(leftovers).toEqual([]);
  });

  it("leaves a recoverable record when the process never starts", () => {
    // The other ordering: a record whose spawn failed is settled as `unknown` by
    // the next reader, which is why writing first is the safe direction.
    const jobId = seedJob({ status: "running" });
    const summary = expectJob(manager.status({ jobId }));
    expect(summary.status).toBe("unknown");
  });
});

// ── A start that cannot own the process it started ───────────────────────────

describeOnPosix("a start that cannot own its process", () => {
  /**
   * A command that reports its own process-GROUP leader pid, then ignores
   * SIGTERM and keeps writing. Both properties are needed here: the test has to
   * prove the process is genuinely alive DURING the teardown window (so it must
   * survive the SIGTERM the teardown opens with), and it has to be able to kill
   * it by hand afterwards without waiting out KILL_ESCALATION_MS.
   */
  const STUBBORN_TICKER =
    `printf %s "$$" > "$AIC_JOB_PIDFILE"; trap '' TERM; ` +
    `i=0; while [ "$i" -lt 600 ]; do printf x >> "$AIC_JOB_TICK"; i=$((i+1)); sleep 0.05; done`;

  let tickFile: string;
  let pidFile: string;

  beforeEach(() => {
    tickFile = path.join(tmpBase, "ticks-unowned");
    pidFile = path.join(tmpBase, "pid-unowned");
    fs.writeFileSync(tickFile, "");
    fs.writeFileSync(pidFile, "");
    // The identity probe is the only thing between the spawn and the teardown's
    // first SIGTERM, so a probe that returns instantly would have the signal
    // reach the shell before it has run a single line — and the test would be
    // racing sh's startup instead of exercising the teardown. A probe that takes
    // a realistic moment (see the mock) removes the race without touching the
    // behaviour under test: the teardown still signals as soon as it decides to.
    procIdentity.delayMs = 250;
  });

  /** The pid the stubborn ticker wrote down, once it is up. */
  async function orphanPid(): Promise<{ pid: number; identity: string }> {
    await waitFor("the orphaned process to report its pid", () => fileSize(pidFile) > 0);
    const pid = Number(fs.readFileSync(pidFile, "utf8").trim());
    expect(Number.isInteger(pid) && pid > 1).toBe(true);
    const identity = readProcIdentity(pid);
    expect(identity).not.toBeNull();
    return { pid, identity: identity as string };
  }

  function stopOrphan(pid: number, identity: string): void {
    const current = readProcIdentity(pid);
    if (current === null) {
      try {
        process.kill(pid, 0);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ESRCH") return;
        throw err;
      }
      throw new Error(`cannot verify orphan process ${pid} before cleanup`);
    }
    if (compareProcIdentity(identity, current) === "match") signalProcessTree(pid, "SIGKILL");
  }

  /** It is not a zombie: it is still doing work, so its card is still in use. */
  async function expectStillRunning(): Promise<void> {
    const before = fileSize(tickFile);
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(fileSize(tickFile)).toBeGreaterThan(before);
  }

  it("keeps the card reserved when the process identity cannot be captured", async () => {
    // The regression this pins: a null procIdentity used to be persisted while
    // the start REPORTED SUCCESS. On POSIX the very next refresh reads a live pid
    // with no identity as `unverifiable`, settles the job — and settling RELEASES
    // ITS GPU LOCK. A transient /proc or `ps` failure therefore produced an
    // uncancellable orphan AND freed the card, so the next job_start put a second
    // training run on it: the exact OOM the lock exists to prevent.
    procIdentity.fail = true;

    await expect(
      manager.start({
        command: STUBBORN_TICKER,
        gpuIndex: 7,
        env: { AIC_JOB_TICK: tickFile, AIC_JOB_PIDFILE: pidFile },
      }),
    ).rejects.toThrow(/identify/i);

    // The probe recovers immediately — the point is that the START does not.
    procIdentity.fail = false;
    const { pid, identity } = await orphanPid();
    try {
      await expectStillRunning();

      // The card stays reserved for as long as that process lives…
      expect(fs.existsSync(gpuLockPath(7))).toBe(true);
      expect(jobDirNames()).toHaveLength(1);
      const refusal = expectRefusal(await manager.start({ command: "printf second", gpuIndex: 7 }));
      expect(refusal.reason).toBe("gpu_busy");
      expect(refusal.heldBy).toBe(fs.readFileSync(gpuLockPath(7), "utf8"));
      await expectStillRunning();

      // …and only until it is gone: the reservation is held, not leaked.
      stopOrphan(pid, identity);
      await waitFor("the card to be released once the process is gone", () => !fs.existsSync(gpuLockPath(7)));
      await waitFor("the job directory to be cleaned up", () => jobDirNames().length === 0);
    } finally {
      stopOrphan(pid, identity);
    }
  });

  it("holds the record and the card until a process it could not record is gone", async () => {
    // The other half of the same question. When the post-spawn pid write fails
    // the process is signalled, but signalling is not instantaneous — a job that
    // ignores SIGTERM lives until the KILL_ESCALATION_MS escalation. Releasing
    // the lock and deleting the directory at signal time left a live process with
    // NEITHER a record NOR a reservation, so a concurrent job_start could take the
    // same card out from under it.
    let writes = 0;
    metaWrite.fail = (_dir, fileName) => fileName === "meta.json" && ++writes > 1;

    await expect(
      manager.start({
        command: STUBBORN_TICKER,
        gpuIndex: 8,
        env: { AIC_JOB_TICK: tickFile, AIC_JOB_PIDFILE: pidFile },
      }),
    ).rejects.toThrow(JobError);
    // The disk is healthy again; the process from the failed start is not.
    metaWrite.fail = null;

    const { pid, identity } = await orphanPid();
    try {
      await expectStillRunning();

      expect(jobDirNames()).toHaveLength(1);
      expect(fs.existsSync(gpuLockPath(8))).toBe(true);
      const refusal = expectRefusal(await manager.start({ command: "printf second", gpuIndex: 8 }));
      expect(refusal.reason).toBe("gpu_busy");
      await expectStillRunning();

      stopOrphan(pid, identity);
      await waitFor("the card to be released once the process is gone", () => !fs.existsSync(gpuLockPath(8)));
      await waitFor("the job directory to be cleaned up", () => jobDirNames().length === 0);
    } finally {
      stopOrphan(pid, identity);
    }
  });

  it("keeps a mid-retirement process's card across an agent RESTART", async () => {
    // Mechanism B: retiringJobs is memory, and the escalation it guards outlives
    // this process. An agent restarted between the SIGTERM and the child's exit
    // used to read a record saying `running` with `pid: null` — the pid write is
    // exactly what failed — settle it `unknown` and release the card while the
    // child was still ignoring SIGTERM. Same double-booked GPU as mechanism A,
    // reached from the other end.
    //
    // One failed write, not a dead disk: the retirement path gets to write the
    // pid and its marker down, which is what makes the fact survive us.
    let writes = 0;
    metaWrite.fail = (_dir, fileName) => fileName === "meta.json" && ++writes === 2;

    await expect(
      manager.start({
        command: STUBBORN_TICKER,
        gpuIndex: 11,
        env: { AIC_JOB_TICK: tickFile, AIC_JOB_PIDFILE: pidFile },
      }),
    ).rejects.toThrow(JobError);
    metaWrite.fail = null;

    const { pid, identity } = await orphanPid();
    try {
      await expectStillRunning();

      // The durable half of retiringJobs: the fact, and the pid that makes it
      // checkable by an agent that never saw the spawn.
      const [jobId] = jobDirNames();
      expect(jobId).toBeTruthy();
      const persisted = readMetaFile(jobId);
      expect(persisted.retiring).toBe(true);
      expect(persisted.pid).toBe(pid);

      // The restart itself: a fresh manager over the same root, with no child
      // handle and an empty retiringJobs.
      const restarted = new JobManager({ jobsRoot });
      restarted.recover();

      expect(fs.existsSync(jobDir(jobId))).toBe(true);
      expect(fs.existsSync(gpuLockPath(11))).toBe(true);
      const refusal = expectRefusal(await restarted.start({ command: "printf second", gpuIndex: 11 }));
      expect(refusal.reason).toBe("gpu_busy");
      await expectStillRunning();

      stopOrphan(pid, identity);
      await waitFor("the card to be released once the process is gone", () => {
        expectJobs(restarted.list({}));
        return !fs.existsSync(gpuLockPath(11));
      });
    } finally {
      stopOrphan(pid, identity);
    }
  });

  it("still starts normally when the process ended before we could write it down", async () => {
    // `gone` is not `unverifiable`: a job that finished during the start leaves
    // nothing running and no card held, so it must still be a successful start
    // that settles from its exit file — not a retired orphan.
    const started = await startJob({ command: "printf quick", gpuIndex: 9 });
    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(0);
    expect(fs.existsSync(gpuLockPath(9))).toBe(false);
  });
});

// ── A live process we cannot vouch for ───────────────────────────────────────

describeOnPosix("a live process we cannot vouch for", () => {
  /** Ticks while it lives and dies on SIGTERM, so cancel can be observed working. */
  const TICKER = 'while :; do printf x >> "$AIC_JOB_TICK"; sleep 0.05; done';

  let tickFile: string;

  beforeEach(() => {
    tickFile = path.join(tmpBase, "ticks-unvouched");
    fs.writeFileSync(tickFile, "");
  });

  /** It is not a zombie: it is still doing work, so its card is still in use. */
  async function expectStillTicking(): Promise<void> {
    const before = fileSize(tickFile);
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(fileSize(tickFile)).toBeGreaterThan(before);
  }

  it("holds a running job whose identity probe fails transiently", async () => {
    // Mechanism A. `verifyJobProcess` has three answers and `unverifiable` used
    // to be folded into the terminal one on POSIX: kill(pid, 0) succeeds, the
    // start-time probe momentarily does not (EMFILE, a fork that failed, a /proc
    // or `ps` hiccup — what a loaded GPU box produces), and refresh settled the
    // job. Settling releases the GPU lock, so an ordinary job_status poll freed
    // the card under a live training run, the next job_start was granted the same
    // GPU, and two runs collided in the OOM the lock exists to prevent. The job
    // was also terminal by then, so cancel would not signal it: the first run
    // could no longer be stopped through the API either.
    const started = await startJob({ command: TICKER, gpuIndex: 10, env: { AIC_JOB_TICK: tickFile } });
    await waitFor("the ticker to start writing", () => fileSize(tickFile) > 0);
    // Captured at spawn, so this job IS identifiable — until the probe goes dark.
    expect(readMetaFile(started.jobId).procIdentity).toBeTruthy();

    procIdentity.fail = true;

    // Poll it exactly as a caller tailing a training run does.
    const polled = expectJob(manager.status({ jobId: started.jobId }));
    expect(polled.status).toBe("running");
    expect(polled.exitCode).toBeNull();
    expect(polled.endedAt).toBeNull();
    expect(expectJobs(manager.list({ status: "running" })).map((job) => job.jobId)).toEqual([
      started.jobId,
    ]);
    // Nothing was written down as finished, either.
    expect(readMetaFile(started.jobId).status).toBe("running");
    expect(readMetaFile(started.jobId).endedAt).toBeNull();

    // The card is still ours, so nothing else can be put on it.
    expect(fs.existsSync(gpuLockPath(10))).toBe(true);
    const refusal = expectRefusal(await manager.start({ command: "printf second", gpuIndex: 10 }));
    expect(refusal.reason).toBe("gpu_busy");
    expect(refusal.heldBy).toBe(started.jobId);
    await expectStillTicking();

    // And the job is still cancellable — the half a settled record destroyed,
    // since cancel does not signal a job it has already called terminal.
    procIdentity.fail = false;
    expect(expectJob(manager.cancel({ jobId: started.jobId })).status).toBe("running");
    await waitFor(
      "the cancelled job to reach a terminal state",
      () => expectJob(manager.status({ jobId: started.jobId })).status !== "running",
    );
    const atCancel = fileSize(tickFile);
    await new Promise((resolve) => setTimeout(resolve, 250));
    expect(fileSize(tickFile)).toBe(atCancel);

    // The hold ends the moment the pid does: the card is not stranded.
    expect(fs.existsSync(gpuLockPath(10))).toBe(false);
  });

  it("releases a retired job's card once its process is gone, with no handle to watch it", async () => {
    // The exit from the durable hold of mechanism B, on the side where nothing
    // can be observed directly: this is what an agent that restarted mid-stop
    // sees — a `retiring` record, a pid it never spawned, and no identity to
    // compare (the case that made us retire in the first place). It must hold the
    // card while that pid is alive and let go the moment it is not, or the
    // fail-closed answer would be a card stranded forever.
    const orphan = spawn("sleep", ["30"], { detached: true, stdio: "ignore" });
    orphan.unref();
    const pid = orphan.pid as number;
    expect(Number.isInteger(pid)).toBe(true);

    const jobId = seedJob({ status: "running", retiring: true, pid, procIdentity: null, gpuIndex: 12 });
    fs.writeFileSync(gpuLockPath(12), jobId);

    const restarted = new JobManager({ jobsRoot });
    restarted.recover();

    // Held: a live pid we cannot name is not an ended job, and recovery's stale
    // lock reaper must not take the card either.
    expect(expectJob(restarted.status({ jobId })).status).toBe("running");
    expect(fs.existsSync(gpuLockPath(12))).toBe(true);

    orphan.kill("SIGKILL");
    await waitFor("the orphan to be gone", () => {
      try {
        process.kill(pid, 0);
        return false;
      } catch {
        return true;
      }
    });

    // Now it is decidable — and a retired start is not a job that ended: its
    // caller was already told the start failed, so the record goes with the card
    // rather than lingering as a phantom nobody ever started.
    expect(expectJob(restarted.status({ jobId })).status).not.toBe("running");
    expect(fs.existsSync(gpuLockPath(12))).toBe(false);
    expect(fs.existsSync(jobDir(jobId))).toBe(false);
  });
});

// ── Liveness-probe errno routing ─────────────────────────────────────────────

describe("liveness-probe errno routing", () => {
  // The regression this group pins: verifyJobProcess's kill(pid, 0) catch used
  // to return a confident "gone" for EVERY errno. Right for ESRCH; wrong for
  // EPERM, which means the process EXISTS and we merely may not signal it — the
  // shape an agent started as a lesser user against a root service's jobs root
  // sees for every live root-owned job. "gone" settles the job, and settling
  // releases its GPU lock, so a second training run could take a card the first
  // was still on. The kill is only a liveness gate; the identity comparison is
  // the authority — so EPERM must fall through to it, and an errno that proves
  // neither presence nor absence must hold, never guess.
  //
  // Everything here is simulated: the errno is thrown by a mock (so no test
  // depends on the running user or platform being able to provoke a real
  // EPERM), the pid can never name a live process, and identities are seeded
  // canonical tokens compared by pure code.

  /** A ticks-kind canonical token, valid on every platform's comparator. */
  const OUR_IDENTITY = "424242";

  /** The GPU index every seeded job in this group reserves. */
  const GPU = 3;

  /**
   * Make kill(<pid>, 0) throw the given errno, shaped exactly as Node throws
   * it — an Error carrying `code`/`errno`/`syscall` (verified against a real
   * ESRCH and a real EPERM), or a bare Error when `code` is null. Every other
   * (pid, signal) pair falls through to the real kill, so cleanup and any
   * unrelated process traffic stay untouched. Returns the spy so a test can
   * assert what WAS signalled.
   */
  function mockKillErrno(pid: number, code: string | null) {
    const realKill = process.kill.bind(process);
    return vi.spyOn(process, "kill").mockImplementation(((
      target: number,
      signal?: string | number,
    ): true => {
      if (target === pid && signal === 0) {
        const err = new Error(code === null ? "kill failed" : `kill ${code}`);
        if (code !== null) Object.assign(err, { code, errno: -1, syscall: "kill" });
        throw err;
      }
      return realKill(target, signal as NodeJS.Signals);
    }) as typeof process.kill);
  }

  /** Seed a running job holding GPU `GPU`, lock file and all. */
  function seedGpuJob(overrides: Partial<SeededMeta> = {}): string {
    const jobId = seedJob({
      status: "running",
      gpuIndex: GPU,
      pid: DEAD_PID,
      procIdentity: OUR_IDENTITY,
      ...overrides,
    });
    fs.writeFileSync(gpuLockPath(GPU), jobId);
    return jobId;
  }

  it("EPERM on a pid whose identity still matches holds the job and its lock", async () => {
    procIdentity.override = () => OUR_IDENTITY;
    const jobId = seedGpuJob();
    mockKillErrno(DEAD_PID, "EPERM");

    // Poll it exactly as a caller tailing a training run does.
    const polled = expectJob(manager.status({ jobId }));
    expect(polled.status).toBe("running");
    expect(polled.endedAt).toBeNull();
    // Nothing was written down as finished, either.
    expect(readMetaFile(jobId).status).toBe("running");

    // The lock FILE is the thing that matters: settling deletes it, and then a
    // second job_start is granted the same card under a live run.
    expect(fs.existsSync(gpuLockPath(GPU))).toBe(true);
    const refusal = expectRefusal(await manager.start({ command: "printf second", gpuIndex: GPU }));
    expect(refusal.reason).toBe("gpu_busy");
    expect(refusal.heldBy).toBe(jobId);
  });

  // The proof that the verdict is `ours` and not the weaker `unverifiable` hold
  // is what cancel SIGNALS, and that is the one assertion in this group whose
  // shape is platform-specific: POSIX signals the process GROUP (negative pid)
  // through process.kill, which the spy sees, while Windows shells out to
  // taskkill, which it cannot. Hence the guard — the rest of the group stays
  // platform-neutral by design.
  itOnPosix("EPERM on a matching identity keeps the job cancellable", () => {
    procIdentity.override = () => OUR_IDENTITY;
    const jobId = seedGpuJob();
    const kill = mockKillErrno(DEAD_PID, "EPERM");

    expect(expectJob(manager.status({ jobId })).status).toBe("running");
    expectJob(manager.cancel({ jobId }));
    expect(kill.mock.calls.some(([pid, signal]) => pid === -DEAD_PID && signal === "SIGTERM")).toBe(
      true,
    );
  });

  it("EPERM on a pid recycled onto someone else's process still settles and frees the card", () => {
    // The direction that must not over-tighten: EPERM establishes only
    // LIVENESS, and the identity check keeps its authority to say this live
    // process is not ours — a genuinely stale record must not strand its card.
    procIdentity.override = () => foreignIdentity(OUR_IDENTITY);
    const jobId = seedGpuJob();
    mockKillErrno(DEAD_PID, "EPERM");

    expect(expectJob(manager.status({ jobId })).status).toBe("unknown");
    expect(fs.existsSync(gpuLockPath(GPU))).toBe(false);
  });

  it("EPERM with an identity probe that cannot answer holds the job and the lock", () => {
    // A live pid we may not signal AND cannot read (Windows without query
    // rights on another user's process) is an open question, and open
    // questions hold — the posture refresh takes for every live pid.
    procIdentity.fail = true;
    const jobId = seedGpuJob();
    mockKillErrno(DEAD_PID, "EPERM");

    expect(expectJob(manager.status({ jobId })).status).toBe("running");
    expect(fs.existsSync(gpuLockPath(GPU))).toBe(true);
  });

  it("ESRCH still ends the job and releases the card", () => {
    // Absence is the one thing the gate may conclude alone; routing it into a
    // hold would strand every dead job's card behind an unanswerable question.
    const jobId = seedGpuJob();
    mockKillErrno(DEAD_PID, "ESRCH");

    expect(expectJob(manager.status({ jobId })).status).toBe("unknown");
    expect(fs.existsSync(gpuLockPath(GPU))).toBe(false);
  });

  it("an unknown errno holds rather than settling", () => {
    // EINVAL proves neither presence nor absence, so it must not become the
    // "gone" that releases a lock — nor is it the EPERM that proves liveness.
    const jobId = seedGpuJob();
    mockKillErrno(DEAD_PID, "EINVAL");

    expect(expectJob(manager.status({ jobId })).status).toBe("running");
    expect(fs.existsSync(gpuLockPath(GPU))).toBe(true);
  });

  it("an error with no usable code holds rather than settling", () => {
    const jobId = seedGpuJob();
    mockKillErrno(DEAD_PID, null);

    expect(expectJob(manager.status({ jobId })).status).toBe("running");
    expect(fs.existsSync(gpuLockPath(GPU))).toBe(true);
  });
});

// ── jobId validation ─────────────────────────────────────────────────────────

describe("jobId validation", () => {
  const BAD_IDS = [
    "../../etc/passwd",
    "..",
    "../",
    "",
    "/etc/passwd",
    path.join(os.tmpdir(), "escape"),
    "0123456789abcde", // 15 chars
    "0123456789abcdef0", // 17 chars
    "0123456789ABCDEF", // uppercase is not our alphabet
    "0123456789abcde/",
    "00000000000000zz",
    "..%2f..%2fetc%2fpasswd",
  ];

  it("refuses every non-16-hex jobId as not_found rather than throwing", () => {
    for (const jobId of BAD_IDS) {
      for (const call of [
        () => manager.status({ jobId }),
        () => manager.logs({ jobId }),
        () => manager.cancel({ jobId }),
      ]) {
        expect(call).not.toThrow();
        const refusal = expectRefusal(call());
        expect(refusal.reason).toBe("not_found");
        // The caller's id is never echoed back — it is untrusted text heading
        // for an LLM's context — and the reply is byte-identical for every bad id.
        expect(refusal.message).toBe("No such job on this machine.");
        if (jobId !== "") expect(JSON.stringify(refusal)).not.toContain(jobId);
      }
    }
  });

  it("refuses a jobId that is not a string at all", () => {
    const notStrings: unknown[] = [undefined, null, 42, { jobId: "x" }, ["0123456789abcdef"]];
    for (const jobId of notStrings) {
      const refusal = expectRefusal(manager.status({ jobId } as { jobId: string }));
      expect(refusal.reason).toBe("not_found");
    }
  });

  it("gives an unknown-but-well-formed jobId the same answer as a malformed one", () => {
    const unknown = expectRefusal(manager.status({ jobId: "0123456789abcdef" }));
    const malformed = expectRefusal(manager.status({ jobId: "../../etc/passwd" }));
    expect(unknown).toEqual(malformed);
  });

  it("never touches the filesystem outside the jobs root for a traversal attempt", () => {
    const readFileSync = vi.spyOn(fs, "readFileSync");
    const statSync = vi.spyOn(fs, "statSync");
    const openSync = vi.spyOn(fs, "openSync");

    // Synchronous throughout, so nothing else can interleave into the spies.
    for (const jobId of BAD_IDS) {
      manager.status({ jobId });
      manager.logs({ jobId, offsetBytes: 0 });
      manager.cancel({ jobId });
    }

    const touched = [...readFileSync.mock.calls, ...statSync.mock.calls, ...openSync.mock.calls]
      .map((args) => args[0])
      .filter((target): target is string => typeof target === "string");
    // Validation happens BEFORE any path join, so there should be no filesystem
    // traffic at all; assert the escape explicitly so a future refactor that
    // reorders the check fails here.
    expect(touched).toEqual([]);
    expect(touched.some((target) => target.includes("passwd"))).toBe(false);
  });

  it("ignores a meta.json whose recorded jobId does not match its directory", () => {
    const jobId = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });
    const meta = readMetaFile(jobId);
    fs.writeFileSync(
      path.join(jobDir(jobId), "meta.json"),
      JSON.stringify({ ...meta, jobId: "ffffffffffffffff" }, null, 2),
    );
    expect(expectRefusal(manager.status({ jobId })).reason).toBe("not_found");
  });
});

// ── GPU lock ─────────────────────────────────────────────────────────────────

describeOnPosix("GPU lock", () => {
  it("reserves the card and exposes it to the job as CUDA_VISIBLE_DEVICES", async () => {
    const started = await startJob({ command: 'printf %s "$CUDA_VISIBLE_DEVICES"', gpuIndex: 2 });
    expect(started.gpuIndex).toBe(2);
    expect(fs.readFileSync(gpuLockPath(2), "utf8")).toBe(started.jobId);

    await waitForExit(started.jobId);
    expect(readLog(started.jobId)).toBe("2");
  });

  it("overrides a caller-supplied CUDA_VISIBLE_DEVICES with the reserved card", async () => {
    const started = await startJob({
      command: 'printf %s "$CUDA_VISIBLE_DEVICES"',
      gpuIndex: 1,
      env: { CUDA_VISIBLE_DEVICES: "7" },
    });
    await waitForExit(started.jobId);
    // The lock is what makes exclusivity meaningful, so it wins.
    expect(readLog(started.jobId)).toBe("1");
  });

  it("refuses a second job on the same card with gpu_busy and the holder's id", async () => {
    const holder = await startJob({ command: LONG_RUNNING, gpuIndex: 0 });
    const before = fs.readdirSync(jobsRoot).length;

    const refusal = expectRefusal(await manager.start({ command: "printf second", gpuIndex: 0 }));
    expect(refusal.reason).toBe("gpu_busy");
    expect(refusal.heldBy).toBe(holder.jobId);
    // The refused start must not leave a job directory behind.
    expect(fs.readdirSync(jobsRoot).length).toBe(before);
    expect(expectJobs(manager.list({}))).toHaveLength(1);
  });

  it("allows a different card while one is held", async () => {
    await startJob({ command: LONG_RUNNING, gpuIndex: 0 });
    const other = await startJob({ command: LONG_RUNNING, gpuIndex: 1 });
    expect(other.gpuIndex).toBe(1);
    expect(fs.existsSync(gpuLockPath(1))).toBe(true);
  });

  it("releases the lock as soon as the job is observed to have ended", async () => {
    const started = await startJob({ command: "printf done", gpuIndex: 3 });
    expect(fs.existsSync(gpuLockPath(3))).toBe(true);

    await waitForExit(started.jobId);
    expect(expectJob(manager.status({ jobId: started.jobId })).status).toBe("exited");
    expect(fs.existsSync(gpuLockPath(3))).toBe(false);
  });

  it("frees the card on cancel, without waiting for anyone to poll the job", async () => {
    // A cancelled training run must not hold a GPU hostage until some later
    // status call happens to settle it — the next job asks for the same card.
    const started = await startJob({ command: LONG_RUNNING, gpuIndex: 2 });
    expect(fs.existsSync(gpuLockPath(2))).toBe(true);

    manager.cancel({ jobId: started.jobId });

    await waitFor("the cancelled job's card to be released", () => !fs.existsSync(gpuLockPath(2)));
    // And it really is free: the same card can be reserved again straight away.
    expect((await startJob({ command: LONG_RUNNING, gpuIndex: 2 })).gpuIndex).toBe(2);
  });

  it("reaps a stale lock during startup recovery but keeps a live holder's", async () => {
    const live = await startJob({ command: LONG_RUNNING, gpuIndex: 0 });
    // Holder finished while the agent was down.
    const finished = seedJob({ status: "running", gpuIndex: 1, exit: "0" });
    fs.writeFileSync(gpuLockPath(1), finished);
    // Holder's directory is gone entirely (pruned, or a truncated write).
    fs.writeFileSync(gpuLockPath(2), "aaaaaaaaaaaaaaaa");
    // Not even a job id.
    fs.writeFileSync(gpuLockPath(3), "garbage");

    new JobManager({ jobsRoot }).recover();

    expect(fs.existsSync(gpuLockPath(0))).toBe(true);
    expect(fs.readFileSync(gpuLockPath(0), "utf8")).toBe(live.jobId);
    expect(fs.existsSync(gpuLockPath(1))).toBe(false);
    expect(fs.existsSync(gpuLockPath(2))).toBe(false);
    expect(fs.existsSync(gpuLockPath(3))).toBe(false);
  });

  it("reaps a stale lock on acquisition so one crash cannot wedge a card", async () => {
    // No recovery pass — a lock left by a job that no longer exists must not
    // block the very next start.
    fs.mkdirSync(jobsRoot, { recursive: true });
    fs.writeFileSync(gpuLockPath(4), "bbbbbbbbbbbbbbbb");

    const started = await startJob({ command: LONG_RUNNING, gpuIndex: 4 });
    expect(fs.readFileSync(gpuLockPath(4), "utf8")).toBe(started.jobId);
  });

  it("never steals a lock held by another job when settling", async () => {
    const first = await startJob({ command: "printf done", gpuIndex: 5 });
    // Simulate a hand-off: someone else now holds the card.
    fs.writeFileSync(gpuLockPath(5), "cccccccccccccccc");

    await waitForExit(first.jobId);
    expect(expectJob(manager.status({ jobId: first.jobId })).status).toBe("exited");
    expect(fs.readFileSync(gpuLockPath(5), "utf8")).toBe("cccccccccccccccc");
  });

  it("refuses an implausible gpuIndex as invalid_request, never dropping the field", async () => {
    // An index that cannot name a card is a fault in the request, so it comes back
    // structured (→ 400) rather than as a machine error. What must NOT happen is
    // the field being silently dropped: that would start an unreserved GPU job,
    // the exact OOM collision the lock exists to prevent.
    for (const gpuIndex of [-1, 1.5, 4_096, Number.NaN, Number.POSITIVE_INFINITY]) {
      const refusal = expectRefusal(await manager.start({ command: "printf x", gpuIndex }));
      expect(refusal.reason, `gpuIndex=${gpuIndex}`).toBe("invalid_request");
      expect(refusal.message).toMatch(/gpu_index/);
    }
    expect(
      expectRefusal(await manager.start({ command: "printf x", gpuIndex: "0" as unknown as number }))
        .reason,
    ).toBe("invalid_request");
    // A rejected index must not create a lock file namespace entry.
    expect(fs.existsSync(jobsRoot) ? fs.readdirSync(jobsRoot) : []).toEqual([]);
  });
});

// ── GPU lock reaping when the disk will not answer ───────────────────────────

describeOnPosix("GPU lock reaping when the disk will not answer", () => {
  /** The failure shape of a loaded box: the file is there, the read is refused. */
  function emfile(): NodeJS.ErrnoException {
    return Object.assign(new Error("EMFILE: too many open files"), { code: "EMFILE" });
  }

  /** Make reads of paths containing `needle` fail like a loaded box; pass the rest through. */
  function failReadsOf(needle: string): void {
    const realRead = fs.readFileSync.bind(fs) as typeof fs.readFileSync;
    vi.spyOn(fs, "readFileSync").mockImplementation(((target: unknown, ...rest: unknown[]) => {
      if (typeof target === "string" && target.includes(needle)) throw emfile();
      return realRead(target as never, ...(rest as never[]));
    }) as never);
  }

  it("does not reap a holder whose record EXISTS but cannot be read — while still reaping a provably absent one", () => {
    // Defect path 5. Lock reaping never goes through settle(), so none of the
    // fail-closed guards there cover it: it used to fold ANY readMeta failure
    // into "the holder is not running" and take the card. An EMFILE or EIO on a
    // loaded box — precisely when a training run is on the GPU — therefore
    // freed a live job's lock and double-booked the card. The two misses are
    // now distinct: a record that provably is not there is evidence (reap, or
    // one crash strands a card forever), a record that would not READ is not
    // (hold, and re-ask on the next recovery).
    const holder = seedJob({ status: "running", pid: process.pid, gpuIndex: 14 });
    fs.writeFileSync(gpuLockPath(14), holder);
    // A lock whose holder's directory is genuinely gone (pruned, or a crash
    // before the record landed) — the reap that must KEEP working.
    fs.writeFileSync(gpuLockPath(15), "aaaaaaaaaaaaaaaa");

    failReadsOf(path.join(holder, "meta.json"));
    new JobManager({ jobsRoot }).recover();

    expect(fs.existsSync(gpuLockPath(14))).toBe(true);
    expect(fs.readFileSync(gpuLockPath(14), "utf8")).toBe(holder);
    expect(fs.existsSync(gpuLockPath(15))).toBe(false);
  });

  it("answers gpu_busy instead of stealing the lock when the holder's record cannot be read", async () => {
    // The same third answer on the acquisition path: a start racing the failure
    // used to reap the unreadable holder's lock, retry, WIN the card, and put a
    // second run on it. It must refuse instead — the caller polls and retries,
    // which is exactly what gpu_busy means.
    const holder = seedJob({ status: "running", pid: process.pid, gpuIndex: 14 });
    fs.writeFileSync(gpuLockPath(14), holder);

    failReadsOf(path.join(holder, "meta.json"));
    const refusal = expectRefusal(await manager.start({ command: "printf second", gpuIndex: 14 }));

    expect(refusal.reason).toBe("gpu_busy");
    expect(refusal.heldBy).toBe(holder);
    expect(fs.readFileSync(gpuLockPath(14), "utf8")).toBe(holder);
    // And the refused start left nothing behind.
    expect(jobDirNames()).toEqual([holder]);
  });

  it("holds a lock FILE that itself cannot be read, on recovery and on acquisition", async () => {
    // The same class one layer down: the lock's own read failing says nothing
    // about the reservation it records, so neither the startup reaper nor a
    // racing start may treat it as free.
    const holder = seedJob({ status: "running", pid: process.pid, gpuIndex: 16 });
    fs.writeFileSync(gpuLockPath(16), holder);

    failReadsOf("gpu-16.lock");
    new JobManager({ jobsRoot }).recover();
    expect(fs.existsSync(gpuLockPath(16))).toBe(true);

    const refusal = expectRefusal(await manager.start({ command: "printf second", gpuIndex: 16 }));
    expect(refusal.reason).toBe("gpu_busy");
    expect(fs.existsSync(gpuLockPath(16))).toBe(true);
  });
});
