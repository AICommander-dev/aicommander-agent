import {
  describeOnPosix, LONG_RUNNING, expectJob, expectJobs,
  expectLogs, expectRefusal, startJob, jobDir,
  readMetaFile, logPath, exitPath, readAt,
  fileSize, inflateLog, expectServedWithinCap, waitFor,
  waitForExit, seedJob, currentJobFixture, type SeededMeta,
} from "./job-manager-harness.js";
import { describe, it, expect, beforeEach, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  JOB_ID_PATTERN, JOB_LOGS_DEFAULT_TAIL_LINES, JOB_LOGS_MAX_SLICE_BYTES, JOB_MAX_CONCURRENT,
  JOB_MAX_GPU_INDEX, JOB_MAX_LOG_BYTES, JOB_WIRE_MAX_COMMAND_CHARS, JOB_WIRE_MAX_NAME_CHARS,
  KILL_ESCALATION_MS, MAX_EPOCH_MS,
} from "@aicommander/protocol";
import type { JobLogs, JobRpcResult, JobSummary } from "@aicommander/protocol";
import { JobManager } from "../job-manager.js";

let tmpBase: string;
let jobsRoot: string;
let manager: JobManager;
beforeEach(() => {
  ({ tmpBase, jobsRoot, manager } = currentJobFixture());
});

describe("log slicing", () => {
  /** A settled job with an exact log body — no process, so no timing at all. */
  function seedLoggedJob(log: string | Buffer, extra: Partial<SeededMeta> = {}): string {
    return seedJob({ status: "exited", exitCode: 0, endedAt: Date.now(), log, ...extra });
  }

  function lines(count: number): string {
    return Array.from({ length: count }, (_, i) => `line-${i}`).join("\n") + "\n";
  }

  function decode(logs: JobLogs): string {
    return Buffer.from(logs.chunk, "base64").toString("utf8");
  }

  it("tails JOB_LOGS_DEFAULT_TAIL_LINES lines when no range is given", () => {
    const body = lines(500);
    const jobId = seedLoggedJob(body);

    const logs = expectLogs(manager.logs({ jobId }));
    const text = decode(logs);
    const returned = text.split("\n").filter((line) => line !== "");
    expect(returned).toHaveLength(JOB_LOGS_DEFAULT_TAIL_LINES);
    expect(returned[0]).toBe(`line-${500 - JOB_LOGS_DEFAULT_TAIL_LINES}`);
    expect(returned[returned.length - 1]).toBe("line-499");
    expect(logs.offsetBytes).toBe(Buffer.byteLength(body) - Buffer.byteLength(text));
    expect(logs.eof).toBe(true);
    expect(logs.truncated).toBe(false);
    expect(logs.jobId).toBe(jobId);
  });

  it("honours an explicit tailLines", () => {
    const jobId = seedLoggedJob(lines(50));
    const text = decode(expectLogs(manager.logs({ jobId, tailLines: 3 })));
    expect(text).toBe("line-47\nline-48\nline-49\n");
  });

  it("returns the whole log when it holds fewer lines than requested", () => {
    const body = lines(4);
    const jobId = seedLoggedJob(body);
    const logs = expectLogs(manager.logs({ jobId, tailLines: 999 }));
    expect(decode(logs)).toBe(body);
    expect(logs.offsetBytes).toBe(0);
    expect(logs.eof).toBe(true);
  });

  it("falls back to the default tail for a nonsensical tailLines", () => {
    const jobId = seedLoggedJob(lines(500));
    for (const tailLines of [0, -5, Number.NaN, 1.5]) {
      const returned = decode(expectLogs(manager.logs({ jobId, tailLines })))
        .split("\n")
        .filter((line) => line !== "");
      // 1.5 floors to 1; the rest are unusable and fall back to the default.
      expect(returned.length).toBe(tailLines === 1.5 ? 1 : JOB_LOGS_DEFAULT_TAIL_LINES);
    }
  });

  it("pages forward through a log with offsetBytes/nextOffsetBytes", () => {
    const body = lines(200);
    const jobId = seedLoggedJob(body);
    const total = Buffer.byteLength(body);

    let offset = 0;
    let assembled = "";
    let pages = 0;
    for (;;) {
      const logs = expectLogs(manager.logs({ jobId, offsetBytes: offset, maxBytes: 100 }));
      expect(logs.offsetBytes).toBe(offset);
      assembled += decode(logs);
      pages++;
      if (logs.eof) {
        expect(logs.nextOffsetBytes).toBe(total);
        break;
      }
      expect(logs.nextOffsetBytes).toBeGreaterThan(offset);
      offset = logs.nextOffsetBytes;
      if (pages > 200) throw new Error("pagination did not terminate");
    }
    expect(assembled).toBe(body);
    expect(pages).toBeGreaterThan(1); // it really did paginate
  });

  it("reports eof only once the reader has caught up with the end", () => {
    const jobId = seedLoggedJob("a".repeat(1_000));
    const first = expectLogs(manager.logs({ jobId, offsetBytes: 0, maxBytes: 400 }));
    expect(first.eof).toBe(false);
    expect(first.nextOffsetBytes).toBe(400);
    const last = expectLogs(manager.logs({ jobId, offsetBytes: 600, maxBytes: 400 }));
    expect(last.eof).toBe(true);
    expect(last.nextOffsetBytes).toBe(1_000);
  });

  it("clamps a slice to JOB_LOGS_MAX_SLICE_BYTES however large maxBytes is", () => {
    const body = Buffer.alloc(JOB_LOGS_MAX_SLICE_BYTES + 50_000, 0x61);
    const jobId = seedLoggedJob(body);

    const logs = expectLogs(manager.logs({ jobId, offsetBytes: 0, maxBytes: 10_000_000 }));
    expect(Buffer.from(logs.chunk, "base64")).toHaveLength(JOB_LOGS_MAX_SLICE_BYTES);
    expect(logs.eof).toBe(false);
    expect(logs.nextOffsetBytes).toBe(JOB_LOGS_MAX_SLICE_BYTES);
  });

  it("clamps a tail-mode slice too, even for one enormous line", () => {
    // A single line longer than the slice cap must still return a slice-sized
    // tail rather than nothing.
    const body = Buffer.alloc(JOB_LOGS_MAX_SLICE_BYTES + 50_000, 0x62);
    const jobId = seedLoggedJob(body);
    const logs = expectLogs(manager.logs({ jobId }));
    expect(Buffer.from(logs.chunk, "base64")).toHaveLength(JOB_LOGS_MAX_SLICE_BYTES);
    expect(logs.eof).toBe(true);
  });

  it("lets maxBytes only shrink the slice", async () => {
    const jobId = seedLoggedJob("x".repeat(5_000));
    expect(Buffer.from(expectLogs(manager.logs({ jobId, offsetBytes: 0, maxBytes: 64 })).chunk, "base64"))
      .toHaveLength(64);
  });

  it("round-trips arbitrary bytes through base64", async () => {
    const binary = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    const jobId = seedLoggedJob(binary);
    const logs = expectLogs(manager.logs({ jobId, offsetBytes: 0 }));
    expect(Buffer.from(logs.chunk, "base64").equals(binary)).toBe(true);
  });

  it("clamps an offset past the end to the end and reports eof", async () => {
    const jobId = seedLoggedJob("12345");
    const logs = expectLogs(manager.logs({ jobId, offsetBytes: 10_000 }));
    expect(logs.chunk).toBe("");
    expect(logs.offsetBytes).toBe(5);
    expect(logs.nextOffsetBytes).toBe(5);
    expect(logs.eof).toBe(true);
  });

  it("returns an empty slice for a job that produced no output at all", async () => {
    const jobId = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });
    const logs = expectLogs(manager.logs({ jobId }));
    expect(logs.chunk).toBe("");
    expect(logs.offsetBytes).toBe(0);
    expect(logs.eof).toBe(true);
  });

  it("follows a growing log across calls", async () => {
    const jobId = seedLoggedJob("first\n");
    const first = expectLogs(manager.logs({ jobId, offsetBytes: 0 }));
    expect(first.eof).toBe(true);

    fs.appendFileSync(logPath(jobId), "second\n");
    const next = expectLogs(manager.logs({ jobId, offsetBytes: first.nextOffsetBytes }));
    expect(decode(next)).toBe("second\n");
    expect(next.eof).toBe(true);
  });
});

// ── Log cap ──────────────────────────────────────────────────────────────────

describeOnPosix("log cap", () => {
  async function startCappedJob(): Promise<JobSummary> {
    const started = await startJob({ command: LONG_RUNNING });
    await waitFor("the job's log file to exist", () => fs.existsSync(logPath(started.jobId)));
    inflateLog(started.jobId, JOB_MAX_LOG_BYTES);
    return started;
  }

  /**
   * A job that runs until the test lets it finish, so its exit happens at a
   * moment the test chooses rather than one the machine's speed chooses. Writes
   * nothing, so it cannot move the log out from under inflateLog.
   */
  const GATED = "until [ -f release ]; do sleep 0.02; done";

  /** Let a GATED job end. The marker lands in the job's own workspace, its cwd. */
  function releaseGatedJob(jobId: string): void {
    fs.writeFileSync(path.join(jobDir(jobId), "workspace", "release"), "");
  }

  it("appends a truncation notice, marks the job truncated, and does NOT kill it", async () => {
    const started = await startCappedJob();
    const pid = readMetaFile(started.jobId).pid as number;

    const capped = expectJob(manager.status({ jobId: started.jobId }));

    // The whole point of jobs: a chatty 5-hour run is not killed for its output.
    expect(capped.status).toBe("running");
    expect(() => process.kill(pid, 0)).not.toThrow();
    expect(fs.existsSync(exitPath(started.jobId))).toBe(false);
    // …and it is still alive a moment later, so an ASYNC kill would be caught
    // too rather than hiding behind a not-yet-reaped pid.
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(expectJob(manager.status({ jobId: started.jobId })).status).toBe("running");
    expect(fs.existsSync(exitPath(started.jobId))).toBe(false);

    expect(capped.truncated).toBe(true);
    // The file was exactly AT the cap when we noticed, so the notice lands
    // inside the served range and is the last thing a reader paging to eof
    // sees. Read only that window: the file is a 256 MiB sparse one.
    expect(readAt(logPath(started.jobId), JOB_MAX_LOG_BYTES, 512)).toContain("reached its size limit");
    expect(capped.logBytes).toBe(fileSize(logPath(started.jobId)));
    expectServedWithinCap(capped.logBytes);
  });

  it("clamps the cut-off to the cap when the file had ALREADY overshot", async () => {
    // The defect: the cut-off was the size we happened to OBSERVE, so a job that
    // wrote a gigabyte between two polls got a gigabyte cut-off — and every reply
    // about it then served far past the 256 MiB this agent advertises. Nothing
    // here can stop those bytes landing on disk; what it can do is refuse to
    // pretend they are inside a cap that says otherwise.
    const started = await startJob({ command: LONG_RUNNING });
    await waitFor("the job's log file to exist", () => fs.existsSync(logPath(started.jobId)));
    const overshoot = JOB_MAX_LOG_BYTES + 64 * 1024 * 1024;
    inflateLog(started.jobId, overshoot);

    const capped = expectJob(manager.status({ jobId: started.jobId }));
    expect(capped.truncated).toBe(true);
    expectServedWithinCap(capped.logBytes);
    expect(readMetaFile(started.jobId).truncatedAt).toBe(capped.logBytes);
    // The bytes past the cut-off are on disk — and stay there — but no caller can
    // reach them: paging stops at the cut-off and reports eof there.
    const logs = expectLogs(
      manager.logs({ jobId: started.jobId, offsetBytes: capped.logBytes - 10, maxBytes: 10_000 }),
    );
    expect(logs.nextOffsetBytes).toBe(capped.logBytes);
    expect(logs.eof).toBe(true);
    expect(fileSize(logPath(started.jobId))).toBeGreaterThan(overshoot - 1);
  });

  it("cannot stop the WRITER, so the file really does outgrow the cap", async () => {
    // The reader-side assertions above are satisfied by a file that never grows.
    // This is the other half, and the honest one: the job's own shell appends to
    // the same path with its own handle, so ITS writes land past the cut-off, on
    // disk, while the job runs. Nothing reclaims that until the directory ages
    // out of JOB_RETENTION_MS — which is why the retention prune has to run on a
    // long-lived agent for checkLogCap's trade-off to hold at all.
    const started = await startJob({ command: "while :; do printf 'chatty-output'; sleep 0.02; done" });
    await waitFor("the job's log file to exist", () => fs.existsSync(logPath(started.jobId)));
    inflateLog(started.jobId, JOB_MAX_LOG_BYTES);

    const capped = expectJob(manager.status({ jobId: started.jobId }));
    expect(capped.truncated).toBe(true);
    const cutOff = capped.logBytes;
    expectServedWithinCap(cutOff);

    await waitFor(
      "the job to write past the cut-off with its own handle",
      () => fileSize(logPath(started.jobId)) > cutOff,
    );

    // The overshoot is invisible to every caller: what we serve stays capped…
    const again = expectJob(manager.status({ jobId: started.jobId }));
    expect(again.logBytes).toBe(cutOff);
    expect(again.status).toBe("running");
    const logs = expectLogs(
      manager.logs({ jobId: started.jobId, offsetBytes: cutOff - 10, maxBytes: 10_000 }),
    );
    expect(logs.nextOffsetBytes).toBe(cutOff);
    expect(logs.eof).toBe(true);
    // …and the notice is still written exactly once, however much lands after it.
    expect(readMetaFile(started.jobId).truncatedAt).toBe(cutOff);
  });

  it("stops appending and stops serving past the cut-off once capped", async () => {
    const started = await startCappedJob();
    const capped = expectJob(manager.status({ jobId: started.jobId }));
    const cutOff = capped.logBytes;

    // The job still writes to the same file, so more bytes CAN land on disk.
    fs.appendFileSync(logPath(started.jobId), "z".repeat(4_096));
    const grown = fileSize(logPath(started.jobId));
    expect(grown).toBeGreaterThan(cutOff);

    const again = expectJob(manager.status({ jobId: started.jobId }));
    // The notice is appended exactly once, and the cut-off never moves.
    expect(fileSize(logPath(started.jobId))).toBe(grown);
    expect(again.logBytes).toBe(cutOff);
    expect(again.truncated).toBe(true);
    expect(readMetaFile(started.jobId).truncatedAt).toBe(cutOff);

    // Reads stop at the cut-off, so paging always reaches eof.
    const logs = expectLogs(
      manager.logs({ jobId: started.jobId, offsetBytes: cutOff - 20, maxBytes: 10_000 }),
    );
    expect(Buffer.from(logs.chunk, "base64")).toHaveLength(20);
    expect(logs.nextOffsetBytes).toBe(cutOff);
    expect(logs.eof).toBe(true);
    expect(logs.truncated).toBe(true);
  });

  it("caps a job that exits before it is ever polled", async () => {
    // The bypass: checkLogCap used to run only on refresh's "still running"
    // branch, so a job that ran and exited between two calls — the ordinary
    // fire-and-forget case — reached its terminal record without the cap ever
    // being evaluated. `truncated` then said false forever and every read served
    // the whole file, however large it had grown.
    //
    // The log is oversized BEFORE the process ends, which is what makes this
    // deterministic: TWO callers can settle this job — the status() call below
    // and spawnJob's own `exit` handler, which calls refresh() itself — and
    // whichever gets there first is the one that weighs the cap, once. Growing
    // the log after the exit would test only the ordering of that race (and lose
    // it on a fast machine, where the handler settles a still-tiny log). A real
    // job's log cannot grow after it exits anyway; being already over the cap
    // when it does is the state this test is actually about.
    const started = await startJob({ command: GATED });
    await waitFor("the job's log file to exist", () => fs.existsSync(logPath(started.jobId)));
    inflateLog(started.jobId, JOB_MAX_LOG_BYTES + 1024);
    releaseGatedJob(started.jobId);
    await waitForExit(started.jobId);

    // Whoever settled it, the record a caller is served has to be the capped one.
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.truncated).toBe(true);
    expectServedWithinCap(settled.logBytes);
    expect(readMetaFile(started.jobId).truncatedAt).toBe(settled.logBytes);
    expect(expectLogs(manager.logs({ jobId: started.jobId, offsetBytes: 0 })).truncated).toBe(true);
  });

  it("caps a job that was already terminal on disk when this agent found it", async () => {
    // The other way in: a record settled by a previous agent life never passes
    // through settle() again, so the terminal branch of refresh has to weigh the
    // cap itself or an oversized log survives every restart uncapped.
    const jobId = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now(), log: "" });
    inflateLog(jobId, JOB_MAX_LOG_BYTES + 1024);

    const summary = expectJob(manager.status({ jobId }));
    expect(summary.truncated).toBe(true);
    expectServedWithinCap(summary.logBytes);
    expect(readMetaFile(jobId).truncatedAt).toBe(summary.logBytes);
    // And it is decided once: a second read neither moves the cut-off nor
    // appends a second notice.
    const size = fileSize(logPath(jobId));
    expect(expectJob(manager.status({ jobId })).logBytes).toBe(summary.logBytes);
    expect(fileSize(logPath(jobId))).toBe(size);
  });
});

// ── Concurrency rail ─────────────────────────────────────────────────────────

describeOnPosix("concurrency limit", () => {
  // 32 real spawns plus the per-start walk of everything already on disk; see
  // the sibling case in "refusal and payload discipline" for the measurement.
  it("refuses a start beyond JOB_MAX_CONCURRENT running jobs", async () => {
    for (let i = 0; i < JOB_MAX_CONCURRENT; i++) {
      await startJob({ command: LONG_RUNNING });
    }
    const before = fs.readdirSync(jobsRoot).length;

    const refusal = expectRefusal(await manager.start({ command: "printf over-the-limit" }));
    expect(refusal.reason).toBe("too_many_jobs");
    expect(refusal.message).toContain(String(JOB_MAX_CONCURRENT));
    // A refused start creates nothing.
    expect(fs.readdirSync(jobsRoot).length).toBe(before);
  }, 60_000);

  it("counts from live state, not from stale 'running' records on disk", async () => {
    // A full machine's worth of jobs that ended while the agent was down: half
    // wrote an exit file, half were killed outright. None is running now, so the
    // rail must not wedge job_start until someone happens to call job_list.
    for (let i = 0; i < JOB_MAX_CONCURRENT; i++) {
      seedJob(i % 2 === 0 ? { status: "running", exit: "0" } : { status: "running" });
    }
    const started = await startJob({ command: "printf accepted" });
    expect(started.status).toBe("running");
  });
});

// ── Cancel ───────────────────────────────────────────────────────────────────

describeOnPosix("cancel", () => {
  /** A job whose background grandchild appends to `tickFile` on a loop. */
  async function startTicker(tickFile: string, trapTerm: boolean): Promise<JobSummary> {
    fs.writeFileSync(tickFile, "");
    const loop = 'while :; do printf x >> "$AIC_JOB_TICK"; sleep 0.05; done';
    const command = trapTerm
      ? `trap '' TERM; ${loop} & printf 'ready\\n'; wait`
      : `${loop} & printf 'ready\\n'; wait`;
    const started = await startJob({ command, env: { AIC_JOB_TICK: tickFile } });
    await waitFor("the ticker to start writing", () => fileSize(tickFile) > 0);
    return started;
  }

  it("refuses to cancel a job that does not exist", async () => {
    expect(expectRefusal(manager.cancel({ jobId: "0123456789abcdef" })).reason).toBe("not_found");
  });

  it("signals the whole process group so grandchildren die too", async () => {
    const tickFile = path.join(tmpBase, "ticks-group");
    const started = await startTicker(tickFile, false);

    manager.cancel({ jobId: started.jobId });

    // Assert no further growth rather than probing the pid: a SIGKILLed leaf
    // lingers as a zombie that still answers signal 0 (same reasoning as
    // executor.test.ts).
    await new Promise((resolve) => setTimeout(resolve, 250));
    const settledSize = fileSize(tickFile);
    expect(settledSize).toBeGreaterThan(0); // the grandchild really did run
    await new Promise((resolve) => setTimeout(resolve, 250));
    expect(fileSize(tickFile)).toBe(settledSize);
  });

  it("does not lose a job that ignores SIGTERM before the grace period is up", async () => {
    const tickFile = path.join(tmpBase, "ticks-term");
    const started = await startTicker(tickFile, true);

    // Fake timers so the escalation this cancel arms is discarded with them,
    // leaving only the SIGTERM whose effect (none) we want to observe.
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    manager.cancel({ jobId: started.jobId });
    vi.useRealTimers();

    const sizeAtTerm = fileSize(tickFile);
    await new Promise((resolve) => setTimeout(resolve, 250));
    expect(fileSize(tickFile)).toBeGreaterThan(sizeAtTerm);
  });

  it("escalates to SIGKILL after KILL_ESCALATION_MS", async () => {
    const tickFile = path.join(tmpBase, "ticks-kill");
    const started = await startTicker(tickFile, true);

    vi.useFakeTimers({ toFake: ["setTimeout"] });
    manager.cancel({ jobId: started.jobId }); // SIGTERM, ignored by the job
    vi.advanceTimersByTime(KILL_ESCALATION_MS + 10); // → SIGKILL, synchronously
    vi.useRealTimers();

    await new Promise((resolve) => setTimeout(resolve, 250));
    const settledSize = fileSize(tickFile);
    await new Promise((resolve) => setTimeout(resolve, 250));
    expect(fileSize(tickFile)).toBe(settledSize);
    // A SIGKILLed wrapper never gets to write its exit code.
    expect(fs.existsSync(exitPath(started.jobId))).toBe(false);
  });

  it("reports a killed job as unknown rather than a success", async () => {
    const started = await startJob({ command: LONG_RUNNING });
    const pid = readMetaFile(started.jobId).pid as number;
    process.kill(-pid, "SIGKILL");

    await waitFor("the killed job to be reaped", () => {
      const summary = expectJob(manager.status({ jobId: started.jobId }));
      return summary.status !== "running";
    });
    const summary = expectJob(manager.status({ jobId: started.jobId }));
    expect(summary.status).toBe("unknown");
    expect(summary.exitCode).toBeNull();
  });

  it("cancelling an already-finished job returns its terminal state, not an error", async () => {
    const started = await startJob({ command: "printf done" });
    await waitForExit(started.jobId);

    const cancelled = expectJob(manager.cancel({ jobId: started.jobId }));
    expect(cancelled.status).toBe("exited");
    expect(cancelled.exitCode).toBe(0);
  });

  it("never reports a cancelled job as 'exited 0' when its shell leaves cleanly", async () => {
    // Measured on a real Mac (2026-08-10): a job cancelled at tick 45 of 300 came
    // back as `exited, exit code 0` — indistinguishable from success, and the one
    // thing every description of this tool promises never to say. The cause is a
    // shell that HANDLES SIGTERM: macOS /bin/sh is bash, which runs the wrapper's
    // EXIT trap and then leaves normally, so Node sees `code: 0, signal: null` and
    // the "was it killed?" test based on `signal` passes it straight through.
    // Linux dash dies OF the signal, which is why it was correct there and only
    // there. Windows arrives the same way: taskkill /F hands the process an
    // ordinary code.
    //
    // The trap below reproduces that shape on ANY platform, which is the point:
    // the fix cannot be "trust the signal", it has to be "we know we cancelled".
    const started = await startJob({ command: "trap 'exit 0' TERM; while :; do sleep 0.05; done" });
    await waitFor("the job to be running", () => expectJob(manager.status({ jobId: started.jobId })).status === "running");

    manager.cancel({ jobId: started.jobId });
    await waitFor(
      "the cancelled job to settle",
      () => expectJob(manager.status({ jobId: started.jobId })).status !== "running",
    );

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("unknown");
    expect(settled.exitCode).toBeNull();
  });

  it("still keeps a real exit code the wrapper recorded before the cancel landed", async () => {
    // The guard must not swallow genuine outcomes: a job that finished on its own
    // has its code written by the process that actually ran the command, and that
    // value outranks anything we observe or assume.
    const started = await startJob({ command: "printf done; exit 7" });
    await waitForExit(started.jobId);

    const cancelled = expectJob(manager.cancel({ jobId: started.jobId }));
    expect(cancelled.status).toBe("exited");
    expect(cancelled.exitCode).toBe(7);
  });

  it("records CANCELLED as the reason, so a killed job never reads as a machine fault", async () => {
    // Same shell as the test above: it handles SIGTERM and leaves cleanly, so an
    // exit marker EXISTS and is refused. The status is `unknown`, and the reason
    // says which kind of unknown — the one with a known cause.
    const started = await startJob({ command: "trap 'exit 0' TERM; while :; do sleep 0.05; done" });
    await waitFor(
      "the job to be running",
      () => expectJob(manager.status({ jobId: started.jobId })).status === "running",
    );

    manager.cancel({ jobId: started.jobId });
    await waitFor(
      "the cancelled job to settle",
      () => expectJob(manager.status({ jobId: started.jobId })).status !== "running",
    );

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("unknown");
    expect(settled.unknownReason).toBe("cancelled");
  });

  it("lets the cancel outrank what the job's own files would otherwise say", async () => {
    // A SIGKILLed wrapper leaves no exit marker and a log with output in it —
    // the exact fingerprint of a job something else killed mid-run. We killed it,
    // so that is the reason recorded: a filesystem story told over our own cancel
    // would read as a diagnosis of a fault that never happened.
    const tickFile = path.join(tmpBase, "ticks-cancel-reason");
    const started = await startTicker(tickFile, true);
    await waitFor("the job to write output before cancellation", () => fileSize(logPath(started.jobId)) > 0);
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    manager.cancel({ jobId: started.jobId }); // SIGTERM, ignored by the job
    vi.advanceTimersByTime(KILL_ESCALATION_MS + 10); // → SIGKILL, synchronously
    vi.useRealTimers();

    await waitFor(
      "the killed job to settle",
      () => expectJob(manager.status({ jobId: started.jobId })).status !== "running",
    );

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(fs.existsSync(exitPath(started.jobId))).toBe(false);
    expect(fileSize(logPath(started.jobId))).toBeGreaterThan(0);
    expect(settled.status).toBe("unknown");
    expect(settled.unknownReason).toBe("cancelled");
  });
});

// ── Refusal / payload discipline ─────────────────────────────────────────────

describeOnPosix("refusal and payload discipline", () => {
  const SENTINEL = "AIC-CMD-SENTINEL-9f3a";
  // `:` ignores its arguments, so the sentinel is in the COMMAND but never in
  // the job's output — any reply carrying it leaked the command string.
  const SENTINEL_COMMAND = `: ${SENTINEL}; printf 'safe-output'`;

  it("returns gpu_busy as a structured result instead of throwing", async () => {
    await startJob({ command: LONG_RUNNING, gpuIndex: 0 });
    let result: JobRpcResult | undefined;
    await expect(
      (async () => {
        result = await manager.start({ command: SENTINEL_COMMAND, gpuIndex: 0 });
      })(),
    ).resolves.toBeUndefined();
    const refusal = expectRefusal(result as JobRpcResult);
    expect(refusal.reason).toBe("gpu_busy");
    expect(JSON.stringify(refusal)).not.toContain(SENTINEL);
  });

  // Filling the concurrency ceiling means 32 REAL spawns, and each start also
  // walks every record already on disk — measured at ~10 s on a developer Mac
  // (the same before and after this file's starts became asynchronous), i.e.
  // exactly the default budget. Stated rather than left to luck: the assertion
  // below is about the refusal, never about how fast the box is.
  it("returns too_many_jobs as a structured result instead of throwing", async () => {
    for (let i = 0; i < JOB_MAX_CONCURRENT; i++) {
      await startJob({ command: LONG_RUNNING });
    }
    const refusal = expectRefusal(await manager.start({ command: SENTINEL_COMMAND }));
    expect(refusal.reason).toBe("too_many_jobs");
    expect(JSON.stringify(refusal)).not.toContain(SENTINEL);
  }, 60_000);

  it("returns not_found as a structured result instead of throwing", () => {
    const refusal = expectRefusal(manager.status({ jobId: "0123456789abcdef" }));
    expect(refusal.reason).toBe("not_found");
    expect(refusal.heldBy).toBeUndefined();
    expect(refusal.message).toBeTruthy();
  });

  it("keeps the command out of every reply that did not ask for it", async () => {
    const started = await startJob({ command: SENTINEL_COMMAND, name: "sentinel-job" });
    await waitForExit(started.jobId);

    const replies: JobRpcResult[] = [
      manager.status({ jobId: started.jobId }),
      manager.status({ jobId: started.jobId, includeCommand: false }),
      manager.list({}),
      manager.list({ includeCommand: false }),
      manager.cancel({ jobId: started.jobId }),
      manager.logs({ jobId: started.jobId }),
    ];
    for (const reply of replies) {
      expect(JSON.stringify(reply)).not.toContain(SENTINEL);
    }
    expect(expectJob(replies[0]).command).toBeUndefined();
    expect(expectJobs(replies[2])[0].command).toBeUndefined();
    // The start reply is likewise command-free (there is no way to ask there).
    expect(started.command).toBeUndefined();
  });

  it("returns the command only when the caller explicitly asked for it", async () => {
    const started = await startJob({ command: SENTINEL_COMMAND });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId, includeCommand: true })).command).toBe(
      SENTINEL_COMMAND,
    );
    expect(expectJobs(manager.list({ includeCommand: true }))[0].command).toBe(SENTINEL_COMMAND);
  });
});

// ── Every summary must survive the relay's validator ─────────────────────────
//
// The relay revalidates each JobSummary and rejects a record (and, before the
// per-record skip existed, the WHOLE reply) on the first field that does not
// match — so a summary that is merely plausible here is a caller who gets no
// answer at all. The checks below mirror packages/worker/src/jobs-relay.ts's
// validJobSummary deliberately: restating them is how the agent side notices when
// it stops meeting the contract.
//
// The BOUNDS, though, are imported rather than restated. An earlier copy of this
// block hardcoded a gpu ceiling of 4096 — the relay's value, which the agent's own
// code never used — so the test asserted a limit its subject did not have. That is
// the drift these constants exist to remove; the worker's separate, deliberately
// looser string bounds are held >= these by jobs-wire-contract.test.ts there.

/** Exactly the relay's check, applied to what actually goes over the wire. */
function assertValidSummary(summary: JobSummary): void {
  // The round-trip is load-bearing: JSON.stringify DELETES an `undefined` field,
  // and the validator demands a literal `null` — so a field that is undefined
  // here simply vanishes and fails on the far side, invisible to a plain
  // in-memory assertion.
  const j = JSON.parse(JSON.stringify(summary)) as Record<string, unknown>;
  // The relay matches the id's exact SHAPE, not merely its length — it echoes ids
  // into caller-visible text — so a non-empty id is not enough to pass over there.
  expect(typeof j["jobId"]).toBe("string");
  expect(JOB_ID_PATTERN.test(j["jobId"] as string)).toBe(true);
  expect(typeof j["name"]).toBe("string");
  expect((j["name"] as string).length).toBeLessThanOrEqual(JOB_WIRE_MAX_NAME_CHARS);
  expect(["running", "exited", "unknown"]).toContain(j["status"]);
  expect(j["exitCode"] === null || Number.isSafeInteger(j["exitCode"])).toBe(true);
  expect(Number.isSafeInteger(j["startedAt"]) && Math.abs(j["startedAt"] as number) <= MAX_EPOCH_MS).toBe(
    true,
  );
  expect(
    j["endedAt"] === null ||
      (Number.isSafeInteger(j["endedAt"]) && Math.abs(j["endedAt"] as number) <= MAX_EPOCH_MS),
  ).toBe(true);
  expect(
    j["gpuIndex"] === null ||
      (Number.isSafeInteger(j["gpuIndex"]) &&
        (j["gpuIndex"] as number) >= 0 &&
        (j["gpuIndex"] as number) <= JOB_MAX_GPU_INDEX),
  ).toBe(true);
  expect(Number.isSafeInteger(j["logBytes"]) && (j["logBytes"] as number) >= 0).toBe(true);
  expect(typeof j["truncated"]).toBe("boolean");
  expect(j["command"] === undefined || typeof j["command"] === "string").toBe(true);
  expect(j["command"] === undefined || (j["command"] as string).length <= JOB_WIRE_MAX_COMMAND_CHARS).toBe(
    true,
  );
}

describeOnPosix("wire shape of a job summary", () => {
  it("keeps an exited job's endedAt a whole number of milliseconds", async () => {
    // The defect: endedAt came straight from the exit file's mtimeMs, which
    // carries the filesystem's sub-millisecond precision and is therefore almost
    // never an integer — so EVERY reply describing an exited job was rejected,
    // while the same job read fine while it was still running.
    const started = await startJob({ command: "printf done" });
    await waitForExit(started.jobId);

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(Number.isSafeInteger(settled.endedAt)).toBe(true);
    assertValidSummary(settled);
    // And on disk too, so a restarted agent re-reads an honest record.
    expect(Number.isSafeInteger(readMetaFile(started.jobId).endedAt)).toBe(true);
  });

  it("validates for a running job, a cancelled one, and a whole list", async () => {
    const running = await startJob({ command: LONG_RUNNING, gpuIndex: 3 });
    const exited = await startJob({ command: "exit 2" });
    await waitForExit(exited.jobId);

    assertValidSummary(running);
    assertValidSummary(expectJob(manager.status({ jobId: running.jobId, includeCommand: true })));
    assertValidSummary(expectJob(manager.cancel({ jobId: running.jobId })));
    assertValidSummary(expectJob(manager.cancel({ jobId: exited.jobId })));
    for (const summary of expectJobs(manager.list({}))) assertValidSummary(summary);
  });

  it("validates for a job whose log file is missing entirely", () => {
    // Bug B's blast radius: a job with no output.log at all must still describe
    // itself, or one broken capture takes job_list down with it.
    const jobId = seedJob({ status: "exited", exitCode: 0, endedAt: Date.now() });
    expect(fs.existsSync(logPath(jobId))).toBe(false);

    const summary = expectJob(manager.status({ jobId }));
    expect(summary.logBytes).toBe(0);
    assertValidSummary(summary);
  });

  it("normalises the fields a corrupt-but-readable record could poison", () => {
    // isJobMeta accepts any `number`, which includes the values that are NOT
    // representable on the wire. Normalising at the single serialization
    // boundary is what makes the summary incapable of being invalid, rather
    // than each of these being a separate patch.
    const jobId = seedJob({
      status: "exited",
      exitCode: 1.5,
      startedAt: Date.now() + 0.25,
      endedAt: Number.NaN,
      gpuIndex: 99_999,
    });

    const summary = expectJob(manager.status({ jobId }));
    assertValidSummary(summary);
    expect(summary.exitCode).toBeNull();
    expect(summary.endedAt).toBeNull();
    expect(summary.gpuIndex).toBeNull();
  });

  it("truncates a name and a command the relay would reject as over-long", () => {
    // The LENGTH bounds are enforced exactly as hard as the type checks on the
    // far side: an over-long `name` fails validJobSummary, and for a `kind:"job"`
    // reply that is a 502 with no job in it. Nothing this agent STARTS can get
    // near them (names are cut to 64 chars, commands refused past 64 KiB) — but
    // isJobMeta only asks whether the field is a string, so a hand-edited or
    // half-corrupted meta.json can, and that record must still describe itself.
    const jobId = seedJob({
      status: "exited",
      exitCode: 0,
      endedAt: Date.now(),
      name: "n".repeat(JOB_WIRE_MAX_NAME_CHARS + 100),
      command: "c".repeat(JOB_WIRE_MAX_COMMAND_CHARS + 100),
    });

    const summary = expectJob(manager.status({ jobId, includeCommand: true }));
    assertValidSummary(summary);
    expect(summary.name).toHaveLength(JOB_WIRE_MAX_NAME_CHARS);
    expect(summary.command).toHaveLength(JOB_WIRE_MAX_COMMAND_CHARS);
    // The cut is at the WIRE only: the record on disk is left exactly as found.
    expect(readMetaFile(jobId).name).toHaveLength(JOB_WIRE_MAX_NAME_CHARS + 100);
    // …and a list of such records still answers, rather than costing the caller
    // every other job on the machine.
    for (const listed of expectJobs(manager.list({ includeCommand: true }))) assertValidSummary(listed);
  });

  it("never leaves half a surrogate pair at the cut", () => {
    // The bound is counted in UTF-16 code units, so the cut can fall between the
    // halves of an emoji in a job name. A lone surrogate is not text: it survives
    // the length check and then confuses everything downstream that renders it.
    const jobId = seedJob({
      status: "exited",
      exitCode: 0,
      endedAt: Date.now(),
      name: `${"n".repeat(JOB_WIRE_MAX_NAME_CHARS - 1)}😀tail`,
    });

    const summary = expectJob(manager.status({ jobId }));
    assertValidSummary(summary);
    expect(summary.name).toHaveLength(JOB_WIRE_MAX_NAME_CHARS - 1);
    expect(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(summary.name)).toBe(false);
  });
});
