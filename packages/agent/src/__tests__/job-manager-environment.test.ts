import {
  termFill, describeOnPosix, LONG_RUNNING, expectJob,
  startJob, readMetaFile, logPath, readLog,
  waitFor, waitForExit, currentJobFixture,
} from "./job-manager-harness.js";
import { it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { JOB_LOG_PATH_ENV, JobManager } from "../job-manager.js";
import { closeDiagLog, initDiagLog } from "../diag-log.js";

let manager: JobManager;
beforeEach(() => {
  ({ manager } = currentJobFixture());
});

describeOnPosix("job environment", () => {
  /** What the job actually saw, captured by the job itself. */
  async function envOf(name: string, req: Partial<Parameters<JobManager["start"]>[0]> = {}) {
    const started = await startJob({ command: `printf %s "$${name}"`, ...req });
    await waitForExit(started.jobId);
    return readLog(started.jobId);
  }

  it("defaults PYTHONUNBUFFERED so a training log arrives as it is produced", async () => {
    // Python block-buffers ~4-8 KiB whenever stdout is not a terminal, and a
    // job's stdout is always a file — so without this a "live" log is a burst
    // every few minutes, which reads exactly like no output at all.
    expect(await envOf("PYTHONUNBUFFERED")).toBe("1");
  });

  it("lets a caller-supplied env win over the default", async () => {
    expect(await envOf("PYTHONUNBUFFERED", { env: { PYTHONUNBUFFERED: "0" } })).toBe("0");
  });

  // The locale fill-in is macOS-only by construction: Linux agents inherit a
  // LANG from systemd/the login session and Windows does not use the variable,
  // so only here is there a hole to fill — and only here can the fix be shown.
  // A green Linux run says nothing about this pair; the darwin CI job is what
  // executes it.
  const itOnMacOS = it.runIf(process.platform === "darwin");

  itOnMacOS("gives a macOS job a real locale instead of launchd's empty LANG", async () => {
    // Reproduce the launchd situation the fix exists for: the app is started
    // with no environment at all, so the runner's own LANG must not stand in
    // for one — with it inherited, applyLoginShellLocale correctly leaves it
    // alone and the test would pass without the fix.
    const inherited = process.env["LANG"];
    delete process.env["LANG"];
    try {
      const lang = await envOf("LANG");
      // The exact value depends on the box (the login shell's own LANG when it
      // reports one, the UTF-8 fallback when it does not), so assert the
      // property that matters to a CLI tool handling Polish or Japanese text:
      // some locale, and a UTF-8 one — not the C locale an empty LANG means.
      expect(lang).not.toBe("");
      expect(lang).toMatch(/UTF-8$/i);
    } finally {
      if (inherited === undefined) delete process.env["LANG"];
      else process.env["LANG"] = inherited;
    }
  });

  itOnMacOS("lets a caller-supplied LANG win over the one we fill in", async () => {
    // Same precedence as PATH and JOB_ENV_DEFAULTS: what we resolve is applied
    // BEFORE the caller's block, so an explicit request still decides. A caller
    // asking for the C locale on purpose must get it.
    const inherited = process.env["LANG"];
    delete process.env["LANG"];
    try {
      expect(await envOf("LANG", { env: { LANG: "C" } })).toBe("C");
    } finally {
      if (inherited === undefined) delete process.env["LANG"];
      else process.env["LANG"] = inherited;
    }
  });

  describeOnPosix("TERM", () => {
    // buildEnv calls applyNonInteractiveTerm so a job is never left with TERM
    // unset: a job writes the longest logs on the machine and remote_job_logs
    // pages them back to a model, which should not have to read the escape
    // sequences a colour-capable TERM invites.
    //
    // login-shell-path.test.ts proves the HELPER fills an absent TERM, and
    // executor.ts's own suite proves `do:exec` calls it. Neither proves this
    // file does — and that is the gap that matters, because deleting the call
    // from buildEnv breaks jobs under launchd/systemd (no TERM at all) while
    // every other test stays green: vitest runs with TERM=dumb, so a job that
    // merely INHERITS the runner's environment already looks correct.
    //
    // And asking the JOB what TERM it saw cannot prove it either — that was the
    // first attempt, and it passed with the production call commented out. See
    // the termFill mock in job-manager-harness.ts: /bin/sh is bash on macOS and
    // sets TERM=dumb for itself when it starts with none, so the job answers
    // "dumb" no matter what we hand it. The ENV THE JOB IS SPAWNED WITH is the
    // only place the difference is visible, so that is what these two assert:
    // deleting `applyNonInteractiveTerm(env)` from buildEnv fails them.
    it("fills TERM in the env a job is spawned with — the launchd/systemd case", async () => {
      const inherited = process.env["TERM"];
      // Reproduce the shipped situation: launchd and systemd hand the agent no
      // TERM at all. With the runner's own TERM left in place the fill is a
      // no-op and the assertion would be about the runner, not the fix.
      delete process.env["TERM"];
      termFill.envs.length = 0;
      try {
        const started = await startJob({ command: "true" });
        await waitForExit(started.jobId);
        // Once per job start, on the environment that spawn() receives.
        expect(termFill.envs).toHaveLength(1);
        const spawnedWith = termFill.envs[0]!;
        // It really is buildEnv's environment — JOB_ENV_DEFAULTS was applied to
        // this same object a few lines earlier — and not some other caller's.
        expect(spawnedWith["PYTHONUNBUFFERED"]).toBe("1");
        // "dumb" is applyNonInteractiveTerm's value: a terminal name every
        // terminfo has and that advertises no colour, so a multi-hour log stays
        // readable when remote_job_logs pages it back to a model.
        expect(spawnedWith["TERM"]).toBe("dumb");
      } finally {
        if (inherited === undefined) delete process.env["TERM"];
        else process.env["TERM"] = inherited;
      }
    });

    // The wiring's precedence, which the helper's own unit test cannot see: what
    // we fill is applied BEFORE the caller's env block, so an explicit value
    // still decides what the job is spawned with.
    it("lets a caller-supplied TERM win over the one we fill in", async () => {
      const inherited = process.env["TERM"];
      delete process.env["TERM"];
      termFill.envs.length = 0;
      try {
        const started = await startJob({ command: "true", env: { TERM: "xterm-256color" } });
        await waitForExit(started.jobId);
        expect(termFill.envs[0]?.["TERM"]).toBe("xterm-256color");
      } finally {
        if (inherited === undefined) delete process.env["TERM"];
        else process.env["TERM"] = inherited;
      }
    });
  });

  it("points the log path at the job's own output.log, past any caller override", async () => {
    const started = await startJob({
      command: `printf %s "$${JOB_LOG_PATH_ENV}"`,
      env: { [JOB_LOG_PATH_ENV]: "/tmp/somewhere-else" },
    });
    await waitForExit(started.jobId);
    // The redirect happened before the printf, so the log holds its own path.
    expect(readLog(started.jobId)).toBe(logPath(started.jobId));
  });
});

// ── What the diagnostic log learns about a job ───────────────────────────────

describeOnPosix("the diagnostic log's view of a job", () => {
  // `job.exit` was declared in the catalogue and never emitted, so the file
  // could not tell a job that is still running from one that is stuck from one
  // that finished — which, for a machine that went silent mid-job, is the
  // question being asked. It hangs off settle(), the single door out of
  // `running`, so every route to a terminal state passes it.
  let logDir: string;

  beforeEach(() => {
    logDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-jobs-diag-"));
    initDiagLog({ dir: logDir, role: "worker" });
  });

  afterEach(() => {
    closeDiagLog();
    fs.rmSync(logDir, { recursive: true, force: true });
  });

  /** The log as production writes it: on its own timer, never flushed here. */
  async function diagText(): Promise<string> {
    await new Promise((resolve) => setTimeout(resolve, 20));
    try {
      return fs.readFileSync(path.join(logDir, "worker.log"), "utf8");
    } catch {
      return "";
    }
  }

  it("records job.exit with the id and the code, and nothing else", async () => {
    const started = await startJob({ command: "printf hello; exit 3" });
    await waitForExit(started.jobId);
    // The status poll is what settles the record — the same call any caller makes.
    expect(expectJob(manager.status({ jobId: started.jobId })).status).toBe("exited");

    const text = await diagText();
    expect(text).toContain(`job.exit jobId=${started.jobId}`);
    expect(text).toContain("status=exited");
    expect(text).toContain("exitCode=3");
    // Never the command, never a byte of the job's output.
    expect(text).not.toContain("printf");
    expect(text).not.toContain("hello");
  });

  it("records a job whose process vanished as unknown, not as an exit code", async () => {
    const started = await startJob({ command: LONG_RUNNING });
    process.kill(-(readMetaFile(started.jobId).pid as number), "SIGKILL");
    await waitFor("the killed job to settle", () => {
      return expectJob(manager.status({ jobId: started.jobId })).status !== "running";
    });

    const text = await diagText();
    expect(text).toContain(`job.exit jobId=${started.jobId}`);
    expect(text).toContain("status=unknown");
    expect(text).toContain("exitCode=null");
  });
});
