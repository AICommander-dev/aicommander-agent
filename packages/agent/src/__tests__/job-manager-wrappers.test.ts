import {
  metaWrite, describeOnPosix, describeOnWindows, expectJob,
  expectLogs, expectRefusal, startJob, exitPath,
  readLog, waitFor, waitForExit, jobDirNames,
  currentJobFixture,
} from "./job-manager-harness.js";
import { it, expect, beforeEach } from "vitest";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  JOB_COMMAND_ENV, JOB_CWD_ENV, JOB_EXIT_PATH_ENV, JOB_LOG_PATH_ENV,
  JobManager, buildWindowsJobCommandScript, WINDOWS_JOB_WRAPPER, buildJobScript,
} from "../job-manager.js";

let tmpBase: string;
let manager: JobManager;
beforeEach(() => {
  ({ tmpBase, manager } = currentJobFixture());
});

describeOnPosix("exit marker", () => {
  /**
   * Run the wrapper the way a shell does, with NO agent around. This is what
   * proves the marker survives an agent restart: nothing here can fall back to
   * the child-exit handler in spawnJob.
   */
  function runWrapper(command: string): { exitCode: string | null; log: string } {
    const dir = fs.mkdtempSync(path.join(tmpBase, "wrapper-"));
    const marker = path.join(dir, "exit");
    const log = path.join(dir, "output.log");
    try {
      execFileSync("/bin/sh", ["-c", buildJobScript(command)], {
        cwd: dir,
        env: { ...process.env, [JOB_EXIT_PATH_ENV]: marker, [JOB_LOG_PATH_ENV]: log },
        // Deliberately NO usable stdout/stderr: the wrapper redirects to the log
        // itself, so capture must not depend on the handles it was started with.
        stdio: "ignore",
      });
    } catch {
      // A job that fails is the interesting case here, not an error: what the
      // wrapper RECORDED is the assertion.
    }
    return {
      exitCode: fs.existsSync(marker) ? fs.readFileSync(marker, "utf8").trim() : null,
      log: fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "",
    };
  }

  it("records the code for a command that exits the shell", () => {
    expect(runWrapper("printf work; exit 5").exitCode).toBe("5");
  });

  it("records the code for a set -e abort", () => {
    expect(runWrapper("set -e\nfalse\nprintf 'never runs'").exitCode).toBe("1");
  });

  it("records the code for a command ending in a comment or a continuation", () => {
    expect(runWrapper("printf ok # trailing comment").exitCode).toBe("0");
    expect(runWrapper("printf ok \\").exitCode).toBe("0");
  });

  it("still records a plain success and a plain failure", () => {
    expect(runWrapper("printf ok").exitCode).toBe("0");
    expect(runWrapper("exit 3").exitCode).toBe("3");
  });

  // ── Capture does not depend on the handles the job was started with ────────
  //
  // The Windows defect these cover: a detached start whose command ran to
  // completion and wrote its exit marker while output.log stayed at 0 bytes,
  // because the inherited standard handles never reached the command. The
  // wrapper redirects itself, so `stdio: "ignore"` above is the same situation
  // and the assertion is platform-independent.

  it("captures stdout and stderr with no usable handles inherited", () => {
    const { exitCode, log } = runWrapper("printf out; printf err 1>&2; exit 7");
    expect(exitCode).toBe("7");
    // One stream, interleaved, exactly as a terminal would show it.
    expect(log).toBe("outerr");
  });

  it("captures the output of processes the command starts", () => {
    // A training run is never a single process; the redirect binds to the shell,
    // so everything it forks inherits it.
    expect(runWrapper("sh -c 'printf child'").log).toBe("child");
  });

  it("appends to an existing log rather than truncating it", () => {
    // Recovery re-opens a log another reader may already hold an offset into.
    const dir = fs.mkdtempSync(path.join(tmpBase, "wrapper-"));
    const log = path.join(dir, "output.log");
    fs.writeFileSync(log, "earlier\n");
    execFileSync("/bin/sh", ["-c", buildJobScript("printf later")], {
      cwd: dir,
      env: {
        ...process.env,
        [JOB_EXIT_PATH_ENV]: path.join(dir, "exit"),
        [JOB_LOG_PATH_ENV]: log,
      },
      stdio: "ignore",
    });
    expect(fs.readFileSync(log, "utf8")).toBe("earlier\nlater");
  });

  it("still records an exit code when the log cannot be opened", () => {
    // The trap is installed before the redirect precisely so that a full or
    // read-only volume costs the OUTPUT, never the outcome.
    const dir = fs.mkdtempSync(path.join(tmpBase, "wrapper-"));
    const marker = path.join(dir, "exit");
    try {
      execFileSync("/bin/sh", ["-c", buildJobScript("printf ok")], {
        cwd: dir,
        // A directory is never openable for writing, on any POSIX system.
        env: { ...process.env, [JOB_EXIT_PATH_ENV]: marker, [JOB_LOG_PATH_ENV]: dir },
        stdio: "ignore",
      });
    } catch {
      // The failure is the point.
    }
    expect(fs.existsSync(marker)).toBe(true);
  });

  it("reports the exit code of a job that exits the shell", async () => {
    const started = await startJob({ command: "printf 'before exit'; exit 5" });
    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(5);
    expect(readLog(started.jobId)).toContain("before exit");
  });

  it("reports the exit code of a set -e job that fails", async () => {
    const started = await startJob({ command: "set -e\nfalse\nprintf 'never runs'" });
    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(1);
    expect(readLog(started.jobId)).not.toContain("never runs");
  });

  it("reports the exit code of a job that replaces the shell with exec", async () => {
    // Nothing inside the shell can survive an exec, so this one is recorded by
    // the agent watching the process it spawned.
    const started = await startJob({ command: "exec sh -c 'printf execed; exit 4'" });
    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(4);
    expect(readLog(started.jobId)).toContain("execed");
  });

  it("reports the exit code of a job that installs its own EXIT trap", async () => {
    const started = await startJob({ command: "trap 'printf cleanup' EXIT; exit 6" });
    await waitForExit(started.jobId);
    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.exitCode).toBe(6);
    expect(readLog(started.jobId)).toContain("cleanup");
  });

  it("never overwrites an exit code that is already recorded", async () => {
    // The wrapper ran in the process that ran the command, so its value is the
    // authoritative one; the agent's observation is only a backstop and must
    // lose every race with it. `exec` is used so nothing in the shell competes
    // with the marker planted here.
    const started = await startJob({ command: "exec sh -c 'sleep 0.4; exit 4'" });
    fs.writeFileSync(exitPath(started.jobId), "9");

    await new Promise((resolve) => setTimeout(resolve, 800));
    expect(fs.readFileSync(exitPath(started.jobId), "utf8").trim()).toBe("9");
    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(9);
  });

  it("keeps the command last in the POSIX wrapper", () => {
    const posix = buildJobScript("train.py --flag \"x\"");
    // Our text is entirely BEFORE the command, so nothing the command's own text
    // does — a comment, a `\` continuation, an exit — can swallow it.
    expect(posix.startsWith("trap ")).toBe(true);
    expect(posix.trimEnd().endsWith('train.py --flag "x"')).toBe(true);
    // The paths travel in the environment, never quoted into the script.
    expect(posix).toContain(`"$${JOB_EXIT_PATH_ENV}"`);
    expect(posix).toContain(`"$${JOB_LOG_PATH_ENV}"`);
    // The trap is installed before the redirect: an unopenable log must still
    // leave an outcome behind.
    expect(posix.indexOf("trap ")).toBeLessThan(posix.indexOf("exec "));
  });

  it("keeps every varying value of OURS out of the Windows wrapper", () => {
    // Our paths travel in the environment so a jobs root containing a literal
    // `%…%` cannot be re-expanded into something else. The caller's command is
    // the deliberate exception: it is written into the command file precisely so
    // that its own `%FOO%` DOES expand, once, like `$FOO` in sh.
    expect(WINDOWS_JOB_WRAPPER).toContain(`"%${JOB_LOG_PATH_ENV}%"`);
    expect(WINDOWS_JOB_WRAPPER).toContain(`"%${JOB_EXIT_PATH_ENV}%"`);
    expect(buildWindowsJobCommandScript("whoami")).toContain(`cd /d "%${JOB_CWD_ENV}%"`);
    // cmd has no EXIT trap, so the command gets its own shell to terminate, and
    // the redirect binds to THAT shell — it captures the command and its tree.
    expect(WINDOWS_JOB_WRAPPER).toContain(
      `cmd /d /s /c .\\command.cmd >> "%${JOB_LOG_PATH_ENV}%" 2>&1`,
    );
    // No caret escaping anywhere: there is no outer shell left to escape from.
    expect(WINDOWS_JOB_WRAPPER).not.toContain("^");
    expect(buildWindowsJobCommandScript("whoami")).not.toContain("^");
  });

  it("never passes the command through the job's environment", () => {
    // It used to arrive as %AIC_JOB_COMMAND% and be reached with `call`. That
    // indirection is what broke the expansion contract — `call` re-parses only
    // the command it invokes, so anything after the first `&` kept its `%FOO%`
    // literally (measured on a real box). It also put the command string in an
    // environment every child process inherits.
    const script = buildWindowsJobCommandScript("echo A=%FOO% & echo B=%FOO%");
    expect(script).not.toContain(JOB_COMMAND_ENV);
    expect(script).not.toContain("call ");
  });

  it("puts nothing of ours on the Windows command's own line", () => {
    // The macOS-assertable half of the metacharacter defect (the executing half
    // is in the Windows group below). cmd scans a whole line for operators
    // before it starts anything, tracking quote state as it goes — so wrapping
    // the command in OUR quotes on a line that also carries `>>` let the
    // command's own first quote close ours, and a `|` or `&` after it became an
    // operator. The invariant that removes the hole is structural: the command
    // is the WHOLE last line, unquoted, sharing it with nothing of ours.
    const command = 'python.exe -c "print(\'a\', \'| b\')"';
    const lines = buildWindowsJobCommandScript(command).split("\r\n");
    expect(lines[lines.length - 2]).toBe(command);

    // …and no line that carries an operator carries user text. Over BOTH files:
    // the line that actually carries `>>` and `2>&1` lives in the wrapper, and it
    // must never grow a reference to the command. The non-empty check keeps the
    // loop honest — a filter that stops matching must fail here rather than pass
    // by finding nothing to check.
    const ourLines = [
      ...WINDOWS_JOB_WRAPPER.split("\r\n"),
      ...lines.slice(0, -2), // everything except the command's own line
    ];
    const operatorLines = ourLines.filter((line) => /[|&<>]/.test(line));
    expect(operatorLines.length).toBeGreaterThan(0);
    for (const line of operatorLines) expect(line).not.toContain("python.exe");
  });

  it("still accepts a multi-line command on POSIX", async () => {
    // The other half of the platform divergence the Windows group pins: there a
    // newline would turn the command's tail into further lines of OUR batch file
    // and is refused; here the command is embedded in a script where a newline is
    // an ordinary statement separator, callers already send small here-scripts
    // that way, and refusing them would break working jobs.
    const started = await startJob({ command: "printf first\nprintf second" });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(0);
    expect(readLog(started.jobId)).toBe("firstsecond");
  });

  it("drops ERRORLEVEL from the caller's env in either case", async () => {
    // The POSIX-observable half of the Windows forgery fix: on Windows an
    // ERRORLEVEL supplied in `env` makes the wrapper's `echo %ERRORLEVEL%` record
    // that value instead of the job's real exit code (measured), so buildEnv drops the
    // name — case-insensitively, because Windows env lookup ignores case — and
    // does so on every platform, so one request cannot mean two things. Asserted
    // by having the job PRINT what it got, which is the only way to see the env a
    // detached process was actually handed.
    const started = await startJob({
      command: 'printf "[$ERRORLEVEL][$errorlevel][$AIC_KEPT]"',
      env: { ERRORLEVEL: "0", errorlevel: "0", AIC_KEPT: "kept" },
    });
    await waitForExit(started.jobId);

    // The unrelated key proves the scrub is narrow: `env` still works.
    expect(readLog(started.jobId)).toBe("[][][kept]");
  });

  it("drops an ERRORLEVEL the agent itself inherited", async () => {
    // The other source, and the worse one: `env` forges ONE job's exit code,
    // while an ERRORLEVEL in the AGENT's own environment — from a service
    // wrapper, a parent shell, an operator's `set` — would be copied into every
    // job on the machine and make `echo %ERRORLEVEL%` record that one constant as
    // every outcome. The scrub used to run only over the caller's block, so this
    // source passed through untouched. Asserted the same way, by having the job
    // print what it was handed, and on POSIX because that is where the suite can
    // read a real job's environment back.
    const saved = process.env["ERRORLEVEL"];
    process.env["ERRORLEVEL"] = "0";
    try {
      const started = await startJob({
        command: 'printf "[$ERRORLEVEL][$AIC_KEPT]"',
        env: { AIC_KEPT: "kept" },
      });
      await waitForExit(started.jobId);

      // The kept key is the positive counterpart: an empty first field on its own
      // could equally mean the job never ran or printed nothing at all.
      expect(readLog(started.jobId)).toBe("[][kept]");
    } finally {
      if (saved === undefined) delete process.env["ERRORLEVEL"];
      else process.env["ERRORLEVEL"] = saved;
    }
  });

  it("keeps the command last in the Windows command script", () => {
    // The same rule buildJobScript states for POSIX, and the one the Windows
    // script used to break: a command ending in an unquoted `^` swallowed the
    // `exit /b %ERRORLEVEL%` that followed it, execution fell through into the
    // missing-cwd branch, and a job that had run fine reported a cwd it could not
    // enter (measured on the real box, agent 1.0.40). Nothing of ours may follow
    // the command reference — hence the missing-cwd branch ABOVE it, jumped over,
    // and nothing of ours after it: falling off the end of a batch propagates the
    // last errorlevel out of `cmd /c` by itself, which is what the wrapper reads.
    const lines = buildWindowsJobCommandScript("printf-like-command").split("\r\n").filter((line) => line !== "");
    expect(lines.length).toBeGreaterThan(0);
    expect(lines.at(-1)).toBe("printf-like-command");
    // The cwd check still happens, and still happens BEFORE the command.
    expect(lines.indexOf(`cd /d "%${JOB_CWD_ENV}%"`)).toBeGreaterThanOrEqual(0);
    expect(lines.indexOf(`cd /d "%${JOB_CWD_ENV}%"`)).toBeLessThan(lines.length - 1);
    // …and the exit line the caret ATE is the one that must not come back: it is
    // the specific text that used to follow the command. `exit /b 1` inside the
    // branch is a different line in a different place and is required — below.
    expect(buildWindowsJobCommandScript("whoami")).not.toContain("exit /b %ERRORLEVEL%");
  });

  it("keeps the missing-cwd branch terminal in the Windows command script", async () => {
    // The exposure the layout above CREATED, and the reason it needs its own
    // assertion: the branch used to sit at the end of the file and was terminal
    // by position, whereas now `:aic_run` follows it. Its `exit /b 1` is the only
    // thing between a cwd that could not be entered and the command running in
    // the JOB directory — logging the failure and then reporting the command's
    // own exit code as the job's. Two tests guard it and NEITHER covers the
    // other's platform: the executing one in describeOnWindows proves the command
    // does not run, but only on windows-latest; this one inspects the script text
    // and lives in describeOnPosix, so it is what a macOS/Linux run has — the
    // usual case locally and in the main CI job, where the Windows test is
    // skipped. Deleting either leaves the invariant unasserted on that platform.
    const lines = buildWindowsJobCommandScript("whoami").split("\r\n").filter((line) => line !== "");
    const guardIdx = lines.indexOf("if not errorlevel 1 goto aic_run");
    const noticeIdx = lines.findIndex((line) => line.includes("could not be entered"));
    const exitIdx = lines.indexOf("exit /b 1");
    const labelIdx = lines.indexOf(":aic_run");
    // Every line named above must actually be there — a findIndex of -1 would
    // otherwise satisfy some of the orderings below by absence.
    expect(guardIdx).toBeGreaterThanOrEqual(0);
    expect(noticeIdx).toBeGreaterThanOrEqual(0);
    expect(exitIdx).toBeGreaterThanOrEqual(0);
    expect(labelIdx).toBeGreaterThanOrEqual(0);
    // The guard jumps over the branch, the branch says why, and it STOPS.
    expect(guardIdx).toBeLessThan(noticeIdx);
    expect(noticeIdx).toBeLessThan(exitIdx);
    expect(exitIdx).toBeLessThan(labelIdx);
    // The sharp form: whatever else the branch grows, the last line before the
    // label is the one that leaves the script. Anything else there falls through.
    expect(lines[labelIdx - 1]).toBe("exit /b 1");
    // …and the label is followed only by the command, so nothing can be inserted
    // between the jump target and the thing it exists to reach.
    expect(lines[labelIdx + 1]).toBe("whoami");
  });

  it("captures a job's output without the caller ever asking for it", async () => {
    // The end-to-end shape of the Windows defect, asserted through the manager:
    // a job that runs to completion must leave BYTES behind, and job_logs must
    // be able to page them.
    const started = await startJob({ command: "printf 'hello from the job'; printf oops 1>&2" });
    await waitForExit(started.jobId);

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.logBytes).toBeGreaterThan(0);
    const logs = expectLogs(manager.logs({ jobId: started.jobId }));
    expect(Buffer.from(logs.chunk, "base64").toString("utf8")).toBe("hello from the joboops");
  });
});

// ── The Windows wrapper, actually executed ───────────────────────────────────
//
// Everything else about the Windows path is asserted as a STRING (the
// WINDOWS_JOB_WRAPPER case above), which cannot fail for the reasons the Windows
// path keeps failing for: a detached, console-less shell that hands its
// redirected stdout to nobody, a handle of ours that denies the wrapper's `>>`,
// a parse pass too many chewing on the command's own quoting, and a line whose
// own quoting let cmd split it at a `|` the command meant literally — that last
// one shipped in 1.0.40 past a wrapper text that read correctly by inspection.
// Only running it can. Skipped off Windows — see describeOnWindows — so on a macOS/Linux CI
// these tests report as skipped rather than passing vacuously.
//
// Every case here uses a REAL child process wherever it can: `cmd` builtins
// write to the log even in the broken arrangements, which is exactly how an
// earlier probe of this mechanism looked healthy while every actual job was
// losing its output.

describeOnWindows("Windows job capture", () => {
  it("runs a job through the real spawn path and captures its output", async () => {
    const started = await startJob({ command: "node -e \"console.log('hello-from-the-job')\"" });
    await waitForExit(started.jobId);

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(0);
    // The assertion the string comparison cannot make: BYTES landed in the file.
    expect(settled.logBytes).toBeGreaterThan(0);
    expect(readLog(started.jobId)).toContain("hello-from-the-job");
    // …and a caller can page them back out without asking for anything special.
    const logs = expectLogs(manager.logs({ jobId: started.jobId }));
    expect(Buffer.from(logs.chunk, "base64").toString("utf8")).toContain("hello-from-the-job");
  });

  it("captures stderr and the command's own exit code", async () => {
    // `2>&1` in the wrapper is what folds the two streams into one file, and the
    // `echo %ERRORLEVEL%` after it records the outcome of the NESTED cmd — the
    // one the command's own `exit /b` ends — rather than of the redirect.
    const started = await startJob({ command: "echo to-stderr 1>&2 & exit /b 3" });
    await waitForExit(started.jobId);

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(3);
    expect(readLog(started.jobId)).toContain("to-stderr");
  });

  it("captures the output of processes the job starts", async () => {
    // A real job is never one process, and this is the case a console-less
    // detached shell silently loses: the wrapper must be the one redirecting.
    // One level deeper than the tests above — the job's own shell starts a shell.
    const started = await startJob({ command: 'cmd /d /s /c "echo from-a-child"' });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).status).toBe("exited");
    expect(readLog(started.jobId)).toContain("from-a-child");
  });

  it("delivers a quoted argument to the program as one argument", async () => {
    // Quoting that MATTERS: `a b` is one argv entry only if the command's own
    // quotes survive to the shell that runs it. A layer that strips or re-parses
    // them prints "a" and fails here — which a command whose quotes are
    // decorative could not detect.
    const started = await startJob({
      command: 'node -e "console.log(process.argv[1])" "a b"',
    });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(0);
    expect(readLog(started.jobId).trim()).toBe("a b");
  });

  it("delivers a quoted argument holding `|` and `&` as one argument", async () => {
    // The defect this pair pins, measured on the real box with 1.0.40: a job
    // whose command carried a metacharacter INSIDE its own quotes died with
    // `'b')""' is not recognized as an internal or external command`, while the
    // identical text through do:exec ran. cmd scans a line for operators before
    // it starts anything, so our quotes around the command let the command's own
    // first quote close ours, and the `|` after it became a pipe — splitting the
    // line and handing its right-hand half to the shell as a program name.
    //
    // A real child process, because that is what the argument has to reach; and
    // the control below differs ONLY in the metacharacters, so a failure here
    // cannot be blamed on the quoting of the probe itself.
    const control = await startJob({ command: 'node -e "console.log(process.argv[1])" "a b c"' });
    await waitForExit(control.jobId);
    expect(expectJob(manager.status({ jobId: control.jobId })).exitCode).toBe(0);
    expect(readLog(control.jobId).trim()).toBe("a b c");

    const started = await startJob({ command: 'node -e "console.log(process.argv[1])" "a | b & c"' });
    await waitForExit(started.jobId);

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    // Asserted before the output, because THIS is what the caller of
    // remote_job_start never sees: a job that reported a jobId and started
    // nothing looks identical from outside until someone reads the log.
    expect(settled.exitCode).toBe(0);
    expect(readLog(started.jobId).trim()).toBe("a | b & c");
    expect(readLog(started.jobId)).not.toContain("is not recognized");
  });

  it("still runs a pipeline the job actually meant", async () => {
    // The other side of the same line: a metacharacter the command means as an
    // operator must keep working, and every stage's output must still land in
    // the log (they inherit the redirected handle from the shell above them).
    const started = await startJob({
      command: "node -e \"console.log('piped-through')\" | findstr piped",
    });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(0);
    expect(readLog(started.jobId)).toContain("piped-through");
  });

  it("resolves an undefined percent reference to nothing, as sh does", async () => {
    // Deliberately POSIX-shaped: `sh -c 'echo $NOPE'` prints an empty line, and a
    // job command means the same thing on both platforms or it means nothing.
    // Reaching the program as the literal `%AIC_NO_SUCH_VARIABLE%` would be the
    // OTHER design — no expansion at all — under which the documented `env`
    // parameter could not be referenced from a Windows command at all.
    const started = await startJob({
      command: 'node -e "console.log(JSON.stringify(process.argv[1]))" %AIC_NO_SUCH_VARIABLE%',
    });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(0);
    expect(readLog(started.jobId).trim()).toBe("undefined");
  });

  it("expands a variable the caller passed in `env`", async () => {
    // The point of the round: `env` is a documented parameter, so a command must
    // be able to READ what it set — the POSIX side has always been able to.
    const started = await startJob({
      command: 'node -e "console.log(process.argv[1])" %AIC_FROM_ENV%',
      env: { AIC_FROM_ENV: "value-from-env" },
    });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(0);
    expect(readLog(started.jobId).trim()).toBe("value-from-env");
  });

  it("expands the command's percent references exactly once", async () => {
    // The sharp version of the case above, which an undefined variable cannot
    // detect: AIC_PROBE's VALUE is the text `%AIC_INNER%`. One expansion prints
    // that text. A second — one hidden parse pass too many, the regression this
    // wrapper exists to remove — prints `boom` instead, silently and plausibly.
    const started = await startJob({
      command: 'node -e "console.log(process.argv[1])" %AIC_PROBE%',
      env: { AIC_PROBE: "%AIC_INNER%", AIC_INNER: "boom" },
    });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(0);
    expect(readLog(started.jobId).trim()).toBe("%AIC_INNER%");
  });

  it("expands ONCE inside a pipeline too", async () => {
    // This test used to pin the opposite, as a measured limit of `call`: a
    // pipeline side got a fresh `cmd /S /D /c` and therefore a SECOND percent
    // phase, so this probe printed `boom` instead of `%AIC_INNER%`. Its own
    // comment said that if the extra round ever disappeared, the answer would
    // become `%AIC_INNER%` and the documentation should be corrected. It did, and
    // it has: with the command written into the command file, the one round is
    // the batch parser's own, applied to the whole line before any pipeline
    // child exists — so one round now really means one, everywhere.
    const started = await startJob({
      command: 'node -e "console.log(process.argv[1])" %AIC_PROBE% | findstr /r "."',
      env: { AIC_PROBE: "%AIC_INNER%", AIC_INNER: "boom" },
    });
    await waitForExit(started.jobId);

    expect(readLog(started.jobId).trim()).toBe("%AIC_INNER%");
  });

  it("leaves a caret inside the command's own quotes alone", async () => {
    // Also inherited from `call`: its re-parse escaped batch's escape character a
    // second time, so `"a^b"` reached the program as `a^^b`. The old comment
    // called it unfixable — "removing it means removing `call`, and with it the
    // round that lets a command read the `env` the caller passed". That premise
    // was wrong: writing the command into the file keeps the round AND drops the
    // doubling, because there is now one parse rather than a parse plus a
    // re-parse. A real child process, because the whole question is what the
    // PROGRAM receives.
    const started = await startJob({
      command: 'node -e "console.log(process.argv[1])" "a^b"',
    });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(0);
    expect(readLog(started.jobId).trim()).toBe("a^b");
  });

  it("propagates the exit code of a child that never exits the shell itself", async () => {
    // The propagation path proper, which `echo x & exit /b 3` does NOT exercise:
    // an `&` splits the line before `call` ever applies, and the `exit /b` then
    // sets the shell's code by hand. Here a real child exits 7 and says nothing
    // about the shell, so the 7 can only arrive by falling off the end of the
    // command script and out of the nested `cmd /c` — the mechanism that
    // replaced the `exit /b %ERRORLEVEL%` line. Reintroduce anything of ours
    // after the command, or lose the fall-through, and this reports 0 or 1.
    const started = await startJob({ command: 'node -e "process.exit(7)"' });
    await waitForExit(started.jobId);

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(7);
  });

  it("runs a command ending in a caret without swallowing the script's own tail", async () => {
    // Measured on the real box with 1.0.40: a command ending in an unquoted `^`
    // ate the `exit /b %ERRORLEVEL%` line that followed it as a continuation,
    // execution fell through into the missing-cwd label, and a job that had just
    // run reported a working directory it could not enter. The command is now the
    // LAST line, so a trailing caret has nothing of ours left to eat. If anything
    // of ours is ever put back after it, the misleading message returns here.
    const started = await startJob({ command: "node -e \"console.log('caret-tail')\" ^" });
    await waitForExit(started.jobId);

    expect(readLog(started.jobId)).toContain("caret-tail");
    expect(readLog(started.jobId)).not.toContain("working directory could not be entered");
  });

  it("cannot have its exit code forged by ERRORLEVEL in the caller's env", async () => {
    // Measured: cmd resolves `%ERRORLEVEL%` from the ENVIRONMENT when a variable
    // of that name is there, in preference to the real status — so the identical
    // job whose child exits 5 recorded 0 with `ERRORLEVEL=0` in `env`. The `env`
    // parameter comes from a relay message, and a job's exit code is the one
    // thing a caller must not be able to write. Lowercase deliberately: Windows
    // looks environment variables up without regard to case, so a scrub that only
    // dropped the uppercase spelling would leave the hole open.
    const started = await startJob({
      command: 'node -e "process.exit(5)"',
      env: { errorlevel: "0", ERRORLEVEL: "0" },
    });
    await waitForExit(started.jobId);

    expect(expectJob(manager.status({ jobId: started.jobId })).exitCode).toBe(5);
  });

  it("refuses a command containing a line break", async () => {
    // Windows only, and refused rather than escaped: the command becomes the last
    // LINE of a batch file, so an embedded newline turns its tail into further
    // lines of OUR script — a different program from the one the caller wrote.
    // POSIX accepts the same request (see the POSIX case), which is why this
    // assertion lives in the group that actually runs on Windows.
    //
    // All three spellings, because the guard says `\r` OR `\n` and cmd ends a
    // line at either: a probe set that only ever carried `\n` would stay green
    // while a guard narrowed to `\n` alone let the bare-CR form through.
    const refusal = expectRefusal(await manager.start({ command: "echo one\r\necho two" }));
    expect(refusal.reason).toBe("invalid_request");
    expect(expectRefusal(await manager.start({ command: "echo one\necho two" })).reason).toBe(
      "invalid_request",
    );
    expect(expectRefusal(await manager.start({ command: "echo one\recho two" })).reason).toBe(
      "invalid_request",
    );
    // Nothing was started and nothing was left behind by the refusal.
    expect(jobDirNames()).toEqual([]);
  });

  it("does not run the command when the cwd vanished before the spawn", async () => {
    // The branch `exit /b 1` exists for, and the only test that executes it. The
    // cwd is checked in start() and entered by `cd /d` in command.cmd, so between
    // the two it can disappear — a network share dropping, a workspace deleted
    // out from under a queued start. Staged rather than raced: both halves are in
    // one synchronous start() call, so the directory is removed from INSIDE the
    // write of command.cmd, which happens after the check and immediately before
    // the spawn. To the running script that is indistinguishable from the real
    // thing — it simply finds no cwd.
    //
    // The load-bearing assertion is that the command did NOT run. Measured on the
    // real box (Windows 10.0.26200) by running this exact script pair against a
    // missing AIC_JOB_CWD, once as shipped and once with the `exit /b 1` line
    // deleted:
    //
    //   as shipped : exit file `1`, notice in the log, command did NOT run
    //   deleted    : exit file `0`, THE SAME notice in the log, command RAN
    //
    // So the log line is identical in both, and it is the sentinel and the exit
    // code that tell them apart. A test that only looked for the notice would pass
    // with the guard gone — which is exactly the hole this closes.
    const vanishing = path.join(tmpBase, "vanishing-cwd");
    // Absolute, so the sentinel does not depend on where the command ends up
    // running: the whole question is whether it runs ANYWHERE.
    const sentinel = path.join(tmpBase, "the-command-ran");
    const command = `node -e "require('fs').writeFileSync(process.argv[1], 'ran')" "${sentinel}"`;

    // The positive counterpart first, with the cwd left alone: the same command
    // in the same shape DOES leave the sentinel behind, so its absence below
    // means the guard stopped it rather than that the probe never worked.
    fs.mkdirSync(vanishing);
    const control = await startJob({ command, cwd: vanishing });
    await waitForExit(control.jobId);
    expect(expectJob(manager.status({ jobId: control.jobId })).exitCode).toBe(0);
    expect(fs.existsSync(sentinel)).toBe(true);
    fs.rmSync(sentinel);

    let removals = 0;
    metaWrite.before = (_dir, fileName) => {
      if (fileName !== "command.cmd" || !fs.existsSync(vanishing)) return;
      fs.rmSync(vanishing, { recursive: true, force: true });
      removals += 1;
    };
    const started = await startJob({ command, cwd: vanishing });
    await waitForExit(started.jobId);
    // The staging actually happened — otherwise everything below would be
    // asserting about an ordinary job whose directory was still there.
    expect(removals).toBe(1);
    expect(fs.existsSync(vanishing)).toBe(false);

    const settled = expectJob(manager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    // The job FAILED, with the branch's own code rather than the command's.
    expect(settled.exitCode).toBe(1);
    expect(readLog(started.jobId)).toContain("working directory could not be entered");
    // …and the command never ran, anywhere.
    expect(fs.existsSync(sentinel)).toBe(false);
  });

  it("captures a job whose jobs root contains a percent pair", async () => {
    // resolveJobsRoot derives the Windows root from LOCALAPPDATA / the home
    // directory — i.e. from a username — or from AICOMMANDER_CONFIG_DIR, so a
    // path holding a literal `%…%` pair is a real shape. It must reach the
    // wrapper as text, never as something a shell expanded on the way.
    const pctRoot = path.join(tmpBase, "root-%USERNAME%-here", "jobs");
    const pctManager = new JobManager({ jobsRoot: pctRoot });
    const started = expectJob(await pctManager.start({ command: "node -e \"console.log('pct-ok')\"" }));
    await waitFor("the job in a percent-named root to write its exit file", () =>
      fs.existsSync(path.join(pctRoot, started.jobId, "exit")),
    );

    const settled = expectJob(pctManager.status({ jobId: started.jobId }));
    expect(settled.status).toBe("exited");
    expect(settled.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(pctRoot, started.jobId, "output.log"), "utf8")).toContain(
      "pct-ok",
    );
  });
});
