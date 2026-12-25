import { describe, expect, it, vi, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { ANONYMOUS_OPERATOR, boundedJobOperator, formatJobStartedAt, jobNoticeAdminsProvider, JOB_NOTICE_ACCOUNTS_TTL_MS, JOB_NOTICE_ID_ENV, JOB_NOTICE_OPERATOR_ENV,
  JOB_NOTICE_STARTED_ENV, resolveJobOperator, safeJobNoticeText, sanitizeJobOperator, setJobNoticeEnv, UNKNOWN_OPERATOR } from "../job-notice.js";
import { WINDOWS_JOB_WRAPPER, writeWindowsJobScripts, JOB_CWD_ENV, JOB_EXIT_PATH_ENV, JOB_LOG_PATH_ENV } from "../job-scripts.js";
import type { AdminsResult } from "../device-admin.js";
import { JobManager } from "../job-manager.js";
import { resolveWindowsJobLauncher } from "../job-process.js";

afterEach(() => vi.useRealTimers());

async function removeWhenReleased(dir: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      const transient = code === "EBUSY" || code === "EPERM" || code === "ENOTEMPTY";
      // Past the deadline a lock is no longer slow release but a leaked child, so fail.
      if (!transient || Date.now() >= deadline) throw err;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

describe("job terminal notice", () => {
  it.skipIf(process.platform === "win32")("records the masked operator for POSIX jobs, never in the summary", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-notice-posix-"));
    try {
      const manager = new JobManager({ jobsRoot: dir, scopeLauncher: () => null });
      const resolveOperator = vi.fn(async () => "u***@example.com");
      const result = await manager.start({ command: "printf payload", resolveOperator });
      expect(result).toMatchObject({ ok: true, kind: "job" });
      expect(resolveOperator).toHaveBeenCalledOnce();
      if (result.ok && result.kind === "job") {
        expect(JSON.stringify(result.job)).not.toContain("example.com");
        const meta = JSON.parse(fs.readFileSync(path.join(dir, result.job.jobId, "meta.json"), "utf8")) as { operator?: string };
        expect(meta.operator).toBe("u***@example.com");
        await vi.waitFor(() => expect(fs.existsSync(path.join(dir, result.job.jobId, "exit"))).toBe(true));
        const listed = manager.list({ includeCommand: true });
        expect(JSON.stringify(listed)).not.toContain("example.com");
      }
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it("sanitizes the persisted operator: no control characters, bounded, never empty", async () => {
    expect(sanitizeJobOperator("u***@example.com\r\n\u0007x")).toBe("u***@example.com   x");
    expect(sanitizeJobOperator("a".repeat(500))).toHaveLength(160);
    expect(sanitizeJobOperator("  ")).toBe(UNKNOWN_OPERATOR);
    expect(sanitizeJobOperator(42)).toBe(UNKNOWN_OPERATOR);
    expect(await boundedJobOperator(async () => "u***@example.com\n")).toBe("u***@example.com");
    // The legacy banner keeps its cmd-safe form of the anonymous constant.
    expect(safeJobNoticeText(ANONYMOUS_OPERATOR)).toBe("access code ?anonymous?");
  });

  it("uses only the matching server-masked account, never its machine alias", async () => {
    const list = vi.fn(async (): Promise<AdminsResult> => ({ codeFresh: false, upgradeSuggested: false, admins: [
      { userId: "owner", maskedEmail: "o***@example.com", alias: "private-machine", linkedAt: "", lastSeenAt: null, blocked: false },
    ] }));
    expect(await resolveJobOperator({ id: "owner", anonymous: false }, "", list)).toBe("o***@example.com");
    expect(await resolveJobOperator({ id: "missing", anonymous: false }, "", list)).toBe(UNKNOWN_OPERATOR);
    expect(await resolveJobOperator({ id: "owner", anonymous: false }, "", list)).toBe("o***@example.com");
    expect(list).toHaveBeenCalledOnce();
  });

  it("does not look up anonymous or missing operators", async () => {
    const list = vi.fn();
    expect(await resolveJobOperator({ id: "anon", anonymous: true }, "", list)).toBe(ANONYMOUS_OPERATOR);
    expect(ANONYMOUS_OPERATOR).toBe("access code (anonymous)");
    expect(await resolveJobOperator(undefined, "", list)).toBe(UNKNOWN_OPERATOR);
    expect(list).not.toHaveBeenCalled();
  });

  it("coalesces concurrent users and caches missing users until the shared TTL expires", async () => {
    vi.useFakeTimers();
    let release!: (result: AdminsResult) => void;
    const list = vi.fn(() => new Promise<AdminsResult>((done) => { release = done; }));
    const lookup = (id: string) => resolveJobOperator({ id, anonymous: false }, "", list);
    const pending = Array.from({ length: 20 }, (_, i) => lookup(`user-${i}`));
    await Promise.resolve();
    expect(list).toHaveBeenCalledOnce();
    release({ codeFresh: false, upgradeSuggested: false, admins: [] });
    expect(await Promise.all(pending)).toEqual(Array(20).fill(UNKNOWN_OPERATOR));
    await lookup("another-user");
    await vi.advanceTimersByTimeAsync(JOB_NOTICE_ACCOUNTS_TTL_MS - 1);
    await lookup("another-job");
    expect(list).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(1);
    const refreshed = lookup("another-user");
    await Promise.resolve();
    expect(list).toHaveBeenCalledTimes(2);
    release({ codeFresh: false, upgradeSuggested: false, admins: [] });
    await refreshed;
  });

  it("keeps provider identity across reconnects and isolates server/device rotation", () => {
    const device = { deviceId: "device-a", deviceSecret: "secret-a" };
    const first = jobNoticeAdminsProvider("https://relay-a", device);
    expect(jobNoticeAdminsProvider("https://relay-a", { ...device })).toBe(first);
    expect(jobNoticeAdminsProvider("https://relay-b", device)).not.toBe(first);
    expect(jobNoticeAdminsProvider("https://relay-a", { ...device, deviceId: "device-b" })).not.toBe(first);
    expect(jobNoticeAdminsProvider("https://relay-a", { ...device, deviceSecret: "rotated" })).not.toBe(first);
  });

  it("backs off failures and isolates account providers", async () => {
    vi.useFakeTimers();
    const failed = vi.fn(async (): Promise<AdminsResult> => { throw new Error("HTTP 429"); });
    const other = vi.fn(async (): Promise<AdminsResult> => ({ codeFresh: false, upgradeSuggested: false, admins: [] }));
    const operator = { id: "owner", anonymous: false };
    for (let i = 0; i < 20; i++) expect(await resolveJobOperator(operator, "", failed)).toBe(UNKNOWN_OPERATOR);
    await resolveJobOperator(operator, "", other);
    expect(failed).toHaveBeenCalledOnce();
    expect(other).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(JOB_NOTICE_ACCOUNTS_TTL_MS);
    await resolveJobOperator(operator, "", failed);
    expect(failed).toHaveBeenCalledTimes(2);
  });

  it("fails open on thrown errors, rejection and timeout", async () => {
    expect(await boundedJobOperator(() => { throw new Error("network"); })).toBe(UNKNOWN_OPERATOR);
    expect(await boundedJobOperator(() => Promise.reject(new Error("network")))).toBe(UNKNOWN_OPERATOR);
    vi.useFakeTimers();
    const result = boundedJobOperator(() => new Promise(() => undefined));
    await vi.advanceTimersByTimeAsync(750);
    expect(await result).toBe(UNKNOWN_OPERATOR);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("replaces all case variants of caller/inherited notice variables and removes CMD syntax", () => {
    const env = { aicommander_job_notice_id: "fake", AiCommander_Job_Notice_Operator: "fake",
      aicommander_job_notice_started: "fake", KEEP: "ok" };
    setJobNoticeEnv(env, 'job&echo HACK>%TEMP%!', 'x"|&<>^%!\r\n\u001b@example.com', 0);
    expect(Object.keys(env).sort()).toEqual([JOB_NOTICE_ID_ENV, JOB_NOTICE_OPERATOR_ENV, JOB_NOTICE_STARTED_ENV, "KEEP"].sort());
    expect(Object.values(env).join(" ")).not.toMatch(/[&<>^%!"|\r\n\u001b]/);
    expect(safeJobNoticeText("a".repeat(1000))).toHaveLength(160);
    expect(safeJobNoticeText("o***@example.com")).toBe("o***@example.com");
  });

  it("prints local start time with an explicit UTC offset", () => {
    const date = new Date(2026, 8, 5, 14, 30, 0);
    const formatted = formatJobStartedAt(date.getTime());
    expect(formatted).toMatch(/^2026-09-05 14:30:00 UTC[+-]\d{2}:\d{2}$/);
    expect(Date.parse(formatted.replace(" UTC", ""))).toBe(date.getTime());
    expect(formatJobStartedAt(NaN)).toBe("Time unavailable");
  });

  it("keeps the banner on CON before the unchanged nested command and immediate exit marker", () => {
    const lines = WINDOWS_JOB_WRAPPER.trimEnd().split("\r\n");
    expect(lines[1]).toBe("title AI Commander - running job");
    expect(lines.slice(2, -2)).toEqual([
      "echo AI Commander is running a remotely started job. > CON",
      `echo Job: %${JOB_NOTICE_ID_ENV}% > CON`,
      `echo Started by: %${JOB_NOTICE_OPERATOR_ENV}% > CON`,
      `echo Started at: %${JOB_NOTICE_STARTED_ENV}% > CON`,
      "echo Closing this window may stop the job. > CON",
      "echo View job output and status in AI Commander. > CON",
    ]);
    expect(lines.slice(-2)).toEqual([
      `cmd /d /s /c .\\command.cmd >> "%${JOB_LOG_PATH_ENV}%" 2>&1`,
      `echo %ERRORLEVEL% > "%${JOB_EXIT_PATH_ENV}%"`,
    ]);
  });

  it.skipIf(process.platform !== "win32")("executes with dangerous display values without changing job output or exit", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-notice-"));
    try {
      await writeWindowsJobScripts(dir, "echo payload&exit /b 7");
      const env = { ...process.env, [JOB_CWD_ENV]: dir, [JOB_LOG_PATH_ENV]: path.join(dir, "output.log"),
        [JOB_EXIT_PATH_ENV]: path.join(dir, "exit") };
      setJobNoticeEnv(env, 'id&echo hacked>injected', '%PATH%!PATH!&echo hacked>injected', 0);
      const result = spawnSync("cmd.exe", ["/d", "/v:on", "/s", "/c", ".\\wrapper.cmd"], { cwd: dir, env });
      expect(result.error).toBeUndefined();
      expect(fs.readFileSync(path.join(dir, "output.log"), "utf8").trim()).toBe("payload");
      expect(fs.readFileSync(path.join(dir, "exit"), "utf8").trim()).toBe("7");
      expect(fs.existsSync(path.join(dir, "injected"))).toBe(false);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it.skipIf(process.platform !== "win32")("shows the banner and title in the production detached job console", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-notice-console-"));
    try {
      const reportPath = path.join(dir, "console.json");
      const fixture = fs.readFileSync(fileURLToPath(new URL("./fixtures/job-console-report.ps1", import.meta.url)), "utf8");
      const encoded = Buffer.from(fixture, "utf16le").toString("base64");
      // The banner exists only on the legacy visible console: an unresolvable launcher
      // path pins it even on a runner that built the hidden-job launcher.
      const manager = new JobManager({
        jobsRoot: path.join(dir, "jobs"),
        windowsLauncherPath: path.join(dir, "missing-aicommander-win-exec-x64.exe"),
      });
      const result = await manager.start({
        command: `powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}`,
        env: { AIC_TEST_CONSOLE_REPORT: reportPath },
        resolveOperator: async () => "o***@example.com",
      });
      expect(result).toMatchObject({ ok: true, kind: "job" });
      if (!result.ok || result.kind !== "job") throw new Error("Job did not start");
      const jobDir = path.join(dir, "jobs", result.job.jobId);
      // Normally ~2.5 s. A cold runner compiling the fixture's Add-Type has exceeded 20 s, so
      // wait longer, and on a timeout report what the job left behind: no log and no exit
      // marker is a different failure than a slow or failed PowerShell.
      await vi.waitFor(() => expect(fs.existsSync(path.join(jobDir, "exit"))).toBe(true), { timeout: 60_000 })
        .catch(() => {
          const logPath = path.join(jobDir, "output.log");
          const log = fs.existsSync(logPath) ? JSON.stringify(fs.readFileSync(logPath, "utf8").slice(-2000)) : "<missing>";
          throw new Error(`No exit marker after 60 s. Job dir: ${fs.readdirSync(jobDir).join(", ")}. output.log: ${log}`);
        });
      expect(fs.readFileSync(path.join(jobDir, "exit"), "utf8").trim()).toBe("7");
      expect(fs.readFileSync(path.join(jobDir, "output.log"), "utf8").trim()).toBe("payload");
      const report = JSON.parse(fs.readFileSync(reportPath, "utf8").replace(/^\uFEFF/, "")) as { title: string; screen: string };
      // An elevated PowerShell host may prepend "Administrator: " to the inherited title.
      expect(report.title).toContain("AI Commander - running job");
      expect(report.screen).toContain("AI Commander is running a remotely started job.");
      expect(report.screen).toContain(`Job: ${result.job.jobId}`);
      expect(report.screen).toContain("Started by: o***@example.com");
      expect(report.screen).toContain(`Started at: ${formatJobStartedAt(result.job.startedAt)}`);
      expect(report.screen).toContain("Closing this window may stop the job.");
      expect(report.screen).toContain("View job output and status in AI Commander.");
    } finally {
      // The exit marker precedes cmd (and PowerShell's Add-Type compiler) releasing
      // handles inside the job directory. Those handles belong to child processes, and a
      // loaded runner outlasted even rmSync's linear backoff (maxRetries 20 × retryDelay 50
      // ≈ 10s per path), so retry on the async clock for 30s — three times that budget.
      await removeWhenReleased(dir, 30_000);
    }
  }, 120_000);

  const hiddenLauncher = process.platform === "win32" ? resolveWindowsJobLauncher(undefined) : null;
  it.skipIf(hiddenLauncher === null)("runs a hidden job through the launcher and records its wrapper cmd.exe", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-hidden-job-"));
    try {
      const manager = new JobManager({ jobsRoot: path.join(dir, "jobs"), windowsLauncherPath: hiddenLauncher! });
      const result = await manager.start({
        command: "echo out-line& echo err-line 1>&2& ping -n 4 127.0.0.1 >nul& exit /b 5",
      });
      if (!result.ok || result.kind !== "job") throw new Error("Job did not start");
      const { jobId } = result.job;
      const meta = JSON.parse(fs.readFileSync(path.join(dir, "jobs", jobId, "meta.json"), "utf8")) as { pid: number };
      // While the job runs, its recorded pid is the wrapper cmd.exe, not the launcher.
      const task = spawnSync("tasklist", ["/FI", `PID eq ${meta.pid}`, "/FO", "CSV", "/NH"], { encoding: "utf8" });
      expect(task.stdout.toLowerCase()).toContain('"cmd.exe"');
      await vi.waitFor(() => {
        const status = manager.status({ jobId });
        expect(status).toMatchObject({ ok: true, job: { status: "exited", exitCode: 5 } });
      }, { timeout: 60_000, interval: 250 });
      const log = fs.readFileSync(path.join(dir, "jobs", jobId, "output.log"), "utf8");
      expect(log).toContain("out-line");
      expect(log).toContain("err-line");
    } finally {
      await removeWhenReleased(dir, 30_000);
    }
  }, 120_000);
});
