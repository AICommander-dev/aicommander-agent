import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { JOB_SCRIPT_REMOVED_ERROR } from "@aicommander/protocol";
import { ensurePrivateDir, PRIVATE_FILE_MODE } from "./atomic-file.js";
import {
  applyLoginShellLocale,
  applyLoginShellPath,
  applyNonInteractiveTerm,
  pendingLoginShellPath,
} from "./login-shell-path.js";
import {
  buildJobScopeArgv,
  jobScopeDescription,
  jobScopeUnitName,
  type JobScopeLauncher,
} from "./job-scope.js";
import { compareProcIdentity, readProcIdentity } from "./proc-identity.js";
import {
  buildJobScript,
  JOB_CWD_ENV,
  JOB_EXIT_PATH_ENV,
  JOB_LOG_PATH_ENV,
  jobScriptRemovedMessage,
  verifyWindowsJobScripts,
  windowsJobLaunch,
  writeWindowsJobScripts,
} from "./job-scripts.js";
import { EXIT_FILE, isDirectory, isWindows, LOG_FILE, SHARED_HOME_DIR } from "./job-store.js";
import { JobError, StartAborted } from "./job-types.js";
import { setJobNoticeEnv, UNKNOWN_OPERATOR } from "./job-notice.js";
import type { JobMeta, StartAbortReason } from "./job-types.js";
import { resolveWindowsLauncherPath } from "./windows-exec-launcher.js";

const JOB_ENV_DEFAULTS: Readonly<Record<string, string>> = { PYTHONUNBUFFERED: "1" };

type ProcessVerdict = "ours" | "gone" | "unverifiable";

export interface SpawnJobOptions {
  jobsRoot: string;
  meta: JobMeta;
  callerEnv: Record<string, string> | undefined;
  /** Bounded lookup started early by JobManager.start; stored as meta.operator. */
  operator?: Promise<string>;
  scopeLauncher: () => JobScopeLauncher | null;
  abortedStart: () => StartAbortReason | null;
  /** Desktop-only explicit path of the signed Windows launcher (outside ASAR). */
  windowsLauncherPath?: string;
  onExit: (code: number | null, signal: NodeJS.Signals | null) => void;
}

export async function spawnJob(
  opts: SpawnJobOptions,
): Promise<{ child: ChildProcess; pid: number; scope?: string }> {
  const { jobsRoot, meta } = opts;
  const dir = path.join(jobsRoot, meta.jobId);
  // Windows: the signed launcher's --job mode runs wrapper.cmd in a windowless
  // console. Where the x64 launcher cannot be resolved (a native ARM64
  // Node/agent build, a missing file) the legacy visible console is used; its
  // banner shows meta.operator. The lookup is bounded and awaited inside the
  // start window, so a cancel or disconnect meanwhile still prevents the spawn.
  const hiddenLauncher = isWindows ? resolveWindowsJobLauncher(opts.windowsLauncherPath) : null;
  if (opts.operator) meta.operator = await opts.operator;
  const operator = meta.operator ?? UNKNOWN_OPERATOR;
  throwIfAborted(opts.abortedStart());

  if (isWindows) {
    const refused = await writeWindowsJobScripts(dir, meta.command);
    if (refused !== null) {
      throw new JobError(jobScriptRemovedMessage(refused), JOB_SCRIPT_REMOVED_ERROR, refused);
    }
    throwIfAborted(opts.abortedStart());
  }

  const launch: { file: string; args: string[] } = isWindows
    ? windowsJobSpawnPlan(hiddenLauncher)
    : { file: "/bin/sh", args: ["-c", buildJobScript(meta.command)] };
  const launcher = isWindows ? null : opts.scopeLauncher();
  let scope: string | undefined;
  if (launcher) {
    scope = jobScopeUnitName(meta.jobId);
    const wrapped = buildJobScopeArgv({
      systemdRun: launcher.systemdRun,
      unit: scope,
      description: jobScopeDescription(meta.jobId),
      file: launch.file,
      args: launch.args,
    });
    launch.file = wrapped.file;
    launch.args = wrapped.args;
  }

  let logFd: number | null = fs.openSync(path.join(dir, LOG_FILE), "a", PRIVATE_FILE_MODE);
  if (isWindows) {
    fs.closeSync(logFd);
    logFd = null;
  }
  try {
    if (isWindows) {
      const fault = await verifyWindowsJobScripts(dir, meta.command);
      if (fault !== null) {
        throw new JobError(jobScriptRemovedMessage(fault), JOB_SCRIPT_REMOVED_ERROR, fault);
      }
    }
    // This remains the last observation before spawn; there is no await after it.
    throwIfAborted(opts.abortedStart());
    const hidden = hiddenLauncher !== null;
    const child = spawn(launch.file, launch.args, {
      // The legacy Windows command line is a shell string; the launcher is not.
      shell: isWindows && !hidden,
      cwd: isWindows ? dir : meta.cwd,
      env: buildJobEnv(meta, jobsRoot, opts.callerEnv, operator),
      // The launcher reports the wrapper cmd.exe pid on its stdout; the job's
      // own std handles are NUL regardless.
      stdio: hidden
        ? ["ignore", "pipe", "ignore"]
        : logFd === null ? ["ignore", "ignore", "ignore"] : ["ignore", logFd, logFd],
      detached: true,
      windowsHide: true,
    });
    if (child.pid === undefined) throw new Error("the shell did not start");

    // Listeners must exist before unref so prompt settlement cannot be missed.
    // An exit while the launcher's pid report is pending is replayed afterwards.
    let ready = !hidden;
    let early: [number | null, NodeJS.Signals | null] | null = null;
    child.on("exit", (code, signal) => {
      if (ready) opts.onExit(code, signal);
      else early = [code, signal];
    });
    child.on("error", () => undefined);
    child.unref();
    if (!hidden) return { child, pid: child.pid, scope };

    let pid: number;
    try {
      pid = await readLauncherPid(child, LAUNCHER_PID_TIMEOUT_MS);
    } catch (err) {
      signalProcessTree(child.pid, "SIGKILL");
      throw err;
    }
    ready = true;
    const replay = early as [number | null, NodeJS.Signals | null] | null;
    if (replay !== null) setImmediate(() => opts.onExit(replay[0], replay[1]));
    return { child, pid, scope };
  } finally {
    if (logFd !== null) fs.closeSync(logFd);
  }
}

const LAUNCHER_PID_TIMEOUT_MS = 5000;

/**
 * Reads the wrapper cmd.exe pid the launcher's --job mode prints on stdout.
 * The job records that pid, not the launcher's, so an upgrade that kills
 * launchers by image name leaves the job tracked, cancellable and counted.
 */
function readLauncherPid(child: ChildProcess, timeoutMs: number): Promise<number> {
  const stdout = child.stdout;
  if (stdout === null) return Promise.reject(new Error("the job launcher has no stdout"));
  return new Promise<number>((resolve, reject) => {
    let text = "";
    let done = false;
    const finish = (pid: number | null): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      stdout.removeAllListeners("data");
      stdout.on("error", () => undefined);
      stdout.destroy();
      if (pid !== null) resolve(pid);
      else reject(new Error("the job launcher did not report the job's process id"));
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    stdout.setEncoding("latin1");
    stdout.on("data", (chunk: string) => {
      text += chunk;
      const nl = text.indexOf("\n");
      if (nl !== -1) finish(parseLauncherPid(text.slice(0, nl)));
      else if (text.length > 32) finish(null);
    });
    stdout.on("end", () => finish(null));
    stdout.on("error", () => finish(null));
  });
}

/** A positive decimal pid line (optionally CR-terminated), else null. */
export function parseLauncherPid(line: string): number | null {
  const trimmed = line.replace(/\r$/, "");
  if (!/^[1-9][0-9]{0,9}$/.test(trimmed)) return null;
  const pid = Number(trimmed);
  return pid <= 0xffffffff ? pid : null;
}

/** The signed launcher path for hidden Windows jobs, or null when unavailable. */
export function resolveWindowsJobLauncher(explicitPath: string | undefined): string | null {
  try {
    return resolveWindowsLauncherPath({ explicitPath });
  } catch {
    return null;
  }
}

/** What to spawn for a Windows job: the launcher's --job mode, else the legacy shell line. */
export function windowsJobSpawnPlan(launcherPath: string | null): { file: string; args: string[] } {
  return launcherPath === null ? windowsJobLaunch() : { file: launcherPath, args: ["--job"] };
}

function throwIfAborted(reason: StartAbortReason | null): void {
  if (reason !== null) throw new StartAborted(reason);
}

/** Set in every job's environment (all platforms). */
export const JOB_ID_ENV = "AIC_JOB_ID";
/** Set when the job was started with an operationId. */
export const JOB_OPERATION_ID_ENV = "AIC_OPERATION_ID";

function buildJobEnv(
  meta: JobMeta,
  jobsRoot: string,
  callerEnv: Record<string, string> | undefined,
  operator: string,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...JOB_ENV_DEFAULTS };
  void pendingLoginShellPath();
  applyLoginShellPath(env);
  applyLoginShellLocale(env);
  applyNonInteractiveTerm(env);
  if (callerEnv && typeof callerEnv === "object") {
    for (const [key, value] of Object.entries(callerEnv)) {
      if (typeof key === "string" && key !== "" && typeof value === "string") env[key] = value;
    }
  }
  // cmd resolves ERRORLEVEL from the environment before the real exit status.
  for (const key of Object.keys(env)) {
    if (key.toUpperCase() === "ERRORLEVEL") delete env[key];
  }
  const home = resolveJobHome(jobsRoot, meta.cwd, typeof callerEnv?.["HOME"] === "string");
  if (home) env["HOME"] = home;
  if (meta.gpuIndex !== null) env["CUDA_VISIBLE_DEVICES"] = String(meta.gpuIndex);
  // Identity for the job's own checkpoints; set after the caller's env so it
  // cannot be spoofed (any case variant is dropped first, for Windows).
  for (const key of Object.keys(env)) {
    const upper = key.toUpperCase();
    if (upper === JOB_ID_ENV || upper === JOB_OPERATION_ID_ENV) delete env[key];
  }
  env[JOB_ID_ENV] = meta.jobId;
  if (meta.operationId !== undefined) env[JOB_OPERATION_ID_ENV] = meta.operationId;
  env[JOB_EXIT_PATH_ENV] = path.join(jobsRoot, meta.jobId, EXIT_FILE);
  env[JOB_LOG_PATH_ENV] = path.join(jobsRoot, meta.jobId, LOG_FILE);
  if (isWindows) {
    env[JOB_CWD_ENV] = meta.cwd;
    setJobNoticeEnv(env, meta.jobId, operator, meta.startedAt);
  }
  return env;
}

function resolveJobHome(
  jobsRoot: string,
  cwd: string,
  callerSetHome: boolean,
): string | undefined {
  if (callerSetHome || isWindows) return undefined;
  if (typeof process.getuid !== "function" || process.getuid() !== 0) return undefined;
  const ownerHome = homeOfPathOwner(cwd);
  if (ownerHome) return ownerHome;
  const shared = path.join(jobsRoot, SHARED_HOME_DIR);
  try {
    ensurePrivateDir(shared);
    return shared;
  } catch {
    return undefined;
  }
}

function homeOfPathOwner(target: string): string | undefined {
  try {
    const uid = fs.statSync(target).uid;
    if (uid === 0) return undefined;
    const passwd = fs.readFileSync("/etc/passwd", "utf8");
    for (const line of passwd.split("\n")) {
      const fields = line.split(":");
      if (fields.length < 6 || Number(fields[2]) !== uid) continue;
      const home = fields[5];
      if (home && path.isAbsolute(home) && isDirectory(home) && ownerUid(home) === uid) return home;
      return undefined;
    }
  } catch {
    // Containers and hardened systems may not expose passwd or the cwd owner.
  }
  return undefined;
}

function ownerUid(target: string): number | null {
  try {
    return fs.statSync(target).uid;
  } catch {
    return null;
  }
}

/** Retry once because a transient identity miss otherwise rejects the whole start. */
export function captureProcIdentity(pid: number): string | null {
  return readProcIdentity(pid) ?? readProcIdentity(pid);
}

/**
 * Distinguishes proof of ownership, proof of absence, and an inconclusive hold.
 * A null pid is gone because failed or unrecorded starts leave nothing to probe;
 * ESRCH also proves absence. EPERM still permits an identity probe, while a
 * missing, legacy, or unparseable identity remains unverifiable.
 */
export function verifyJobProcess(meta: JobMeta): ProcessVerdict {
  if (meta.pid === null) return "gone";
  try {
    process.kill(meta.pid, 0);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ESRCH") return "gone";
    if (code !== "EPERM") return "unverifiable";
  }
  const identity = readProcIdentity(meta.pid);
  if (identity === null || meta.procIdentity === null) return "unverifiable";
  switch (compareProcIdentity(meta.procIdentity, identity)) {
    case "match":
      return "ours";
    case "mismatch":
      return "gone";
    default:
      return "unverifiable";
  }
}

export function signalSpawned(
  child: ChildProcess,
  pid: number,
  signal: "SIGTERM" | "SIGKILL",
): void {
  if (child.exitCode !== null || child.signalCode !== null) return;
  signalProcessTree(pid, signal);
}

export function signalProcessTree(pid: number, signal: "SIGTERM" | "SIGKILL"): void {
  try {
    if (isWindows) {
      spawn("taskkill", ["/pid", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
    } else {
      process.kill(-pid, signal);
    }
  } catch {
    // The process may have exited between verification and signalling.
  }
}
