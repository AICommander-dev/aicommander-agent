import { execFile } from "node:child_process";
import { stat } from "node:fs/promises";
import { homedir } from "node:os";
import { posix, win32 } from "node:path";
import { applyLoginShellPath, pendingLoginShellPath } from "./login-shell-path.js";

function fullyQualifiedWindowsPath(path: string): boolean {
  // Node also considers \foo absolute on Windows. The drive is still implicit.
  return win32.isAbsolute(path) && win32.parse(path).root.length > 1;
}

// Never pass relay credentials, provider API keys, shell startup hooks or
// project-specific environment overrides to a provider command.
export function providerEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { HOME: homedir(), PATH: process.env.PATH };
  for (const key of ["USER", "USERPROFILE", "SystemRoot", "APPDATA", "LOCALAPPDATA", "LANG", "TMPDIR", "XDG_RUNTIME_DIR", "CODEX_HOME"]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  applyLoginShellPath(env);
  const windows = process.platform === "win32";
  const { delimiter } = windows ? win32 : posix;
  const isAbsolute = windows ? fullyQualifiedWindowsPath : posix.isAbsolute;
  env.PATH = (env.PATH ?? "").split(delimiter).filter(isAbsolute).join(delimiter);
  return env;
}

export function windowsSystemExecutable(name: "whoami.exe" | "taskkill.exe"): string | undefined {
  const root = process.env.SystemRoot;
  if (!root || !fullyQualifiedWindowsPath(root)) return undefined;
  return win32.join(root, "System32", name);
}

export async function resolveProviderExecutable(name: string): Promise<string | undefined> {
  await pendingLoginShellPath();
  if (process.platform !== "win32") return name;
  if (fullyQualifiedWindowsPath(name)) {
    return win32.extname(name).toLowerCase() === ".exe" ? name : undefined;
  }
  // CreateProcess can search the working directory for a bare name. Resolve
  // an installed native executable ourselves using the OS account's PATH.
  // Batch wrappers would require an explicit shell and are unsupported.
  if (!/^[\w-]+(?:\.exe)?$/i.test(name)) return undefined;
  const executable = win32.extname(name) ? name : name + ".exe";
  for (const dir of (providerEnv().PATH ?? "").split(win32.delimiter)) {
    if (!fullyQualifiedWindowsPath(dir)) continue;
    const candidate = win32.join(dir, executable);
    if ((await stat(candidate).catch(() => undefined))?.isFile()) return candidate;
  }
}

export async function ordinaryUser(): Promise<boolean> {
  if (process.platform !== "win32") return (process.geteuid?.() ?? process.getuid?.() ?? 0) > 0;
  // Only accept a positively identified standard integrity level.
  const executable = windowsSystemExecutable("whoami.exe");
  if (!executable) return false;
  const result = await providerCli(executable, ["/groups", "/fo", "csv"]);
  return result.status === "ok" && /"S-1-16-8192"/.test(result.stdout);
}

type CliResult = { status: "ok" | "failed" | "missing" | "unknown"; stdout: string };

export async function providerCli(
  name: string, args: string[], timeoutMs = 1500, acceptedExitCode?: number,
): Promise<CliResult> {
  if (process.getuid?.() === 0) return { status: "failed", stdout: "" };
  const executable = await resolveProviderExecutable(name);
  if (!executable) return { status: "missing", stdout: "" };
  return new Promise((resolve) => {
    const child = execFile(executable, args, {
      cwd: homedir(), env: providerEnv(), windowsHide: true, shell: false,
      timeout: timeoutMs, killSignal: "SIGKILL", maxBuffer: 64 * 1024,
    }, (error, stdout, stderr) => {
      // Errors may include the entire argv (including message text) and stderr.
      if (!error || (acceptedExitCode !== undefined && error.code === acceptedExitCode)) {
        resolve({ status: "ok", stdout: stdout || (args.includes("--help") ? stderr : "") });
      }
      else resolve({
        status: error.code === "ENOENT" ? "missing" : typeof error.code === "number" ? "failed" : "unknown",
        stdout: "",
      });
    });
    child.stdin?.end();
  });
}
