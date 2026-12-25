import { constants } from "node:fs";
import { access, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, join, relative, sep, win32 } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { AGENT_PROVIDERS, type AgentProvider, type CodingAgentInfo, type CodingAgents } from "@aicommander/protocol";
import { getAgentHookConfig } from "./agent-hook-config.js";
import { getAgentHookLaunchArgv } from "./agent-hook-launch.js";
import { pendingLoginShellPath } from "./login-shell-path.js";
import { providerEnv } from "./provider-cli.js";

export const CODING_AGENT_POLL_INTERVAL_MS = 5 * 60_000;

/** Match the absolute PATH and native Windows executable rules used for provider commands. */
async function findExecutable(provider: AgentProvider, directories: string[]): Promise<string | false | undefined> {
  const windows = process.platform === "win32";
  const name = windows ? provider + ".exe" : provider;
  let uncertain = false;
  for (const dir of directories) {
    const path = join(dir, name);
    try {
      if (!(await stat(path)).isFile()) continue;
      if (windows) return path;
      await access(path, constants.X_OK);
      return path;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP" ||
          (code === "EACCES" && (error as NodeJS.ErrnoException).syscall === "access")) continue;
      uncertain = true;
    }
  }
  return uncertain ? undefined : false;
}

/** Recognize release names from the native installers without executing PATH entries. */
async function installedVersion(provider: AgentProvider, path: string): Promise<string | undefined> {
  if (process.platform === "win32" || provider === "agy") return undefined;
  // The trusted part here is shape, which is all this display-only hint conveys.
  const target = await realpath(path).catch(() => undefined);
  if (!target) return undefined;
  const parts = relative(homedir(), target).split(sep);
  const name = basename(target);
  let version: string | undefined;
  if (provider === "claude" && parts.slice(0, -1).join("/") === ".local/share/claude/versions") {
    version = name;
  } else if (provider === "claude" && parts.slice(0, -5).join("/") === ".local/share/claude/versions/bundles" &&
      parts.slice(-4).join("/") === "claude.app/Contents/MacOS/claude") {
    version = /^(\d{1,9}\.\d{1,9}\.\d{1,9})@[a-f0-9.]+$/.exec(parts.at(-5) ?? "")?.[1];
  } else if (provider === "grok" && parts.slice(0, -1).join("/") === ".grok/downloads") {
    version = /^grok-(\d{1,9}\.\d{1,9}\.\d{1,9})-(?:macos|linux)-[\w-]+$/.exec(name)?.[1];
  } else if (provider === "codex" && parts.slice(0, -3).join("/") === ".codex/packages/standalone/releases" &&
      parts.at(-2) === "bin" && name === "codex") {
    version = /^(\d{1,9}\.\d{1,9}\.\d{1,9})-[\w-]+$/.exec(parts.at(-3) ?? "")?.[1];
  }
  return version && /^\d{1,9}\.\d{1,9}\.\d{1,9}$/.test(version) ? version : undefined;
}

async function inspectCli(provider: AgentProvider, directories: string[]): Promise<CodingAgentInfo | undefined> {
  const path = await findExecutable(provider, directories);
  if (path === undefined) return undefined;
  if (path === false) return { installed: false };
  const version = await installedVersion(provider, path);
  const info: CodingAgentInfo = { installed: true, ...(version ? { version } : {}) };
  if (provider !== "codex") {
    const argv = getAgentHookLaunchArgv();
    const { state } = await getAgentHookConfig(provider, argv);
    if (state === "missing") info.integration = argv ? "auto" : "blocked";
    else if (state !== "removed") info.integration = state;
  }
  // Native queue capability and provider sign-in require live evidence.
  return info;
}

export async function detectCodingAgents(): Promise<CodingAgents> {
  await pendingLoginShellPath();
  const path = providerEnv().PATH;
  if (!path) return {};
  const directories = [...new Set(path.split(process.platform === "win32" ? win32.delimiter : ":"))];
  const rows = await Promise.all(AGENT_PROVIDERS.map(async provider =>
    [provider, await inspectCli(provider, directories)] as const));
  const result: CodingAgents = {};
  for (const [provider, info] of rows) if (info) result[provider] = info;
  return result;
}

/** One report per socket on startup, then only changed snapshots. */
export function startCodingAgentInventory(
  signal: AbortSignal,
  send: (snapshot: CodingAgents) => void,
  probe = detectCodingAgents,
): () => CodingAgents | undefined {
  let latest: CodingAgents | undefined;
  let pending = false;
  const refresh = async () => {
    if (signal.aborted || pending) return;
    pending = true;
    try {
      const found = await probe();
      if (signal.aborted || isDeepStrictEqual(latest, found)) return;
      send(found);
      latest = found;
    } catch { /* Leave the last known inventory in place on probe failure. */ }
    finally { pending = false; }
  };
  if (!signal.aborted) {
    void refresh();
    const interval = setInterval(() => { void refresh(); }, CODING_AGENT_POLL_INTERVAL_MS);
    interval.unref?.();
    signal.addEventListener("abort", () => clearInterval(interval), { once: true });
  }
  return () => latest;
}
