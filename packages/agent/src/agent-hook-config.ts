import { createHash, randomUUID } from "node:crypto";
import {
  closeSync, constants, fchmodSync, fchownSync, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync,
  openSync, readSync, realpathSync, renameSync, unlinkSync, writeFileSync, type Stats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { isAgentHookSupported } from "./agent-hook.js";

export type HookProvider = "claude" | "grok" | "agy";
type State = "missing" | "installed" | "blocked" | "unsupported" | "removed" | "disabled";
export type HookConfigStatus = {
  type: "hook";
  installed: boolean;
  state: State;
  installed_now?: true;
  reload_required?: true;
};

const configPaths: Record<HookProvider, string[]> = {
  claude: [".claude", "settings.json"],
  grok: [".grok", "hooks", "aicommander.json"],
  agy: [".gemini", "config", "hooks.json"],
};
const agyKey = "aicommander-agent-messaging";
const marker = "AICOMMANDER_AGENT_HOOK_V1";
const maxBytes = 1024 * 1024;
const status = (state: State, changed = false): HookConfigStatus => ({
  type: "hook", installed: state === "installed", state,
  ...(changed && state === "installed" && { installed_now: true, reload_required: true }),
});

type JsonObject = Record<string, unknown>;
function object(value: unknown): JsonObject {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected an object");
  return value as JsonObject;
}

function maybeStat(path: string) {
  try { return lstatSync(path); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return undefined;
  }
}

function isOwned(info: Stats) {
  return info.uid === process.getuid?.() && (info.mode & 0o022) === 0;
}

function checkParents(home: string, dir: string, create = false) {
  let path = home;
  const dirs = relative(home, dir).split(sep).filter(Boolean);
  for (const name of ["", ...dirs]) {
    path = join(path, name);
    let info = maybeStat(path);
    if (!info && create) {
      try { mkdirSync(path, { mode: 0o700 }); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error; }
      info = lstatSync(path);
    }
    if (!info) return false;
    if (!info.isDirectory() || !isOwned(info) || realpathSync(path) !== path) throw new Error("Unsafe directory");
  }
  return true;
}

type Snapshot = { info: Stats; content: Buffer };
function readFile(path: string): Snapshot | undefined {
  const entry = maybeStat(path);
  if (!entry) return undefined;
  if (!entry.isFile() || !isOwned(entry) || entry.nlink !== 1) throw new Error("Unsafe file");
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || !isOwned(info) || info.nlink !== 1 || info.ino !== entry.ino ||
        info.dev !== entry.dev || info.size > maxBytes) throw new Error("Unsafe file");
    const content = Buffer.alloc(info.size + 1);
    let offset = 0;
    for (let count = 0; offset < content.length; offset += count) {
      count = readSync(fd, content, offset, content.length - offset, offset);
      if (!count) break;
    }
    if (offset !== info.size) throw new Error("Concurrent edit");
    return { info, content: content.subarray(0, offset) };
  } finally { closeSync(fd); }
}

function unchanged(initial: Snapshot, current?: Snapshot) {
  return current && initial.info.dev === current.info.dev && initial.info.ino === current.info.ino &&
    initial.info.ctimeMs === current.info.ctimeMs && initial.content.equals(current.content);
}

function readConfig(home: string, path: string) {
  return checkParents(home, dirname(path)) ? readFile(path) : undefined;
}

function writeConfig(home: string, path: string, content: string, initial?: Snapshot, signal?: AbortSignal) {
  signal?.throwIfAborted();
  if (Buffer.byteLength(content) > maxBytes) throw new Error("Configuration too large");
  checkParents(home, dirname(path), true);
  const tmp = join(dirname(path), ".aicommander-" + randomUUID() + ".tmp");
  const fd = openSync(tmp, "wx", 0o600);
  let renamed = false;
  try {
    if (initial) {
      if (fstatSync(fd).gid !== initial.info.gid) fchownSync(fd, initial.info.uid, initial.info.gid);
      fchmodSync(fd, initial.info.mode & 0o777);
    }
    writeFileSync(fd, content);
    fsyncSync(fd);
    signal?.throwIfAborted();
    checkParents(home, dirname(path));
    if (!initial) {
      // Publishing a new file must not overwrite one created concurrently.
      linkSync(tmp, path);
    } else {
      if (!unchanged(initial, readFile(path))) throw new Error("Concurrent edit");
      renameSync(tmp, path);
      renamed = true;
    }
  } finally {
    closeSync(fd);
    if (!renamed) unlinkSync(tmp);
  }
}

function hookCommand(provider: HookProvider, argv: readonly string[]) {
  if (!argv[0] || !isAbsolute(argv[0]) ||
      argv.some(arg => !arg || /[\x00-\x1f\x7f]/.test(arg))) throw new Error("Unsafe command");
  const args = [...argv, "agent-hook", provider];
  return args.map(arg => "'" + arg.replaceAll("'", "'\\''") + "'").join(" ");
}

const checksum = (value: string) => createHash("sha256").update(value).digest("hex");
function ownedCommand(command: string) { return marker + "=" + checksum(command) + " exec " + command; }
function hookHandler(command: string) { return { type: "command", command, timeout: 5 }; }

function groups(provider: HookProvider, config: JsonObject): unknown[] {
  const parent = provider === "agy" ? config[agyKey] : config.hooks;
  if (parent === undefined) return [];
  const stop = object(parent).Stop;
  if (stop === undefined) return [];
  if (!Array.isArray(stop)) throw new Error("Invalid Stop hooks");
  return stop;
}

type HookLocation = { entries: unknown[]; index: number; groupIndex: number; entry: JsonObject };

function* handlers(provider: HookProvider, stop: unknown[]): Generator<HookLocation> {
  for (const [groupIndex, group] of stop.entries()) {
    if (!group || typeof group !== "object" || Array.isArray(group)) continue;
    if (provider === "agy") {
      yield { entries: stop, index: groupIndex, groupIndex, entry: group as JsonObject };
      continue;
    }
    const entries = (group as JsonObject).hooks;
    if (!Array.isArray(entries)) continue;
    for (const [index, entry] of entries.entries()) {
      if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        yield { entries, index, groupIndex, entry: entry as JsonObject };
      }
    }
  }
}

function managedHook(provider: HookProvider, stop: unknown[]) {
  let owned: HookLocation | undefined;
  for (const hook of handlers(provider, stop)) {
    const { command } = hook.entry;
    if (typeof command !== "string" || !command.startsWith(marker + "=")) continue;
    const tail = command.slice(marker.length + 1 + 64 + " exec ".length);
    if (owned || !tail.endsWith("'agent-hook' '" + provider + "'") ||
        !isDeepStrictEqual(hook.entry, hookHandler(ownedCommand(tail)))) {
      throw new Error("Modified AI Commander hook");
    }
    owned = hook;
  }
  return owned;
}

function manualHook(provider: HookProvider, stop: unknown[], argv: readonly string[]) {
  const args = [...argv, "agent-hook", provider];
  const command = hookCommand(provider, argv);
  for (const { entry: hook } of handlers(provider, stop)) {
    if (hook.type === "command" && (hook.command === command ||
      (args.every(arg => /^[\w./-]+$/.test(arg)) && hook.command === args.join(" ")) ||
      (provider === "grok" && hook.command === args[0] && isDeepStrictEqual(hook.args, args.slice(1))))) return true;
  }
  return false;
}

function previouslyConfigured(provider: HookProvider, config: JsonObject, stop: unknown[], argv: readonly string[]) {
  if (manualHook(provider, stop, argv)) return true;
  // The documented manual Antigravity setup uses its own group name.
  if (provider === "agy") {
    const manual = config.aicommander as JsonObject | undefined;
    return !!manual && manual.enabled !== false && Array.isArray(manual.Stop) && manualHook(provider, manual.Stop, argv);
  }
  return false;
}

function setGroups(provider: HookProvider, config: JsonObject, stop: unknown[]) {
  const key = provider === "agy" ? agyKey : "hooks";
  const parent = config[key] === undefined ? {} : object(config[key]);
  if (stop.length) parent.Stop = stop;
  else delete parent.Stop;
  if (Object.keys(parent).length) config[key] = parent;
  else delete config[key];
}

function contents(home: string, provider: HookProvider) {
  const path = join(home, ...configPaths[provider]);
  const initial = readConfig(home, path);
  const config = initial ? object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(initial.content))) : {};
  const stop = groups(provider, config);
  return { path, initial, config, stop, owned: managedHook(provider, stop) };
}

const statePath = (home: string, provider: HookProvider) => join(home, ".aicommander", "agent-hook-" + provider + ".disabled");
const disabledMarker = "AI Commander hook installation disabled\n";

function disabled(home: string, provider: HookProvider) {
  const file = readConfig(home, statePath(home, provider));
  if (file && file.content.toString("utf8") !== disabledMarker) throw new Error("Unrecognized disable marker");
  return file;
}

function transaction(home: string, provider: HookProvider, action: () => HookConfigStatus) {
  const lock = statePath(home, provider) + ".lock";
  checkParents(home, dirname(lock), true);
  const fd = openSync(lock, "wx", 0o600);
  try { return action(); }
  finally {
    closeSync(fd);
    unlinkSync(lock);
  }
}

export async function getAgentHookConfig(provider: HookProvider, argv?: readonly string[]): Promise<HookConfigStatus> {
  if (!isAgentHookSupported()) return status("unsupported");
  try {
    const home = homedir();
    if (disabled(home, provider)) return status("disabled");
    const { config, stop, owned } = contents(home, provider);
    if (provider === "claude" && config.disableAllHooks === true) return status("blocked");
    if (argv && previouslyConfigured(provider, config, stop, argv)) return status("installed");
    if (provider === "agy" && config[agyKey] !== undefined && !owned) return status("blocked");
    const matches = owned && (!argv || isDeepStrictEqual(owned.entry, hookHandler(ownedCommand(hookCommand(provider, argv)))));
    return status(matches ? "installed" : "missing");
  } catch { return status("blocked"); }
}

export async function installAgentHookConfig(
  provider: HookProvider, argv: readonly string[], signal?: AbortSignal,
): Promise<HookConfigStatus> {
  if (!isAgentHookSupported()) return status("unsupported");
  try {
    const home = homedir();
    signal?.throwIfAborted();
    const entry = hookHandler(ownedCommand(hookCommand(provider, argv)));
    return transaction(home, provider, () => {
      if (disabled(home, provider)) return status("disabled");
      const { path, initial, config, stop, owned } = contents(home, provider);
      if (provider === "claude" && config.disableAllHooks === true) return status("blocked");
      if (isDeepStrictEqual(owned?.entry, entry) || previouslyConfigured(provider, config, stop, argv)) {
        return status("installed");
      }
      if (provider === "agy" && config[agyKey] !== undefined && !owned) return status("blocked");
      if (owned) owned.entries[owned.index] = entry;
      else stop.push(provider === "agy" ? entry : { hooks: [entry] });
      setGroups(provider, config, stop);
      writeConfig(home, path, JSON.stringify(config, null, 2) + "\n", initial, signal);
      return status("installed", true);
    });
  } catch { return status("blocked"); }
}

export async function removeAgentHookConfig(provider: HookProvider): Promise<HookConfigStatus> {
  if (!isAgentHookSupported()) return status("unsupported");
  try {
    const home = homedir();
    return transaction(home, provider, () => {
      if (!disabled(home, provider)) writeConfig(home, statePath(home, provider), disabledMarker);
      const { path, initial, config, stop, owned } = contents(home, provider);
      if (!owned) return status("disabled");
      owned.entries.splice(owned.index, 1);
      if (provider !== "agy" && !owned.entries.length && Object.keys(object(stop[owned.groupIndex])).length === 1) {
        stop.splice(owned.groupIndex, 1);
      }
      setGroups(provider, config, stop);
      writeConfig(home, path, JSON.stringify(config, null, 2) + "\n", initial);
      return status("removed");
    });
  } catch { return status("blocked"); }
}

export async function enableAgentHookConfig(provider: HookProvider): Promise<HookConfigStatus> {
  if (!isAgentHookSupported()) return status("unsupported");
  try {
    const home = homedir();
    transaction(home, provider, () => {
      const path = statePath(home, provider);
      if (disabled(home, provider)) unlinkSync(path);
      return status("missing");
    });
    return getAgentHookConfig(provider);
  } catch { return status("blocked"); }
}
