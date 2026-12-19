/**
 * Owner-initiated remote update (`do:update`).
 *
 * The agent core only answers the RPC; HOW an update happens is the host's
 * business, injected as a RemoteUpdateHandler exactly like the screen-share
 * provider. The Windows desktop app brings its own handler; the headless Linux
 * agent (run.ts) uses the `self-update` handler below. A host without a usable
 * handler (macOS, npm or non-root Linux, no systemd) never advertises
 * `remoteUpdate`, so the dashboard offers update-by-hand guidance.
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { selfUpdatePreflight } from "./self-update.js";
import { fetchLatestDist, isNewerVersion } from "./update-check.js";
import { selfReexecArgs } from "./self-argv.js";
import { AGENT_VERSION } from "./version.js";

/**
 * Structurally identical to the protocol's `UpdateRpcResult`, spelled out here so
 * the published d.ts stays self-contained (see the note in update-check.ts).
 */
export type UpdateRpcResult =
  | { ok: true; targetVersion?: string }
  | { ok: false; reason: "unavailable" | "up_to_date" | "in_progress" | "failed"; message?: string };

export interface RemoteUpdateHandler {
  /** Synchronous and cheap: true only when this host has positively determined update will work. */
  available(): boolean;
  /**
   * Start the update and resolve BEFORE the process restarts (the handler
   * schedules any restart itself, after a short delay so the reply flushes).
   * Should not throw; answerUpdateRequest maps a throw to `failed` regardless.
   */
  start(): Promise<UpdateRpcResult>;
}

let inFlight = false;

/**
 * The whole `do:update` answer: `unavailable` without a usable handler,
 * `in_progress` while a previous start() is still running, otherwise start()'s
 * own result. Never rejects, and never echoes an exception text (it could carry
 * paths or URLs) — the detail stays local.
 */
export async function answerUpdateRequest(handler: RemoteUpdateHandler | undefined): Promise<UpdateRpcResult> {
  try {
    if (!handler?.available()) return { ok: false, reason: "unavailable" };
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  if (inFlight) return { ok: false, reason: "in_progress" };
  inFlight = true;
  try {
    return await handler.start();
  } catch {
    return { ok: false, reason: "failed", message: "The update could not be started." };
  } finally {
    inFlight = false;
  }
}

/** Is `latest` newer than us? Returns the target, or a refusal to answer with. */
export async function newerReleaseOrRefusal(
  serverUrl: string,
  current: string = AGENT_VERSION,
): Promise<{ target: string } | { refusal: UpdateRpcResult }> {
  const latest = await fetchLatestDist(serverUrl);
  if (!latest?.version) {
    return { refusal: { ok: false, reason: "failed", message: "Could not check the latest release." } };
  }
  if (!isNewerVersion(latest.version, current)) return { refusal: { ok: false, reason: "up_to_date" } };
  return { target: latest.version };
}

export interface LinuxRemoteUpdateDeps {
  serverUrl: string;
  /** Test seam: is self-update allowed here? Defaults to the real preflight. */
  preflightOk?: boolean;
  /** Test seam: run the launcher, resolving with its exit code. */
  launch?: () => Promise<number | null>;
}

/** Same inputs `cmdSelfUpdate` checks, so the flag and the command can never disagree. */
export function linuxSelfUpdateAllowed(): boolean {
  return (
    selfUpdatePreflight({
      platform: process.platform,
      uid: typeof process.getuid === "function" ? process.getuid() : undefined,
      execName: path.basename(process.execPath),
      hasSystemd: fs.existsSync("/run/systemd/system"),
    }) === null
  );
}

/**
 * Run `<binary> self-update` exactly as an operator's `sudo aicommander-agent
 * self-update` would. That launcher hands the real work to `systemd-run` — a
 * transient unit OUTSIDE this agent's cgroup — and exits, so the service restart
 * the install performs cannot kill the updater (see selfUpdateLaunchArgv). Our
 * child here is only that short-lived launcher.
 *
 * Real args are just `["self-update"]` (selfReexecArgs, self-argv.ts): the compiled
 * binary injects its own `/$bunfs/…` entry token at argv[1] on every exec, so the
 * child sees the same `[exe, entry, "self-update"]` a shell invocation produces
 * (forwarding our own entry token, as the supervisor does, would only add a path
 * cli-guard skips).
 * The supervisor's worker markers are dropped so the launcher is not mistaken
 * for a supervised worker; AICOMMANDER_SERVER is inherited and carried through.
 */
function launchSelfUpdate(): Promise<number | null> {
  return new Promise((resolve) => {
    const env = { ...process.env };
    delete env["AIC_ROLE"];
    delete env["AIC_HEARTBEAT"];
    try {
      const child = spawn(process.execPath, selfReexecArgs(["self-update"]), { env, stdio: "ignore" });
      const timer = setTimeout(() => child.kill(), 60_000);
      child.on("error", () => { clearTimeout(timer); resolve(null); });
      child.on("exit", (code) => { clearTimeout(timer); resolve(code); });
    } catch {
      resolve(null);
    }
  });
}

/** The headless Linux agent's handler. Availability is computed once, at construction. */
export function createLinuxRemoteUpdate(deps: LinuxRemoteUpdateDeps): RemoteUpdateHandler {
  const ok = deps.preflightOk ?? linuxSelfUpdateAllowed();
  const launch = deps.launch ?? launchSelfUpdate;
  return {
    available: () => ok,
    start: async () => {
      const check = await newerReleaseOrRefusal(deps.serverUrl);
      if ("refusal" in check) return check.refusal;
      const code = await launch();
      return code === 0
        ? { ok: true, targetVersion: check.target }
        : { ok: false, reason: "failed", message: "self-update could not be started; see /var/lib/aicommander/self-update.log." };
    },
  };
}
