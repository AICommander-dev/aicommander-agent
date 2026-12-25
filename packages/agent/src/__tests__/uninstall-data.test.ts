// What uninstall does with the agent's data directories, on a REAL file system:
// node:fs is redirected into a temporary root, so every absolute path the command
// uses (/var/lib/aicommander, /etc/passwd, the home directory) lands in there.
// Only /proc stays real: on Linux a job start identifies its process there.
// The mocked-fs suite is uninstall.test.ts.

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const chroot = vi.hoisted(() => ({ dir: "" }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = (await importOriginal<{ default: typeof import("node:fs") }>()).default;
  const inside = (p: unknown): unknown =>
    chroot.dir !== "" && typeof p === "string" && p.startsWith("/") && !p.startsWith("/proc/") &&
      !p.startsWith(chroot.dir)
      ? chroot.dir + p
      : p;
  const redirected: Record<string, unknown> = {};
  for (const name of [
    "existsSync", "lstatSync", "readdirSync", "readFileSync", "readlinkSync", "rmSync", "rmdirSync",
    "mkdirSync", "accessSync",
  ] as const) {
    const original = actual[name] as (...args: unknown[]) => unknown;
    redirected[name] = (target: unknown, ...rest: unknown[]) => original(inside(target), ...rest);
  }
  return { default: { ...actual, ...redirected } };
});

vi.mock("../live-agent.js", () => ({
  findRunningAgents: () => ({ running: [], unverified: [], scanFailed: false }),
}));

vi.mock("../ctl/systemctl.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../ctl/systemctl.js")>()),
  systemctlStop: vi.fn(),
  systemctlDisable: vi.fn(),
  systemctlKill: vi.fn(),
  systemctlActiveState: vi.fn(() => "inactive"),
  systemctlUnitActiveState: vi.fn(() => "inactive"),
  listJobScopeUnits: vi.fn((): string[] | null => []),
  systemctlStopUnit: vi.fn(),
  systemctlKillUnit: vi.fn(),
  daemonReload: vi.fn(),
}));

const lines = vi.hoisted(() => [] as string[]);
vi.mock("../ctl/ui.js", () => {
  const say = (msg?: string): void => void lines.push(msg ?? "");
  return { requireRoot: () => {}, ui: { header: say, ok: say, warn: say, error: say, info: say, step: say, blank: say } };
});

import {
  ACTIVE_STATE_UNKNOWN,
  listJobScopeUnits,
  NO_SYSTEMD,
  systemctlStop,
  systemctlUnitActiveState,
} from "../ctl/systemctl.js";
import { cmdUninstall } from "../ctl/commands/uninstall.js";
import { diag, flushDiagLog, initDiagLog } from "../diag-log.js";
import { JobManager } from "../job-manager.js";

const DATA = "/var/lib/aicommander";
const JOBS = `${DATA}/jobs`;
const USER_DATA = path.join(os.homedir(), ".local", "share", "aicommander");
const FULLY_REMOVED = "AI Commander agent fully removed.";

const at = (target: string): string => chroot.dir + target;
const exists = (target: string): boolean => fs.existsSync(at(target));

function put(target: string, content = "x"): void {
  fs.mkdirSync(path.dirname(at(target)), { recursive: true });
  fs.writeFileSync(at(target), content);
}

/** Run the command and return what it printed. */
function uninstall(): string {
  cmdUninstall({ force: true });
  return lines.join("\n");
}

/** The paths listed right under the summary line that contains `heading`. */
function listed(heading: string): string[] {
  const start = lines.findIndex((l) => l.includes(heading));
  if (start < 0) return [];
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => !l.startsWith("  /"));
  return rest.slice(0, end < 0 ? undefined : end).map((l) => l.trim());
}
const failed = (): string[] => listed("some paths remain");
const unrecognised = (): string[] => listed("Left in place:");

let savedEnv: Record<string, string | undefined>;

beforeEach(() => {
  chroot.dir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-uninstall-"));
  lines.length = 0;
  vi.mocked(listJobScopeUnits).mockReturnValue([]);
  vi.mocked(systemctlUnitActiveState).mockReturnValue("inactive");
  vi.mocked(systemctlStop).mockClear();
  savedEnv = { AICOMMANDER_CONFIG_DIR: process.env["AICOMMANDER_CONFIG_DIR"], SUDO_USER: process.env["SUDO_USER"] };
  delete process.env["AICOMMANDER_CONFIG_DIR"];
  delete process.env["SUDO_USER"];
});

afterEach(() => {
  const dir = chroot.dir;
  chroot.dir = "";
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

describe.skipIf(process.platform === "win32")("cmdUninstall — data directories", () => {
  // Fails when the agent starts creating a new entry in the jobs root that
  // uninstall does not know, which would make it keep all job data.
  it("recognises a jobs root made by a real job with an operation id, a lock and a gpu", async () => {
    const manager = new JobManager({ jobsRoot: at(JOBS) });
    const result = await manager.start({
      command: "true",
      gpuIndex: 0,
      locks: ["build"],
      operationKey: "a".repeat(64),
      operationId: "op-1",
    });
    if (!result.ok || result.kind !== "job") throw new Error(JSON.stringify(result));
    const { jobId } = result.job;
    await vi.waitFor(() => expect(exists(`${JOBS}/${jobId}/exit`)).toBe(true), 5_000);
    expect(fs.readdirSync(at(JOBS))).toEqual(expect.arrayContaining([jobId, ".ops", ".locks"]));

    expect(uninstall()).toContain(FULLY_REMOVED);
    expect(exists(DATA)).toBe(false);
  });

  it("accepts the scratch directory of a killed doctor probe", () => {
    put(`${JOBS}/.doctor-probe-0123456789ab/command.cmd`);
    uninstall();
    expect(exists(JOBS)).toBe(false);
  });

  it.each([".opsx", ".locks.bak", ".doctor-probe-mine", "notes.txt"])(
    "keeps and reports a jobs root holding the unknown name %s",
    (name) => {
      put(`${JOBS}/.ops/${"a".repeat(64)}`);
      put(`${JOBS}/${name}`);
      expect(uninstall()).not.toContain(FULLY_REMOVED);
      expect(exists(`${JOBS}/${name}`)).toBe(true);
      expect(unrecognised()).toEqual([JOBS]);
    },
  );

  it.each([".ops", ".locks"])("keeps a jobs root whose %s holds a name the agent never creates", (dir) => {
    put(`${JOBS}/${dir}/${"a".repeat(64)}`);
    put(`${JOBS}/${dir}/mine.txt`);
    uninstall();
    expect(exists(`${JOBS}/${dir}/mine.txt`)).toBe(true);
    expect(unrecognised()).toEqual([JOBS]);
  });

  it.each([".ops", ".locks"])("keeps a jobs root whose %s holds a directory under a valid name", (dir) => {
    put(`${JOBS}/${dir}/${"a".repeat(64)}/mine.txt`);
    uninstall();
    expect(exists(`${JOBS}/${dir}/${"a".repeat(64)}/mine.txt`)).toBe(true);
    expect(unrecognised()).toEqual([JOBS]);
  });

  it("does not report deleted credentials when the config dir is the data dir", () => {
    process.env["AICOMMANDER_CONFIG_DIR"] = DATA;
    put(`${DATA}/session.json`);
    put(`${DATA}/mine.txt`);
    uninstall();
    expect(failed()).toEqual([]);
    expect(unrecognised()).toEqual([`${DATA}/mine.txt`]);
  });

  it.each([".ops", ".locks"])("keeps a jobs root whose %s is a symlink or a file", (dir) => {
    put(`/elsewhere/${"a".repeat(64)}`);
    fs.mkdirSync(at(JOBS), { recursive: true });
    fs.symlinkSync(at("/elsewhere"), at(`${JOBS}/${dir}`));
    uninstall();
    expect(unrecognised()).toEqual([JOBS]);

    lines.length = 0;
    fs.unlinkSync(at(`${JOBS}/${dir}`));
    put(`${JOBS}/${dir}`);
    uninstall();
    expect(unrecognised()).toEqual([JOBS]);
  });

  it.each(["active", "activating", "deactivating", ACTIVE_STATE_UNKNOWN])("changes nothing while a self-update is '%s'", (state) => {
    vi.mocked(systemctlUnitActiveState).mockReturnValue(state);
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    put(`${DATA}/self-update.lock`);
    put("/etc/aicommander-agent/device.json");
    const output = uninstall();
    expect(exit).toHaveBeenCalledWith(1);
    exit.mockRestore();
    expect(systemctlUnitActiveState).toHaveBeenCalledWith("aicommander-self-update");
    expect(systemctlStop).not.toHaveBeenCalled();
    expect(exists(`${DATA}/self-update.lock`)).toBe(true);
    expect(exists("/etc/aicommander-agent/device.json")).toBe(true);
    expect(output).toContain("journalctl -u aicommander-self-update");
  });

  it.each(["inactive", "failed", "unknown", NO_SYSTEMD])(
    "proceeds when the self-update unit reads '%s'",
    (state) => {
      vi.mocked(systemctlUnitActiveState).mockReturnValue(state);
      put(`${DATA}/agent.bak`);
      expect(uninstall()).toContain(FULLY_REMOVED);
    },
  );

  it("removes the update files and the diagnostic logs", async () => {
    for (const name of ["agent.bak", "self-update.log", "self-update.lock", "install"]) put(`${DATA}/${name}`);
    for (const role of ["worker", "supervisor"] as const) {
      // A tiny limit makes the real logger rotate, so its real names are covered.
      initDiagLog({ dir: at(`${DATA}/logs`), role, maxFileBytes: 1 });
      for (let i = 0; i < 4; i++) {
        diag("startup");
        await flushDiagLog();
      }
    }
    expect(fs.readdirSync(at(`${DATA}/logs`))).toContain("worker.log.2");
    put(`${USER_DATA}/logs/worker.log`);

    expect(uninstall()).toContain(FULLY_REMOVED);
    expect(exists(DATA)).toBe(false);
    expect(exists(USER_DATA)).toBe(false);
  });

  it("removes only its own files from the logs directory of an override", () => {
    process.env["AICOMMANDER_CONFIG_DIR"] = at("/data/config");
    put("/data/config/logs/worker.log.1");
    put("/data/config/logs/other-app.log");
    put("/data/config/logs/main.log"); // the desktop app's name, never ours
    put("/data/config/logs/worker.log/keep.txt"); // a directory, never ours
    uninstall();
    expect(fs.readdirSync(at("/data/config/logs")).sort()).toEqual(["main.log", "other-app.log", "worker.log"]);
    expect(exists("/data/config/logs/worker.log/keep.txt")).toBe(true);
  });

  it("does not follow a symlinked logs directory", () => {
    put("/elsewhere/worker.log");
    put(`${DATA}/agent.bak`);
    fs.symlinkSync(at("/elsewhere"), at(`${DATA}/logs`));
    expect(uninstall()).not.toContain(FULLY_REMOVED);
    expect(exists("/elsewhere/worker.log")).toBe(true);
    expect(unrecognised()).toEqual([`${DATA}/logs`]);
  });

  it("keeps and names an unknown file in the service data directory", () => {
    put(`${DATA}/agent.bak`);
    put(`${DATA}/something-else.txt`);
    put(`${DATA}/install.sig`); // self-update never writes it
    expect(uninstall()).not.toContain(FULLY_REMOVED);
    expect(fs.readdirSync(at(DATA))).toEqual(["install.sig", "something-else.txt"]);
    expect(unrecognised()).toEqual([`${DATA}/install.sig`, `${DATA}/something-else.txt`]);
    expect(lines.join("\n")).toContain("AI Commander agent removed.");
    expect(lines.join("\n")).not.toContain("Delete them by hand");
  });

  it("reports deliberately kept job data once, and still removes logs and update files", () => {
    vi.mocked(listJobScopeUnits).mockReturnValue(null);
    put(`${JOBS}/.ops/${"a".repeat(64)}`);
    put(`${DATA}/agent.bak`);
    put(`${DATA}/logs/worker.log`);
    uninstall();
    expect(fs.readdirSync(at(DATA))).toEqual(["jobs"]);
    expect(failed()).toEqual([JOBS]);
    expect(unrecognised()).toEqual([]);
  });

  it("names the sandbox user and the machine notes it keeps, only when they exist", () => {
    expect(uninstall()).not.toContain("Kept on purpose");

    lines.length = 0;
    put("/etc/passwd", "root:x:0:0::/root:/bin/sh\naicommander-exec:x:999:999::/home/aicommander-exec:/usr/sbin/nologin\n");
    put(path.join(os.homedir(), ".aicommander", "notes", "u-1.md"));
    const output = uninstall();
    expect(output).toContain(FULLY_REMOVED);
    expect(output).toContain("sudo userdel -r aicommander-exec");
    expect(output).toContain(path.join(".aicommander", "notes"));
    expect(exists(path.join(os.homedir(), ".aicommander", "notes", "u-1.md"))).toBe(true);
  });
});
