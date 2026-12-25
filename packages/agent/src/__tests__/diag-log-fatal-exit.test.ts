// The lines that only a dying agent can write.
//
// A registration refusal with a non-transient status is still logged immediately
// before the process stops. The credential store or state file refusing us —
// the EACCES/EPERM-on-our-own-paths shape the module header calls "the antivirus
// signature" — now makes startup back off and retry. `diag()` deliberately does
// its I/O on a timer, and `process.exit` never lets a timer fire, so for as long
// as the exits were bare those lines were formatted into memory and thrown away.
// The file that goes into the support ticket was empty for exactly the failures
// it was built for.
//
// THE TRAP THESE TESTS CLOSE. The suite that shipped with the feature passed
// because it called `flushDiagLog()` itself — asserting something production
// never did. So these run under FAKE TIMERS and no test here flushes anything
// itself. The fatal test never advances the timers, so the queue's own
// `setTimeout(…, 0)` can never fire, and the only way a line reaches the disk is
// the production path flushing before it exits. Take the flush out of run.ts
// and the fatal test fails. The persistence tests let `vi.waitFor()` drive the
// queue's timer and read the log during backoff. They explicitly advance the
// fake timers afterward only to release the retry wait.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type { MockInstance } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// The real RegistrationError travels with the mock: run.ts branches on it to
// record the relay's own status and code, and a mock without it turns that
// branch into a TypeError instead of a log line.
vi.mock("../register.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../register.js")>()),
  register: vi.fn(),
}));
vi.mock("../connection.js", () => ({
  runConnectionLoop: vi.fn(async () => undefined),
  AGENT_TOKEN_ROTATE_MS: 21_600_000,
}));
vi.mock("../display.js", () => ({ showCode: vi.fn() }));
vi.mock("../state.js", () => ({
  writeState: vi.fn(async () => undefined),
  clearState: vi.fn(async () => undefined),
}));
vi.mock("../device.js", () => ({
  loadOrCreateDevice: vi.fn(() => ({ deviceId: "dev-1", deviceSecret: "sec-1" })),
}));
vi.mock("../session-store.js", () => ({
  loadSession: vi.fn(() => null),
  saveSession: vi.fn(),
  hasRotateMarker: vi.fn(() => false),
  consumeRotateMarker: vi.fn(() => false),
}));
vi.mock("../update-check.js", () => ({
  fetchLatestDist: vi.fn(async () => null),
  isNewerVersion: vi.fn(),
}));

import { register, RegistrationError } from "../register.js";
import { runAgent } from "../run.js";
import { saveSession } from "../session-store.js";
import { writeState } from "../state.js";
import { closeDiagLog } from "../diag-log.js";

let configDir: string;
let exitSpy: MockInstance<typeof process.exit>;
const previousConfigDir = process.env["AICOMMANDER_CONFIG_DIR"];

/** The errno an on-access scanner produces for a file it has taken or denied. */
function denied(syscall: string): NodeJS.ErrnoException {
  const err: NodeJS.ErrnoException = new Error(`EACCES: permission denied, ${syscall}`);
  err.code = "EACCES";
  err.syscall = syscall;
  return err;
}

/** The worker log, read straight off the disk — nothing here flushes it first. */
function workerLog(): string {
  return fs.readFileSync(path.join(configDir, "logs", "worker.log"), "utf8");
}

beforeEach(() => {
  vi.clearAllMocks();
  configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-fatal-"));
  process.env["AICOMMANDER_CONFIG_DIR"] = configDir;
  // The queue's flush timer can never fire on its own from here on.
  vi.useFakeTimers();
  exitSpy = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
  vi.spyOn(process, "on").mockImplementation((() => process) as typeof process.on);
  vi.spyOn(console, "log").mockImplementation(() => undefined);
  vi.spyOn(console, "warn").mockImplementation(() => undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  vi.mocked(register).mockResolvedValue({ sessionCode: "AIC-CODE-0001", agentToken: "tok-1" });
});

afterEach(() => {
  closeDiagLog();
  vi.useRealTimers();
  // vitest 4: restoreAllMocks only undoes vi.spyOn; resetAllMocks puts vi.fn
  // implementations back so one test's mockImplementation cannot leak into the next.
  vi.resetAllMocks();
  vi.restoreAllMocks();
  if (previousConfigDir === undefined) delete process.env["AICOMMANDER_CONFIG_DIR"];
  else process.env["AICOMMANDER_CONFIG_DIR"] = previousConfigDir;
  fs.rmSync(configDir, { recursive: true, force: true });
});

describe("diagnostics on startup failure", () => {
  it("writes conn.register_failed to disk before exiting", async () => {
    vi.mocked(register).mockRejectedValue(
      new RegistrationError(403, '{"code":"device_secret_mismatch"}'),
    );

    await runAgent();

    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(workerLog()).toContain("conn.register_failed status=403 relay_code=device_secret_mismatch");
  });

  it.each([
    ["sessionStore", saveSession],
    ["state", writeState],
  ] as const)("writes the %s path.error to disk while backing off", async (pathRole, persist) => {
    // Our own credential store or state file refusing us: the incident's
    // signature, and the one line that tells a support engineer this was local.
    vi.mocked(persist).mockRejectedValueOnce(denied("open"));
    const startup = runAgent();

    await vi.waitFor(() => {
      expect(workerLog()).toContain(`path.error path_role=${pathRole} code=EACCES`);
    });
    expect(workerLog()).not.toContain("conn.register_failed");
    expect(register).toHaveBeenCalledOnce();
    expect(exitSpy).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(33_000);
    await startup;
  });

  it("leaves no fatal exit in this package that a diag line cannot survive", async () => {
    // Every module that logs must reach a fatal exit through exitAfterDiagFlush,
    // which flushes queued lines before process.exit.
    //
    // RECURSIVELY, over the whole package. It used to read one flat directory
    // listing of `src/*.ts`, which stopped covering the package the moment code
    // moved into folders: `src/doctor/**` and `src/ctl/**` both import the
    // logger today, and a `process.exit()` in either would have discarded queued
    // lines with every assertion here still green. The import is matched at any
    // depth for the same reason — a nested module spells it `../diag-log.js`.
    const root = path.join(import.meta.dirname, "..");
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        // The tests are not the package: they mock and spy on process.exit by
        // design, and they are not shipped.
        if (entry.isDirectory()) {
          if (entry.name !== "__tests__" && entry.name !== "node_modules") walk(full);
          continue;
        }
        if (entry.isFile() && entry.name.endsWith(".ts")) files.push(full);
      }
    };
    walk(root);
    const pathHelpers = new Set(["isHeadlessLogFileName", "resolveDiagLogDir"]);
    const offenders: string[] = [];
    for (const file of files) {
      const name = path.relative(root, file);
      if (name === "diag-log.ts") continue;
      const source = fs.readFileSync(file, "utf8");
      if (!/from "(?:\.\.\/)*\.?\/?diag-log\.js"/.test(source)) continue;
      // A module that only asks where the log files are (uninstall) queues no lines.
      const imported = /\{([^{}]*)\} from "[./]*diag-log\.js"/.exec(source)?.[1];
      const names = imported?.split(",").map((n) => n.trim()).filter(Boolean);
      if (names?.every((n) => pathHelpers.has(n))) continue;
      // Comments mention it; only real calls count.
      const calls = source
        .split("\n")
        .filter((line) => /(?<!\/\/.*)\bprocess\.exit\(/.test(line.replace(/^\s*\/\/.*$/, "")));
      if (calls.length > 0) offenders.push(`${name}: ${calls.join(" | ")}`);
    }
    expect(offenders).toEqual([]);
  });
});
