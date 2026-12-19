import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type { MockInstance } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// run.ts orchestrates startup: load device, consume the rotate marker (→ forceNew
// or currentCode), register, saveSession on success, write state, then run the
// connection loop. SIGINT/SIGTERM must clear the transient state file. We mock
// the collaborators that perform registration, persistence, and connection.
vi.mock("../register.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../register.js")>()),
  register: vi.fn(),
}));
vi.mock("../connection.js", () => ({
  runConnectionLoop: vi.fn(async () => undefined),
  AGENT_TOKEN_ROTATE_MS: 21_600_000,
}));
vi.mock("../display.js", () => ({ showCode: vi.fn() }));
vi.mock("../state.js", () => ({ writeState: vi.fn(async () => undefined), clearState: vi.fn(async () => undefined) }));
vi.mock("../device.js", () => ({
  loadOrCreateDevice: vi.fn(() => ({ deviceId: "dev-1", deviceSecret: "sec-1" })),
}));
vi.mock("../session-store.js", () => ({
  loadSession: vi.fn(() => null),
  saveSession: vi.fn(),
  hasRotateMarker: vi.fn(() => false),
  consumeRotateMarker: vi.fn(() => false),
}));
vi.mock("../diag-log.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../diag-log.js")>()),
  diag: vi.fn(),
  initDiagLog: vi.fn(),
  logStartup: vi.fn(),
}));
vi.mock("../update-check.js", () => ({
  fetchLatestDist: vi.fn(async () => null),
  isNewerVersion: vi.fn(),
}));

import { DEVICE_SECRET_MISMATCH, register, RegistrationError } from "../register.js";
import { runConnectionLoop } from "../connection.js";
import { diag } from "../diag-log.js";
import { showCode } from "../display.js";
import { readHeartbeat, stopHeartbeat } from "../heartbeat.js";
import { runAgent } from "../run.js";
import { writeState, clearState } from "../state.js";
import { loadOrCreateDevice } from "../device.js";
import { loadSession, saveSession, hasRotateMarker, consumeRotateMarker } from "../session-store.js";

let exitSpy: MockInstance<typeof process.exit>;
const onHandlers = new Map<string, (...a: unknown[]) => void>();

beforeEach(() => {
  vi.resetAllMocks();
  onHandlers.clear();
  exitSpy = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
  vi.spyOn(process, "on").mockImplementation(((event: string, handler: (...a: unknown[]) => void) => {
    onHandlers.set(event, handler);
    return process;
  }) as typeof process.on);
  vi.spyOn(console, "log").mockImplementation(() => undefined);
  vi.spyOn(console, "warn").mockImplementation(() => undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  // Defaults: a successful registration.
  vi.mocked(register).mockResolvedValue({ sessionCode: "AIC-CODE-0001", agentToken: "tok-1" });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("runAgent — normal startup", () => {
  it("loads the device and passes its identity to register", async () => {
    vi.mocked(hasRotateMarker).mockReturnValue(false);
    vi.mocked(loadSession).mockResolvedValue({ sessionCode: "AIC-OLD-9999", agentToken: "old" });
    await runAgent();

    expect(vi.mocked(loadOrCreateDevice)).toHaveBeenCalled();
    const [, device, opts] = vi.mocked(register).mock.calls[0]!;
    expect(device).toEqual({ deviceId: "dev-1", deviceSecret: "sec-1" });
    // Normal path: pass the stored code as currentCode, no forceNew.
    expect(opts).toEqual({ forceNew: false, currentCode: "AIC-OLD-9999" });
  });

  it("saves the session and writes state on success", async () => {
    await runAgent();
    expect(vi.mocked(saveSession)).toHaveBeenCalledWith({
      sessionCode: "AIC-CODE-0001",
      agentToken: "tok-1",
    });
    expect(vi.mocked(writeState)).toHaveBeenCalledWith(
      expect.objectContaining({ sessionCode: "AIC-CODE-0001" }),
    );
    expect(vi.mocked(runConnectionLoop)).toHaveBeenCalled();
  });

  it("hands the connection loop the self-update remote-update handler", async () => {
    await runAgent();
    const opts = vi.mocked(runConnectionLoop).mock.calls[0]![0] as { remoteUpdate?: { available(): boolean; start(): unknown } };
    expect(typeof opts.remoteUpdate?.available).toBe("function");
    expect(typeof opts.remoteUpdate?.start).toBe("function");
    // The test host is not a root systemd Linux box, so the preflight refuses.
    if (process.platform !== "linux") expect(opts.remoteUpdate!.available()).toBe(false);
  });
});

// The startup banner reveals the FULL root-exec code on an interactive terminal
// OR on any foreground run that is NOT the systemd service (piped, nohup, CI).
// The ONE place it must stay masked is under the service, where the same `run` is
// supervised and its stdout is inherited into journald — revealing there would
// persist the credential in the journal. runAgent detects the service via
// systemd's env markers (INVOCATION_ID / JOURNAL_STREAM) rather than TTY-ness
// alone, so legitimate non-TTY foreground runs still show the code.
describe("runAgent — session-code reveal is service-gated (journal-leak guard)", () => {
  let originalIsTTY: boolean | undefined;
  let originalInvocationId: string | undefined;
  let originalJournalStream: string | undefined;
  beforeEach(() => {
    originalIsTTY = process.stdout.isTTY;
    originalInvocationId = process.env["INVOCATION_ID"];
    originalJournalStream = process.env["JOURNAL_STREAM"];
    // Start each case from a clean, non-service environment.
    delete process.env["INVOCATION_ID"];
    delete process.env["JOURNAL_STREAM"];
  });
  afterEach(() => {
    Object.defineProperty(process.stdout, "isTTY", {
      value: originalIsTTY,
      configurable: true,
    });
    if (originalInvocationId === undefined) delete process.env["INVOCATION_ID"];
    else process.env["INVOCATION_ID"] = originalInvocationId;
    if (originalJournalStream === undefined) delete process.env["JOURNAL_STREAM"];
    else process.env["JOURNAL_STREAM"] = originalJournalStream;
  });

  const setIsTTY = (value: boolean | undefined) => {
    Object.defineProperty(process.stdout, "isTTY", { value, configurable: true });
  };

  it("reveals the full code on an interactive TTY (foreground run)", async () => {
    setIsTTY(true);
    await runAgent();
    expect(vi.mocked(showCode)).toHaveBeenCalledWith("AIC-CODE-0001", expect.any(String), true);
  });

  it("reveals the full code on a non-TTY foreground run (piped / nohup / CI)", async () => {
    setIsTTY(undefined);
    await runAgent();
    expect(vi.mocked(showCode)).toHaveBeenCalledWith("AIC-CODE-0001", expect.any(String), true);
  });

  it("masks the code under the systemd service (non-TTY, JOURNAL_STREAM set)", async () => {
    setIsTTY(undefined);
    process.env["JOURNAL_STREAM"] = "8:12345";
    await runAgent();
    expect(vi.mocked(showCode)).toHaveBeenCalledWith("AIC-CODE-0001", expect.any(String), false);
  });

  it("masks the code under the systemd service (non-TTY, INVOCATION_ID set)", async () => {
    setIsTTY(undefined);
    process.env["INVOCATION_ID"] = "deadbeefcafebabe";
    await runAgent();
    expect(vi.mocked(showCode)).toHaveBeenCalledWith("AIC-CODE-0001", expect.any(String), false);
  });
});

describe("runAgent — rotate marker (change-code) path", () => {
  it("forces a new code and does NOT pass currentCode", async () => {
    vi.mocked(hasRotateMarker).mockReturnValue(true);
    // Even if a stored session exists, the rotate path must not re-assert it.
    vi.mocked(loadSession).mockResolvedValue({ sessionCode: "AIC-OLD-9999", agentToken: "old" });
    await runAgent();

    const [, , opts] = vi.mocked(register).mock.calls[0]!;
    expect(opts).toEqual({ forceNew: true });
    // loadSession is skipped on the forceNew path.
    expect(vi.mocked(loadSession)).not.toHaveBeenCalled();
    // The marker is removed only once the rotation succeeded.
    expect(consumeRotateMarker).toHaveBeenCalledOnce();
  });

  it("keeps the marker when the forceNew registration fails", async () => {
    vi.mocked(hasRotateMarker).mockReturnValue(true);
    vi.mocked(register).mockRejectedValue(new RegistrationError(400, '{"code":"bad_request"}'));
    await runAgent();

    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(consumeRotateMarker).not.toHaveBeenCalled();
  });
});

describe("runAgent — first install (no stored session)", () => {
  it("registers with forceNew:false and no currentCode", async () => {
    vi.mocked(hasRotateMarker).mockReturnValue(false);
    vi.mocked(loadSession).mockResolvedValue(null);
    await runAgent();
    const [, , opts] = vi.mocked(register).mock.calls[0]!;
    expect(opts).toEqual({ forceNew: false });
  });
});

describe("runAgent — registration failure", () => {
  it("honors a two-hour Retry-After while the supervised worker keeps stamping heartbeats", async () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const { register: realRegister } = await vi.importActual<typeof import("../register.js")>("../register.js");
    const body = '{"code":"rate_limited","detail":"fixture-credential"}';
    vi.stubGlobal("fetch", vi.fn(async () => new Response(body, {
      status: 429,
      headers: { "Retry-After": "7200" },
    })));
    vi.mocked(register).mockImplementationOnce(realRegister);
    const heartbeatDir = mkdtempSync(join(tmpdir(), "aic-run-heartbeat-"));
    const heartbeatPath = join(heartbeatDir, "heartbeat");
    vi.stubEnv("AIC_ROLE", "worker");
    vi.stubEnv("AIC_HEARTBEAT", heartbeatPath);

    try {
      const startup = runAgent();
      const initialStamp = readHeartbeat(heartbeatPath);
      expect(initialStamp).toBe(Date.now());
      await vi.advanceTimersByTimeAsync(7_200_000);
      expect(readHeartbeat(heartbeatPath)).toBe(Date.now());
      expect(register).toHaveBeenCalledTimes(1);
      expect(exitSpy).not.toHaveBeenCalled();
      expect(runConnectionLoop).not.toHaveBeenCalled();
      expect(diag).toHaveBeenCalledWith("conn.register_failed", {
        status: 429,
        relay_code: "rate_limited",
        retry_delay_ms: 7_201_500,
      });
      expect(console.error).toHaveBeenCalledWith("  Registration failed (429). Retrying in 7202 s.");

      await vi.advanceTimersByTimeAsync(1_500);
      await startup;
      expect(register).toHaveBeenCalledTimes(2);
      expect(runConnectionLoop).toHaveBeenCalledOnce();
    } finally {
      stopHeartbeat();
      rmSync(heartbeatDir, { recursive: true, force: true });
    }
  });

  it("doubles the delay for repeated 5xx responses and keeps jitter under the cap", async () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const backoffs = [30_000, 60_000, 120_000, 240_000, 480_000, 897_000, 897_000];
    for (const _ of backoffs) {
      vi.mocked(register).mockRejectedValueOnce(new RegistrationError(503, '{"code":"unavailable"}'));
    }
    const startup = runAgent();

    for (const [index, backoff] of backoffs.entries()) {
      await vi.advanceTimersByTimeAsync(backoff + 1_499);
      expect(register).toHaveBeenCalledTimes(index + 1);
      expect(diag).toHaveBeenCalledWith("conn.register_failed", {
        status: 503,
        relay_code: "unavailable",
        retry_delay_ms: backoff + 1_500,
      });
      expect(runConnectionLoop).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
    }
    await startup;
    expect(register).toHaveBeenCalledTimes(backoffs.length + 1);
    expect(exitSpy).not.toHaveBeenCalled();
    expect(runConnectionLoop).toHaveBeenCalledOnce();
  });

  it("retries a rejected fetch", async () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const { register: realRegister } = await vi.importActual<typeof import("../register.js")>("../register.js");
    vi.stubGlobal("fetch", vi.fn().mockRejectedValueOnce(new TypeError("fetch failed")));
    vi.mocked(register).mockImplementationOnce(realRegister);
    const startup = runAgent();

    await vi.advanceTimersByTimeAsync(30_000);
    expect(register).toHaveBeenCalledTimes(1);
    expect(exitSpy).not.toHaveBeenCalled();
    expect(diag).toHaveBeenCalledWith("conn.register_failed", { error: "TypeError", retry_delay_ms: 31_500 });
    await vi.advanceTimersByTimeAsync(1_500);
    await startup;
    expect(register).toHaveBeenCalledTimes(2);
    expect(runConnectionLoop).toHaveBeenCalledOnce();
  });

  it.each([
    [403, DEVICE_SECRET_MISMATCH],
    [400, "bad_request"],
    [401, "unauthorized"],
  ])("logs HTTP %i with code %s and exits(1)", async (status, code) => {
    const error = new RegistrationError(status, JSON.stringify({ code }), 120_000);
    vi.mocked(register).mockRejectedValue(error);
    await runAgent();

    expect(register).toHaveBeenCalledOnce();
    expect(diag).toHaveBeenCalledWith("conn.register_failed", { status, relay_code: code });
    expect(console.error).toHaveBeenCalledWith(`  Failed to register: ${String(error)}`);
    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(saveSession).not.toHaveBeenCalled();
    expect(runConnectionLoop).not.toHaveBeenCalled();
  });
});

describe("runAgent — startup persistence failure", () => {
  it.each([
    ["sessionStore", saveSession, 0],
    ["state", writeState, 1],
  ] as const)("re-registers after %s fails and connects with the new token", async (pathRole, persist, stateWrites) => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    vi.mocked(hasRotateMarker).mockReturnValue(true);
    vi.mocked(persist).mockImplementationOnce(() => { throw new Error("storage unavailable"); });
    vi.mocked(register)
      .mockResolvedValueOnce({ sessionCode: "AIC-CODE-0001", agentToken: "first-token" })
      .mockResolvedValueOnce({ sessionCode: "AIC-CODE-0001", agentToken: "fresh-token" });
    const startup = runAgent();

    await vi.advanceTimersByTimeAsync(31_499);
    expect(register).toHaveBeenCalledExactlyOnceWith(expect.any(String), expect.any(Object), { forceNew: true });
    expect(saveSession).toHaveBeenCalledTimes(1);
    expect(writeState).toHaveBeenCalledTimes(stateWrites);
    expect(showCode).not.toHaveBeenCalled();
    expect(exitSpy).not.toHaveBeenCalled();
    expect(runConnectionLoop).not.toHaveBeenCalled();
    expect(diag).toHaveBeenCalledWith("path.error", {
      path_role: pathRole,
      error: "Error",
      retry_delay_ms: 31_500,
    });

    await vi.advanceTimersByTimeAsync(1);
    await startup;
    expect(register).toHaveBeenCalledTimes(2);
    expect(register).toHaveBeenLastCalledWith(expect.any(String), expect.any(Object), {
      forceNew: false,
      currentCode: "AIC-CODE-0001",
    });
    expect(saveSession).toHaveBeenLastCalledWith({ sessionCode: "AIC-CODE-0001", agentToken: "fresh-token" });
    expect(writeState).toHaveBeenCalledTimes(stateWrites + 1);
    expect(showCode).toHaveBeenCalledOnce();
    expect(runConnectionLoop).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ sessionCode: "AIC-CODE-0001", agentToken: "fresh-token" }),
    );
  });
});

describe("runAgent — signal cleanup", () => {
  it.each(["SIGINT", "SIGTERM"])("handles %s during a retry wait", async (signal) => {
    vi.useFakeTimers();
    vi.mocked(register).mockRejectedValueOnce(new RegistrationError(429, "", 3_600_000));
    void runAgent();

    await vi.advanceTimersByTimeAsync(0);
    expect(exitSpy).not.toHaveBeenCalled();
    onHandlers.get(signal)!();
    await vi.advanceTimersByTimeAsync(0);
    expect(clearState).toHaveBeenCalledOnce();
    expect(exitSpy).toHaveBeenCalledExactlyOnceWith(0);
    expect(register).toHaveBeenCalledTimes(1);
  });

  it("registers SIGINT/SIGTERM handlers that clear state BEFORE exiting(0)", async () => {
    await runAgent();

    expect(onHandlers.has("SIGINT")).toBe(true);
    expect(onHandlers.has("SIGTERM")).toBe(true);

    for (const signal of ["SIGINT", "SIGTERM"] as const) {
      vi.mocked(clearState).mockClear();
      exitSpy.mockClear();
      // A controllable clearState, so the ORDER is what gets asserted: exit(0)
      // used to race the un-awaited rm and routinely win, which is what made a
      // stale state.json the NORMAL leftover of every clean stop rather than a
      // rare one — the upstream cause the uninstaller's pid checks then had to
      // absorb.
      let resolveClear!: () => void;
      vi.mocked(clearState).mockImplementation(
        () => new Promise<void>((resolve) => { resolveClear = resolve; }),
      );
      onHandlers.get(signal)!();
      expect(vi.mocked(clearState)).toHaveBeenCalled();
      // While the state file is still on disk, the process must still be alive.
      await Promise.resolve();
      expect(exitSpy).not.toHaveBeenCalled();
      resolveClear();
      await vi.waitFor(() => expect(exitSpy).toHaveBeenCalledWith(0));
    }
  });
});
