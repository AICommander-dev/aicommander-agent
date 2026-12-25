import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type { MockInstance } from "vitest";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";

// secure exec is the long-lived service-token path: it MUST run non-root (via
// an in-process drop that also clears root's supplementary groups), no shell, and
// only bare commands on the token's allowlist. These guards are the whole
// security boundary, so we lock each one. node:child_process and node:fs are
// mocked so nothing spawns or touches the real system.
vi.mock("node:child_process", () => ({
  spawn: vi.fn(),
}));
vi.mock("node:fs", () => {
  const readFileSync = vi.fn();
  return { readFileSync, readdirSync: vi.fn(), default: { readFileSync } };
});

import { spawn } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { executeSecureCommand } from "../secure-executor.js";
import {
  COMMAND_DEFAULT_TIMEOUT_MS,
  COMMAND_MAX_TIMEOUT_MS,
  COMMAND_MIN_TIMEOUT_MS,
  KILL_ESCALATION_MS,
  MAX_OUTPUT_CHUNK_SIZE,
  SECURE_EXEC_DENIED_COMMANDS,
  SECURE_EXEC_MAX_INPUT_BYTES,
  SECURE_EXEC_MAX_OUTPUT_TOTAL_BYTES,
  SECURE_EXEC_PRIVILEGED_GROUPS,
} from "@aicommander/protocol";
import { SECURE_EXEC_DROP_SENTINEL, maybeRunSecureExecDrop } from "../secure-exec-drop.js";

function mockHandlers() {
  return {
    onOutput: vi.fn<Parameters<typeof executeSecureCommand>[1]["onOutput"]>(),
    onDone: vi.fn(),
    onError: vi.fn(),
    onTimeout: vi.fn(),
  };
}
const noopHandlers = mockHandlers();
const SAFE_PASSWD =
  "root:x:0:0::/root:/bin/bash\n" +
  "aicommander-exec:x:999:999::/home/aicommander-exec:/usr/sbin/nologin\n";
const SAFE_GROUP =
  "root:x:0:\n" +
  "aicommander-exec:x:999:\n";

function mockIdentityFiles(passwd: string, group: string, procStats = new Map<number, string>()): void {
  vi.mocked(readFileSync).mockImplementation(((path: string) => {
    if (path === "/etc/passwd") return passwd;
    if (path === "/etc/group") return group;
    const pid = /^\/proc\/(\d+)\/stat$/.exec(path)?.[1];
    if (pid !== undefined && procStats.has(Number(pid))) return procStats.get(Number(pid));
    throw new Error("unexpected file");
  }) as never);
  vi.mocked(readdirSync).mockImplementation((() => [...procStats.keys()].map(String)) as never);
}

/** A fake child process exposing the streams secure-executor wires up. */
function fakeProc() {
  return Object.assign(new EventEmitter(), {
    pid: 4242,
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    stdin: { on: vi.fn(), end: vi.fn() },
  });
}

let platformSpy: { mockRestore: () => void };
const origGetuid = process.getuid;

beforeEach(() => {
  vi.clearAllMocks();
  platformSpy = vi.spyOn(process, "platform", "get").mockReturnValue("linux");
  process.getuid = () => 0;
  // Default: local identity files resolve a non-root user with only its safe
  // private primary group.
  mockIdentityFiles(SAFE_PASSWD, SAFE_GROUP);
  vi.mocked(spawn).mockReturnValue(fakeProc() as never);
});

afterEach(() => {
  platformSpy.mockRestore();
  process.getuid = origGetuid;
});

describe("executeSecureCommand — pre-flight guards (fail closed)", () => {
  it("rejects non-Linux platforms", () => {
    platformSpy.mockRestore();
    vi.spyOn(process, "platform", "get").mockReturnValue("darwin");
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/Linux/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("refuses to run when the agent is not root (cannot drop privilege)", () => {
    process.getuid = () => 1000;
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/root/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("fails closed when the runtime cannot determine its uid", () => {
    delete (process as unknown as Record<string, unknown>).getuid;
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/requires the agent to run as root/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects an empty argv", () => {
    expect(() =>
      executeSecureCommand({ argv: [], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/non-empty argv/);
  });

  it("rejects a command outside the token allowlist", () => {
    expect(() =>
      executeSecureCommand({ argv: ["rm", "-rf", "/"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/allowlist/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it.each(SECURE_EXEC_DENIED_COMMANDS)(
    "rejects denied command %s even when a hostile relay allowlists it",
    (command) => {
      expect(() =>
        executeSecureCommand(
          { argv: [command], allowedCommands: [command] },
          noopHandlers,
        ),
      ).toThrow(/denied for secure exec/);
      expect(spawn).not.toHaveBeenCalled();
    },
  );

  it.each(["python3.13", "perl5.40.0", "ruby3.4", "php8.4", "lua5.4"])(
    "rejects version-suffixed runtime %s before spawn",
    (command) => {
      expect(() =>
        executeSecureCommand(
          { argv: [command], allowedCommands: [command] },
          noopHandlers,
        ),
      ).toThrow(/denied for secure exec/);
      expect(spawn).not.toHaveBeenCalled();
    },
  );

  it("rejects argv[0] that contains a path separator (must be a bare name)", () => {
    expect(() =>
      executeSecureCommand(
        { argv: ["/usr/local/bin/wrangler", "deploy"], allowedCommands: ["wrangler"] },
        noopHandlers,
      ),
    ).toThrow(/bare command name/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("fails closed when the sandbox user is absent from /etc/passwd", () => {
    vi.mocked(readFileSync).mockReturnValue("root:x:0:0::/root:/bin/bash\n" as never);
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/not found in \/etc\/passwd/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("does not match a different user that merely shares a name prefix", () => {
    // The `:` anchor must prevent `aicommander-exec-evil` from being picked for
    // `aicommander-exec` — otherwise a lookalike account could capture the drop.
    vi.mocked(readFileSync).mockReturnValue(
      "aicommander-exec-evil:x:999:999::/home/evil:/bin/sh\n" as never,
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/not found in \/etc\/passwd/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects a relative cwd", () => {
    expect(() =>
      executeSecureCommand(
        { argv: ["wrangler"], allowedCommands: ["wrangler"], cwd: "relative/dir" },
        noopHandlers,
      ),
    ).toThrow(/absolute path/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects an oversized stdin payload", () => {
    const tooBig = Buffer.alloc(SECURE_EXEC_MAX_INPUT_BYTES + 1).toString("base64");
    expect(() =>
      executeSecureCommand(
        { argv: ["wrangler"], allowedCommands: ["wrangler"], input: tooBig },
        noopHandlers,
      ),
    ).toThrow(/exceeds limit/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("refuses if /etc/passwd resolves the sandbox user to uid 0", () => {
    // Correct name, but a record that maps it to uid 0 — must still fail closed.
    vi.mocked(readFileSync).mockReturnValue(
      "aicommander-exec:x:0:0::/root:/bin/bash\n" as never,
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/uid 0/);
  });

  it("refuses if /etc/passwd resolves the sandbox user to gid 0 (FIX 4)", () => {
    // Non-root uid, but gid 0 — a root-group sandbox user must fail closed at the
    // primary resolution boundary, not just downstream in the dropper.
    vi.mocked(readFileSync).mockReturnValue(
      "aicommander-exec:x:999:0::/home/aicommander-exec:/usr/sbin/nologin\n" as never,
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/gid 0/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects a malformed passwd line — too few fields (FIX 5)", () => {
    vi.mocked(readFileSync).mockReturnValue(
      "aicommander-exec:x:999:999:/home/aicommander-exec\n" as never, // 5 fields
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/malformed passwd entry/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects a malformed passwd line — too many fields (FIX 5)", () => {
    // An 8-field line (e.g. a stray trailing colon/field) must fail closed too —
    // exactly 7 fields are required, not ">= 7".
    vi.mocked(readFileSync).mockReturnValue(
      "aicommander-exec:x:999:999::/home/aicommander-exec:/usr/sbin/nologin:extra\n" as never,
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/malformed passwd entry/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects a non-decimal uid field (FIX 5)", () => {
    vi.mocked(readFileSync).mockReturnValue(
      "aicommander-exec:x:0x10:999::/home/aicommander-exec:/usr/sbin/nologin\n" as never,
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/could not resolve uid\/gid/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("refuses two matching passwd entries — poisoned/duplicate (FIX 5)", () => {
    vi.mocked(readFileSync).mockReturnValue(
      "aicommander-exec:x:999:999::/home/aicommander-exec:/usr/sbin/nologin\n" +
        "aicommander-exec:x:0:0::/root:/bin/bash\n" as never,
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/multiple \/etc\/passwd entries/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("rejects a privileged primary group before spawn", () => {
    mockIdentityFiles(
      "aicommander-exec:x:999:27::/home/aicommander-exec:/usr/sbin/nologin\n",
      "root:x:0:\nsudo:x:27:\n",
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/privileged group "sudo"/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it.each(SECURE_EXEC_PRIVILEGED_GROUPS)(
    "rejects supplementary privileged group %s before spawn",
    (group) => {
      const gid = group === "root" ? 0 : 800;
      mockIdentityFiles(
        SAFE_PASSWD,
        `aicommander-exec:x:999:\n${group}:x:${gid}:aicommander-exec\n`,
      );
      expect(() =>
        executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
      ).toThrow(/privileged group/);
      expect(spawn).not.toHaveBeenCalled();
    },
  );

  it("rejects supplementary gid 0 even when the group has an unprivileged name", () => {
    mockIdentityFiles(
      SAFE_PASSWD,
      "aicommander-exec:x:999:\nzero:x:0:aicommander-exec\n",
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/privileged group "zero".*gid 0/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("fails closed on a malformed /etc/group entry", () => {
    mockIdentityFiles(
      SAFE_PASSWD,
      "aicommander-exec:x:999:\ndocker:x:not-a-gid:aicommander-exec\n",
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/invalid numeric id in \/etc\/group/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("fails closed on duplicate /etc/group entries", () => {
    mockIdentityFiles(
      SAFE_PASSWD,
      "aicommander-exec:x:999:\nusers:x:1000:\nusers:x:1001:\n",
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/duplicate \/etc\/group/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("fails closed on duplicate /etc/group gids", () => {
    mockIdentityFiles(
      SAFE_PASSWD,
      "aicommander-exec:x:999:\nusers:x:1000:\noperators:x:1000:\n",
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/duplicate \/etc\/group/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("fails closed on duplicate members in a /etc/group entry", () => {
    mockIdentityFiles(
      SAFE_PASSWD,
      "aicommander-exec:x:999:\nusers:x:1000:aicommander-exec,aicommander-exec\n",
    );
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/malformed \/etc\/group member list/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it("fails closed when /etc/group cannot be read", () => {
    vi.mocked(readFileSync).mockImplementation(((path: string) => {
      if (path === "/etc/passwd") return SAFE_PASSWD;
      throw new Error("denied");
    }) as never);
    expect(() =>
      executeSecureCommand({ argv: ["wrangler"], allowedCommands: ["wrangler"] }, noopHandlers),
    ).toThrow(/cannot read \/etc\/group/);
    expect(spawn).not.toHaveBeenCalled();
  });
});

describe("executeSecureCommand — spawn shape (the security contract)", () => {
  it("spawns a self-reexec drop (NO shell), not the target directly, with no uid/gid on spawn", () => {
    executeSecureCommand(
      { argv: ["wrangler", "deploy", "&&", "rm -rf /"], allowedCommands: ["wrangler"] },
      noopHandlers,
    );
    expect(spawn).toHaveBeenCalledOnce();
    const [cmd, args, opts] = vi.mocked(spawn).mock.calls[0]!;
    // Re-exec THIS runtime; the drop sub-command does the uid/gid + supplementary
    // group transition in-process before exec'ing the target (no external setpriv).
    expect(cmd).toBe(process.execPath);
    const si = (args as string[]).indexOf(SECURE_EXEC_DROP_SENTINEL);
    expect(si).toBeGreaterThanOrEqual(0);
    // Sentinel payload: uid gid username bin …args. `&&` and `rm -rf /` are inert
    // literal argv — never shell-interpreted.
    expect((args as string[]).slice(si + 1)).toEqual([
      "999", "999", "aicommander-exec", "wrangler", "deploy", "&&", "rm -rf /",
    ]);
    expect((opts as { shell?: boolean }).shell).toBe(false);
    // uid/gid are NOT passed to spawn() — the in-process drop does the transition.
    expect((opts as { uid?: number }).uid).toBeUndefined();
    expect((opts as { gid?: number }).gid).toBeUndefined();
  });

  it("strips PATH and LD_PRELOAD from relay env but keeps benign vars + locked PATH", () => {
    executeSecureCommand(
      {
        argv: ["wrangler"],
        allowedCommands: ["wrangler"],
        env: {
          PATH: "/tmp/evil",
          LD_PRELOAD: "/tmp/evil.so",
          NODE_OPTIONS: "--require /tmp/x",
          CLAUDE_CONFIG_DIR: "/home/aicommander-exec/.claude",
        },
      },
      noopHandlers,
    );
    const [, , opts] = vi.mocked(spawn).mock.calls[0]!;
    const env = (opts as { env: Record<string, string> }).env;
    // Protected PATH wins (locked), the relay's /tmp/evil never reaches the child.
    expect(env.PATH).toBe("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    expect(env.LD_PRELOAD).toBeUndefined();
    expect(env.NODE_OPTIONS).toBeUndefined();
    // Benign caller var survives.
    expect(env.CLAUDE_CONFIG_DIR).toBe("/home/aicommander-exec/.claude");
    // HOME/USER are forced from the resolved sandbox user.
    expect(env.HOME).toBe("/home/aicommander-exec");
    expect(env.USER).toBe("aicommander-exec");
  });

  it("feeds base64 input to the child's stdin", () => {
    const proc = fakeProc();
    vi.mocked(spawn).mockReturnValue(proc as never);
    executeSecureCommand(
      {
        argv: ["wrangler"],
        allowedCommands: ["wrangler"],
        input: Buffer.from("hello").toString("base64"),
      },
      noopHandlers,
    );
    expect(proc.stdin.end).toHaveBeenCalledWith(Buffer.from("hello"));
  });
});

describe("executeSecureCommand — execution bounds", () => {
  const command = { argv: ["echo", "test"], allowedCommands: ["echo"] };
  let proc: ReturnType<typeof fakeProc>;
  let kill: MockInstance<typeof process.kill>;

  beforeEach(() => {
    proc = fakeProc();
    vi.mocked(spawn).mockReturnValue(proc as never);
    kill = vi.spyOn(process, "kill").mockReturnValue(true);
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    kill.mockRestore();
  });

  function groupMembers() {
    const survivor = proc.pid + 1;
    const stat = (pid: number, startTicks: number) =>
      `${pid} (test process) S 1 ${proc.pid} ${proc.pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 ${startTicks}`;
    const stats = new Map([[proc.pid, stat(proc.pid, 100)], [survivor, stat(survivor, 101)]]);
    mockIdentityFiles(SAFE_PASSWD, SAFE_GROUP, stats);
    return { stats, stat, survivor };
  }

  it.each([
    [undefined, COMMAND_DEFAULT_TIMEOUT_MS],
    [NaN, COMMAND_DEFAULT_TIMEOUT_MS],
    [0, COMMAND_MIN_TIMEOUT_MS],
    [1_234, 1_234],
    [COMMAND_MAX_TIMEOUT_MS + 1, COMMAND_MAX_TIMEOUT_MS],
  ])("enforces the local timeout %s at %s ms", async (requested, expected) => {
    const handlers = mockHandlers();
    executeSecureCommand({ ...command, timeoutMs: requested }, handlers);

    await vi.advanceTimersByTimeAsync(expected - 1);
    expect(handlers.onTimeout).not.toHaveBeenCalled();
    expect(kill).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(handlers.onTimeout).toHaveBeenCalledExactlyOnceWith(expected);
    expect(kill).toHaveBeenCalledExactlyOnceWith(-proc.pid, "SIGTERM");
    expect(handlers.onDone).not.toHaveBeenCalled();

    proc.emit("close", null);
    await vi.advanceTimersByTimeAsync(KILL_ESCALATION_MS);
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(-1, expected);
    expect(kill).toHaveBeenCalledTimes(1);
  });

  it("holds the exact output cap intact and forwards only one real overflow byte", async () => {
    const handlers = mockHandlers();
    executeSecureCommand(command, handlers);
    const half = SECURE_EXEC_MAX_OUTPUT_TOTAL_BYTES / 2;
    proc.stdout.write(Buffer.alloc(half, "A"));
    proc.stderr.write(Buffer.alloc(half, "B"));
    await vi.advanceTimersByTimeAsync(0);

    const chunks = () => handlers.onOutput.mock.calls.map(([chunk, stream]) => ({
      bytes: Buffer.from(chunk, "base64"),
      stream,
    }));
    expect(chunks().every(({ bytes }) => bytes.length <= MAX_OUTPUT_CHUNK_SIZE)).toBe(true);
    for (const stream of ["stdout", "stderr"]) {
      expect(chunks().filter((c) => c.stream === stream).reduce((n, c) => n + c.bytes.length, 0)).toBe(half);
    }
    expect(kill).not.toHaveBeenCalled();

    const count = handlers.onOutput.mock.calls.length;
    proc.stderr.write("CD");
    proc.stdout.write("EF");
    await vi.advanceTimersByTimeAsync(0);
    expect(chunks().slice(count)).toEqual([{ bytes: Buffer.from("C"), stream: "stderr" }]);
    expect(kill).toHaveBeenCalledExactlyOnceWith(-proc.pid, "SIGTERM");
    proc.emit("close", 7);
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(7, 0);
    expect(handlers.onError).not.toHaveBeenCalled();
  });

  it("waits for one outbound write across both pipes and preserves their output on drain", async () => {
    const handlers = mockHandlers();
    let writeComplete!: () => void;
    handlers.onOutput.mockReturnValueOnce(new Promise<void>((resolve) => { writeComplete = resolve; }));
    executeSecureCommand(command, handlers);
    proc.stdout.write("first");
    await vi.advanceTimersByTimeAsync(0);
    proc.stderr.write("second");
    await vi.advanceTimersByTimeAsync(0);
    expect(handlers.onOutput).toHaveBeenCalledExactlyOnceWith(btoa("first"), "stdout");
    expect(proc.stderr.readableLength).toBe(6);

    writeComplete();
    await vi.advanceTimersByTimeAsync(0);
    expect(handlers.onOutput.mock.calls).toEqual([
      [btoa("first"), "stdout"],
      [btoa("second"), "stderr"],
    ]);
    proc.emit("close", 3);
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(3, 0);
  });

  it("abandons a blocked write on deadline and escalates the whole group until close", async () => {
    const handlers = mockHandlers();
    let writeComplete!: () => void;
    handlers.onOutput.mockReturnValueOnce(new Promise<void>((resolve) => { writeComplete = resolve; }));
    const running = executeSecureCommand({ ...command, timeoutMs: 1_000 }, handlers);
    proc.stdout.write("first");
    await vi.advanceTimersByTimeAsync(0);
    proc.stderr.write("discarded");
    await vi.advanceTimersByTimeAsync(1_000);
    expect(handlers.onTimeout).toHaveBeenCalledExactlyOnceWith(1_000);
    expect(proc.stderr.readableLength).toBe(0);

    running.kill();
    await vi.advanceTimersByTimeAsync(KILL_ESCALATION_MS);
    expect(kill.mock.calls).toEqual([[-proc.pid, "SIGTERM"], [-proc.pid, "SIGKILL"]]);
    proc.emit("close", null);
    writeComplete();
    await vi.advanceTimersByTimeAsync(0);
    expect(handlers.onOutput).toHaveBeenCalledExactlyOnceWith(btoa("first"), "stdout");
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(-1, 1_000 + KILL_ESCALATION_MS);
  });

  it.each(["requested stop", "deadline", "output limit"])(
    "keeps the original group escalation after wrapper close on %s",
    async (trigger) => {
      const { stats } = groupMembers();
      const handlers = mockHandlers();
      const running = executeSecureCommand({ ...command, timeoutMs: 1_000 }, handlers);
      if (trigger === "requested stop") {
        running.kill();
      } else if (trigger === "deadline") {
        await vi.advanceTimersByTimeAsync(1_000);
      } else {
        proc.stdout.write(Buffer.alloc(SECURE_EXEC_MAX_OUTPUT_TOTAL_BYTES + 1));
        await vi.advanceTimersByTimeAsync(0);
      }
      expect(kill).toHaveBeenCalledExactlyOnceWith(-proc.pid, "SIGTERM");

      stats.delete(proc.pid);
      proc.emit("close", null);
      expect(handlers.onDone).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(KILL_ESCALATION_MS - 1);
      expect(kill).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(kill.mock.calls).toEqual([[-proc.pid, "SIGTERM"], [-proc.pid, "SIGKILL"]]);
      expect(handlers.onDone).toHaveBeenCalledOnce();
    },
  );

  it("escalates when the target exits before the deadline and a surviving descendant holds its output open", async () => {
    const { stats, survivor } = groupMembers();
    const handlers = mockHandlers();
    executeSecureCommand({ ...command, timeoutMs: 1_000 }, handlers);

    // Simulate the agent's real re-exec/drop wiring within this test. The good
    // target exits early, but a group member still owns the target output pipe.
    const target = fakeProc();
    vi.mocked(spawn).mockReturnValueOnce(target as never);
    const exit = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("dropper exited while the target pipes were open");
    });
    const oldExitCode = process.exitCode;
    process.exitCode = undefined;
    const out = vi.spyOn(process, "stdout", "get").mockReturnValue(proc.stdout as never);
    const err = vi.spyOn(process, "stderr", "get").mockReturnValue(proc.stderr as never);
    const credentials = {
      initgroups: vi.fn(),
      setgid: vi.fn(),
      setuid: vi.fn(),
      getuid: () => 999,
      getgid: () => 999,
      getgroups: () => [999],
    };
    const previousCredentials = Object.fromEntries(
      Object.keys(credentials).map((name) => [name, Reflect.get(process, name)]),
    );
    Object.assign(process, credentials);
    try {
      maybeRunSecureExecDrop(["node", "agent.js", SECURE_EXEC_DROP_SENTINEL, "999", "999", "aicommander-exec", "echo"]);
      target.stdout.write("partial");
      target.emit("exit", 7, null);
      expect(exit).not.toHaveBeenCalled();
      expect(process.exitCode).toBeUndefined();
      await vi.advanceTimersByTimeAsync(0);
      expect(handlers.onOutput).toHaveBeenCalledExactlyOnceWith(btoa("partial"), "stdout");

      await vi.advanceTimersByTimeAsync(1_000);
      expect(handlers.onTimeout).toHaveBeenCalledExactlyOnceWith(1_000);
      expect(kill).toHaveBeenCalledExactlyOnceWith(-proc.pid, "SIGTERM");

      // The dropper exits on TERM, and the descendant closes its inherited
      // pipe during shutdown, but it stays alive through the grace window.
      stats.delete(proc.pid);
      proc.emit("exit", null, "SIGTERM");
      target.stdout.end();
      target.stderr.end();
      proc.emit("close", null);
      expect(stats.has(survivor)).toBe(true);
      expect(handlers.onDone).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(KILL_ESCALATION_MS);
      expect(kill.mock.calls).toEqual([[-proc.pid, "SIGTERM"], [-proc.pid, "SIGKILL"]]);
      expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(-1, 1_000);
    } finally {
      Object.assign(process, previousCredentials);
      process.exitCode = oldExitCode;
      out.mockRestore();
      err.mockRestore();
      exit.mockRestore();
    }
  });

  it("does not signal a reaped wrapper while the agent still has buffered output", async () => {
    const { stats, stat } = groupMembers();
    const handlers = mockHandlers();
    executeSecureCommand({ ...command, timeoutMs: 1_000 }, handlers);
    proc.emit("exit", 0, null);
    stats.set(proc.pid, stat(proc.pid, 200));

    await vi.advanceTimersByTimeAsync(1_000);
    expect(handlers.onTimeout).toHaveBeenCalledExactlyOnceWith(1_000);
    expect(kill).not.toHaveBeenCalled();
    proc.emit("close", 0);
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(0, 1_000);
  });

  it("settles immediately when the group has exited by wrapper close", async () => {
    const { stats } = groupMembers();
    const handlers = mockHandlers();
    executeSecureCommand(command, handlers).kill();
    stats.clear();
    proc.emit("close", 7);
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(7, 0);
    await vi.advanceTimersByTimeAsync(KILL_ESCALATION_MS);
    expect(kill).toHaveBeenCalledExactlyOnceWith(-proc.pid, "SIGTERM");
  });

  it("does not escalate against a group that reuses the same IDs after wrapper close", async () => {
    const { stats, stat, survivor } = groupMembers();
    const handlers = mockHandlers();
    executeSecureCommand(command, handlers).kill();
    stats.delete(proc.pid);
    proc.emit("close", null);
    expect(handlers.onDone).not.toHaveBeenCalled();

    stats.set(proc.pid, stat(proc.pid, 200));
    stats.set(survivor, stat(survivor, 201));
    await vi.advanceTimersByTimeAsync(KILL_ESCALATION_MS);
    expect(kill).toHaveBeenCalledExactlyOnceWith(-proc.pid, "SIGTERM");
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(-1, 0);
  });

  it("leaves an ordinary clean exit and its detached output behavior alone", async () => {
    const { stats } = groupMembers();
    const handlers = mockHandlers();
    executeSecureCommand(command, handlers);
    stats.delete(proc.pid);
    proc.emit("close", 0);
    await vi.advanceTimersByTimeAsync(KILL_ESCALATION_MS);
    expect(handlers.onDone).toHaveBeenCalledExactlyOnceWith(0, 0);
    expect(readdirSync).not.toHaveBeenCalled();
    expect(kill).not.toHaveBeenCalled();
  });

  it("settles once when spawn emits error then close and clears the deadline", async () => {
    const handlers = mockHandlers();
    executeSecureCommand({ ...command, timeoutMs: 1_000 }, handlers);
    proc.emit("error", new Error("could not spawn"));
    proc.emit("close", -1);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(handlers.onError).toHaveBeenCalledExactlyOnceWith("could not spawn");
    expect(handlers.onDone).not.toHaveBeenCalled();
    expect(handlers.onTimeout).not.toHaveBeenCalled();
    expect(kill).not.toHaveBeenCalled();
  });
});
