import { beforeEach, describe, expect, it, vi } from "vitest";
import type WebSocket from "ws";
import { createCommandSlot } from "../connection-commands.js";
import { executeSecureCommand } from "../secure-executor.js";

vi.mock("../secure-executor.js", () => ({ executeSecureCommand: vi.fn() }));
vi.mock("../executor.js", () => ({ executeCommand: vi.fn() }));
vi.mock("../elevated-executor.js", () => ({ executeElevatedCommand: vi.fn() }));

type OnWrite = (err?: Error) => void;

function setup() {
  const ws = { send: vi.fn<(frame: string, onWrite?: OnWrite) => void>(), terminate: vi.fn() };
  const slot = createCommandSlot({
    ws: ws as unknown as WebSocket,
    silent: true,
    windowsExecLauncherPath: undefined,
    onActivity: vi.fn(),
    onRemoteActivity: vi.fn(),
    elevatedEndpoint: () => null,
    onElevatedBootId: vi.fn(),
  });
  const kill = vi.fn();
  vi.mocked(executeSecureCommand).mockReturnValue({ kill });

  const start = (commandId: string, timeoutMs = 1_234) => {
    slot.secureExec({
      type: "do:secure_exec", commandId, argv: ["echo", "test"], allowedCommands: ["echo"], timeoutMs,
    });
    return vi.mocked(executeSecureCommand).mock.lastCall?.[1];
  };
  const frames = () => ws.send.mock.calls.map(([frame]) => JSON.parse(frame));
  return { ws, slot, kill, start, frames };
}

describe("secure exec command slot", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("reports the normalized deadline once and keeps the slot until the executor settles", () => {
    const { slot, start, frames } = setup();
    const callbacks = start("first", 0)!;
    expect(executeSecureCommand).toHaveBeenCalledWith(
      expect.objectContaining({ timeoutMs: 0 }),
      callbacks,
    );
    callbacks.onTimeout(1_000);
    callbacks.onOutput(btoa("late"), "stdout");
    start("overlap");
    expect(slot.busy).toBe(true);
    expect(executeSecureCommand).toHaveBeenCalledOnce();
    expect(frames()).toEqual([
      { type: "agent:error", commandId: "first", error: "Command timed out after 1000ms" },
      expect.objectContaining({ type: "agent:error", commandId: "overlap" }),
    ]);

    callbacks.onDone(-1, 1_005);
    expect(slot.busy).toBe(false);
    const next = start("next")!;
    callbacks.onError("late error");
    next.onDone(9, 10);
    expect(frames().slice(2)).toEqual([
      { type: "agent:done", commandId: "next", exitCode: 9, durationMs: 10 },
    ]);
  });

  it("waits for the socket write callback before releasing output backpressure", async () => {
    const { start, ws, frames } = setup();
    const callbacks = start("first")!;
    const drained = vi.fn();
    const pending = callbacks.onOutput(btoa("hello"), "stderr")!;
    void pending.then(drained);
    await Promise.resolve();
    expect(drained).not.toHaveBeenCalled();
    expect(frames()).toEqual([
      { type: "agent:output", commandId: "first", chunk: btoa("hello"), stream: "stderr" },
    ]);
    ws.send.mock.lastCall?.[1]?.();
    await pending;
    expect(drained).toHaveBeenCalledOnce();
    expect(ws.terminate).not.toHaveBeenCalled();
    callbacks.onDone(0, 10);
  });

  it("releases a pending write on socket failure and suppresses callbacks after disconnect", async () => {
    const { start, kill, slot, ws, frames } = setup();
    const callbacks = start("first")!;
    const pending = callbacks.onOutput(btoa("hello"), "stdout");
    const onWrite = ws.send.mock.lastCall?.[1];
    ws.terminate.mockImplementation(() => slot.abortActiveCommand());
    onWrite?.(new Error("socket closed"));
    await pending;
    expect(ws.terminate).toHaveBeenCalledOnce();
    expect(kill).toHaveBeenCalledOnce();
    expect(slot.busy).toBe(false);

    callbacks.onOutput(btoa("late"), "stdout");
    callbacks.onTimeout(1_234);
    callbacks.onDone(-1, 10);
    expect(frames()).toHaveLength(1);
  });
});
