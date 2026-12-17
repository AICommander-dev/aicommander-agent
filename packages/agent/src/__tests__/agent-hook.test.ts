import { chmod, mkdtemp, readdir, readlink, rmdir, symlink, unlink } from "node:fs/promises";
import { join } from "node:path";
import { Readable } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { agentHookReply, createAgentHookBridge, isAgentHookSupported } from "../agent-hook.js";

const uuid = "00000000-0000-4000-8000-000000000001";
const claudeStop = { hook_event_name: "Stop", session_id: uuid, stop_hook_active: false };
const agyStop = {
  hookEventName: "Stop", conversationId: uuid, fullyIdle: true,
  terminationReason: "NO_TOOL_CALL", continuationActive: false,
};
const input = (event: unknown) => Readable.from([JSON.stringify(event)]);
const message = 'Follow up with "same session"\non a second line. żółć';

describe.skipIf(!isAgentHookSupported())("agent Stop hook", () => {
  it.each([
    ["claude", claudeStop, "block"],
    ["grok", { hookEventName: "stop", sessionId: uuid, stopHookActive: true }, "block"],
    ["grok", { hookEventName: "Stop", sessionId: uuid }, "block"],
    ["agy", agyStop, "continue"],
    ["agy", { hook_event_name: "Stop", session_id: uuid, continuation_active: false }, "continue"],
  ] as const)("formats a %s follow-up for the selected session", async (provider, event, decision) => {
    const take = vi.fn(async () => message);
    expect(await agentHookReply(provider, input(event), take)).toEqual({ decision, reason: message });
    expect(take).toHaveBeenCalledExactlyOnceWith(provider + ":" + uuid);
  });

  it("ignores incomplete, malformed or unsupported events before contacting the queue", async () => {
    const take = vi.fn(async () => message);
    expect(await agentHookReply("claude", input({ ...claudeStop, stop_hook_active: true }), take)).toEqual({});
    expect(await agentHookReply("claude", input({ ...claudeStop, hookEventName: "stop", sessionId: uuid }), take)).toEqual({});
    expect(await agentHookReply("grok", input({ ...claudeStop, hook_event_name: "SubagentStop" }), take)).toEqual({});
    expect(await agentHookReply("grok", input({ ...claudeStop, session_id: "../another-session" }), take)).toEqual({});
    expect(await agentHookReply("agy", input({ ...agyStop, fullyIdle: false }), take)).toEqual({});
    expect(await agentHookReply("agy", input({ ...agyStop, continuationActive: true }), take)).toEqual({});
    expect(await agentHookReply("agy", input({ ...agyStop, terminationReason: "USER_CANCELED" }), take)).toEqual({});
    expect(await agentHookReply("agy", input({ ...agyStop, rootConversationId: "another-session" }), take)).toEqual({});
    expect(await agentHookReply("agy", input({ hook_event_name: "Stop", session_id: uuid }), take)).toEqual({});
    expect(await agentHookReply("claude", Readable.from(["[not JSON"]), take)).toEqual({});
    expect(await agentHookReply("claude", input({ ...claudeStop, extra: "x".repeat(256 * 1024) }), take)).toEqual({});
    expect(await agentHookReply("codex", input(claudeStop), take)).toEqual({});
    expect(take).not.toHaveBeenCalled();
  });
});

describe.skipIf(!isAgentHookSupported())("agent hook socket", () => {
  let dir: string;
  let bridge: ReturnType<typeof createAgentHookBridge>;

  beforeEach(async () => {
    dir = await mkdtemp("/tmp/aic-hook-test-");
    bridge = createAgentHookBridge(dir);
  });

  afterEach(async () => {
    await bridge.stop();
    await rmdir(dir);
  });

  it("claims one message across simultaneous hooks for the same provider session", async () => {
    const pending = new Map([["claude:" + uuid, message]]);
    const claim = (id: string) => {
      const text = pending.get(id);
      pending.delete(id);
      return text;
    };
    expect(await bridge.ensure(claim)).toBe(true);
    expect(await bridge.take("grok:" + uuid)).toBeUndefined();
    const replies = await Promise.all([
      agentHookReply("claude", input(claudeStop), bridge.take),
      agentHookReply("claude", input(claudeStop), bridge.take),
    ]);
    expect(replies).toContainEqual({ decision: "block", reason: message });
    expect(replies).toContainEqual({});
    await bridge.stop();
    expect(await readdir(dir)).toEqual([]);
    expect(await bridge.take("claude:" + uuid)).toBeUndefined();
  });

  it("delivers the last reply even when that claim closes the listener", async () => {
    expect(await bridge.ensure(() => {
      void bridge.stop();
      return message;
    })).toBe(true);
    expect(await bridge.take("claude:" + uuid)).toBe(message);
    await bridge.stop();
    expect(await readdir(dir)).toEqual([]);
  });

  it("fails closed on a directory accessible to other users", async () => {
    await chmod(dir, 0o755);
    expect(await bridge.ensure(() => message)).toBe(false);
    expect(await bridge.take("claude:" + uuid)).toBeUndefined();
    expect(await readdir(dir)).toEqual([]);
  });

  it("recovers a stale endpoint and replaces only its pointer", async () => {
    const active = join(dir, "active");
    await symlink("00000000-0000-4000-8000-000000000009.sock", active);
    try {
      expect(await bridge.take("claude:" + uuid)).toBeUndefined();
      expect(await bridge.ensure(() => message)).toBe(true);
      expect(await readlink(active)).not.toContain("00000000-0000-4000-8000-000000000009");
      expect(await bridge.take("claude:" + uuid)).toBe(message);
    } finally {
      await bridge.stop();
      await unlink(active).catch(() => undefined);
    }
  });
});
