import { describe, expect, it } from "vitest";
import { AGENT_MESSAGE_MAX_CHARS, parseAgentRequest } from "../agent-messaging.js";

it("allows CLI details only for an internal list request", () => {
  const details = { include_cli_details: true };
  expect(parseAgentRequest("list", details)).toBeNull();
  expect(parseAgentRequest("list", details, { allowCliDetails: true })).toEqual({
    op: "list", provider: "all", ...details,
  });
  expect(parseAgentRequest("list", { include_cli_details: false }, { allowCliDetails: true })).toBeNull();
});

const session_id = "codex:01234567-aaaa-bbbb-cccc-0123456789ab";
const send = { session_id, message: "  hello  " };

describe("coding agent requests", () => {
  it("normalizes list, send and read defaults without changing message text", () => {
    expect(parseAgentRequest("list", {})).toEqual({ op: "list", provider: "all" });
    expect(parseAgentRequest("send", send)).toEqual({ op: "send", mode: "queue", ...send });
    expect(parseAgentRequest("read", { session_id })).toEqual({ op: "read", session_id, limit: 10, wait_seconds: 0 });
  });

  it("checks provider filters and preserves false and zero", () => {
    const list = { provider: "codex", session_id, active_only: false };
    expect(parseAgentRequest("list", list)).toEqual({ op: "list", ...list });
    expect(parseAgentRequest("list", { ...list, provider: "claude" })).toBeNull();
    const read = { session_id, cursor: "abc/xyz==", limit: 50, wait_seconds: 0 };
    expect(parseAgentRequest("read", read)).toEqual({ op: "read", ...read });
  });

  it("distinguishes unsupported operations from malformed requests", () => {
    for (const mode of ["resume", "steer", "queue"]) {
      const args = { ...send, mode, idempotency_key: "test/key" };
      expect(parseAgentRequest("send", args)).toEqual({ op: "send", ...args });
    }
    const start = { provider: "agy", mode: "new", cwd: "/tmp", message: "hello" };
    expect(parseAgentRequest("send", start)).toEqual({ op: "send", ...start });
    const stop = { session_id, mode: "interrupt" };
    expect(parseAgentRequest("send", stop)).toEqual({ op: "send", ...stop });
  });

  it.each([
    ["read", { session_id, wait_seconds: 11 }], ["read", { session_id, wait_seconds: -1 }],
    ["read", { session_id, limit: 0 }], ["read", { session_id, limit: 51 }],
    ["read", { session_id, limit: 1.1 }], ["read", { session_id, cursor: "\n" }],
    ["read", { session_id: "codex:../uuid" }], ["read", { session_id: "x" + session_id }],
    ["list", { active_only: 1 }], ["list", { provider: "shell" }], ["list", null],
    ["list", { code: "saved" }], ["list", { op: "read" }], ["list", []],
    ["send", { ...send, message: " " }], ["send", { ...send, mode: "interrupt" }],
    ["send", { ...send, mode: "new" }], ["send", { ...send, mode: "other" }],
    ["send", { ...send, idempotency_key: "bad key" }], ["send", { ...send, cwd: "/tmp" }],
    ["send", { ...send, message: "x".repeat(AGENT_MESSAGE_MAX_CHARS + 1) }],
    ["send", { ...send, accountId: "forged" }], ["send", { ...send, mode: null }],
    ["unknown", {}],
  ])("rejects malformed %s arguments", (op, args) => {
    expect(parseAgentRequest(op, args)).toBeNull();
  });
});
