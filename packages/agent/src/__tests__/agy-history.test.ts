import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { spawn } from "node:child_process";
import { agyHistory, agySessions, agyState } from "../agy-history.js";
import { providerCli, resolveProviderExecutable } from "../provider-cli.js";

vi.mock("node:child_process", () => ({ spawn: vi.fn() }));
vi.mock("../provider-cli.js", () => ({ providerCli: vi.fn(), providerEnv: () => ({}), resolveProviderExecutable: vi.fn() }));

const sessionId = "01234567-aaaa-bbbb-cccc-0123456789ab";
const otherId = "11234567-aaaa-bbbb-cccc-0123456789ab";
const cli = vi.mocked(providerCli);
const start = vi.mocked(spawn);
const resolver = vi.mocked(resolveProviderExecutable);
const executable = "C:\\Installed Apps\\agy.exe";
const table = (...rows: { id: string; state: string }[]) => [
  "Saved conversations: " + rows.length + " (total 1 MB)", "",
  "ID                                    SIZE      MODIFIED          STATUS  TITLE",
  ...rows.map(({ id, state }) => id + "  48.0 KB  2026-12-01 10:00  " + state + "  test title"),
].join("\n");

function fakeAcp(server: (method: string) => Record<string, unknown>[]) {
  const methods: string[] = [];
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(), stdout: new PassThrough(), exitCode: null, signalCode: null, kill: vi.fn(),
  });
  child.stdin.setEncoding("utf8").on("data", (chunk: string) => {
    const request = JSON.parse(chunk);
    methods.push(request.method);
    for (const event of server(request.method)) {
      child.stdout.write(JSON.stringify({
        jsonrpc: "2.0", ...("result" in event ? { id: request.id } : {}), ...event,
      }) + "\n");
    }
  });
  child.stdin.on("end", () => child.emit("close"));
  start.mockReturnValueOnce(child as unknown as ReturnType<typeof spawn>);
  return methods;
}

function notification(sessionUpdate: string, text: string, key = sessionId) {
  return {
    method: "session/update",
    params: { sessionId: key, update: { sessionUpdate, content: { type: "text", text } } },
  };
}

const initial = { result: { protocolVersion: 1, agentCapabilities: { sessionCapabilities: { list: {} }, loadSession: true } } };
const sessions = { result: { sessions: [{ sessionId, cwd: "/tmp" }] } };

beforeEach(() => {
  start.mockReset();
  resolver.mockReset().mockResolvedValue(executable);
  cli.mockReset().mockResolvedValue({ status: "ok", stdout: table({ id: sessionId, state: "idle" }) });
});

describe("Antigravity native history", () => {
  it("replays visible assistant responses only, without invoking a prompt", async () => {
    const methods = fakeAcp(method => {
      if (method === "initialize") return [initial];
      if (method === "session/list") return [sessions];
      return [
        notification("user_message_chunk", "private prompt"),
        notification("agent_message_chunk", "first"),
        notification("agent_thought_chunk", "reasoning"),
        notification("tool_call_update", "tool output"),
        notification("user_message_chunk", "private follow up"),
        notification("agent_message_chunk", "unrelated", otherId),
        notification("agent_message_chunk", "last "),
        notification("agent_message_chunk", "response"),
        { result: {} },
      ];
    });
    expect(await agyHistory(sessionId)).toEqual(["last response", "first"]);
    expect(methods).toEqual(["initialize", "session/list", "session/load"]);
    expect(resolver).toHaveBeenCalledExactlyOnceWith("agy");
    expect(start).toHaveBeenCalledExactlyOnceWith(executable,
      ["acp", "--disable-telemetry", "--include-default-customizations=false"], expect.objectContaining({ shell: false }));
  });

  it("does not spawn ACP if the provider executable cannot be resolved", async () => {
    resolver.mockResolvedValue(undefined);
    expect(await agySessions()).toBeNull();
    expect(start).not.toHaveBeenCalled();
  });

  it("requires idle status and rejects duplicate rows in the status table", async () => {
    cli.mockResolvedValueOnce({ status: "ok", stdout: table({ id: sessionId, state: "active" }) });
    expect(await agyHistory(sessionId)).toBeNull();
    expect(start).not.toHaveBeenCalled();

    cli.mockResolvedValueOnce({ status: "ok", stdout: table(
      { id: sessionId, state: "active" }, { id: sessionId, state: "idle" },
    ) });
    expect(await agyState()).toEqual(new Map());
  });

  it("closes instead of responding to a request for permissions or filesystem access", async () => {
    const methods = fakeAcp(method => {
      if (method === "initialize") return [initial];
      if (method === "session/list") return [sessions];
      return [{ id: 33, method: "fs/read_text_file", params: { path: "/tmp/secret" } }];
    });
    expect(await agyHistory(sessionId)).toBeNull();
    expect(methods).toEqual(["initialize", "session/list", "session/load"]);
  });
});
