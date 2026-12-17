import { spawn } from "node:child_process";
import { homedir } from "node:os";
import { providerCli, providerEnv, resolveProviderExecutable } from "./provider-cli.js";
import { parseRecord, record, safeCwd } from "./provider-session-storage.js";

type Update = (params: Record<string, unknown>) => void;
type Request = (method: "session/list" | "session/load", params: object, update?: Update) =>
  Promise<Record<string, unknown> | null>;

async function withAgy<T>(operation: (request: Request, canLoad: boolean) => Promise<T>): Promise<T | null> {
  const executable = await resolveProviderExecutable("agy");
  if (!executable) return null;
  const child = spawn(executable, ["acp", "--disable-telemetry", "--include-default-customizations=false"], {
    cwd: homedir(), env: providerEnv(), windowsHide: true, shell: false,
    stdio: ["pipe", "pipe", "ignore"],
  });
  let closed = false;
  let sequence = 0;
  let bytes = 0;
  let buffer = "";
  let pending: ((result: Record<string, unknown> | null) => void) | undefined;
  let onUpdate: Update | undefined;
  const deadline = setTimeout(close, 5000);
  function close() {
    if (closed) return;
    closed = true;
    clearTimeout(deadline);
    pending?.(null);
    child.stdin.end();
    if (child.exitCode === null && !child.signalCode) {
      const timer = setTimeout(() => child.kill("SIGKILL"), 500);
      timer.unref();
      child.once("close", () => clearTimeout(timer));
    }
  }
  child.once("error", close);
  child.once("close", close);
  child.stdin.on("error", close);
  child.stdout.on("error", close);
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
    bytes += Buffer.byteLength(chunk);
    if (bytes > 8 * 1024 * 1024) return close();
    const lines = (buffer + chunk).split("\n");
    buffer = lines.pop()!;
    for (const line of lines) {
      const message = parseRecord(line);
      if (!message || message.jsonrpc !== "2.0") return close();
      // The client has no permission, terminal, or filesystem handlers.
      if (message.method && message.id !== undefined) return close();
      const params = record(message.params);
      if (message.method === "session/update" && params) onUpdate?.(params);
      if (message.id === sequence && !message.method) pending?.(record(message.result));
    }
  });
  function rpc(method: "initialize" | Parameters<Request>[0], params: object, update?: Update) {
    return new Promise<Record<string, unknown> | null>((resolve) => {
      if (closed) return resolve(null);
      const timer = setTimeout(close, 4000);
      onUpdate = update;
      pending = (result) => {
        clearTimeout(timer);
        pending = undefined;
        onUpdate = undefined;
        resolve(result);
      };
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: ++sequence, method, params }) + "\n");
    });
  }
  try {
    const init = await rpc("initialize", { protocolVersion: 1, clientCapabilities: {} });
    const capabilities = record(init?.agentCapabilities);
    if (init?.protocolVersion !== 1 || !record(record(capabilities?.sessionCapabilities)?.list)) return null;
    return await operation(rpc, capabilities?.loadSession === true);
  } finally { close(); }
}

export async function agyState(): Promise<Map<string, "active" | "idle">> {
  const states = new Map<string, "active" | "idle">();
  const result = await providerCli("agy", ["conversations", "list", "--limit", "0"], 3000);
  if (result.status !== "ok") return states;
  const count = /^Saved conversations: (\d+) \(/.exec(result.stdout);
  if (!count) return states;
  // The documented table contains the status column before the unrestricted title.
  for (const line of result.stdout.split("\n")) {
    const match = /^([0-9a-f-]{36}) +\d+(?:\.\d+)? +(?:B|KB|MB|GB|TB) +\d{4}-\d{2}-\d{2} \d{2}:\d{2} +(active|idle)(?= +|$)/.exec(line);
    if (!match) continue;
    if (states.has(match[1])) return new Map();
    states.set(match[1], match[2] === "idle" ? "idle" : "active");
  }
  return states.size === Number(count[1]) ? states : new Map();
}

async function sessionPages(request: Request, id?: string) {
  const sessions: Record<string, unknown>[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 3; page++) {
    const result = await request("session/list", cursor ? { cursor } : {});
    if (!Array.isArray(result?.sessions)) return null;
    for (const row of result.sessions) {
      const session = record(row);
      if (!session) continue;
      if (!id) sessions.push(session);
      else if (session.sessionId === id) return { sessions: [session], truncated: false };
    }
    if (typeof result.nextCursor !== "string" || !result.nextCursor) return { sessions, truncated: false };
    if (cursor === result.nextCursor || result.nextCursor.length > 512) break;
    cursor = result.nextCursor;
  }
  return { sessions, truncated: true };
}

export async function agySessions(id?: string) {
  return withAgy(async (request, read) => {
    const page = await sessionPages(request, id);
    return page && { ...page, read };
  });
}

export async function agyHistory(id: string): Promise<string[] | null> {
  if ((await agyState()).get(id) !== "idle") return null;
  return withAgy(async (request, canLoad) => {
    if (!canLoad) return null;
    const page = await sessionPages(request, id);
    const cwd = safeCwd(page?.sessions[0]?.cwd);
    if (!cwd) return null;
    const messages: string[] = [];
    let response = "";
    function finishTurn() {
      if (response.trim()) {
        messages.push(response);
        if (messages.length > 100) messages.shift();
      }
      response = "";
    }
    const result = await request("session/load", { sessionId: id, cwd, mcpServers: [] }, params => {
      if (params.sessionId !== id) return;
      const update = record(params.update);
      if (update?.sessionUpdate === "user_message_chunk") finishTurn();
      const content = record(update?.content);
      if (update?.sessionUpdate === "agent_message_chunk" && content?.type === "text" && typeof content.text === "string") {
        response += content.text.slice(0, 4096 - response.length);
      }
    });
    finishTurn();
    return result ? messages.reverse() : null;
  });
}
