import { spawn } from "node:child_process";
import { homedir } from "node:os";
import { providerEnv, resolveProviderExecutable } from "./provider-cli.js";

type Page = { data: unknown[]; nextCursor: string | null };
const MAX_RPC_BYTES = 8 * 1024 * 1024;
export type CodexReader = {
  threads(id?: string): Promise<Page>;
  items(threadId: string, limit: number, cursor?: string): Promise<Page>;
};

// Older app servers can silently ignore newer account and read-only filters.
// Only use the protocol from versions with the verified scoped list contract.
export function supportsScopedList(version: string): boolean {
  const match = /(?:^|[ /])(\d+)\.(\d+)\.(\d+)\b/.exec(version);
  return !!match && (+match[1] > 0 || +match[2] > 177 || (+match[2] === 177 && +match[3] >= 3));
}

// Keep one short-lived connection for the entire operation, including polls.
// Pipe only these read methods. Never answer approval or tool requests.
async function openReader(executable: string, proxy: boolean) {
  const child = spawn(executable, proxy ? ["app-server", "proxy"] : ["app-server", "--listen", "stdio://"], {
    cwd: homedir(), env: providerEnv(), windowsHide: true, shell: false,
    stdio: ["pipe", "pipe", "ignore"],
  });
  let closed = false;
  let initialized = false;
  let sequence = 0;
  let buffer = "";
  let bytes = 0;
  let pending: ((value: unknown) => void) | undefined;
  function close() {
    if (closed) return;
    closed = true;
    pending?.(null);
    child.stdin.end();
    // Give stdio servers a chance to release local resources on EOF.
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
    if (bytes > MAX_RPC_BYTES) return close();
    const lines = (buffer + chunk).split("\n");
    buffer = lines.pop()!;
    for (const line of lines) {
      try {
        const message = JSON.parse(line);
        if (message.id !== sequence || message.method) continue;
        if (message.id === 1) initialized = true;
        pending?.(message.result ?? null);
      } catch { return close(); }
    }
  });
  const send = (payload: object) => child.stdin.write(JSON.stringify(payload) + "\n");
  function rpc(method: string, params: object): Promise<unknown> {
    return new Promise((resolve) => {
      if (closed) return resolve(null);
      // Repeated snapshots have independent budgets. Keep charging any
      // incomplete frame already buffered when this RPC starts.
      bytes = Buffer.byteLength(buffer);
      const timeout = setTimeout(close, 2000);
      pending = (result) => {
        clearTimeout(timeout);
        pending = undefined;
        resolve(result);
      };
      send({ id: ++sequence, method, params });
    });
  }
  async function page(method: string, params: object): Promise<Page> {
    const result = await rpc(method, params) as Partial<Page> | null;
    if (!Array.isArray(result?.data)) throw new Error("Cannot read Codex page");
    return { data: result.data, nextCursor: typeof result.nextCursor === "string" ? result.nextCursor : null };
  }
  const init = await rpc("initialize", {
    clientInfo: { name: "aicommander", version: "1" }, capabilities: null,
  }) as { userAgent?: string } | null;
  if (!init || !supportsScopedList(init.userAgent ?? "")) {
    close();
    // Only fall back when a proxy connection could not be established.
    // A daemon rejection or an old server is authoritative.
    if (initialized) throw new Error("Unsupported Codex server");
    return null;
  }
  send({ method: "initialized" });
  const reader: CodexReader = {
    threads: (id) => page("thread/list", {
      limit: 100, sortKey: "updated_at", useStateDbOnly: true, currentAccountOnly: true, modelProviders: [],
      sourceKinds: ["cli", "vscode", "exec", "appServer"],
      ...(id && { includedThreadIds: [id] }),
    }),
    items: (threadId, limit, cursor) => page("thread/items/list", {
      threadId, limit, sortDirection: "desc", cursor,
    }),
  };
  return { reader, close };
}

export async function withCodex<T>(operation: (reader: CodexReader) => Promise<T>): Promise<T> {
  const executable = await resolveProviderExecutable("codex");
  if (!executable) throw new Error("Codex app server unavailable");
  const connection = await openReader(executable, true) ?? await openReader(executable, false);
  if (!connection) throw new Error("Codex app server unavailable");
  try { return await operation(connection.reader); }
  finally { connection.close(); }
}
