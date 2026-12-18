import { randomUUID } from "node:crypto";
import { lstat, mkdir, readlink, rename, symlink, unlink } from "node:fs/promises";
import { createConnection, createServer } from "node:net";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { AGENT_MESSAGE_MAX_CHARS, AGENT_SESSION_ID_PATTERN } from "@aicommander/protocol";

type HookProvider = "claude" | "grok" | "agy";
type ClaimMessage = (sessionId: string, connected: () => boolean) => string | undefined | Promise<string | undefined>;
const MAX_HOOK_INPUT_BYTES = 256 * 1024;
const MAX_REPLY_BYTES = AGENT_MESSAGE_MAX_CHARS * 6 + 2;
const HOOK_TIMEOUT_MS = 1_000;

export function isAgentHookSupported(): boolean {
  return (process.platform === "darwin" || process.platform === "linux") && (process.getuid?.() ?? 0) > 0;
}

function hookSessionId(provider: HookProvider, input: string): string | undefined {
  const event: unknown = JSON.parse(input);
  if (!event || typeof event !== "object" || Array.isArray(event)) return undefined;
  const payload = event as Record<string, unknown>;
  let id: unknown;
  if (provider === "agy") {
    if (payload.hookEventName === "Stop") {
      if (payload.fullyIdle !== true || payload.terminationReason !== "NO_TOOL_CALL" ||
          payload.continuationActive === true ||
          (payload.rootConversationId && payload.rootConversationId !== payload.conversationId)) return undefined;
      id = payload.conversationId;
    } else {
      // Portable plugin hooks use a different envelope and fire only on
      // normal completion of a top-level conversation.
      if (payload.hook_event_name !== "Stop" || payload.continuation_active !== false) return undefined;
      id = payload.session_id;
    }
  } else {
    if (payload.hook_event_name !== "Stop" &&
        !(provider === "grok" && (payload.hookEventName === "stop" || payload.hookEventName === "Stop"))) return undefined;
    // Grok can also load Claude's hook configuration and sends camelCase
    // fields alongside the Claude-compatible fields.
    if (provider === "claude" && (payload.hookEventName !== undefined || process.env.GROK_HOOK_EVENT)) return undefined;
    // Grok skips hooks on the forced final stop. Claude can consult a
    // hook at the continuation cap and then override its decision.
    if (provider === "claude" && payload.stop_hook_active === true) return undefined;
    id = payload.session_id ?? (provider === "grok" ? payload.sessionId : undefined);
  }
  const fullId = typeof id === "string" ? provider + ":" + id : "";
  return AGENT_SESSION_ID_PATTERN.test(fullId) ? fullId : undefined;
}

function readBounded(input: Readable, limit: number): Promise<string | undefined> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let bytes = 0;
    const timer = setTimeout(fail, HOOK_TIMEOUT_MS);
    function finish(value?: string) {
      clearTimeout(timer);
      input.off("data", data).off("end", end).off("close", fail).off("error", fail);
      resolve(value);
    }
    function fail() {
      finish();
      input.destroy();
    }
    function data(chunk: Buffer | string) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytes += buffer.length;
      if (bytes > limit) fail();
      else chunks.push(buffer);
    }
    function end() { finish(Buffer.concat(chunks).toString("utf8")); }
    input.on("data", data).once("end", end).once("close", fail).once("error", fail);
  });
}

async function privateDirectory(dir: string, create: boolean): Promise<boolean> {
  if (!isAgentHookSupported()) return false;
  if (create) await mkdir(dir, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "EEXIST") throw error;
  });
  const info = await lstat(dir);
  return info.isDirectory() && info.uid === process.getuid!() && (info.mode & 0o777) === 0o700;
}

function validHookTarget(id: string): boolean {
  return AGENT_SESSION_ID_PATTERN.test(id) && !id.startsWith("codex:");
}

export function createAgentHookBridge(dir: string) {
  const activeEndpoint = join(dir, "active");
  let opening: Promise<(() => Promise<void>) | undefined> | undefined;
  let closing = Promise.resolve();

  async function open(claim: ClaimMessage): Promise<(() => Promise<void>) | undefined> {
    if (!(await privateDirectory(dir, true))) return undefined;
    // A previous agent can leave a stale socket after an abrupt exit. Use a
    // unique socket and publish its name atomically, without unlinking an
    // unverified socket or interfering with a client already connected to it.
    const name = randomUUID() + ".sock";
    const path = join(dir, name);
    const link = path + ".active";
    const server = createServer({ allowHalfOpen: true }, async (client) => {
      client.on("error", () => client.destroy());
      client.setTimeout(HOOK_TIMEOUT_MS, () => client.destroy());
      const sessionId = await readBounded(client, 64);
      if (client.destroyed) return;
      let message: string | undefined;
      if (sessionId && validHookTarget(sessionId)) {
        try { message = await claim(sessionId, () => !client.destroyed); } catch { /* Leave the turn unchanged. */ }
      }
      if (!client.destroyed) client.end(JSON.stringify(message ?? null));
    });
    server.maxConnections = 32;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(path, () => {
        server.off("error", reject);
        resolve();
      });
    });
    server.unref();
    const close = async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      try {
        if (await readlink(activeEndpoint) === name) await unlink(activeEndpoint);
      } catch { /* A closed or replaced endpoint is already unavailable. */ }
    };
    server.on("error", () => { void close(); });
    try {
      await symlink(name, link);
      await rename(link, activeEndpoint);
      return close;
    } catch (error) {
      await unlink(link).catch(() => undefined);
      await close();
      throw error;
    }
  }

  return {
    async ensure(claim: ClaimMessage): Promise<boolean> {
      const current = opening ??= closing.then(() => open(claim)).catch(() => undefined);
      const stop = await current;
      if (opening !== current) return false;
      if (stop) return true;
      opening = undefined;
      return false;
    },
    stop(): Promise<void> {
      const current = opening;
      if (current) {
        opening = undefined;
        closing = current.then(stop => stop?.());
      }
      return closing;
    },
    async take(sessionId: string): Promise<string | undefined> {
      if (!validHookTarget(sessionId)) return undefined;
      try {
        if (!(await privateDirectory(dir, false))) return undefined;
        const name = await readlink(activeEndpoint);
        if (!/^[\da-f-]{36}\.sock$/.test(name)) return undefined;
        const path = join(dir, name);
        const stat = await lstat(path);
        if (!stat.isSocket() || stat.uid !== process.getuid!()) return undefined;
        const client = createConnection(path, () => client.end(sessionId));
        const reply = await readBounded(client, MAX_REPLY_BYTES);
        if (reply === undefined) return undefined;
        const message: unknown = JSON.parse(reply);
        return typeof message === "string" && message.trim() && message.length <= AGENT_MESSAGE_MAX_CHARS
          ? message : undefined;
      } catch { return undefined; }
    },
  };
}

const bridge = createAgentHookBridge(join("/tmp", "aicommander-hook-" + process.getuid?.()));

export const ensureAgentHookServer = bridge.ensure;
export const stopAgentHookServer = bridge.stop;

export async function agentHookReply(
  provider: string, input: Readable, take = bridge.take,
): Promise<{ decision?: "block" | "continue"; reason?: string }> {
  if (!isAgentHookSupported() || (provider !== "claude" && provider !== "grok" && provider !== "agy")) return {};
  const payload = await readBounded(input, MAX_HOOK_INPUT_BYTES);
  if (!payload) return {};
  try {
    const id = hookSessionId(provider, payload);
    const message = id && await take(id);
    return message ? { decision: provider === "agy" ? "continue" : "block", reason: message } : {};
  } catch { return {}; }
}
