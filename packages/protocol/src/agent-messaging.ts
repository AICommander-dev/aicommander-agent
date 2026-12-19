import { isJobOpsName } from "./job-ops.js";
import type { RemoteOperator } from "./messages.js";

export const AGENT_PROVIDERS = ["codex", "claude", "grok", "agy"] as const;
export type AgentProvider = (typeof AGENT_PROVIDERS)[number];
export const CODING_AGENT_INTEGRATIONS = ["native", "installed", "auto", "disabled", "unsupported", "blocked"] as const;
export interface CodingAgentInfo {
  installed: boolean;
  version?: string;
  integration?: (typeof CODING_AGENT_INTEGRATIONS)[number];
  authenticated?: boolean;
}
/** Missing provider entries mean "unknown", including for older machine agents. */
export type CodingAgents = Partial<Record<AgentProvider, CodingAgentInfo>>;

export const AGENT_SEND_MODES = ["queue", "steer", "resume", "new", "interrupt"] as const;
export const AGENT_MESSAGE_MAX_CHARS = 16_384;
export const AGENT_CURSOR_MAX_CHARS = 512;
export const AGENT_SESSION_ID_PATTERN = /^(codex|claude|grok|agy):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type AgentRequest =
  | {
      op: "list";
      provider: AgentProvider | "all";
      session_id?: string;
      active_only?: boolean;
      /** Internal session_status enrichment only. */
      include_cli_details?: true;
    }
  | {
      op: "send";
      mode: (typeof AGENT_SEND_MODES)[number];
      session_id?: string;
      provider?: AgentProvider;
      cwd?: string;
      message?: string;
      idempotency_key?: string;
    }
  | { op: "read"; session_id: string; limit: number; wait_seconds: number; cursor?: string };

export type AgentResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; error: string };

export interface AdminAgentRequestMsg {
  type: "admin:agent_request";
  requestId: string;
  request: AgentRequest;
  accountId: string;
  machineId?: string;
  operator?: RemoteOperator;
}
export interface DoAgentRequestMsg extends Omit<AdminAgentRequestMsg, "type"> {
  type: "do:agent_request";
}
export interface AgentQueueAuthorizationMsg {
  type: "agent:queue_authorize";
  requestId: string;
  accountId: string;
  machineId: string;
}
export interface DoAgentQueueAuthorizationMsg {
  type: "do:queue_authorized";
  requestId: string;
  allowed: boolean;
}
export interface AgentAgentResultMsg {
  type: "agent:agent_result";
  requestId: string;
  result: AgentResult;
}
export interface DoAgentResultMsg extends Omit<AgentAgentResultMsg, "type"> {
  type: "do:agent_result";
  /** Set by the relay only on a failure it generated. */
  relayCode?: "agent_not_connected" | "agent_too_old" | "invalid_reply";
}

function isProvider(value: unknown): value is AgentProvider {
  return AGENT_PROVIDERS.some((p) => p === value);
}

function isSession(value: unknown): value is string {
  return typeof value === "string" && AGENT_SESSION_ID_PATTERN.test(value);
}

function isText(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length <= max && !!value.trim() && !value.includes("\0");
}

/** Validate the operation's arguments after removing routing and identity fields. */
export function parseAgentRequest(
  op: unknown,
  args: unknown,
  { allowCliDetails = false } = {},
): AgentRequest | null {
  if (!args || typeof args !== "object" || Array.isArray(args)) return null;
  const input = args as Record<string, unknown>;
  const only = (...keys: string[]) => Object.keys(input).every((key) => keys.includes(key));
  const { session_id, provider, active_only, message, cwd, idempotency_key, cursor } = input;
  if (op === "list") {
    if (!only("provider", "active_only", "session_id", ...(allowCliDetails ? ["include_cli_details"] : []))) return null;
    const include_cli_details = input["include_cli_details"];
    if (include_cli_details !== undefined && include_cli_details !== true) return null;
    if (provider !== undefined && provider !== "all" && !isProvider(provider)) return null;
    if (active_only !== undefined && typeof active_only !== "boolean") return null;
    if (session_id !== undefined && !isSession(session_id)) return null;
    if (session_id && provider && provider !== "all" && !session_id.startsWith(provider + ":")) return null;
    return {
      op, provider: provider ?? "all",
      ...(session_id && { session_id }),
      ...(active_only !== undefined && { active_only }),
      ...(include_cli_details === true && { include_cli_details }),
    };
  }
  if (op === "read") {
    if (!only("session_id", "limit", "wait_seconds", "cursor") || !isSession(session_id)) return null;
    const { limit = 10, wait_seconds = 0 } = input;
    if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 50) return null;
    if (typeof wait_seconds !== "number" || !Number.isInteger(wait_seconds) ||
        wait_seconds < 0 || wait_seconds > 10) return null;
    if (cursor !== undefined && (!isText(cursor, AGENT_CURSOR_MAX_CHARS) || /[\x00-\x1f\x7f]/.test(cursor))) return null;
    return { op, session_id, limit, wait_seconds, ...(cursor !== undefined && { cursor }) };
  }
  if (op !== "send" || !only("mode", "session_id", "provider", "cwd", "message", "idempotency_key")) return null;
  const mode = input.mode === undefined ? "queue" : AGENT_SEND_MODES.find((m) => m === input.mode);
  if (!mode || (idempotency_key !== undefined && !isJobOpsName(idempotency_key))) return null;
  const key = idempotency_key !== undefined ? { idempotency_key } : {};
  if (mode === "new") {
    if (session_id !== undefined || !isProvider(provider) || !isText(cwd, 4096) ||
        !isText(message, AGENT_MESSAGE_MAX_CHARS)) return null;
    return { op, mode, provider, cwd, message, ...key };
  }
  if (!isSession(session_id) || provider !== undefined || cwd !== undefined) return null;
  if (mode === "interrupt") {
    return message === undefined ? { op, mode, session_id, ...key } : null;
  }
  if (!isText(message, AGENT_MESSAGE_MAX_CHARS)) return null;
  return { op, mode, session_id, message, ...key };
}
