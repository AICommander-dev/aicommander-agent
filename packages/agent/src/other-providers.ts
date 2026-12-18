import { AGENT_SESSION_ID_PATTERN, type AgentRequest } from "@aicommander/protocol";
import { agyHistory, agySessions, agyState } from "./agy-history.js";
import { providerCli } from "./provider-cli.js";
import {
  agyTranscriptHistory, date, hasAgyTranscript, localHistory, record, safeCwd, storedMetadata, storedSessions,
} from "./provider-session-storage.js";

type List = Extract<AgentRequest, { op: "list" }>;
type Provider = "claude" | "grok" | "agy";
type Status = "running" | "idle" | "waiting" | "done" | "failed" | "stopped" | "unknown";
const capabilities = (read = false, resume = false) => ({ read, queue: false, steer: false, resume, new: false, interrupt: false });
type Session = {
  session_id: string;
  provider: Provider;
  cwd: string | null;
  status: Status;
  updated_at: string | null;
  capabilities: ReturnType<typeof capabilities>;
};

function claudeStatus({ status, state }: Record<string, unknown>): Status {
  if (status === "busy") return "running";
  if (status === "idle" || status === "waiting") return status;
  if (state === "working") return "running";
  if (state === "blocked") return "waiting";
  if (state === "done" || state === "failed" || state === "stopped") return state;
  return "unknown";
}

async function localSessions(provider: "claude" | "grok", target?: string) {
  const { entries, truncated } = await storedSessions(provider, target);
  const sessions: Session[] = [];
  const duplicates = new Set<string>();
  const seen = new Set<string>();
  const metadata = await Promise.all(entries.map(entry => storedMetadata(provider, entry)));
  for (const [i, entry] of entries.entries()) {
    if (seen.has(entry.id)) duplicates.add(entry.id);
    seen.add(entry.id);
    const meta = metadata[i];
    if (!meta?.cwd) continue;
    const session_id = provider + ":" + entry.id;
    const finished = meta.finished && !(target && truncated);
    sessions.push({
      session_id, provider, cwd: meta.cwd, updated_at: meta.updated_at,
      status: finished ? "done" : "unknown", capabilities: capabilities(true, finished),
    });
  }
  return { sessions: sessions.filter(row => !duplicates.has(row.session_id.split(":")[1])), truncated };
}

async function listClaude(request: List, target?: string) {
  const stored = request.active_only ? Promise.resolve({ sessions: [], truncated: false }) : localSessions("claude", target);
  const help = await providerCli("claude", ["agents", "--help"]);
  const available = help.status === "ok";
  let live: unknown;
  if (available && help.stdout.includes("--json") && (request.active_only || help.stdout.includes("--all"))) {
    // https://code.claude.com/docs/en/agent-view#list-sessions-as-json
    const args = ["agents", "--json"];
    if (!request.active_only) args.push("--all");
    const result = await providerCli("claude", args);
    if (result.status === "ok") {
      try { live = JSON.parse(result.stdout); } catch { /* Treat incompatible output as unavailable. */ }
    }
  }
  const { sessions: saved, truncated } = await stored;
  const sessions = new Map(saved.map(row => {
    // The local transcript and a successful full registry query are both
    // needed for a formerly attached foreground session to be resumed.
    if (!Array.isArray(live)) row.capabilities.resume = false;
    return [row.session_id, row];
  }));
  if (Array.isArray(live)) for (const raw of live) {
    const row = record(raw);
    if (!row || typeof row.sessionId !== "string" || (target && row.sessionId !== target)) continue;
    const session_id = "claude:" + row.sessionId;
    if (!AGENT_SESSION_ID_PATTERN.test(session_id)) continue;
    const status = claudeStatus(row);
    const cwd = safeCwd(row.cwd);
    const saved = sessions.get(session_id);
    const resume = row.pid === undefined && row.kind === "background" &&
      !!cwd && !!saved && ["done", "failed", "stopped"].includes(status);
    sessions.set(session_id, {
      session_id, provider: "claude", cwd, status,
      updated_at: date(row.updatedAt) ?? saved?.updated_at ?? null,
      capabilities: capabilities(!!cwd, resume),
    });
  }
  return {
    sessions: [...sessions.values()],
    report: { available, capabilities: capabilities(true, true), truncated,
      ...(!Array.isArray(live) && { reason: "Claude active session metadata unavailable." }) },
  };
}

async function listGrok(request: List, target?: string) {
  const [probe, saved] = await Promise.all([
    providerCli("grok", ["--version"]),
    request.active_only ? Promise.resolve({ sessions: [], truncated: false }) : localSessions("grok", target),
  ]);
  return {
    ...saved,
    report: { available: probe.status === "ok", capabilities: capabilities(true, true), truncated: saved.truncated,
      ...(request.active_only && { reason: "Grok local session files do not report live status." }) },
  };
}

async function listAgy(request: List, target?: string) {
  const [page, states] = await Promise.all([agySessions(target), agyState()]);
  const sessions: Session[] = [];
  const seen = new Set<string>();
  for (const row of page?.sessions ?? []) {
    if (typeof row.sessionId !== "string") continue;
    const session_id = "agy:" + row.sessionId;
    if (seen.has(session_id) || !AGENT_SESSION_ID_PATTERN.test(session_id)) continue;
    seen.add(session_id);
    const state = states.get(row.sessionId);
    if (request.active_only && state !== "active") continue;
    const cwd = safeCwd(row.cwd);
    sessions.push({
      session_id, provider: "agy", cwd, status: state === "active" ? "running" : state ?? "unknown",
      updated_at: date(row.updatedAt),
      capabilities: capabilities(state === "active" ? await hasAgyTranscript(row.sessionId) :
        !!page?.read && state === "idle" && !!cwd, state === "idle" && !!cwd),
    });
  }
  return {
    sessions,
    report: { available: !!page, capabilities: capabilities(!!page?.read, !!page), truncated: page?.truncated ?? false,
      ...(!page && { reason: "Antigravity ACP session listing unavailable." }) },
  };
}

export async function discoverOthers(request: List) {
  const selected = request.session_id?.split(":")[0] ?? request.provider;
  const target = request.session_id?.split(":")[1];
  const providers: Record<string, unknown> = {};
  const sessions: Session[] = [];
  const listings = { claude: listClaude, grok: listGrok, agy: listAgy };
  await Promise.all((["claude", "grok", "agy"] as const).map(async provider => {
    if (selected !== "all" && selected !== provider) return;
    const found = await listings[provider](request, target);
    let remaining = 30 * 1024;
    let truncated = found.report.truncated;
    for (const row of found.sessions) {
      remaining -= Buffer.byteLength(JSON.stringify(row)) + 1;
      if (remaining < 0) { truncated = true; break; }
      sessions.push(row);
    }
    providers[provider] = { ...found.report, truncated };
  }));
  return { sessions, providers };
}

export async function nativeHistory(session_id: string): Promise<string[] | null> {
  if (!AGENT_SESSION_ID_PATTERN.test(session_id)) return null;
  const [provider, id] = session_id.split(":");
  if (provider === "agy") {
    const state = (await agyState()).get(id);
    return state === "active" ? agyTranscriptHistory(id) : agyHistory(id);
  }
  if (provider === "claude" || provider === "grok") return localHistory(provider, id);
  return null;
}
