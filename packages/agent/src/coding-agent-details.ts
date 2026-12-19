import type { AgentProvider, CodingAgentInfo } from "@aicommander/protocol";
import { providerCli } from "./provider-cli.js";

type CliDetails = Pick<CodingAgentInfo, "version" | "authenticated">;

const versionOutput: Record<AgentProvider, RegExp> = {
  codex: /^codex(?:-cli)? ([\w.+-]+)$/,
  claude: /^([\w.+-]+) \(Claude Code\)$/,
  grok: /^grok(?: build)? ([\w.+-]+)(?: \([a-f0-9]+\))?(?: \[[a-z]+\])?$/i,
  agy: /^(?:agy )?([\w.+-]+)$/,
};
const versionShape = /^\d{1,9}\.\d{1,9}\.\d{1,9}(?:[-+][A-Za-z0-9.-]{1,32})?$/;

async function reportedVersion(provider: AgentProvider) {
  const result = await providerCli(provider, ["--version"]);
  const version = result.status === "ok" ? versionOutput[provider].exec(result.stdout.trim())?.[1] : undefined;
  return version && versionShape.test(version) ? version : undefined;
}

async function reportedAuthentication(provider: AgentProvider, signal?: AbortSignal): Promise<boolean | undefined> {
  if (provider === "claude") {
    // Both exit states describe authentication. Read only the documented status field.
    const result = await providerCli("claude", ["auth", "status", "--json"], 1500, 1);
    if (result.status !== "ok") return undefined;
    try {
      const { loggedIn } = JSON.parse(result.stdout) ?? {};
      return typeof loggedIn === "boolean" ? loggedIn : undefined;
    } catch { return undefined; }
  }
  if (provider === "codex") {
    const result = await providerCli("codex", ["login", "status"]);
    if (result.status === "ok") return true;
  }
  if (provider === "agy") {
    const help = await providerCli("agy", ["login", "--help"]);
    if (help.status !== "ok" || !/(?:^|\s)--status\b/.test(help.stdout) || signal?.aborted) return undefined;
    const result = await providerCli("agy", ["login", "--status"]);
    if (result.status === "ok") return true;
  }
  return undefined;
}

/** Explicit request only, after the agent's ordinary-user and account checks. */
export async function getCodingAgentDetails(provider: AgentProvider, signal?: AbortSignal): Promise<CliDetails> {
  if (signal?.aborted) return {};
  const [version, authenticated] = await Promise.all([
    reportedVersion(provider),
    reportedAuthentication(provider, signal),
  ]);
  return { ...(version && { version }), ...(authenticated !== undefined && { authenticated }) };
}

export function liveCodingSessionCounts(
  provider: AgentProvider,
  native: readonly { session_id: string; provider: string; status: string }[],
  managed: readonly { session_id: string; native_session_id?: string; provider: string; status: string }[],
  reliable: boolean,
) {
  const active = new Set<string>();
  const busy = new Set<string>();
  for (const session of native) {
    if (session.provider !== provider) continue;
    // Antigravity's active state confirms an open conversation, but can include idle turns.
    if (session.status === "running" && provider !== "agy") busy.add(session.session_id);
    if (session.status === "running" ||
        ((provider === "codex" || provider === "claude") && ["idle", "waiting"].includes(session.status))) {
      active.add(session.session_id);
    }
  }
  for (const session of managed) {
    if (session.provider !== provider || session.status !== "running") continue;
    const id = session.native_session_id ?? session.session_id;
    busy.add(id);
    active.add(id);
  }
  return {
    ...((busy.size > 0 || reliable) && { busy_sessions: busy.size }),
    ...((active.size > 0 || reliable) && { active_sessions: active.size }),
  };
}
