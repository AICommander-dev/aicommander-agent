import { constants } from "node:fs";
import { open, opendir, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { AGENT_SESSION_ID_PATTERN } from "@aicommander/protocol";

type Provider = "claude" | "grok";
type RecordFields = Record<string, unknown>;
type StoredSession = { id: string; path: string; mtime: number };

export function record(value: unknown): RecordFields | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as RecordFields : null;
}

export function safeCwd(value: unknown) {
  return typeof value === "string" && value.length <= 512 && isAbsolute(value) &&
    !/[\x00-\x1f\x7f]/.test(value) ? value : null;
}

export function date(value: unknown): string | null {
  const ms = typeof value === "string" ? Date.parse(value) : typeof value === "number" ? value : NaN;
  return Number.isFinite(ms) && Math.abs(ms) <= 8.64e15 ? new Date(ms).toISOString() : null;
}

export function parseRecord(text: string) {
  try { return record(JSON.parse(text)); }
  catch { return null; }
}

const SESSION_LIMIT = 100;
const MAX_PROJECT_DIRS = 512;
const MAX_SESSION_ENTRIES = 4096;

async function* directory(path: string) {
  let dir;
  try { dir = await opendir(path); }
  catch { return; }
  yield* dir;
}

// Only direct descendants of the documented stores are candidates. The
// canonical-path check also excludes paths redirected through a symlink.
export async function storedSessions(provider: Provider, target?: string) {
  if (target && !AGENT_SESSION_ID_PATTERN.test(provider + ":" + target)) return { entries: [], truncated: false };
  const root = join(homedir(), provider === "claude" ? ".claude" : ".grok", provider === "claude" ? "projects" : "sessions");
  const canonicalRoot = await realpath(root).catch(() => null);
  if (!canonicalRoot || canonicalRoot !== join(await realpath(homedir()), provider === "claude" ? ".claude" : ".grok",
    provider === "claude" ? "projects" : "sessions")) return { entries: [], truncated: false };
  const entries: StoredSession[] = [];
  let projectCount = 0;
  let entryCount = 0;
  let truncated = false;
  const grok = provider === "grok";
  outer: for await (const project of directory(canonicalRoot)) {
    if (++projectCount > MAX_PROJECT_DIRS) { truncated = true; break; }
    if (!project.isDirectory()) continue;
    const projectPath = join(canonicalRoot, project.name);
    if (target) {
      const path = grok ? join(projectPath, target, "summary.json") : join(projectPath, target + ".jsonl");
      const entry = await localFile(path, target);
      if (entry) entries.push(entry);
      continue;
    }
    for await (const child of directory(projectPath)) {
      if (++entryCount > MAX_SESSION_ENTRIES) { truncated = true; break outer; }
      if (grok ? !child.isDirectory() : !child.isFile() || !child.name.endsWith(".jsonl")) continue;
      const id = grok ? child.name : child.name.slice(0, -6);
      if (!AGENT_SESSION_ID_PATTERN.test(provider + ":" + id)) continue;
      const path = grok ? join(projectPath, id, "summary.json") : join(projectPath, child.name);
      const entry = await localFile(path, id);
      if (entry) entries.push(entry);
    }
  }
  entries.sort((a, b) => b.mtime - a.mtime);
  return { entries: entries.slice(0, SESSION_LIMIT), truncated: truncated || entries.length > SESSION_LIMIT };
}

async function localFile(path: string, id: string): Promise<StoredSession | null> {
  try {
    if (await realpath(path) !== path) return null;
    const info = await stat(path);
    return info.isFile() ? { path, id, mtime: info.mtimeMs } : null;
  } catch { return null; }
}

const TRANSCRIPT_BYTES = 2 * 1024 * 1024;
const SUMMARY_BYTES = 64 * 1024;

async function boundedRead(path: string, limit: number, tail: boolean) {
  try {
    if (await realpath(path) !== path) return null;
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await file.stat();
      if (!info.isFile() || (!tail && info.size > limit)) return null;
      const start = Math.max(0, info.size - limit);
      const bytes = Buffer.alloc(Math.min(info.size, limit));
      const { bytesRead } = await file.read(bytes, 0, bytes.length, start);
      const text = bytes.toString("utf8", 0, bytesRead);
      if (start === 0) return text;
      const newline = text.indexOf("\n");
      return newline !== -1 ? text.slice(newline + 1) : "";
    } finally { await file.close(); }
  } catch { return null; }
}

function agyTranscriptPath(id: string) {
  return join(homedir(), ".gemini", "antigravity-cli", "brain", id, ".system_generated", "logs", "transcript.jsonl");
}

export async function hasAgyTranscript(id: string) {
  return AGENT_SESSION_ID_PATTERN.test("agy:" + id) && !!await localFile(agyTranscriptPath(id), id);
}

export async function agyTranscriptHistory(id: string): Promise<string[] | null> {
  if (!AGENT_SESSION_ID_PATTERN.test("agy:" + id)) return null;
  const text = await boundedRead(agyTranscriptPath(id), TRANSCRIPT_BYTES, true);
  if (text === null) return null;
  const messages: string[] = [];
  for (const line of text.split("\n").reverse()) {
    const entry = parseRecord(line);
    if (entry?.type !== "PLANNER_RESPONSE" || entry.source !== "MODEL" || entry.status !== "DONE") continue;
    if (typeof entry.content !== "string" || !entry.content.trim()) continue;
    messages.push(entry.content.slice(0, 4096));
    if (messages.length === SESSION_LIMIT) break;
  }
  return messages;
}

export async function storedMetadata(provider: Provider, entry: StoredSession) {
  if (provider === "grok") {
    const text = await boundedRead(entry.path, SUMMARY_BYTES, false);
    const summary = text && parseRecord(text);
    if (!summary) return null;
    const info = record(summary.info);
    if (info?.id !== entry.id) return null;
    // A completed headless turn is eligible for explicit resume. This is
    // evidence about the stored turn, not a guarantee about attached clients.
    const finished = summary.session_kind === "headless" && await grokFinishedTurn(dirname(entry.path));
    return { cwd: safeCwd(info.cwd), updated_at: date(summary.updated_at) ?? date(entry.mtime), finished };
  }
  // Claude's transcript stores cwd and UUID on each conversation entry.
  const text = await boundedRead(entry.path, SUMMARY_BYTES, true);
  if (text === null) return null;
  const lines = text.trimEnd().split("\n").reverse();
  let latestTurn: RecordFields | null = null;
  let meta: { cwd: string; updated_at: string | null } | undefined;
  for (const line of lines) {
    const row = parseRecord(line);
    if (row?.sessionId === entry.id && row.isSidechain === false) {
      const cwd = safeCwd(row.cwd);
      if (cwd && !meta) meta = { cwd, updated_at: date(row.timestamp) ?? date(entry.mtime) };
      if (row.type === "user" || row.type === "assistant") {
        latestTurn = row;
        break;
      }
    }
  }
  if (!meta) return null;
  const finished = !!parseRecord(lines[0]) && latestTurn?.type === "assistant" &&
    record(latestTurn.message)?.stop_reason === "end_turn";
  return { ...meta, finished };
}

async function grokFinishedTurn(path: string) {
  const journal = await boundedRead(join(path, "events.jsonl"), SUMMARY_BYTES, true);
  if (!journal) return false;
  const lines = journal.trimEnd().split("\n").reverse();
  if (!parseRecord(lines[0])) return false;
  for (const line of lines) {
    const row = parseRecord(line);
    if (row?.type === "turn_started") return false;
    if (row?.type === "turn_ended") return row.outcome === "completed";
  }
  return false;
}

export async function localHistory(provider: Provider, id: string): Promise<string[] | null> {
  const files = await storedSessions(provider, id);
  if (files.truncated || files.entries.length !== 1) return null;
  const [entry] = files.entries;
  const path = provider === "grok" ? join(dirname(entry.path), "chat_history.jsonl") : entry.path;
  if (provider === "grok" && !(await storedMetadata(provider, entry))) return null;
  const transcript = await boundedRead(path, TRANSCRIPT_BYTES, true);
  if (transcript === null) return null;
  const texts: string[] = [];
  let matched = provider === "grok";
  for (const line of transcript.split("\n").reverse()) {
    const row = parseRecord(line);
    if (!row) continue;
    if (provider === "claude") {
      if (row.sessionId !== id || row.isSidechain !== false) continue;
      matched = true;
    }
    if (row.type !== "assistant") continue;
    const message = record(row.message);
    if (provider === "claude" && message?.role !== "assistant") continue;
    const content = provider === "claude" ? message?.content : row.content;
    const text = typeof content === "string" ? content : Array.isArray(content)
      ? content.filter(block => block?.type === "text" && typeof block.text === "string")
        .map(block => block.text).join("\n") : "";
    if (text.trim()) texts.push(text.slice(0, 4096));
    if (texts.length === SESSION_LIMIT) break;
  }
  return matched ? texts : null;
}
