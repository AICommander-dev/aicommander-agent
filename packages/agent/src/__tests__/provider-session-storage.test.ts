import { beforeEach, describe, expect, it, vi } from "vitest";
import { dirname, join, relative, resolve, sep } from "node:path";
import { agyTranscriptHistory, hasAgyTranscript, localHistory, storedMetadata, storedSessions } from "../provider-session-storage.js";

const { files, symlinks, home } = vi.hoisted(() => ({
  files: new Map<string, string>(),
  symlinks: new Map<string, string>(),
  home: process.platform === "win32" ? "C:\\Users\\test" : "/home/test",
}));

vi.mock("node:os", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:os")>(),
  homedir: () => home,
}));

vi.mock("node:fs/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:fs/promises")>(),
  realpath: async (path: string) => symlinks.get(path) ?? path,
  opendir: async function* (path: string) {
    const names = new Set<string>();
    for (const file of files.keys()) {
      const location = relative(path, file);
      if (location.startsWith("..")) continue;
      const name = location.split(sep)[0];
      if (!name || names.has(name)) continue;
      names.add(name);
      const locationPath = resolve(path, name);
      yield { name, isDirectory: () => !files.has(locationPath), isFile: () => files.has(locationPath) };
    }
  },
  stat: async (path: string) => {
    if (!files.has(path)) throw new Error("Missing file");
    return { isFile: () => true, mtimeMs: 1 };
  },
  open: async (path: string) => {
    const text = files.get(path);
    if (text === undefined) throw new Error("Missing file");
    const data = Buffer.from(text);
    return {
      stat: async () => ({ size: data.length, isFile: () => true }),
      close: async () => {},
      read: async (buffer: Buffer, offset: number, length: number, position: number) => ({
        bytesRead: data.copy(buffer, offset, position, position + length),
      }),
    };
  },
}));

const id = "01234567-aaaa-bbbb-cccc-0123456789ab";
const claude = join(home, ".claude", "projects", "-project", id + ".jsonl");
const grok = join(home, ".grok", "sessions", "%2Fproject", id, "summary.json");
const event = join(dirname(grok), "events.jsonl");
const chat = join(dirname(grok), "chat_history.jsonl");
const lines = (...values: unknown[]) => values.map(value => JSON.stringify(value)).join("\n") + "\n";

beforeEach(() => {
  files.clear();
  symlinks.clear();
});

describe("local agent transcripts", () => {
  it("reads completed Antigravity assistant text from the exact transcript and excludes internal steps", async () => {
    const file = join(home, ".gemini", "antigravity-cli", "brain", id, ".system_generated", "logs", "transcript.jsonl");
    const response = { source: "MODEL", type: "PLANNER_RESPONSE", status: "DONE" };
    files.set(file, lines(
      { ...response, content: "previous", thinking: "private" },
      { ...response, type: "TOOL", content: "tool output" },
      { ...response, source: "USER", content: "prompt" },
      { ...response, status: "CANCELED", content: "partial" },
      { ...response, content: "latest" },
    ));
    await expect(hasAgyTranscript(id)).resolves.toBe(true);
    await expect(agyTranscriptHistory(id)).resolves.toEqual(["latest", "previous"]);
    await expect(agyTranscriptHistory("../../settings")).resolves.toBeNull();
    symlinks.set(file, join(home, "secret"));
    await expect(hasAgyTranscript(id)).resolves.toBe(false);
    await expect(agyTranscriptHistory(id)).resolves.toBeNull();
  });

  it("reads only matching Claude assistant text blocks, newest first", async () => {
    const row = { sessionId: id, isSidechain: false, cwd: "/project" };
    files.set(claude, lines(
      { ...row, type: "assistant", message: { role: "assistant", content: "older" } },
      { ...row, isSidechain: true, type: "assistant", message: { role: "assistant", content: "sidechain" } },
      { ...row, type: "user", message: { role: "user", content: "prompt" } },
      { ...row, sessionId: "another-session", type: "assistant", message: { role: "assistant", content: "other session" } },
      { ...row, type: "assistant", message: { role: "assistant", stop_reason: "end_turn", content: [
        { type: "thinking", thinking: "reasoning" },
        { type: "tool_use", input: { value: "tool argument" } },
        { type: "text", text: "latest" },
      ] } },
      { type: "cost-state", sessionId: id },
    ));
    expect(await localHistory("claude", id)).toEqual(["latest", "older"]);
    const { entries } = await storedSessions("claude", id);
    expect(await storedMetadata("claude", entries[0])).toMatchObject({ cwd: "/project", finished: true });

    files.set(claude, files.get(claude)! + lines({ ...row, type: "user", message: { role: "user", content: "new prompt" } }));
    expect(await storedMetadata("claude", entries[0])).toMatchObject({ cwd: "/project", finished: false });
  });

  it("checks Grok session identity and completion before trusting local metadata", async () => {
    files.set(grok, JSON.stringify({ info: { id, cwd: "/project" }, session_kind: "headless" }));
    files.set(event, lines({ type: "turn_started" }, { type: "turn_ended", outcome: "completed" }));
    files.set(chat, lines(
      { type: "system", content: "system prompt" },
      { type: "assistant", content: "old response" },
      { type: "reasoning", content: "hidden reasoning" },
      { type: "tool", content: "tool data" },
      { type: "assistant", content: [{ type: "text", text: "new response" }] },
    ));
    const { entries } = await storedSessions("grok", id);
    expect(await storedMetadata("grok", entries[0])).toMatchObject({ cwd: "/project", finished: true });
    expect(await localHistory("grok", id)).toEqual(["new response", "old response"]);

    files.set(event, files.get(event)! + lines({ type: "turn_started" }));
    expect(await storedMetadata("grok", entries[0])).toMatchObject({ cwd: "/project", finished: false });

    files.set(grok, JSON.stringify({ info: { id: "another-session", cwd: "/project" } }));
    expect(await localHistory("grok", id)).toBeNull();
  });

  it("rejects redirected or ambiguous local transcripts", async () => {
    files.set(claude, "sensitive file");
    symlinks.set(claude, join(home, "redirected"));
    expect(await localHistory("claude", id)).toBeNull();

    symlinks.clear();
    files.set(join(home, ".claude", "projects", "-duplicate", id + ".jsonl"), "{}");
    expect(await localHistory("claude", id)).toBeNull();
  });
});
