import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { withCodex } from "../codex-history.js";
import { resolveProviderExecutable } from "../provider-cli.js";

vi.mock("node:child_process", () => ({ spawn: vi.fn() }));
vi.mock("../provider-cli.js", () => ({ providerEnv: () => ({}), resolveProviderExecutable: vi.fn() }));

const start = vi.mocked(spawn);
const resolver = vi.mocked(resolveProviderExecutable);
const executable = "C:\\Installed Apps\\codex.exe";

beforeEach(() => {
  start.mockReset();
  resolver.mockReset().mockResolvedValue(executable);
});

function fakeAppServer(respond: boolean) {
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(), stdout: new PassThrough(), exitCode: null, signalCode: null, kill: vi.fn(),
  });
  child.stdin.setEncoding("utf8").on("data", (chunk: string) => {
    const request = JSON.parse(chunk);
    if (!request.id) return;
    if (!respond) {
      child.emit("error", new Error("Proxy unavailable"));
      return;
    }
    const result = request.method === "initialize" ? { userAgent: "codex/0.177.3" } : { data: [] };
    child.stdout.write(JSON.stringify({ id: request.id, result }) + "\n");
  });
  child.stdin.on("end", () => child.emit("close"));
  start.mockReturnValueOnce(child as unknown as ReturnType<typeof spawn>);
}

describe("Codex native history launch", () => {
  it("uses the same resolved executable for the proxy and standalone app server", async () => {
    fakeAppServer(false);
    fakeAppServer(true);
    expect(await withCodex(reader => reader.threads())).toEqual({ data: [], nextCursor: null });
    expect(resolver).toHaveBeenCalledExactlyOnceWith("codex");
    const options = expect.objectContaining({ shell: false });
    expect(start).toHaveBeenNthCalledWith(1, executable, ["app-server", "proxy"], options);
    expect(start).toHaveBeenNthCalledWith(2, executable, ["app-server", "--listen", "stdio://"], options);
  });

  it("does not spawn if the provider executable cannot be resolved", async () => {
    resolver.mockResolvedValue(undefined);
    await expect(withCodex(reader => reader.threads())).rejects.toThrow("Codex app server unavailable");
    expect(start).not.toHaveBeenCalled();
  });
});
