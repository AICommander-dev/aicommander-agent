import { execFile } from "node:child_process";
import { stat } from "node:fs/promises";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { providerCli, resolveProviderExecutable, windowsSystemExecutable } from "../provider-cli.js";

vi.mock("node:child_process", () => ({ execFile: vi.fn() }));
vi.mock("node:fs/promises", () => ({ stat: vi.fn() }));
vi.mock("../login-shell-path.js", () => ({ applyLoginShellPath: vi.fn(), pendingLoginShellPath: () => null }));

const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
const trustedExe = "D:\\Installed Apps\\codex.exe";

beforeEach(() => {
  Object.defineProperty(process, "platform", { value: "win32" });
  vi.stubEnv("PATH", ";.\\project;E:relative;\\root-relative;C:\\Empty;D:\\Installed Apps");
  vi.stubEnv("SystemRoot", "D:\\Windows");
  if (process.getuid) vi.spyOn(process, "getuid").mockReturnValue(1000);
  vi.mocked(stat).mockReset().mockRejectedValue(new Error("not found"));
  vi.mocked(execFile).mockReset().mockImplementation((_file, _args, _options, callback) => {
    callback?.(null, "help", "");
    return {} as ReturnType<typeof execFile>;
  });
});

afterEach(() => {
  Object.defineProperty(process, "platform", platform);
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("Windows provider executable lookup", () => {
  it("uses only fully qualified PATH entries and passes the selected exe to the help probe", async () => {
    vi.mocked(stat).mockImplementation(async (file) => {
      if (file === trustedExe) return { isFile: () => true } as Awaited<ReturnType<typeof stat>>;
      throw new Error("not found");
    });
    expect(await providerCli("codex", ["exec", "--help"])).toEqual({ status: "ok", stdout: "help" });
    expect(vi.mocked(stat).mock.calls).toEqual([["C:\\Empty\\codex.exe"], [trustedExe]]);
    expect(execFile).toHaveBeenCalledWith(trustedExe, ["exec", "--help"], expect.objectContaining({ shell: false }),
      expect.any(Function));
  });

  it("fails closed when no native executable is installed on the permitted PATH", async () => {
    expect(await providerCli("codex", ["--help"])).toEqual({ status: "missing", stdout: "" });
    expect(await resolveProviderExecutable("D:\\Installed Apps\\codex.cmd")).toBeUndefined();
    expect(execFile).not.toHaveBeenCalled();
  });

  it("requires a fully qualified SystemRoot for the system tools", () => {
    expect(windowsSystemExecutable("taskkill.exe")).toBe("D:\\Windows\\System32\\taskkill.exe");
    vi.stubEnv("SystemRoot", "\\Windows");
    expect(windowsSystemExecutable("taskkill.exe")).toBeUndefined();
  });
});
