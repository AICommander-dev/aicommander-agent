import { execFileSync } from "node:child_process";
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  realpathSync, rmdirSync, symlinkSync, unlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  enableAgentHookConfig, getAgentHookConfig, installAgentHookConfig, removeAgentHookConfig,
  type HookProvider,
} from "../agent-hook-config.js";

vi.mock("node:os", async importOriginal => ({
  ...await importOriginal<typeof import("node:os")>(),
  homedir: () => home,
}));

let home: string;
const paths = {
  claude: ".claude/settings.json",
  grok: ".grok/hooks/aicommander.json",
  agy: ".gemini/config/hooks.json",
};
const argv = ["/opt/AI Commander/agent"];
const original = { telemetry: false, other: { settings: [1, null, "example"] } };
const pathFor = (provider: HookProvider) => join(home, paths[provider]);
const read = (provider: HookProvider) => JSON.parse(readFileSync(pathFor(provider), "utf8"));
function fixture(path: string, value: string) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, value, { mode: 0o600 });
}

function cleanFixture(path: string) {
  for (const entry of readdirSync(path, { withFileTypes: true })) {
    const child = join(path, entry.name);
    if (entry.isDirectory()) cleanFixture(child);
    else unlinkSync(child);
  }
  rmdirSync(path);
}

describe.skipIf((process.platform !== "darwin" && process.platform !== "linux") || !process.getuid?.())(
  "per-user coding agent hook configuration", () => {
    beforeEach(() => {
      home = mkdtempSync(join(realpathSync(tmpdir()), "aic-hook-config-test-"));
    });
    afterEach(() => cleanFixture(home));

    it.each(["claude", "grok", "agy"] as const)("installs, updates, disables, and reenables %s", async provider => {
      const currentHooks = [{ hooks: [{ type: "command", command: "exit 0" }] }];
      const before = provider === "agy"
        ? { custom: { Stop: [{ command: "exit 0" }] } }
        : { ...original, hooks: { Stop: currentHooks } };
      fixture(pathFor(provider), JSON.stringify(before));
      chmodSync(pathFor(provider), 0o640);

      expect(await getAgentHookConfig(provider, argv)).toMatchObject({ installed: false, state: "missing" });
      expect(await installAgentHookConfig(provider, argv)).toEqual({
        type: "hook", installed: true, state: "installed", installed_now: true, reload_required: true,
      });
      const current = read(provider);
      if (provider === "agy") expect(current).toMatchObject(before);
      else {
        expect(current).toMatchObject(original);
        expect(current.hooks.Stop.slice(0, 1)).toEqual(currentHooks);
        expect(current.hooks.Stop).toHaveLength(2);
      }
      expect(lstatSync(pathFor(provider)).mode & 0o777).toBe(0o640);
      const installed = readFileSync(pathFor(provider), "utf8");
      expect(await installAgentHookConfig(provider, argv)).toEqual({ type: "hook", installed: true, state: "installed" });
      expect(readFileSync(pathFor(provider), "utf8")).toBe(installed);
      const updatedArgv = ["/usr/local/bin/aicommander-agent"];
      expect(await getAgentHookConfig(provider, updatedArgv)).toMatchObject({ state: "missing" });
      expect(await installAgentHookConfig(provider, updatedArgv)).toMatchObject({ installed_now: true });
      expect(readFileSync(pathFor(provider), "utf8")).not.toContain(argv[0]);
      expect(await getAgentHookConfig(provider)).toMatchObject({ state: "installed" });

      expect(await removeAgentHookConfig(provider)).toMatchObject({ state: "removed", installed: false });
      expect(read(provider)).toEqual(before);
      expect(await installAgentHookConfig(provider, argv)).toMatchObject({ state: "disabled" });
      expect(read(provider)).toEqual(before);
      expect(await enableAgentHookConfig(provider)).toMatchObject({ state: "missing" });
      expect(await installAgentHookConfig(provider, argv)).toMatchObject({ installed_now: true });
    });

    it.each(["claude", "grok"] as const)("recognizes a manual %s hook among sibling handlers", async provider => {
      const launcher = ["/usr/local/bin/aicommander-agent"];
      const manual = provider === "claude"
        ? { type: "command", command: launcher[0] + " agent-hook claude", timeout: 5 }
        : { type: "command", command: launcher[0], args: ["agent-hook", "grok"], timeout: 5 };
      const before = { hooks: { Stop: [{ hooks: [{ type: "command", command: "exit 0" }, manual] }] } };
      fixture(pathFor(provider), JSON.stringify(before));
      expect(await getAgentHookConfig(provider, launcher)).toMatchObject({ state: "installed" });
      expect(await installAgentHookConfig(provider, launcher)).toEqual({ type: "hook", state: "installed", installed: true });
      expect(await removeAgentHookConfig(provider)).toMatchObject({ state: "disabled" });
      expect(read(provider)).toEqual(before);
    });

    it.each(["claude", "grok"] as const)("updates and removes only the owned %s handler in a shared group", async provider => {
      expect(await installAgentHookConfig(provider, argv)).toMatchObject({ installed_now: true });
      const owned = read(provider).hooks.Stop[0].hooks[0];
      const first = { type: "command", command: "printf first" };
      const last = { type: "command", command: "printf last" };
      const before = { hooks: { Stop: [{ matcher: "", hooks: [first, owned, last] }] } };
      fixture(pathFor(provider), JSON.stringify(before));

      expect(await getAgentHookConfig(provider, argv)).toMatchObject({ state: "installed" });
      expect(await installAgentHookConfig(provider, ["/opt/new-path/agent"])).toMatchObject({ installed_now: true });
      const group = read(provider).hooks.Stop[0];
      expect(read(provider).hooks.Stop).toHaveLength(1);
      expect(group).toEqual({ matcher: "", hooks: [
        first, expect.objectContaining({ command: expect.stringContaining("/opt/new-path/agent") }), last,
      ] });

      expect(await removeAgentHookConfig(provider)).toMatchObject({ state: "removed" });
      expect(read(provider)).toEqual({ hooks: { Stop: [{ matcher: "", hooks: [first, last] }] } });
    });

    it("refuses to modify malformed, user-disabled, or symlinked settings", async () => {
      const config = pathFor("claude");
      for (const before of ["{\n// preserve comment\n}", "{", '{"disableAllHooks":true}', '{"hooks":{"Stop":null}}']) {
        fixture(config, before);
        expect(await installAgentHookConfig("claude", argv)).toMatchObject({ state: "blocked" });
        expect(readFileSync(config, "utf8")).toBe(before);
      }
      const external = join(home, "secret");
      fixture(external, "{}");
      unlinkSync(config);
      symlinkSync(external, config);
      expect(await installAgentHookConfig("claude", argv)).toMatchObject({ state: "blocked" });
      expect(readFileSync(external, "utf8")).toBe("{}");
      mkdirSync(join(home, "real-hooks"));
      symlinkSync(join(home, "real-hooks"), join(home, ".grok"));
      expect(await installAgentHookConfig("grok", argv)).toMatchObject({ state: "blocked" });
      expect(readdirSync(join(home, "real-hooks"))).toEqual([]);
    });

    it("leaves a modified managed entry intact on removal", async () => {
      expect(await installAgentHookConfig("claude", argv)).toMatchObject({ installed_now: true });
      const json = read("claude");
      json.hooks.Stop[0].hooks[0].timeout = 7;
      fixture(pathFor("claude"), JSON.stringify(json));
      expect(await removeAgentHookConfig("claude")).toMatchObject({ state: "blocked" });
      expect(read("claude")).toEqual(json);
    });

    it("does not create configuration when the request was cancelled", async () => {
      expect(await installAgentHookConfig("agy", argv, AbortSignal.abort())).toMatchObject({ state: "blocked" });
      expect(existsSync(pathFor("agy"))).toBe(false);
      expect(readdirSync(home)).toEqual([]);
    });

    it("keeps a concurrent transaction and its configuration intact", async () => {
      const config = pathFor("claude");
      const lock = join(home, ".aicommander", "agent-hook-claude.disabled.lock");
      const before = JSON.stringify(original);
      fixture(config, before);
      fixture(lock, "another process");
      expect(await installAgentHookConfig("claude", argv)).toMatchObject({ state: "blocked" });
      expect(readFileSync(config, "utf8")).toBe(before);
      expect(readFileSync(lock, "utf8")).toBe("another process");
    });

    it("passes executable paths and arguments literally to the hook process", async () => {
      const file = join(home, "don't expand `false` $(false).sh");
      fixture(file, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n");
      chmodSync(file, 0o700);
      expect(await installAgentHookConfig("agy", [file, "don't split $(false)"])).toMatchObject({ installed_now: true });
      const command = read("agy")["aicommander-agent-messaging"].Stop[0].command;
      expect(execFileSync("/bin/sh", ["-c", command], { encoding: "utf8" }))
        .toBe("don't split $(false)\nagent-hook\nagy\n");
    });
  },
);
