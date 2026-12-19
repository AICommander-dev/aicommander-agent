import { isAbsolute } from "node:path";
import type { Readable } from "node:stream";
import { agentHookReply } from "./agent-hook.js";
import { enableAgentHookConfig, removeAgentHookConfig, type HookProvider } from "./agent-hook-config.js";
import { selfReexecArgs } from "./self-argv.js";

let launcher: readonly string[] | undefined;

/** Entry points register the executable they can safely invoke from a provider's working directory. */
export function setAgentHookLaunchArgv(argv: readonly string[]): void {
  launcher = argv.length && argv.every((path) => isAbsolute(path) && !/[\x00-\x1f\x7f]/.test(path))
    ? [...argv] : undefined;
}

export function getAgentHookLaunchArgv(): readonly string[] | undefined {
  return launcher;
}

export function registerCliAgentHookLaunch(execPath = process.execPath, argv = process.argv): void {
  const scriptArgs = selfReexecArgs([], argv);
  // Source development runs can require loader flags. Register only the
  // published JavaScript entry, an extensionless npm shim, or the compiled agent.
  setAgentHookLaunchArgv(!argv[1] || scriptArgs[0]?.endsWith(".ts") ? [] : [execPath, ...scriptArgs]);
}

const hookProviders: readonly HookProvider[] = ["claude", "grok", "agy"];

export function isAgentHookCommand(arg: string | undefined): boolean {
  return arg === "agent-hook" || arg === "agent-hooks";
}

export async function runAgentHookCommand(args: readonly string[], input: Readable): Promise<number> {
  const [command, action, provider, ...extra] = args;
  if (command === "agent-hook" && action && provider === undefined) {
    console.log(JSON.stringify(await agentHookReply(action, input)));
    return 0;
  }
  if (command !== "agent-hooks" || (action !== "remove" && action !== "enable") ||
      (provider !== undefined && !hookProviders.some((item) => item === provider)) || extra.length) {
    console.error("Usage: agent-hook <claude|grok|agy> or agent-hooks <remove|enable> [claude|grok|agy]");
    return 1;
  }
  const change = action === "remove" ? removeAgentHookConfig : enableAgentHookConfig;
  const statuses = await Promise.all(hookProviders
    .filter((item) => provider === undefined || item === provider)
    .map(async (item) => ({ provider: item, ...await change(item) })));
  console.log(JSON.stringify(statuses));
  return statuses.some(({ state }) => state === "blocked" || state === "unsupported") ? 1 : 0;
}
