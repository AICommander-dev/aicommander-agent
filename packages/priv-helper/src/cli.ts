// Privileged-helper CLI parsing must happen before the transport, executor, or
// watchdog is created. The bare invocation is reserved for the service manager;
// every other invocation must either exit here or fail closed here.

import { isValidAccountId } from "./account-policy.js";

export const PRIV_HELPER_USAGE =
  "Usage: aicommander-priv-helper [--version | doctor | allow-account <id> | deny-account <id>]";

export type PrivHelperCliMode =
  | "serve"
  | "version"
  | "doctor"
  | "allow-account"
  | "deny-account"
  | "invalid";

/**
 * Parse only user arguments (`process.argv.slice(2)`). Keep the surface
 * deliberately tiny: launchd / Task Scheduler use no arguments, `--version` and
 * `doctor` are the two safe diagnostics, and `allow-account` / `deny-account` are
 * the only verbs that change anything. No other token may fall through to daemon
 * startup.
 *
 * `doctor` (PLAN-av-hardening W2.3) is the diagnostic a user can still reach
 * when antivirus has emptied the app's install directory and nothing in it runs
 * any more — this binary lives in a sibling directory the sweep did not touch.
 * It takes NO arguments of its own, and that is a security property rather than
 * a simplification: an option accepted here is an option somebody can be talked
 * into passing to a binary that runs as SYSTEM. Every shape but the bare verb is
 * `invalid`, so `doctor --anything` fails closed instead of degrading into
 * something else — and, like `--version`, it exits in bin/priv-helper.ts before
 * any transport, executor or watchdog exists, so no diagnostic can fall through
 * to daemon startup.
 *
 * `allow-account <id>` / `deny-account <id>` edit the per-machine account allowlist
 * (account-policy.ts). Their one argument must be exactly an account id, so nothing
 * else can reach the file. The caller still needs root/Administrator; the file's
 * permissions enforce that whatever this parser accepts. They also exit before any
 * transport, executor or watchdog exists.
 */
export function parsePrivHelperCliArgs(
  args: readonly string[],
): PrivHelperCliMode {
  if (args.length === 0) return "serve";
  if (args.length === 1 && args[0] === "--version") return "version";
  if (args.length === 1 && args[0] === "doctor") return "doctor";
  if (args.length === 2 && isValidAccountId(args[1]!)) {
    if (args[0] === "allow-account") return "allow-account";
    if (args[0] === "deny-account") return "deny-account";
  }
  return "invalid";
}
