/**
 * The one place that knows how THIS program was launched, so code that reads its
 * own arguments or re-execs itself gets it right on every shape. Two shapes:
 *
 *  - `node <script> …` (npm install):     argv = [node, script, ...realArgs]
 *  - Bun-compiled binary (Linux release): argv = [exe, "/$bunfs/root/<name>", ...realArgs]
 *    The runtime injects that embedded entry at argv[1] on EVERY exec of the
 *    binary, so a re-exec must NOT pass it again (it would land twice and shift
 *    every real argument by one — three production bugs so far: self-update,
 *    commander excess-args, secure-exec drop).
 *
 * Both put the first real argument at argv[2]. The agent never runs as a Node
 * SEA (only priv-helper is built that way, and it does not import the agent).
 */
export type LaunchShape = "script" | "bun-compiled";

/** Index of the first real argument in argv, for every launch shape. */
export const FIRST_REAL_ARG_INDEX = 2;

/** The entry a Bun-compiled binary reports at argv[1] (POSIX embedded filesystem). */
export function isBunEmbeddedEntry(token: string | undefined): boolean {
  return token?.startsWith("/$bunfs/") ?? false;
}

/**
 * Detection is extension-agnostic on purpose: extensionless npm/global bin shims
 * (`/usr/local/bin/aicommander-agent`) are the `script` shape, not a binary.
 */
export function launchShape(argv: readonly string[] = process.argv): LaunchShape {
  return isBunEmbeddedEntry(argv[1]) ? "bun-compiled" : "script";
}

/** The real arguments, without the runtime and the entry. */
export function realArgs(argv: readonly string[] = process.argv): string[] {
  return argv.slice(FIRST_REAL_ARG_INDEX);
}

/**
 * Args for `spawn(process.execPath, …)` that re-exec THIS program with `args` as
 * its real arguments. Only the `node <script>` shape needs the script re-passed;
 * a Bun binary re-injects its own entry. A falsy argv[1] in the script shape
 * (should not happen) falls back to omitting it.
 */
export function selfReexecArgs(args: readonly string[], argv: readonly string[] = process.argv): string[] {
  const script = argv[1];
  return launchShape(argv) === "script" && script ? [script, ...args] : [...args];
}
