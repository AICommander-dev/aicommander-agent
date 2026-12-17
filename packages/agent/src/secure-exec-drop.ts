import { spawn } from "node:child_process";
import { constants as osConstants } from "node:os";
import { SECURE_EXEC_USER } from "@aicommander/protocol";
import { FIRST_REAL_ARG_INDEX, selfReexecArgs } from "./self-argv.js";

/**
 * Zero-dependency privilege drop for secure exec.
 *
 * Node's `spawn({uid,gid})` sets the primary uid/gid but does NOT clear root's
 * SUPPLEMENTARY groups, so the child would keep gid 0 et al. The classic fix is
 * the external `setpriv` (util-linux) binary — but that is NOT guaranteed to
 * exist on minimal hosts (alpine/musl, distroless, slim images), and secure exec
 * must work after a plain curl/npm install with NOTHING else to install.
 *
 * So we drop privilege IN-PROCESS using the agent's own bundled Node runtime:
 * the agent re-execs ITSELF (`process.execPath`) with the SENTINEL sub-command;
 * that child, still root, calls initgroups → setgid → setuid (exactly what
 * `setpriv --init-groups` does: supplementary groups reset to the target user's
 * own from /etc/group, root's groups dropped) and only THEN execs the target.
 * Works identically for the npm install (`node agent.js …`) and the compiled
 * self-contained binary (`agent …`) because execPath always points at a working
 * runtime — no external program, no PATH dependency.
 */
export const SECURE_EXEC_DROP_SENTINEL = "__secure-exec-drop";

/**
 * Locked PATH forced on the dropped child, identical to the value the executor
 * uses. The dropper sets this itself (rather than trusting the inherited env) so
 * a bare command name can NEVER be resolved against root's PATH — even if the
 * dropper is invoked directly rather than via the executor.
 */
const LOCKED_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/**
 * Build the argv to re-exec THIS runtime with the drop sub-command, for every
 * launch shape (see self-argv.ts): `node <script> __secure-exec-drop …` re-passes
 * the script (extension-agnostic, so extensionless bin shims work); a
 * Bun-compiled binary gets `binary __secure-exec-drop …` — the Bun runtime
 * re-injects its "/$bunfs/…" entry itself, and passing it too would land the
 * sentinel at argv[3], where the child rejects it as an unknown command.
 */
export function buildDropReexec(extra: string[]): { cmd: string; args: string[] } {
  return { cmd: process.execPath, args: selfReexecArgs([SECURE_EXEC_DROP_SENTINEL, ...extra]) };
}

/**
 * If `argv` carries the drop sentinel IN THE EXPECTED POSITION, perform the
 * privilege drop, run the target and return true. The caller must then leave
 * this wrapper to forward the target's output and exit with its status.
 * Returns false for a normal agent launch.
 *
 * The sentinel is honoured ONLY as the FIRST real argument of our own re-exec —
 * never anywhere else in argv — so a stray token in a normal CLI invocation
 * (e.g. `status __secure-exec-drop …`) can NOT dispatch the drop parser:
 *   - Bun-compiled binary:          `binary /$bunfs/… __secure-exec-drop …` → argv[2]
 *   - node+script:                  `node agent.js __secure-exec-drop …` → argv[2]
 *
 * Sentinel payload (immediately after the matched sentinel): uid gid username bin
 * [args…]. Runs as root on entry; fails closed (exit 127) on any privilege-drop
 * error so a misconfigured host can never silently run the command AS ROOT.
 */
export function maybeRunSecureExecDrop(argv: string[]): boolean {
  // Position-exact: the sentinel is our re-exec's FIRST real argument, argv[2]
  // on every launch shape (self-argv.ts). A stray token at any other index (e.g.
  // `agent status __secure-exec-drop …`) can never dispatch the drop parser.
  const i = FIRST_REAL_ARG_INDEX;
  if (argv[i] !== SECURE_EXEC_DROP_SENTINEL) return false;

  const [uidStr, gidStr, uname, bin, ...args] = argv.slice(i + 1);
  const uid = Number(uidStr);
  const gid = Number(gidStr);

  // POSIX-only process methods (not on the base NodeJS.Process type).
  const posix = process as unknown as {
    initgroups?: (user: string | number, extraGroup: string | number) => void;
    setgid?: (id: string | number) => void;
    setuid?: (id: string | number) => void;
    getuid?: () => number;
    getgid?: () => number;
    getgroups?: () => number[];
  };

  try {
    if (
      !/^\d+$/.test(uidStr ?? "") ||
      !/^\d+$/.test(gidStr ?? "") ||
      !Number.isSafeInteger(uid) ||
      !Number.isSafeInteger(gid) ||
      uid <= 0 ||
      gid <= 0 ||
      uid > 0xffff_ffff ||
      gid > 0xffff_ffff ||
      uname !== SECURE_EXEC_USER ||
      !bin
    ) {
      throw new Error("invalid drop arguments");
    }
    if (
      typeof posix.initgroups !== "function" ||
      typeof posix.setgid !== "function" ||
      typeof posix.setuid !== "function" ||
      typeof posix.getuid !== "function" ||
      typeof posix.getgid !== "function" ||
      typeof posix.getgroups !== "function"
    ) {
      throw new Error("privilege-drop syscalls unavailable on this platform");
    }
    // initgroups (supplementary groups ← target user's own, from /etc/group, plus
    // the primary gid) BEFORE setgid/setuid; setuid LAST since it forfeits the
    // privilege needed for the other two. This clears root's supplementary groups.
    posix.initgroups(uname, gid);
    posix.setgid(gid);
    posix.setuid(uid);
    // Defence in depth: confirm we actually dropped the primary ids before exec.
    if (posix.getuid() !== uid || posix.getgid() !== gid) {
      throw new Error("privilege drop did not take effect");
    }
    // And confirm root's SUPPLEMENTARY groups are gone — the whole reason we do an
    // in-process initgroups instead of spawn({uid,gid}). If gid 0 (root) is still
    // present, the child would retain root-group access: fail closed.
    const groups = posix.getgroups();
    if (
      !Array.isArray(groups) ||
      groups.some((group) => !Number.isInteger(group) || group < 0) ||
      groups.includes(0)
    ) {
      throw new Error("privilege drop left unsafe supplementary groups in place");
    }
  } catch (err) {
    process.stderr.write(
      `secure-exec: privilege drop failed: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exit(127);
  }

  // Now NON-ROOT. Force the LOCKED PATH here as well, including on direct invocation.
  const childEnv = { ...process.env, PATH: LOCKED_PATH };
  const child = spawn(bin, args, { stdio: ["inherit", "pipe", "pipe"], env: childEnv, shell: false });
  let spawnFailed = false;
  child.once("error", (err) => {
    spawnFailed = true;
    process.stderr.write(`secure-exec: spawn failed: ${err.message}\n`);
    process.exitCode = 127;
  });
  // A descendant can inherit the target's output pipes and hold them open
  // after the target exits. Keep the detached wrapper alive until both pipes
  // close, so the agent can identify the original group if it times out.
  // pipe() propagates backpressure from the agent and keeps buffering bounded.
  child.stdout?.pipe(process.stdout, { end: false });
  child.stderr?.pipe(process.stderr, { end: false });
  child.once("close", (code, signal) => {
    if (spawnFailed) return;
    // Let pending stdout/stderr writes finish before exiting.
    process.exitCode = signal ? 128 + (osConstants.signals[signal] ?? 0) : code ?? 0;
  });
  return true;
}
