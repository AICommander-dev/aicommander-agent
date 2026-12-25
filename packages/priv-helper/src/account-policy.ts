// The per-machine account allowlist: which accounts this helper will run elevated
// commands for. `claims.accountId` is relay-signed, so the helper can enforce it
// without any relay or wire change. The policy has to live on the machine because
// the relay cannot tell whose machine it is: anyone local can read the bootId from
// the unauthenticated hello, link THEIR OWN account and receive a validly signed
// capability bound to it.
//
// The file (`allowed-accounts.json` in the root/SYSTEM-owned helper install dir):
//   - ABSENT   = legacy: no account check. The state of any machine upgraded from
//                an older helper; installers never create it on an upgrade.
//   - PRESENT  = enforced: `accountId` must be listed. An empty list rejects all.
//   - ANYTHING ELSE fails closed: only a path that is truly absent means legacy. An
//                unreadable or malformed file, or a symlink (even a dangling one),
//                is never treated as absent.
//
// `first-account.pending` beside it is created by the installers together with a new
// empty list. While it is fresh, the first linked account may be allowed without an
// administrator, once (claimFirstAccount).
//
// The path takes no input from the environment. On Windows it is this binary's own
// directory (accountPolicyDir), and on macOS a fixed path. There is no cache: the
// daemon re-reads per exec, so `allow-account` takes effect without a restart.
// Tests inject a path or reader through their deps; bin/priv-helper.ts never does.

import { randomBytes } from "node:crypto";
import fs from "node:fs";
import { platform } from "node:os";
import path from "node:path";

import { helperInstallDir } from "./endpoint.js";
import { windowsHelperDirFromExecPath } from "./win-watchdog-install.js";

export const ACCOUNT_POLICY_FILENAME = "allowed-accounts.json";
export const ACCOUNT_POLICY_VERSION = 1;
export const FIRST_ACCOUNT_MARKER_FILENAME = "first-account.pending";
/** The marker's name while the daemon is acting on it; see claimFirstAccount. */
const FIRST_ACCOUNT_CLAIMING_FILENAME = "first-account.claiming";
const FIRST_ACCOUNT_WINDOW_MS = 24 * 60 * 60_000;
/** Tolerates a small backwards clock correction just after the install. */
const FIRST_ACCOUNT_SKEW_MS = 5 * 60_000;

/** Account ids are `users.id`, which the Worker creates with crypto.randomUUID(). */
const ACCOUNT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function isValidAccountId(id: string): boolean {
  return ACCOUNT_ID_RE.test(id);
}

export type AccountPolicy =
  | { mode: "legacy" }
  | { mode: "enforced"; accounts: readonly string[] }
  | { mode: "invalid"; reason: string };

/**
 * The directory the HELPER BINARY keeps its policy in: for the daemon, the CLI and
 * the helper's own doctor only. On Windows that is `process.execPath`'s directory,
 * where Task Scheduler loaded the binary from: as LocalSystem the environment has no
 * %ProgramFiles%, so helperInstallDir() would silently guess C:\Program Files, and a
 * user's environment must not choose where an administrator's CLI writes. See
 * win-watchdog-install.ts for the precedent. A location that fails validation is
 * null, which reads as `invalid` and fails closed.
 *
 * `process.execPath` means nothing in any other executable: the agent's doctor must
 * derive its read-only path from helperInstallDir() instead.
 */
export function accountPolicyDir(
  targetPlatform: string = platform(),
  execPath: string = process.execPath,
): string | null {
  return targetPlatform === "win32" ? windowsHelperDirFromExecPath(execPath) : helperInstallDir();
}

/** Absolute policy path for the helper binary (see accountPolicyDir), or null. */
export function accountPolicyPath(
  targetPlatform: string = platform(),
  execPath: string = process.execPath,
): string | null {
  const dir = accountPolicyDir(targetPlatform, execPath);
  if (dir === null) return null;
  return (targetPlatform === "win32" ? path.win32 : path).join(dir, ACCOUNT_POLICY_FILENAME);
}

/**
 * VERSION is what the installers write beside the real helper, so a copy of the
 * binary running anywhere else (or a machine with no helper) has none.
 */
export function hasInstallMarkerBeside(policyPath: string): boolean {
  return fs.existsSync(path.join(path.dirname(policyPath), "VERSION"));
}

/** Pure: file content → policy. Strict; every unexpected shape is `invalid`. */
export function parseAccountPolicy(raw: string): AccountPolicy {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { mode: "invalid", reason: "not valid JSON" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { mode: "invalid", reason: "not a JSON object" };
  }
  const { version, accounts, ...rest } = parsed as Record<string, unknown>;
  if (version !== ACCOUNT_POLICY_VERSION) {
    return { mode: "invalid", reason: "unsupported version" };
  }
  if (Object.keys(rest).length > 0) {
    return { mode: "invalid", reason: "unexpected fields" };
  }
  if (!Array.isArray(accounts)) {
    return { mode: "invalid", reason: "accounts is not a list" };
  }
  for (const id of accounts as unknown[]) {
    if (typeof id !== "string" || !isValidAccountId(id)) {
      return { mode: "invalid", reason: "accounts holds a malformed account id" };
    }
  }
  return { mode: "enforced", accounts: accounts as string[] };
}

/**
 * Never throws. Only lstat's ENOENT is legacy: lstat first, because a read follows a
 * dangling symlink to the same ENOENT, which would fail open. A null path, a symlink
 * and a path that vanishes after the lstat are all `invalid`.
 */
export function readAccountPolicy(
  policyPath: string | null = accountPolicyPath(),
): AccountPolicy {
  if (policyPath === null) {
    return { mode: "invalid", reason: "no helper install directory on this platform" };
  }
  let raw: string;
  try {
    if (fs.lstatSync(policyPath).isSymbolicLink()) {
      return { mode: "invalid", reason: "is a symbolic link" };
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return { mode: "legacy" };
    return { mode: "invalid", reason: `could not be read (${code ?? "unknown error"})` };
  }
  try {
    raw = fs.readFileSync(policyPath, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return { mode: "invalid", reason: `could not be read (${code ?? "unknown error"})` };
  }
  return parseAccountPolicy(raw);
}

/**
 * The exact command an administrator runs on this machine to allow `accountId`.
 * Pure over platform + dir so both platforms' text is testable from either one.
 */
export function formatAllowAccountCommand(
  accountId: string,
  targetPlatform: string,
  installDir: string | null,
): string {
  if (targetPlatform === "win32") {
    const exe = `${installDir ?? "C:\\Program Files\\AI Commander Privileged Helper"}\\aicommander-priv-helper.exe`;
    return `"${exe}" allow-account ${accountId} (in an Administrator Command Prompt)`;
  }
  const bin = `${installDir ?? "/Library/Application Support/AI Commander/priv-helper"}/aicommander-priv-helper`;
  return `sudo "${bin}" allow-account ${accountId}`;
}

/** Throws the refusal the remote caller sees when a policy rejects this account. */
export function assertAccountAllowed(accountId: string, policy: AccountPolicy): void {
  if (policy.mode === "legacy") return;
  if (policy.mode === "invalid") {
    throw new Error(
      `elevated command refused: this machine's account allowlist is invalid (${policy.reason}). ` +
        `An administrator must correct ${accountPolicyPath() ?? ACCOUNT_POLICY_FILENAME}.`,
    );
  }
  if (policy.accounts.includes(accountId)) return;
  throw new Error(
    `elevated command refused: account ${accountId} is not on this machine's allowlist. ` +
      `On that computer, open AI Commander → Linked Accounts and allow administrator commands ` +
      `for this account, or have an administrator run: ` +
      formatAllowAccountCommand(accountId, platform(), accountPolicyDir()),
  );
}

// ── first account of a fresh install ─────────────────────────────────────────

function firstAccountMarkerPath(policyPath: string): string {
  return path.join(path.dirname(policyPath), FIRST_ACCOUNT_MARKER_FILENAME);
}

function firstAccountClaimingPath(policyPath: string): string {
  return path.join(path.dirname(policyPath), FIRST_ACCOUNT_CLAIMING_FILENAME);
}

function isEmptyEnforced(policy: AccountPolicy): boolean {
  return policy.mode === "enforced" && policy.accounts.length === 0;
}

/**
 * When the installer created the marker (ms), while the first linked account may still
 * be allowed automatically; otherwise null. Never throws.
 */
export function firstAccountSince(policyPath: string, policy: AccountPolicy): number | null {
  if (!isEmptyEnforced(policy)) return null;
  try {
    const marker = fs.lstatSync(firstAccountMarkerPath(policyPath));
    const ageMs = Date.now() - marker.mtimeMs;
    const valid =
      marker.isFile() && ageMs >= -FIRST_ACCOUNT_SKEW_MS && ageMs <= FIRST_ACCOUNT_WINDOW_MS;
    return valid ? marker.mtimeMs : null;
  } catch {
    return null;
  }
}

/**
 * Allow the first account of a fresh install. False on any refusal; never throws.
 * Synchronous, so two claims to the daemon cannot both win.
 *
 * The administrator's CLI is another process, so two renames decide the order. The
 * first takes the marker, so there is no second automatic step. The list is written into
 * that same file, and the second rename publishes it. changeAccountPolicy removes the
 * file before it reads the list: either the grant is already in the list it reads, or
 * the publishing rename finds no file and fails.
 *
 * Deliberately needs no relay signature. A process already running as the user could
 * link its own account and get a signed claim too, so a signature would add nothing.
 * Accepted risk: a program already on the machine at install time may claim before
 * the owner, within 24 h. Every command still needs a relay-signed capability for a
 * listed account.
 */
export function claimFirstAccount(
  accountId: string,
  policyPath: string | null = accountPolicyPath(),
  secureStagedFile: (stagedPath: string) => void = secureStagedFileForPlatform,
): boolean {
  if (!isValidAccountId(accountId) || policyPath === null) return false;
  if (firstAccountSince(policyPath, readAccountPolicy(policyPath)) === null) return false;
  const claiming = firstAccountClaimingPath(policyPath);
  try {
    fs.renameSync(firstAccountMarkerPath(policyPath), claiming);
  } catch {
    return false;
  }
  try {
    // `r+` never creates: a file an administrator's change removed must stay removed.
    const fd = fs.openSync(claiming, "r+");
    try {
      fs.ftruncateSync(fd);
      fs.writeFileSync(fd, serializePolicy([accountId]));
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    secureStagedFile(claiming);
    if (!isEmptyEnforced(readAccountPolicy(policyPath))) return false;
    fs.renameSync(claiming, policyPath);
    return true;
  } catch {
    return false;
  } finally {
    try {
      fs.rmSync(claiming, { force: true });
    } catch {
      // Harmless: it allows nothing, and the next allow/deny removes it.
    }
  }
}

// ── allow-account / deny-account ─────────────────────────────────────────────

export interface AccountPolicyWriteDeps {
  /** Production passes accountPolicyPath(). */
  policyPath: string | null;
  isPrivileged: () => boolean;
  /** Test seam: owner and permissions of the staged file before it goes live. */
  secureStagedFile?: (stagedPath: string) => void;
}

/**
 * macOS root:wheel 0644, before the rename, so the live name never carries anything
 * looser. Nothing on Windows: the temp inherits the helper directory's ACL, which the
 * registrar's LPE guard requires to give no non-admin write, and the rename keeps it.
 * Running icacls here would mean an administrator's CLI executing a path derived from
 * an environment the same user's malware can set.
 */
function secureStagedFileForPlatform(stagedPath: string): void {
  if (process.platform === "win32") return;
  fs.chownSync(stagedPath, 0, 0);
  fs.chmodSync(stagedPath, 0o644);
}

function serializePolicy(accounts: readonly string[]): string {
  return `${JSON.stringify({ version: ACCOUNT_POLICY_VERSION, accounts })}\n`;
}

/**
 * Temp file in the same directory + rename. The directory admits only admins, and
 * the temp is created 0644 by root (macOS) or inherits that directory's ACL
 * (Windows), so it is never writable by a non-admin. The six-character suffix is
 * what the macOS postinstall's stale-artifact sweep matches.
 */
function writePolicyAtomically(
  policyPath: string,
  accounts: readonly string[],
  secure: (stagedPath: string) => void,
): void {
  const staged = path.join(
    path.dirname(policyPath),
    `.${ACCOUNT_POLICY_FILENAME}.new.${randomBytes(3).toString("hex")}`,
  );
  const fd = fs.openSync(staged, "wx", 0o644);
  try {
    try {
      fs.writeFileSync(fd, serializePolicy(accounts));
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    secure(staged);
    fs.renameSync(staged, policyPath);
  } catch (err) {
    fs.rmSync(staged, { force: true });
    throw err;
  }
}

function describeWriteFailure(err: unknown): string {
  const code = (err as NodeJS.ErrnoException).code;
  if (code === "EACCES" || code === "EPERM") {
    return "permission denied: run this as root (sudo) or from an Administrator prompt.";
  }
  if (code === "ENOENT") {
    return "the privileged helper's install directory does not exist on this machine.";
  }
  return err instanceof Error ? err.message : String(err);
}

/**
 * Add or remove one account. Returns the line to print; throws (with the list
 * unchanged) on any refusal. It never deletes the file: that would fail OPEN into
 * legacy. For the same reason `deny-account` on a legacy machine is refused rather
 * than writing a policy the operator did not ask for, and an invalid file is never
 * overwritten, because what it was meant to say is unknown. On Windows the path is
 * the running binary's directory, so a copy outside the install dir is refused too:
 * the daemon would never read what it wrote.
 *
 * An administrator's decision ends the automatic first-account step, even one that
 * leaves the list as it is (denying the first account before it was ever allowed).
 */
export function changeAccountPolicy(
  action: "allow" | "deny",
  accountId: string,
  deps: AccountPolicyWriteDeps,
): string {
  if (!isValidAccountId(accountId)) throw new Error("invalid account id");
  if (!deps.isPrivileged()) {
    throw new Error("permission denied: run this as root (sudo) or from an Administrator prompt.");
  }
  const { policyPath } = deps;
  if (policyPath === null) throw new Error("no privileged helper on this platform.");
  if (!hasInstallMarkerBeside(policyPath)) {
    throw new Error(
      `this copy is not the installed helper: no VERSION file in ${path.dirname(policyPath)}. Nothing was changed. Run the installed helper instead.`,
    );
  }

  // Before the list is read, so the daemon cannot allow an account behind this change.
  try {
    // In this order: a claim that just took the marker left the second file instead.
    fs.rmSync(firstAccountMarkerPath(policyPath), { force: true });
    fs.rmSync(firstAccountClaimingPath(policyPath), { force: true });
  } catch (err) {
    throw new Error(describeWriteFailure(err));
  }

  const current = readAccountPolicy(policyPath);
  if (current.mode === "invalid") {
    throw new Error(`${policyPath} is invalid (${current.reason}); correct it by hand first.`);
  }
  if (current.mode === "legacy" && action === "deny") {
    throw new Error(
      "this machine has no account allowlist (legacy mode: every account is accepted), so there is " +
        "nothing to deny. Use allow-account for every account that needs elevated; the first one " +
        "switches the machine to enforced.",
    );
  }

  const accounts = current.mode === "enforced" ? current.accounts : [];
  const listed = accounts.includes(accountId);
  if (current.mode === "enforced" && listed === (action === "allow")) {
    return `no change: account ${accountId} is already ${action === "allow" ? "allowed" : "not allowed"}. File: ${policyPath}`;
  }
  const next =
    action === "allow" ? [...accounts, accountId] : accounts.filter((id) => id !== accountId);

  try {
    writePolicyAtomically(policyPath, next, deps.secureStagedFile ?? secureStagedFileForPlatform);
  } catch (err) {
    throw new Error(describeWriteFailure(err));
  }

  if (action === "deny") {
    return `account ${accountId} denied; ${next.length} account(s) remain allowed. File: ${policyPath}`;
  }
  return current.mode === "legacy"
    ? `account ${accountId} allowed. This machine was in legacy mode and is now ENFORCED: every other account is refused until it is allowed too. File: ${policyPath}`
    : `account ${accountId} allowed; ${next.length} account(s) now allowed. File: ${policyPath}`;
}

// ── doctor ───────────────────────────────────────────────────────────────────

export interface AccountPolicyCheck {
  id: string;
  title: string;
  verdict: "ok" | "warn" | "fail" | "skipped";
  detail: string;
  remedy?: string;
}

/**
 * The one report of the allowlist, shared by the helper's doctor and the agent's.
 * Read-only, and a count only: account ids stay out of a forwardable report.
 * `helperFound` false means there is no helper for the absent-file answer to be
 * about, and "legacy" there would be a false alarm.
 */
export function checkAccountPolicy(
  policyPath: string | null,
  helperFound: boolean = true,
): AccountPolicyCheck {
  const id = "helper.account_policy";
  const title = "Privileged helper — account allowlist";
  if (policyPath === null || !helperFound) {
    return { id, title, verdict: "skipped", detail: "no installed privileged helper found." };
  }
  const policy = readAccountPolicy(policyPath);
  if (policy.mode === "legacy") {
    return {
      id,
      title,
      verdict: "warn",
      detail:
        "legacy mode: no allowlist exists, so any AI Commander account linked on this machine can run elevated commands, including one linked by a non-admin local process.",
      remedy:
        "As administrator, run the privileged helper binary with `allow-account <id>` for EVERY account that needs elevated, in one go: the first one switches the machine to enforced.",
    };
  }
  if (policy.mode === "invalid") {
    return {
      id,
      title,
      verdict: "fail",
      detail: `the allowlist file is invalid (${policy.reason}), so every elevated command is refused.`,
      remedy: `As administrator, correct ${policyPath}. Its shape is {"version":1,"accounts":["<account id>"]}.`,
    };
  }
  const count = policy.accounts.length;
  return {
    id,
    title,
    verdict: "ok",
    detail: firstAccountSince(policyPath, policy) !== null
      ? "enforced: 0 accounts allowed yet. If no account was linked to this computer before the install, the first account linked within 24 hours is allowed automatically."
      : count === 0
        ? "enforced: 0 accounts allowed, so every elevated command is refused until an administrator runs `allow-account <id>`."
        : `enforced: ${count} account${count === 1 ? "" : "s"} allowed.`,
  };
}
