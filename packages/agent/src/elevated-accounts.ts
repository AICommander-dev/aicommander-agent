// Which accounts may run elevated commands on this machine, for the desktop app, and
// the one-time request to allow the first account of a fresh install. The helper
// makes every decision; this side only reads its files and asks.

import fs from "node:fs";
import path from "node:path";
import {
  ACCOUNT_POLICY_FILENAME,
  encodeFrame,
  firstAccountSince,
  FrameDecoder,
  hasInstallMarkerBeside,
  IPC_PROTOCOL_VERSION,
  readAccountPolicy,
} from "@aicommander/priv-helper";
import { connectEndpoint, discoverHelperDetailed } from "./elevated-executor.js";
import { compareVersions } from "./update-check.js";
import { AGENT_VERSION } from "./version.js";

export type ElevatedAccounts =
  | { mode: "none" } // no installed helper (no VERSION file in helperDir)
  // No allowlist: every linked account may elevate. canRestrict: the installed helper
  // knows allow-account.
  | { mode: "legacy"; canRestrict: boolean }
  | { mode: "invalid" } // unreadable list: nobody may elevate
  // firstAccountSince: marker mtime (ms) while the first account may still be allowed.
  | { mode: "enforced"; accounts: readonly string[]; firstAccountSince: number | null };

const FIRST_VERSION_WITH_ALLOW_ACCOUNT = "1.6.5";

/**
 * A macOS in-app update leaves the helper as it was, and one without allow-account
 * ignores its arguments and would start a second daemon. Unknown version = false.
 */
function helperKnowsAllowAccount(helperDir: string): boolean {
  try {
    const version = fs.readFileSync(path.join(helperDir, "VERSION"), "utf8").trim();
    return (
      /^\d+\.\d+\.\d+$/.test(version) &&
      compareVersions(version, FIRST_VERSION_WITH_ALLOW_ACCOUNT) >= 0
    );
  } catch {
    return false;
  }
}

/** Reads the allowlist in helperDir. Never throws. */
export function readElevatedAccounts(helperDir: string): ElevatedAccounts {
  const policyPath = path.join(helperDir, ACCOUNT_POLICY_FILENAME);
  if (!hasInstallMarkerBeside(policyPath)) return { mode: "none" };
  const policy = readAccountPolicy(policyPath);
  if (policy.mode === "invalid") return { mode: "invalid" };
  if (policy.mode === "legacy") {
    return { mode: "legacy", canRestrict: helperKnowsAllowAccount(helperDir) };
  }
  return {
    mode: "enforced",
    accounts: policy.accounts,
    firstAccountSince: firstAccountSince(policyPath, policy),
  };
}

const PROBE_TIMEOUT_MS = 1000;
const CLAIM_TIMEOUT_MS = 3000;

/**
 * Asks the running helper to allow the first account of a fresh install. False on any
 * refusal or failure; never throws. Bounded by a timeout of a few seconds.
 */
export async function claimFirstElevatedAccount(accountId: string): Promise<boolean> {
  const found = await discoverHelperDetailed({ attempts: 1, timeoutMs: PROBE_TIMEOUT_MS });
  if (!found.ok) return false;

  return new Promise<boolean>((resolve) => {
    const decoder = new FrameDecoder();
    const socket = connectEndpoint(found.endpoint);
    const finish = (claimed: boolean): void => {
      clearTimeout(timer);
      socket.destroy();
      resolve(claimed);
    };
    const timer = setTimeout(() => finish(false), CLAIM_TIMEOUT_MS);

    socket.on("connect", () => {
      socket.write(
        encodeFrame({
          t: "hello",
          protocolVersion: IPC_PROTOCOL_VERSION,
          clientVersion: AGENT_VERSION,
        }),
      );
    });
    socket.on("data", (chunk: Buffer) => {
      try {
        for (const frame of decoder.push(chunk)) {
          if (frame["t"] === "hello-ok") {
            socket.write(encodeFrame({ t: "claim-first-account", accountId }));
          } else {
            // An older helper answers `error` here: it does not know the request.
            finish(frame["t"] === "first-account-claimed");
            return;
          }
        }
      } catch {
        finish(false);
      }
    });
    socket.on("error", () => finish(false));
    socket.on("close", () => finish(false));
  });
}
