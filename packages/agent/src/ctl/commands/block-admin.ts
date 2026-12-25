import { readState } from "../../state.js";
import { loadOrCreateDevice } from "../../device.js";
import {
  fetchAdmins,
  blockAdmin,
  unblockAdmin,
  setAdminAccess,
  orderAdmins,
  resolveAdminIdentifier,
} from "../../device-admin.js";
import { ui, requireRoot } from "../ui.js";

async function resolveServerUrl(): Promise<string> {
  const state = await readState();
  return state?.serverUrl ?? process.env["AICOMMANDER_SERVER"] ?? "https://aicommander.dev";
}

/**
 * Access grants require the exact account ID printed by `list-admins`.
 */
async function runAdminAction(
  identifier: string,
  action: "block" | "unblock" | "monitor-only" | "full",
): Promise<void> {
  requireRoot();
  const serverUrl = await resolveServerUrl();
  const device = loadOrCreateDevice();

  let listing;
  try {
    listing = await fetchAdmins(serverUrl, device);
  } catch (err) {
    ui.error((err as Error).message);
    process.exitCode = 1;
    return;
  }

  const grantsAccess = action === "unblock" || action === "full";
  const resolved = resolveAdminIdentifier(orderAdmins(listing.admins), identifier, grantsAccess);
  if (resolved.kind === "not_found") {
    ui.error(`No linked account matches "${identifier}".`);
    ui.info("See options", grantsAccess
      ? "Run aicommander-agent list-admins and use the full account id."
      : "aicommander-agent list-admins");
    process.exitCode = 1;
    return;
  }
  if (resolved.kind === "ambiguous") {
    ui.error(`"${identifier}" is ambiguous — it matches ${resolved.matches.length} accounts.`);
    ui.info("Disambiguate", "use the list number or a longer id");
    process.exitCode = 1;
    return;
  }

  const admin = resolved.admin;
  if (action === "monitor-only" || action === "full") {
    const res = await setAdminAccess(serverUrl, device, admin.userId, action === "monitor-only");
    if (res.ok) {
      const access = action === "monitor-only" ? "Monitor only" : "Full access";
      ui.ok(`${admin.maskedEmail} (${admin.alias}) — ${access}${admin.blocked ? " when access is granted" : ""}.`);
    } else {
      ui.error(res.message ?? "Could not save this account's access level.");
      process.exitCode = 1;
    }
    ui.blank();
    return;
  }
  const res =
    action === "block"
      ? await blockAdmin(serverUrl, device, admin.userId)
      : await unblockAdmin(serverUrl, device, admin.userId);

  if (res.ok) {
    if (action === "block") {
      ui.ok(`Blocked ${admin.maskedEmail} (${admin.alias}).`);
      ui.info("Note", "their access is cut off; run unblock-admin anytime to restore it");
    } else {
      const verb = admin.blockReason === "pending_approval" ? "Approved" : "Unblocked";
      ui.ok(`${verb} ${admin.maskedEmail} (${admin.alias}) — ${admin.monitorOnly ? "Monitor only" : "access granted"}.`);
    }
  } else if (res.error === "not_found") {
    ui.warn(
      action === "block"
        ? "That account isn't linked (or is already blocked)."
        : "That account isn't blocked.",
    );
  } else {
    ui.error(res.message ?? `Failed to ${action} the account.`);
    process.exitCode = 1;
  }
  ui.blank();
}

export function cmdBlockAdmin(identifier: string): Promise<void> {
  return runAdminAction(identifier, "block");
}

export function cmdUnblockAdmin(identifier: string): Promise<void> {
  return runAdminAction(identifier, "unblock");
}

export async function cmdSetAdminAccess(identifier: string, access: string, shareDeviceDetails = false): Promise<void> {
  if (access !== "monitor-only" && access !== "full") {
    ui.error("Choose an access level of monitor-only or full.");
    process.exitCode = 1;
    return;
  }
  if (access === "monitor-only") {
    console.error(
      "  Monitor only shares the hostname, local IP addresses, connection status, hardware and usage details, " +
      "and running job count with this account. It disables anonymous access and requires local approval for " +
      "new account links across this device. It revokes this account's service tokens for the device and " +
      "suppresses its pending job webhooks.",
    );
    if (!shareDeviceDetails) {
      ui.error("Add --share-device-details to acknowledge these effects and enable Monitor only.");
      process.exitCode = 1;
      return;
    }
  }
  await runAdminAction(identifier, access);
}
