import { readState } from "../../state.js";
import { loadOrCreateDevice } from "../../device.js";
import { ADMIN_ACCESS_GROUPS, adminAccessStatus, fetchAdmins, orderAdmins } from "../../device-admin.js";
import { ui, requireRoot } from "../ui.js";

/** Resolve the relay URL the running service registered with (state → env → default). */
async function resolveServerUrl(): Promise<string> {
  const state = await readState();
  return state?.serverUrl ?? process.env["AICOMMANDER_SERVER"] ?? "https://aicommander.dev";
}

export async function cmdListAdmins(): Promise<void> {
  requireRoot();
  const serverUrl = await resolveServerUrl();
  const device = loadOrCreateDevice();

  let result;
  try {
    result = await fetchAdmins(serverUrl, device);
  } catch (err) {
    ui.error((err as Error).message);
    process.exitCode = 1;
    return;
  }

  if (result.admins.length === 0) {
    ui.header("Linked accounts");
    ui.info("None", "no accounts are linked to this device");
    ui.blank();
    return;
  }

  // Use continuous numbering for restrictive actions and full IDs for grants.
  const ordered = orderAdmins(result.admins);
  const fmt = (a: (typeof ordered)[number], i: number) => {
    const num = String(i + 1).padStart(2, " ");
    const linked = a.linkedAt.slice(0, 10);
    const access = typeof a.monitorOnly === "boolean" ? (a.monitorOnly ? "  ·  Monitor only" : "  ·  Full access") : "";
    ui.info(`${num}. ${a.maskedEmail}`, `${a.alias}  ·  linked ${linked}  ·  id ${a.userId}${access}`);
  };

  for (const [status, label] of ADMIN_ACCESS_GROUPS) {
    const group = ordered.filter((a) => adminAccessStatus(a) === status);
    if (group.length === 0) continue;
    ui.header(label);
    group.forEach((a) => fmt(a, ordered.indexOf(a)));
    ui.blank();
  }

  ui.step("Block one with:   aicommander-agent block-admin <number|id>");
  if (ordered.some((admin) => typeof admin.monitorOnly === "boolean")) {
    ui.step("Monitor only:  aicommander-agent set-admin-access <id> monitor-only --share-device-details");
    ui.step("Full access:   aicommander-agent set-admin-access <id> full");
  }
  if (ordered.some((admin) => admin.blocked)) {
    ui.step("Approve or unblock with: aicommander-agent unblock-admin <id>");
  }
  ui.blank();
}
