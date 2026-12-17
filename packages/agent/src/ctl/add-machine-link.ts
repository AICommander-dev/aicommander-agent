/**
 * The dashboard "Add machine" deep link printed after a Linux install — the
 * same path the desktop app offers. It carries only a suggested alias (from the
 * hostname), never the session code; the dashboard re-validates the alias.
 */

/** Hostname → alias suffix: lowercase first DNS label, `[a-z0-9-]` only, no `aic-` prefix, ≤56 chars. */
export function aliasSuffixFromHostname(hostname: string): string {
  return (hostname.toLowerCase().split(".")[0] ?? "")
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/^aic-/, "")
    .slice(0, 56)
    .replace(/-+$/, "");
}

/** `<server>/dashboard/#/machines?add=1[&alias=<suffix>]` (alias omitted when empty). */
export function addMachineUrl(server: string, hostname: string): string {
  const suffix = aliasSuffixFromHostname(hostname);
  return `${server.replace(/\/+$/, "")}/dashboard/#/machines?add=1${suffix ? `&alias=${suffix}` : ""}`;
}
