import { afterEach, describe, expect, it, vi } from "vitest";
import { cmdSetAdminAccess, cmdUnblockAdmin } from "../ctl/commands/block-admin.js";

vi.mock("../state.js", () => ({
  readState: async () => ({ serverUrl: "https://relay.test" }),
}));
vi.mock("../device.js", () => ({
  loadOrCreateDevice: () => ({ deviceId: "test-device", deviceSecret: "test-secret" }),
}));
vi.mock("../ctl/ui.js", () => ({
  requireRoot: vi.fn(),
  ui: { ok: vi.fn(), blank: vi.fn(), error: vi.fn(), info: vi.fn() },
}));

describe("set-admin-access warnings", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it.each(["monitor-only", "full"])("saves %s without prompting and warns before enabling Monitor only", async (access) => {
    const monitorOnly = access === "monitor-only";
    const stderr = vi.spyOn(console, "error").mockImplementation(() => {});
    const fetch = vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method !== "POST") {
        return Response.json({
          admins: [{ userId: "account", maskedEmail: "a***@example.test", alias: "test", blocked: false }],
        });
      }
      return Response.json({ ok: true, monitorOnly });
    });
    vi.stubGlobal("fetch", fetch);

    await cmdSetAdminAccess(monitorOnly ? "1" : "account", access, monitorOnly);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenLastCalledWith("https://relay.test/api/device/access", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ userId: "account", monitorOnly, ...(monitorOnly && { shareDeviceDetails: true }) }),
    }));
    expect(stderr).toHaveBeenCalledTimes(monitorOnly ? 1 : 0);
    if (monitorOnly) {
      expect(stderr).toHaveBeenCalledWith(
        expect.stringMatching(/hostname, local IP addresses.*anonymous access.*local approval.*device.*service tokens.*pending job webhooks/),
      );
      expect(stderr.mock.invocationCallOrder[0]).toBeLessThan(fetch.mock.invocationCallOrder[1]!);
    }
  });

  it("requires explicit acknowledgement before contacting the relay to enable Monitor only", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const previousExitCode = process.exitCode;
    try {
      await cmdSetAdminAccess("account", "monitor-only");
      expect(process.exitCode).toBe(1);
      expect(fetch).not.toHaveBeenCalled();
    } finally {
      process.exitCode = previousExitCode;
    }
  });

  it("unblocks the exact account even when a pending account appears first", async () => {
    const fetch = vi.fn(async (_url: string, init?: RequestInit) => init?.method === "POST"
      ? Response.json({ ok: true })
      : Response.json({ admins: [
        { userId: "owner-pending", blocked: true, blockReason: "pending_approval" },
        { userId: "owner-blocked", blocked: true, blockReason: "owner_blocked" },
      ] }));
    vi.stubGlobal("fetch", fetch);

    await cmdUnblockAdmin("owner-blocked");
    expect(fetch).toHaveBeenLastCalledWith("https://relay.test/api/device/unblock", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ userId: "owner-blocked" }),
    }));
  });

  it.each(["1", "owner-b"])("refuses to grant access by a stale number or prefix (%s)", async (identifier) => {
    const fetch = vi.fn(async (_url: string) => Response.json({
      admins: [
        { userId: "owner-pending", blocked: true, blockReason: "pending_approval" },
        { userId: "owner-blocked", blocked: true, blockReason: "owner_blocked" },
      ],
    }));
    vi.stubGlobal("fetch", fetch);
    const previousExitCode = process.exitCode;
    try {
      await cmdUnblockAdmin(identifier);
      expect(process.exitCode).toBe(1);
      await cmdSetAdminAccess(identifier, "full");
      expect(process.exitCode).toBe(1);
      expect(fetch).toHaveBeenCalledTimes(2);
      for (const [url] of fetch.mock.calls) expect(url).toBe("https://relay.test/api/device/admins");
    } finally {
      process.exitCode = previousExitCode;
    }
  });
});
