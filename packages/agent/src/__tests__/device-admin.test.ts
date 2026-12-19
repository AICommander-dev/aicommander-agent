import { describe, it, expect, vi, afterEach } from "vitest";
import {
  resolveAdminIdentifier,
  adminAccessStatus,
  orderAdmins,
  fetchAdmins,
  blockAdmin,
  setAdminAccess,
  type AdminEntry,
} from "../device-admin.js";
import type { DeviceIdentity } from "../device.js";

const admins: AdminEntry[] = [
  { userId: "abc123-aaaa", maskedEmail: "lu****@wear****.com", alias: "a", linkedAt: "2026-01-01", lastSeenAt: null, blocked: false },
  { userId: "abc999-bbbb", maskedEmail: "ad***@gm***.com", alias: "b", linkedAt: "2026-01-02", lastSeenAt: null, blocked: false },
  { userId: "xyz789-cccc", maskedEmail: "jo*@ex****.io", alias: "c", linkedAt: "2026-01-03", lastSeenAt: null, blocked: false },
];

describe("resolveAdminIdentifier", () => {
  it("resolves a 1-based list index", () => {
    expect(resolveAdminIdentifier(admins, "1")).toEqual({ kind: "ok", admin: admins[0] });
    expect(resolveAdminIdentifier(admins, "3")).toEqual({ kind: "ok", admin: admins[2] });
  });

  it("rejects an out-of-range index", () => {
    expect(resolveAdminIdentifier(admins, "0").kind).toBe("not_found");
    expect(resolveAdminIdentifier(admins, "9").kind).toBe("not_found");
  });

  it("resolves an exact userId", () => {
    expect(resolveAdminIdentifier(admins, "xyz789-cccc")).toEqual({ kind: "ok", admin: admins[2] });
  });

  it("resolves an unambiguous userId prefix", () => {
    expect(resolveAdminIdentifier(admins, "xyz")).toEqual({ kind: "ok", admin: admins[2] });
  });

  it("reports ambiguity for a prefix matching several", () => {
    const r = resolveAdminIdentifier(admins, "abc");
    expect(r.kind).toBe("ambiguous");
    if (r.kind === "ambiguous") expect(r.matches).toHaveLength(2);
  });

  it("returns not_found for empty or unknown input", () => {
    expect(resolveAdminIdentifier(admins, "").kind).toBe("not_found");
    expect(resolveAdminIdentifier(admins, "nope").kind).toBe("not_found");
  });
});

describe("orderAdmins", () => {
  it("puts active accounts before blocked, preserving order within each group", () => {
    const mixed: AdminEntry[] = [
      { ...admins[0]!, blocked: true },
      { ...admins[1]!, blocked: false },
      { ...admins[2]!, blocked: true },
    ];
    const ordered = orderAdmins(mixed);
    expect(ordered.map((a) => a.userId)).toEqual([
      "abc999-bbbb", // the only active one, first
      "abc123-aaaa", // blocked, original order
      "xyz789-cccc",
    ]);
  });

  it("gives active, pending, explicit and unknown states stable command indices", () => {
    const legacy = { ...admins[0]!, blocked: true };
    const blocked = { ...admins[1]!, blocked: true, blockReason: "owner_blocked" } as const;
    const pending = { ...admins[2]!, blocked: true, blockReason: "pending_approval" } as const;
    const active = { ...admins[2]!, userId: "active-id" };
    const ordered = orderAdmins([legacy, blocked, active, pending]);
    expect(ordered.map(adminAccessStatus)).toEqual(["active", "pending_approval", "blocked", "no_access"]);
    expect(resolveAdminIdentifier(ordered, "2")).toEqual({ kind: "ok", admin: pending });
    expect(resolveAdminIdentifier(ordered, "3")).toEqual({ kind: "ok", admin: blocked });
  });
});

const device: DeviceIdentity = { deviceId: "dev-1", deviceSecret: "sec-1" };

describe("setAdminAccess", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("uses the device identity and verifies the relay applied the selected access", async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ ok: true, monitorOnly: true }))
      .mockResolvedValueOnce(Response.json({ ok: true, monitorOnly: true }));
    vi.stubGlobal("fetch", fetch);
    await expect(setAdminAccess("https://x.test", device, "abc123-aaaa", true))
      .resolves.toMatchObject({ ok: true, monitorOnly: true });
    expect(fetch).toHaveBeenCalledWith("https://x.test/api/device/access", expect.objectContaining({
      method: "POST",
      headers: { "X-Device-Id": "dev-1", "X-Device-Secret": "sec-1", "Content-Type": "application/json" },
      body: JSON.stringify({ userId: "abc123-aaaa", monitorOnly: true, shareDeviceDetails: true }),
    }));
    await expect(setAdminAccess("https://x.test", device, "abc123-aaaa", false))
      .resolves.toMatchObject({ ok: false, error: "unexpected_response" });
    expect(fetch).toHaveBeenLastCalledWith("https://x.test/api/device/access", expect.objectContaining({
      body: JSON.stringify({ userId: "abc123-aaaa", monitorOnly: false }),
    }));
  });
});

describe("timeout / unreachable handling", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("fetchAdmins throws a descriptive error (not the raw abort) when fetch rejects", async () => {
    // Simulate the AbortSignal.timeout firing — fetch rejects with a DOMException.
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new DOMException("The operation was aborted.", "TimeoutError");
      }),
    );
    await expect(fetchAdmins("https://x.test", device)).rejects.toThrow("Failed to list linked accounts");
    // The raw DOMException text must not leak through to the CLI.
    await expect(fetchAdmins("https://x.test", device)).rejects.not.toThrow("operation was aborted");
  });

  it("blockAdmin returns { ok: false } (never throws) when fetch rejects", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new DOMException("The operation was aborted.", "TimeoutError");
      }),
    );
    const result = await blockAdmin("https://x.test", device, "abc123-aaaa");
    expect(result.ok).toBe(false);
    expect(result.error).toBe("unreachable");
  });
});

describe("fetchAdmins upgradeSuggested pass-through", () => {
  afterEach(() => vi.unstubAllGlobals());

  function stubBody(body: unknown) {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status: 200 })));
  }

  it("defaults to false when an older relay omits the field", async () => {
    stubBody({ codeFresh: true, admins: [] });
    expect(await fetchAdmins("https://x.test", device)).toEqual({ codeFresh: true, upgradeSuggested: false, admins: [] });
  });

  it("passes true through", async () => {
    stubBody({ codeFresh: false, upgradeSuggested: true, admins });
    const r = await fetchAdmins("https://x.test", device);
    expect(r.upgradeSuggested).toBe(true);
    expect(r.admins).toHaveLength(3);
  });
});
