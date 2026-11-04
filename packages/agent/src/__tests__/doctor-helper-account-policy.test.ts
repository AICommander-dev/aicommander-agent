// The allowlist check as the agent's doctor wires it: reported only when a helper
// was found, read from the staged install directory and never the real /Library one.
// The verdict text itself is @aicommander/priv-helper's, tested there.

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const helperEnv = vi.hoisted(() => ({ dir: null as string | null }));

vi.mock("@aicommander/priv-helper", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@aicommander/priv-helper")>();
  return {
    ...actual,
    helperInstallDir: () => helperEnv.dir,
    helperVersionMarkerPath: () => (helperEnv.dir === null ? null : path.join(helperEnv.dir, "VERSION")),
    elevatedEndpoints: () => [],
  };
});
vi.mock("../capture.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../capture.js")>()),
  runCaptured: async () => ({ kind: "output", stdout: "" }),
}));

const A = "11111111-1111-4111-8111-111111111111";
const realPlatform = process.platform;
let helper: typeof import("../doctor/checks/priv-helper.js");
let tmp: string;

beforeAll(async () => {
  Object.defineProperty(process, "platform", { value: "win32", configurable: true });
  helper = await import("../doctor/checks/priv-helper.js");
});
afterAll(() => {
  Object.defineProperty(process, "platform", { value: realPlatform, configurable: true });
});
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "aic-doctor-policy-"));
  helperEnv.dir = path.join(tmp, "helper");
});
afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));

function stageInstalled(policy?: string): void {
  fs.mkdirSync(helperEnv.dir!);
  fs.writeFileSync(path.join(helperEnv.dir!, "VERSION"), "1.1.0\n");
  fs.writeFileSync(path.join(helperEnv.dir!, "aicommander-priv-helper.exe"), "sea");
  if (policy !== undefined) fs.writeFileSync(path.join(helperEnv.dir!, "allowed-accounts.json"), policy);
}

const ctx = { serverUrl: "https://relay.invalid", offline: true, networkTimeoutMs: 100, probeDelayMs: 0 };
const policyCheck = async () =>
  (await helper.privHelperChecks.run(ctx)).find((r) => r.id === "helper.account_policy")!;

describe("helper.account_policy in the agent's doctor group", () => {
  it("not installed: skipped, with no legacy false alarm", async () => {
    const check = await policyCheck();
    expect(check.verdict).toBe("skipped");
    expect(check.detail).not.toMatch(/legacy/);
    expect(check.remedy).toBeUndefined();
  });

  it("no helper on this platform: skipped", async () => {
    helperEnv.dir = null;
    expect((await policyCheck()).verdict).toBe("skipped");
  });

  it("installed with no file: legacy, as a warning with the remedy", async () => {
    stageInstalled();
    const check = await policyCheck();
    expect(check.verdict).toBe("warn");
    expect(check.remedy).toContain("allow-account");
  });

  it("installed and enforced: a count and no ids", async () => {
    stageInstalled(JSON.stringify({ version: 1, accounts: [A] }));
    const check = await policyCheck();
    expect(check.verdict).toBe("ok");
    expect(check.detail).toContain("1 account");
    expect(JSON.stringify(check)).not.toContain(A);
  });

  it("installed with an empty list: the helper's explanation, not a bare zero", async () => {
    stageInstalled(JSON.stringify({ version: 1, accounts: [] }));
    expect((await policyCheck()).detail).toMatch(/every elevated command is refused/);
  });

  it("installed with an invalid file: a failure", async () => {
    stageInstalled("{nope");
    expect((await policyCheck()).verdict).toBe("fail");
  });
});
