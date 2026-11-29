// Semantic-layer tests for verifyCapabilityForExec + ReplayGuard: mint real
// signed capabilities with a throwaway Ed25519 keypair (pinned via the
// AIC_ELEVATED_PUBKEY override), and assert the boot/replay/version bindings on
// top of the protocol's crypto verification. All clocks are fixed for determinism.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  generateCapabilityKeypair,
  signElevatedCapability,
} from "@aicommander/protocol";
import type { ElevatedCapabilityClaims } from "@aicommander/protocol";

import { readAccountPolicy } from "../account-policy.js";
import {
  MIN_PROTOCOL_VERSION,
  ReplayGuard,
  verifyCapabilityForExec,
} from "../capability-verify.js";
import { resolvePinnedPublicKey } from "../pinned-key.js";

const NOW = 1_700_000_000_000;
const BOOT_ID = "boot-aaaa";
// Injected so these tests never read the policy file of the machine running them.
const LEGACY = () => ({ mode: "legacy" }) as const;

let privateKeyPkcs8: string;
let prevPubkey: string | undefined;

beforeAll(async () => {
  const kp = await generateCapabilityKeypair();
  privateKeyPkcs8 = kp.privateKeyPkcs8;
  prevPubkey = process.env["AIC_ELEVATED_PUBKEY"];
  process.env["AIC_ELEVATED_PUBKEY"] = kp.publicKeyRaw;
});

afterAll(() => {
  if (prevPubkey === undefined) delete process.env["AIC_ELEVATED_PUBKEY"];
  else process.env["AIC_ELEVATED_PUBKEY"] = prevPubkey;
});

function baseClaims(over: Partial<ElevatedCapabilityClaims> = {}): ElevatedCapabilityClaims {
  return {
    protocolVersion: MIN_PROTOCOL_VERSION,
    accountId: "acct-1",
    requestId: "req-1",
    command: "whoami",
    timeoutMs: 5_000,
    issuedAt: NOW - 1_000,
    expiresAt: NOW + 60_000,
    ...over,
  };
}

function mint(over: Partial<ElevatedCapabilityClaims> = {}): Promise<string> {
  return signElevatedCapability(baseClaims(over), privateKeyPkcs8);
}

describe("verifyCapabilityForExec", () => {
  it("resolves to the claims for a valid capability whose helperInstanceId matches", async () => {
    const cap = await mint({ helperInstanceId: BOOT_ID });
    const claims = await verifyCapabilityForExec(cap, {
      replay: new ReplayGuard(),
      bootId: BOOT_ID,
      now: NOW,
      readAccountPolicy: LEGACY,
    });
    expect(claims.requestId).toBe("req-1");
    expect(claims.command).toBe("whoami");
  });

  it("rejects a replay of the same capability against the same guard", async () => {
    const cap = await mint({ helperInstanceId: BOOT_ID });
    const replay = new ReplayGuard();
    await verifyCapabilityForExec(cap, { replay, bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY });
    await expect(
      verifyCapabilityForExec(cap, { replay, bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY }),
    ).rejects.toThrow(/replay/);
  });

  it("rejects an expired capability", async () => {
    const cap = await mint({ expiresAt: NOW - 1 });
    await expect(
      verifyCapabilityForExec(cap, { replay: new ReplayGuard(), bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY }),
    ).rejects.toThrow(/expired/);
  });

  it("rejects a tampered token (bad signature)", async () => {
    const cap = await mint();
    const [h, p, s] = cap.split(".");
    const flipped = p![0] === "A" ? "B" : "A";
    const tampered = `${h}.${flipped}${p!.slice(1)}.${s}`;
    await expect(
      verifyCapabilityForExec(tampered, { replay: new ReplayGuard(), bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY }),
    ).rejects.toThrow();
  });

  it("rejects a capability bound to a different helper boot", async () => {
    const cap = await mint({ helperInstanceId: "boot-other" });
    await expect(
      verifyCapabilityForExec(cap, { replay: new ReplayGuard(), bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY }),
    ).rejects.toThrow(/not bound to this helper's current boot/);
  });

  it("rejects a capability with NO helperInstanceId (boot binding is required)", async () => {
    const cap = await mint();
    await expect(
      verifyCapabilityForExec(cap, { replay: new ReplayGuard(), bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY }),
    ).rejects.toThrow(/not bound to this helper's current boot/);
  });

  it("accepts a capability whose helperInstanceId equals the current bootId", async () => {
    const cap = await mint({ helperInstanceId: BOOT_ID });
    const claims = await verifyCapabilityForExec(cap, {
      replay: new ReplayGuard(),
      bootId: BOOT_ID,
      now: NOW,
      readAccountPolicy: LEGACY,
    });
    expect(claims.helperInstanceId).toBe(BOOT_ID);
  });

  it("rejects a capability with protocolVersion below the floor", async () => {
    const cap = await mint({ protocolVersion: 0 });
    await expect(
      verifyCapabilityForExec(cap, { replay: new ReplayGuard(), bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY }),
    ).rejects.toThrow(/protocolVersion too low/);
  });

  it("falls back to the build-pinned key when the env override is unset, and rejects a foreign signer", async () => {
    // A real helper build ships a non-empty PINNED_ELEVATED_PUBLIC_KEY. With the
    // test override cleared, resolvePinnedPublicKey() returns that pinned key, so
    // a capability signed by OUR throwaway key (a different signer) must FAIL the
    // signature check — the fail-closed property that matters in production.
    const cap = await mint();
    const saved = process.env["AIC_ELEVATED_PUBKEY"];
    delete process.env["AIC_ELEVATED_PUBKEY"];
    try {
      expect(resolvePinnedPublicKey()).not.toBe("");
      await expect(
        verifyCapabilityForExec(cap, { replay: new ReplayGuard(), bootId: BOOT_ID, now: NOW, readAccountPolicy: LEGACY }),
      ).rejects.toThrow(/signature/i);
    } finally {
      if (saved !== undefined) process.env["AIC_ELEVATED_PUBKEY"] = saved;
    }
  });
});

describe("verifyCapabilityForExec — account allowlist", () => {
  const ALLOWED = "11111111-1111-4111-8111-111111111111";
  const OTHER = "22222222-2222-4222-8222-222222222222";

  function policyPath(content: string | null): string {
    const dir = mkdtempSync(join(tmpdir(), "aic-policy-verify-"));
    dirs.push(dir);
    const file = join(dir, "allowed-accounts.json");
    if (content !== null) writeFileSync(file, content);
    return file;
  }
  const dirs: string[] = [];
  afterAll(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  });

  async function verify(content: string | null, accountId: string, replay = new ReplayGuard()) {
    const cap = await mint({ accountId, helperInstanceId: BOOT_ID });
    const file = policyPath(content);
    return verifyCapabilityForExec(cap, {
      replay,
      bootId: BOOT_ID,
      now: NOW,
      readAccountPolicy: () => readAccountPolicy(file),
    });
  }
  const enforced = (...accounts: string[]) => JSON.stringify({ version: 1, accounts });

  it("absent file = legacy: any account is accepted", async () => {
    await expect(verify(null, OTHER)).resolves.toMatchObject({ accountId: OTHER });
  });

  it("a listed account is accepted", async () => {
    await expect(verify(enforced(ALLOWED), ALLOWED)).resolves.toMatchObject({ accountId: ALLOWED });
  });

  it("an unlisted account is refused, naming the account and the allow command", async () => {
    await expect(verify(enforced(ALLOWED), OTHER)).rejects.toThrow(
      new RegExp(`account ${OTHER} is not on this machine's allowlist.*allow-account ${OTHER}`),
    );
  });

  it("an empty list refuses everyone", async () => {
    await expect(verify(enforced(), ALLOWED)).rejects.toThrow(/not on this machine's allowlist/);
  });

  it.each([
    ["malformed JSON", "{nope"],
    ["empty file", ""],
    ["wrong top-level shape", "[]"],
    ["null", "null"],
    ["wrong version", JSON.stringify({ version: 2, accounts: [ALLOWED] })],
    ["missing accounts", JSON.stringify({ version: 1 })],
    ["accounts not a list", JSON.stringify({ version: 1, accounts: ALLOWED })],
    ["non-string entry", JSON.stringify({ version: 1, accounts: [1] })],
    ["unexpected field", JSON.stringify({ version: 1, accounts: [ALLOWED], mode: "legacy" })],
    ["BOM-prefixed", `\uFEFF${enforced(ALLOWED)}`],
  ])("fails closed on %s, even for an account the file appears to list", async (_name, content) => {
    await expect(verify(content, ALLOWED)).rejects.toThrow(/allowlist is invalid/);
  });

  it("fails closed when the path is a directory (an error is never treated as absent)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "aic-policy-verify-"));
    dirs.push(dir);
    const cap = await mint({ accountId: ALLOWED, helperInstanceId: BOOT_ID });
    await expect(
      verifyCapabilityForExec(cap, {
        replay: new ReplayGuard(),
        bootId: BOOT_ID,
        now: NOW,
        readAccountPolicy: () => readAccountPolicy(dir),
      }),
    ).rejects.toThrow(/allowlist is invalid/);
  });

  it("fails closed when the reader itself throws", async () => {
    const cap = await mint({ accountId: ALLOWED, helperInstanceId: BOOT_ID });
    await expect(
      verifyCapabilityForExec(cap, {
        replay: new ReplayGuard(),
        bootId: BOOT_ID,
        now: NOW,
        readAccountPolicy: () => {
          throw new Error("boom");
        },
      }),
    ).rejects.toThrow("boom");
  });

  it("a rejected command does not consume its requestId", async () => {
    const replay = new ReplayGuard();
    await expect(verify(enforced(), ALLOWED, replay)).rejects.toThrow(/allowlist/);
    // The same requestId goes through once the account is allowed, and only then replays.
    await expect(verify(enforced(ALLOWED), ALLOWED, replay)).resolves.toBeTruthy();
    await expect(verify(enforced(ALLOWED), ALLOWED, replay)).rejects.toThrow(/replay/);
  });
});

describe("ReplayGuard", () => {
  it("prunes expired ids so a requestId can be reused after its window", () => {
    const guard = new ReplayGuard();
    const t = NOW + 10_000;
    expect(guard.claim("A", t, NOW)).toBe(true);
    // Same id again before expiry → replay.
    expect(guard.claim("A", t, NOW)).toBe(false);
    // After expiry the entry is pruned → fresh again.
    expect(guard.claim("A", t + 20_000, t + 1)).toBe(true);
  });
});
