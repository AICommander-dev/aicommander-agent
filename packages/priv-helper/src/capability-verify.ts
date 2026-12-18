// Semantic layer on top of the protocol's cryptographic verifyElevatedCapability:
// after the signature/shape/expiry checks pass, enforce the bindings that make a
// capability single-use and bound to this boot of the helper (anti-replay, boot challenge,
// protocol-version floor).
//
// The crypto/shape/expiry checks live in the protocol's verifyElevatedCapability —
// this module never re-implements them; it runs ON TOP of a token that already
// passed them. It FAILS CLOSED: any failure throws.
//
// BOOT binding is enforced HERE via helperInstanceId (the helper's per-boot nonce):
// the relay binds the bootId its agent reported into every capability, and
// verifyCapabilityForExec REQUIRES it to match this helper's own bootId. That stops
// a capability minted for another helper or an earlier boot from being used here,
// and restarting the helper invalidates every outstanding one. It does NOT prove
// the caller belongs on this machine: the bootId comes from an unauthenticated
// hello and the relay stores what an agent reports unverified, so any local process
// can link its OWN account and obtain a validly signed capability bound to this
// boot. Whether that account may elevate here is the account allowlist's question
// (account-policy.ts), and a machine in legacy mode does not ask it. (deviceId, a
// peppered hash the helper can't recompute, is not checked here.)

import type { ElevatedCapabilityClaims } from "@aicommander/protocol";
import { verifyElevatedCapability } from "@aicommander/protocol";
import {
  assertAccountAllowed,
  readAccountPolicy,
  type AccountPolicy,
} from "./account-policy.js";
import { resolvePinnedPublicKey } from "./pinned-key.js";

/** Minimum claims.protocolVersion this helper build accepts. */
export const MIN_PROTOCOL_VERSION = 1;

/**
 * Anti-replay memory: remembers requestIds already executed until they expire, so
 * a captured live capability can be used at most once. Prunes on its own clock.
 */
export class ReplayGuard {
  /** requestId → expiresAt (epoch ms). */
  private readonly seen = new Map<string, number>();

  /**
   * Record a requestId as used until `expiresAt` (epoch ms). Returns false if it
   * is already recorded (and not yet expired) — i.e. a replay. Prunes expired
   * entries first, so a requestId reused after its window is treated as fresh.
   */
  claim(requestId: string, expiresAt: number, now: number = Date.now()): boolean {
    for (const [id, exp] of this.seen) {
      if (exp <= now) this.seen.delete(id);
    }
    if (this.seen.has(requestId)) return false;
    this.seen.set(requestId, expiresAt);
    return true;
  }
}

export interface VerifyContext {
  replay: ReplayGuard;
  bootId: string;
  now?: number;
  /** Test seam: production reads the policy file fresh on every exec. */
  readAccountPolicy?: () => AccountPolicy;
}

/**
 * Fully verify a wire capability for execution: signature (pinned key) + shape +
 * expiry (protocol layer), then protocol-version floor, the REQUIRED boot-challenge
 * match (helperInstanceId must be present AND equal this helper's bootId), the
 * per-machine account allowlist, and anti-replay. Throws on ANY failure (fail-closed); returns the validated claims.
 */
export async function verifyCapabilityForExec(
  capability: string,
  ctx: VerifyContext,
): Promise<ElevatedCapabilityClaims> {
  const claims = await verifyElevatedCapability(
    capability,
    resolvePinnedPublicKey(),
    ctx.now !== undefined ? { now: ctx.now } : undefined,
  );

  if (claims.protocolVersion < MIN_PROTOCOL_VERSION) {
    throw new Error("elevated capability protocolVersion too low");
  }

  // BOOT BINDING (fail-closed, REQUIRED — not optional). The relay binds
  // the target helper's current boot nonce into every capability; the helper here
  // demands it match its OWN bootId. This invalidates capabilities across helper
  // restarts and stops a signed capability minted for one helper from being replayed
  // against a different one. It does NOT identify who may elevate: the nonce is
  // readable by any local process, which can register it under its own account and
  // be minted a capability that passes this check. A capability with a missing or
  // mismatched helperInstanceId is rejected outright.
  if (claims.helperInstanceId !== ctx.bootId) {
    throw new Error("elevated capability not bound to this helper's current boot");
  }

  // ACCOUNT ALLOWLIST: the boot binding above cannot tell whose account this is.
  // Absent file = legacy (no check); anything unreadable or malformed rejects.
  assertAccountAllowed(claims.accountId, (ctx.readAccountPolicy ?? readAccountPolicy)());

  // Anti-replay LAST, so an earlier throw never consumes the requestId.
  if (!ctx.replay.claim(claims.requestId, claims.expiresAt, ctx.now)) {
    throw new Error("elevated capability already used (replay)");
  }

  return claims;
}
