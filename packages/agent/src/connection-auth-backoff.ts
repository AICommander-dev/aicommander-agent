// Reconnect backoff for a credential the relay keeps rejecting.
//
// A ws-ticket request answered 401 means the agent token is no longer valid.
// Retrying that at the ordinary 30 s cap produced ~2,900 doomed requests a day
// from a single agent (2026-12-20). After AUTH_REJECT_THRESHOLD consecutive
// 401s the retry delay doubles from 1 min up to 30 min instead.

/** Thrown by the ticket request when the relay answers 401. */
export class TicketAuthRejectedError extends Error {
  readonly status = 401;
  constructor() {
    super("WebSocket connection ticket request was rejected (401).");
    this.name = "TicketAuthRejectedError";
  }
}

export const AUTH_REJECT_THRESHOLD = 3;
export const AUTH_REJECT_MIN_DELAY_MS = 60_000;
export const AUTH_REJECT_MAX_DELAY_MS = 30 * 60_000;

/**
 * Delay before the next attempt once `streak` (>= AUTH_REJECT_THRESHOLD)
 * consecutive 401s have been seen; `jitter` is the loop's 0.8–1.2 factor.
 */
export function authRejectedDelayMs(streak: number, jitter: number): number {
  const steps = Math.max(0, streak - AUTH_REJECT_THRESHOLD);
  const base = Math.min(AUTH_REJECT_MIN_DELAY_MS * 2 ** steps, AUTH_REJECT_MAX_DELAY_MS);
  return Math.min(base * jitter, AUTH_REJECT_MAX_DELAY_MS);
}
