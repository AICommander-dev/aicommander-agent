import { RegistrationError } from "./register.js";

const BASE_DELAY_MS = 30_000;
const MAX_BACKOFF_MS = 15 * 60_000;
const MAX_RETRY_AFTER_MS = 24 * 60 * 60_000;
const JITTER_MS = 3_000;

export function isTransientRegisterError(err: unknown): boolean {
  return !(err instanceof RegistrationError) || err.status === 429 || err.status >= 500;
}

/** Zero-based attempt number. Keep room for jitter even at the backoff cap. */
export function nextRegisterDelayMs(
  attempt: number,
  retryAfterMs: number | null,
  random: () => number = Math.random,
): number {
  const backoff = Math.min(BASE_DELAY_MS * 2 ** attempt, MAX_BACKOFF_MS - JITTER_MS);
  const serverMinimum = Math.min(retryAfterMs ?? 0, MAX_RETRY_AFTER_MS);
  const jitter = Math.max(1, Math.ceil(random() * JITTER_MS));
  return Math.ceil(Math.max(backoff, serverMinimum)) + jitter;
}

export function sleepForRegisterRetry(delayMs: number): Promise<void> {
  // Keep the worker alive while its heartbeat updates on a separate timer.
  return new Promise((resolve) => setTimeout(resolve, delayMs));
}
