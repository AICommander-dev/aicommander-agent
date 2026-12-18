import { describe, expect, it, vi } from "vitest";
import { nextRegisterDelayMs, sleepForRegisterRetry } from "../register-retry.js";

describe("nextRegisterDelayMs", () => {
  it("doubles the backoff with positive jitter and keeps the total capped at 15 minutes", () => {
    const backoffs = [30_000, 60_000, 120_000, 240_000, 480_000, 897_000, 897_000];
    for (const [attempt, base] of backoffs.entries()) {
      expect(nextRegisterDelayMs(attempt, null, () => 0)).toBe(base + 1);
      expect(nextRegisterDelayMs(attempt, null, () => 0.9999)).toBe(base + 3_000);
    }
    expect(nextRegisterDelayMs(10_000, null, () => 0.9999)).toBe(900_000);
  });

  it("honors Retry-After as a minimum, with jitter and a 24-hour clamp", () => {
    expect(nextRegisterDelayMs(0, 60_000, () => 0)).toBe(60_001);
    expect(nextRegisterDelayMs(1, 10_000, () => 0.5)).toBe(61_500);
    expect(nextRegisterDelayMs(0, 7_200_000, () => 0.5)).toBe(7_201_500);
    expect(nextRegisterDelayMs(0, 48 * 60 * 60_000, () => 0.5)).toBe(86_401_500);
  });
});

it("keeps the retry timer referenced", async () => {
  vi.useFakeTimers();
  const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
  try {
    const wait = sleepForRegisterRetry(30_000);
    expect(setTimeoutSpy.mock.results[0]?.value.hasRef()).toBe(true);
    await vi.advanceTimersByTimeAsync(30_000);
    await wait;
  } finally {
    setTimeoutSpy.mockRestore();
    vi.useRealTimers();
  }
});
