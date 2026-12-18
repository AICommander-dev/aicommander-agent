import type { DeviceIdentity } from "./device.js";
import type { AdminBlockReason } from "./device-admin.js";

export interface PairingStart {
  token: string;
  expiresAt: number;
}

export type PairingStatus =
  | { state: "open" | "applying" | "cancelled" | "expired" }
  | { state: "requested"; alias: string; maskedEmail: string }
  | { state: "saved"; alias: string; maskedEmail: string; blocked: boolean; blockReason?: AdminBlockReason; planRestricted: boolean; monitorOnly?: boolean; connector: string | null }
  | { state: "failed"; reason: "plan_device_limit" | "alias_in_use" | "unavailable" };

export async function startDevicePairing(serverUrl: string, device: DeviceIdentity, alias: string): Promise<PairingStart> {
  if (/aic-[a-z0-9]{4}(?:-[a-z0-9]{4}){2}/i.test(alias.replace(/-+/g, "-"))) {
    throw new Error("Choose a computer name without an access code.");
  }
  return request(serverUrl, device, "start", { alias });
}

export function updateDevicePairing(
  serverUrl: string,
  device: DeviceIdentity,
  action: "status" | "confirm" | "cancel",
  token: string,
): Promise<PairingStatus> {
  return request(serverUrl, device, action, { token });
}

async function request<T>(
  serverUrl: string,
  device: DeviceIdentity,
  action: "start" | "status" | "confirm" | "cancel",
  body: { alias: string } | { token: string },
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${serverUrl}/api/device/pairing/${action}`, {
      method: "POST",
      headers: {
        "X-Device-Id": device.deviceId,
        "X-Device-Secret": device.deviceSecret,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new Error("Could not reach the pairing service.");
  }
  if (!response.ok) throw new Error(`The pairing service returned HTTP ${response.status}.`);
  try {
    return await response.json() as T;
  } catch {
    throw new Error("The pairing service returned an invalid response.");
  }
}
