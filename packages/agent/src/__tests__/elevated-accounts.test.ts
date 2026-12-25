// What the desktop app sees of the allowlist, and the first-account claim against a
// REAL helper on a temp socket, editing a staged allowlist and never the installed one.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import {
  claimFirstAccount,
  createPrivilegedExecutor,
  createTransportServer,
  encodeFrame,
  FrameDecoder,
  IPC_PROTOCOL_VERSION,
  startHelper,
  type ElevatedEndpoint,
  type RunningHelper,
} from "@aicommander/priv-helper";

const helperEnv = vi.hoisted(() => ({ endpoints: [] as ElevatedEndpoint[] }));
vi.mock("@aicommander/priv-helper", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@aicommander/priv-helper")>()),
  elevatedEndpoints: () => helperEnv.endpoints,
}));

import { claimFirstElevatedAccount, readElevatedAccounts } from "../elevated-accounts.js";

const A = "11111111-1111-4111-8111-111111111111";
const B = "22222222-2222-4222-8222-222222222222";

let dir: string;
let endpoint: ElevatedEndpoint & { transport: "unix" };
const policyFile = () => path.join(dir, "allowed-accounts.json");
const writePolicy = (accounts: string[]) =>
  fs.writeFileSync(policyFile(), JSON.stringify({ version: 1, accounts }));
const writeMarker = () => fs.writeFileSync(path.join(dir, "first-account.pending"), "pending");

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-elev-acc-"));
  endpoint = { transport: "unix", path: path.join(dir, "h.sock") };
  helperEnv.endpoints = [endpoint];
  fs.writeFileSync(path.join(dir, "VERSION"), "1.0.0");
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("readElevatedAccounts", () => {
  it("no VERSION file: no helper", () => {
    fs.rmSync(path.join(dir, "VERSION"));
    writePolicy([A]);
    expect(readElevatedAccounts(dir)).toEqual({ mode: "none" });
  });

  it.each([
    ["1.6.4", false],
    ["1.6.5", true],
    ["1.10.0\n", true],
    ["installed", false],
    ["1.7.x", false],
    ["", false],
  ])("no list: legacy; helper %j can restrict: %s", (version, canRestrict) => {
    writeMarker();
    fs.writeFileSync(path.join(dir, "VERSION"), version);
    expect(readElevatedAccounts(dir)).toEqual({ mode: "legacy", canRestrict });
  });

  it("an unreadable list: invalid", () => {
    fs.writeFileSync(policyFile(), "{nope");
    expect(readElevatedAccounts(dir)).toEqual({ mode: "invalid" });
  });

  it("enforced: the accounts, and since when the first one is pending", () => {
    writePolicy([]);
    expect(readElevatedAccounts(dir)).toEqual({ mode: "enforced", accounts: [], firstAccountSince: null });
    writeMarker();
    expect(readElevatedAccounts(dir)).toEqual({ mode: "enforced", accounts: [], firstAccountSince: fs.statSync(path.join(dir, "first-account.pending")).mtimeMs });
    writePolicy([A]);
    expect(readElevatedAccounts(dir)).toEqual({ mode: "enforced", accounts: [A], firstAccountSince: null });
  });
});

describe.skipIf(process.platform === "win32")("claimFirstElevatedAccount", () => {
  it("the first claim is allowed and the second is refused", async () => {
    writePolicy([]);
    writeMarker();
    const helper: RunningHelper = await startHelper({
      transport: createTransportServer(endpoint),
      executor: createPrivilegedExecutor({ allowUnprivileged: true }),
      claimFirstAccount: (id) => claimFirstAccount(id, policyFile(), () => {}),
    });
    try {
      expect(await claimFirstElevatedAccount(A)).toBe(true);
      expect(await claimFirstElevatedAccount(B)).toBe(false);
      expect(readElevatedAccounts(dir)).toEqual({ mode: "enforced", accounts: [A], firstAccountSince: null });
    } finally {
      await helper.stop();
    }
  });

  it("is false when no helper answers", async () => {
    expect(await claimFirstElevatedAccount(A)).toBe(false);
    helperEnv.endpoints = [];
    expect(await claimFirstElevatedAccount(A)).toBe(false);
  });

  it.each([
    ["an older helper reports an unknown message type", { t: "error", message: "unknown message type: claim-first-account" }],
    ["the helper never answers", null],
  ])("is false when %s", async (_name, answer) => {
    const sockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      const decoder = new FrameDecoder();
      socket.on("error", () => undefined);
      socket.on("data", (chunk: Buffer) => {
        for (const frame of decoder.push(chunk)) {
          if (frame["t"] === "hello") {
            socket.write(
              encodeFrame({
                t: "hello-ok",
                protocolVersion: IPC_PROTOCOL_VERSION,
                helperVersion: "1.0.0",
                bootId: "boot",
                effectiveIdentity: "root",
              }),
            );
          } else if (answer) {
            socket.write(encodeFrame(answer as never));
          }
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(endpoint.path, resolve));
    try {
      expect(await claimFirstElevatedAccount(A)).toBe(false);
    } finally {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
