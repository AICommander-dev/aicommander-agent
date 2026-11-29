import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { TokenVault } from "../session-store.js";

let tmpHome: string;

async function loadStore() {
  vi.resetModules();
  return import("../session-store.js");
}

function mockVault(available = true): TokenVault {
  const key = Buffer.from("test-key");
  return {
    isAvailable: () => available,
    encrypt: (plaintext) => Buffer.from(`${key.toString("hex")}:${plaintext}`),
    decrypt: (ciphertext) => {
      const text = ciphertext.toString("utf8");
      const sep = text.indexOf(":");
      return sep >= 0 ? text.slice(sep + 1) : "";
    },
  };
}

/** The desktop's shape since Electron 45: every vault call answers with a Promise. */
function asyncVault(available = true, failEncrypt = false): TokenVault {
  const sync = mockVault(available);
  return {
    isAvailable: async () => sync.isAvailable(),
    encrypt: async (plaintext) => {
      if (failEncrypt) throw new Error("keychain locked");
      return sync.encrypt(plaintext);
    },
    decrypt: async (ciphertext) => sync.decrypt(ciphertext),
  };
}

beforeEach(() => {
  tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-strict-"));
  vi.spyOn(os, "homedir").mockReturnValue(tmpHome);
  // A systemd-managed runner must not turn the dev cases into service cases.
  for (const key of ["AICOMMANDER_SERVICE", "NODE_ENV", "INVOCATION_ID", "JOURNAL_STREAM"]) {
    vi.stubEnv(key, undefined);
  }
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(tmpHome, { recursive: true, force: true });
  vi.unstubAllEnvs();
});

describe("session-store — atomic write + permissions", () => {
  it("uses temp+rename and leaves no orphan temp files on success", async () => {
    const { saveSession, loadSession } = await loadStore();
    await saveSession({ sessionCode: "AIC-WOLF-2345-WXYZ", agentToken: "tok-123" });
    const dir = path.join(tmpHome, ".config", "aicommander-agent");
    const temps = fs.readdirSync(dir).filter((n) => n.includes(".tmp"));
    expect(temps).toHaveLength(0);
    expect(await loadSession()).toEqual({ sessionCode: "AIC-WOLF-2345-WXYZ", agentToken: "tok-123" });
  });

  it("persists the session directory at 0700 and file at 0600", async () => {
    const { saveSession } = await loadStore();
    await saveSession({ sessionCode: "AIC-WOLF-2345-WXYZ", agentToken: "tok-123" });
    const dir = path.join(tmpHome, ".config", "aicommander-agent");
    const file = path.join(dir, "session.json");
    expect(fs.statSync(dir).mode & 0o777).toBe(0o700);
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
  });

  it("cleans up temp files when rename fails", async () => {
    const { saveSession } = await loadStore();
    const rename = fs.renameSync.bind(fs);
    vi.spyOn(fs, "renameSync").mockImplementation((from, to) => {
      if (String(from).includes(".tmp")) throw new Error("EXDEV");
      return rename(from, to);
    });
    await expect(saveSession({ sessionCode: "AIC-X", agentToken: "tok" })).resolves.toBeUndefined();
    const dir = path.join(tmpHome, ".config", "aicommander-agent");
    const temps = fs.existsSync(dir) ? fs.readdirSync(dir).filter((n) => n.includes(".tmp")) : [];
    expect(temps).toHaveLength(0);
  });

  it("reasserts modes on read without failing", async () => {
    const { saveSession, loadSession } = await loadStore();
    await saveSession({ sessionCode: "AIC-WOLF-2345-WXYZ", agentToken: "tok-123" });
    const dir = path.join(tmpHome, ".config", "aicommander-agent");
    const file = path.join(dir, "session.json");
    fs.chmodSync(dir, 0o755);
    fs.chmodSync(file, 0o644);
    expect(await loadSession()).toEqual({ sessionCode: "AIC-WOLF-2345-WXYZ", agentToken: "tok-123" });
    expect(fs.statSync(dir).mode & 0o777).toBe(0o700);
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
  });
});

describe("session-store — strict vs dev write failures", () => {
  it("tolerates write failure in dev (no throw)", async () => {
    const { saveSession, loadSession } = await loadStore();
    vi.spyOn(fs, "openSync").mockImplementation(() => {
      throw new Error("EACCES");
    });
    await expect(saveSession({ sessionCode: "AIC-X", agentToken: "tok" })).resolves.toBeUndefined();
    expect(await loadSession()).toBeNull();
  });

  it("throws in service mode when persistence fails", async () => {
    process.env["AICOMMANDER_SERVICE"] = "1";
    const { saveSession } = await loadStore();
    vi.spyOn(fs, "openSync").mockImplementation(() => {
      throw new Error("EACCES");
    });
    await expect(saveSession({ sessionCode: "AIC-X", agentToken: "tok" })).rejects.toThrow(
      /session credentials/i,
    );
  });
});

describe("session-store — token vault", () => {
  it("stores the token outside session.json when a vault is provided", async () => {
    const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-vault-"));
    try {
      const { saveSession, loadSession } = await loadStore();
      await saveSession(
        { sessionCode: "AIC-VAULT-1111", agentToken: "secret-token" },
        { configDir, tokenVault: mockVault() },
      );
      const json = JSON.parse(fs.readFileSync(path.join(configDir, "session.json"), "utf8"));
      expect(json.sessionCode).toBe("AIC-VAULT-1111");
      expect(json.tokenProtected).toBe(true);
      expect(json.agentToken).toBeUndefined();
      expect(fs.existsSync(path.join(configDir, "session.token"))).toBe(true);
      expect(await loadSession({ configDir, tokenVault: mockVault() })).toEqual({
        sessionCode: "AIC-VAULT-1111",
        agentToken: "secret-token",
      });
    } finally {
      fs.rmSync(configDir, { recursive: true, force: true });
    }
  });

  it("clearSession removes the encrypted token blob", async () => {
    const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-vault-"));
    try {
      const { saveSession, clearSession } = await loadStore();
      await saveSession(
        { sessionCode: "AIC-VAULT-2222", agentToken: "secret-token" },
        { configDir, tokenVault: mockVault() },
      );
      clearSession(configDir);
      expect(fs.existsSync(path.join(configDir, "session.json"))).toBe(false);
      expect(fs.existsSync(path.join(configDir, "session.token"))).toBe(false);
    } finally {
      fs.rmSync(configDir, { recursive: true, force: true });
    }
  });

  it("round-trips through an async (Promise-returning) vault", async () => {
    const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-vault-"));
    try {
      const { saveSession, loadSession } = await loadStore();
      await saveSession(
        { sessionCode: "AIC-VAULT-3333", agentToken: "secret-token" },
        { configDir, tokenVault: asyncVault() },
      );
      const json = JSON.parse(fs.readFileSync(path.join(configDir, "session.json"), "utf8"));
      expect(json.tokenProtected).toBe(true);
      expect(json.agentToken).toBeUndefined();
      expect(await loadSession({ configDir, tokenVault: asyncVault() })).toEqual({
        sessionCode: "AIC-VAULT-3333",
        agentToken: "secret-token",
      });
      // A vault that turns unavailable keeps the code but never yields a token.
      expect(await loadSession({ configDir, tokenVault: asyncVault(false) })).toEqual({
        sessionCode: "AIC-VAULT-3333",
      });
    } finally {
      fs.rmSync(configDir, { recursive: true, force: true });
    }
  });

  it("an async vault that refuses to encrypt writes nothing, and throws in service mode", async () => {
    const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-vault-"));
    try {
      const { saveSession } = await loadStore();
      await expect(
        saveSession(
          { sessionCode: "AIC-VAULT-4444", agentToken: "secret-token" },
          { configDir, tokenVault: asyncVault(true, true) },
        ),
      ).resolves.toBeUndefined();
      expect(fs.existsSync(path.join(configDir, "session.json"))).toBe(false);
      expect(fs.existsSync(path.join(configDir, "session.token"))).toBe(false);

      process.env["AICOMMANDER_SERVICE"] = "1";
      const strict = await loadStore();
      await expect(
        strict.saveSession(
          { sessionCode: "AIC-VAULT-4444", agentToken: "secret-token" },
          { configDir, tokenVault: asyncVault(true, true) },
        ),
      ).rejects.toThrow(/session credentials/i);
      expect(fs.existsSync(path.join(configDir, "session.json"))).toBe(false);
    } finally {
      delete process.env["AICOMMANDER_SERVICE"];
      fs.rmSync(configDir, { recursive: true, force: true });
    }
  });

  it("a refused encryption leaves an earlier protected session untouched (never plaintext)", async () => {
    const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-vault-"));
    try {
      const { saveSession, loadSession } = await loadStore();
      await saveSession(
        { sessionCode: "AIC-VAULT-5555", agentToken: "first-token" },
        { configDir, tokenVault: asyncVault() },
      );
      const jsonBefore = fs.readFileSync(path.join(configDir, "session.json"), "utf8");
      const tokenBefore = fs.readFileSync(path.join(configDir, "session.token"));

      await saveSession(
        { sessionCode: "AIC-VAULT-5555", agentToken: "rotated-token" },
        { configDir, tokenVault: asyncVault(true, true) },
      );

      expect(fs.readFileSync(path.join(configDir, "session.json"), "utf8")).toBe(jsonBefore);
      expect(fs.readFileSync(path.join(configDir, "session.token")).equals(tokenBefore)).toBe(true);
      expect(jsonBefore).not.toContain("first-token");
      expect(await loadSession({ configDir, tokenVault: asyncVault() })).toEqual({
        sessionCode: "AIC-VAULT-5555",
        agentToken: "first-token",
      });
    } finally {
      fs.rmSync(configDir, { recursive: true, force: true });
    }
  });

  it("drops a save whose caller was stopped while the vault was encrypting", async () => {
    const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-vault-"));
    try {
      const { saveSession } = await loadStore();
      const ac = new AbortController();
      const pending = saveSession(
        { sessionCode: "AIC-VAULT-6666", agentToken: "stale-token" },
        { configDir, tokenVault: asyncVault() },
        ac.signal,
      );
      ac.abort();
      await pending;
      expect(fs.existsSync(path.join(configDir, "session.json"))).toBe(false);
      expect(fs.existsSync(path.join(configDir, "session.token"))).toBe(false);
    } finally {
      fs.rmSync(configDir, { recursive: true, force: true });
    }
  });

  describe("an unreadable token keeps the access code", () => {
    async function protectedDir(): Promise<string> {
      const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-session-vault-"));
      const { saveSession } = await loadStore();
      await saveSession(
        { sessionCode: "AIC-VAULT-7777", agentToken: "secret-token" },
        { configDir, tokenVault: asyncVault() },
      );
      return configDir;
    }
    const cases: Array<[string, TokenVault | undefined]> = [
      ["no vault", undefined],
      ["vault unavailable", asyncVault(false)],
      ["decrypt throws", { isAvailable: () => true, encrypt: () => Buffer.alloc(0), decrypt: () => { throw new Error("bad blob"); } }],
      ["decrypt returns empty", { isAvailable: () => true, encrypt: () => Buffer.alloc(0), decrypt: async () => "" }],
    ];
    for (const [name, vault] of cases) {
      it(`${name}: sessionCode preserved, token absent`, async () => {
        const configDir = await protectedDir();
        try {
          const { loadSession } = await loadStore();
          const loaded = await loadSession({ configDir, tokenVault: vault });
          expect(loaded).toEqual({ sessionCode: "AIC-VAULT-7777" });
          expect(loaded?.agentToken).toBeUndefined();
        } finally {
          fs.rmSync(configDir, { recursive: true, force: true });
        }
      });
    }

    it("missing session.token: sessionCode preserved, token absent", async () => {
      const configDir = await protectedDir();
      try {
        fs.rmSync(path.join(configDir, "session.token"));
        const { loadSession } = await loadStore();
        expect(await loadSession({ configDir, tokenVault: asyncVault() })).toEqual({
          sessionCode: "AIC-VAULT-7777",
        });
      } finally {
        fs.rmSync(configDir, { recursive: true, force: true });
      }
    });
  });
});
