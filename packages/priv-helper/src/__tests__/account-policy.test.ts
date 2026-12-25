// The allowlist file itself: strict parsing, and allow/deny as an atomic edit that
// never deletes the file and never overwrites what it cannot read.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  accountPolicyDir,
  accountPolicyPath,
  assertAccountAllowed,
  changeAccountPolicy,
  claimFirstAccount,
  formatAllowAccountCommand,
  parseAccountPolicy,
  readAccountPolicy,
} from "../account-policy.js";
import { runHelperDoctor, helperDoctorExitCode } from "../doctor.js";

const A = "11111111-1111-4111-8111-111111111111";
const B = "22222222-2222-4222-8222-222222222222";

let dir: string;
let file: string;
const deps = () => ({
  policyPath: file,
  isPrivileged: () => true,
  secureStagedFile: () => {},
});

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "aic-policy-"));
  file = path.join(dir, "allowed-accounts.json");
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

const stored = () => JSON.parse(fs.readFileSync(file, "utf8")) as unknown;
const leftovers = () =>
  fs.readdirSync(dir).filter((n) => n !== "allowed-accounts.json" && n !== "VERSION");
const stageInstallMarker = () => fs.writeFileSync(path.join(dir, "VERSION"), "1.0.0");

describe("parse + read", () => {
  it("only ENOENT is legacy", () => {
    expect(readAccountPolicy(file)).toEqual({ mode: "legacy" });
    expect(readAccountPolicy(dir).mode).toBe("invalid");
    fs.writeFileSync(file, "x");
    expect(readAccountPolicy(path.join(file, "below-a-file")).mode).toBe("invalid"); // ENOTDIR
  });

  it.skipIf(process.platform === "win32")("a symlink is invalid, even a dangling one", () => {
    fs.symlinkSync(path.join(dir, "nowhere.json"), file);
    expect(readAccountPolicy(file)).toEqual({ mode: "invalid", reason: "is a symbolic link" });
    fs.rmSync(file);
    const real = path.join(dir, "real.json");
    fs.writeFileSync(real, JSON.stringify({ version: 1, accounts: [A] }));
    fs.symlinkSync(real, file);
    expect(readAccountPolicy(file).mode).toBe("invalid");
    stageInstallMarker();
    expect(() => changeAccountPolicy("allow", B, deps())).toThrow(/invalid/);
  });

  it("a platform with no install dir is invalid, not legacy", () => {
    expect(readAccountPolicy(null).mode).toBe("invalid");
  });

  it.skipIf(process.geteuid?.() === 0 || process.platform === "win32")(
    "an unreadable file is invalid, not legacy",
    () => {
      fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [] }));
      fs.chmodSync(file, 0o000);
      expect(readAccountPolicy(file).mode).toBe("invalid");
    },
  );

  it("parses the shape the installers write", () => {
    expect(parseAccountPolicy('{"version":1,"accounts":[]}\n')).toEqual({
      mode: "enforced",
      accounts: [],
    });
  });

  it("rejects an entry that is not a real account id", () => {
    expect(parseAccountPolicy('{"version":1,"accounts":["*"]}').mode).toBe("invalid");
  });
});

describe("where the helper binary looks", () => {
  const EXE = "D:\\Apps\\AI Commander Privileged Helper\\aicommander-priv-helper.exe";

  it("on Windows, beside its own binary, wherever Program Files is", () => {
    expect(accountPolicyPath("win32", EXE)).toBe(
      "D:\\Apps\\AI Commander Privileged Helper\\allowed-accounts.json",
    );
  });

  it.each([["aicommander-priv-helper.exe"], ["C:\\helper.exe"], ["C:\\%ProgramFiles%\\x\\helper.exe"]])(
    "on Windows, an untrustworthy location %j reads as invalid, never legacy",
    (exe) => {
      expect(accountPolicyPath("win32", exe)).toBeNull();
      expect(readAccountPolicy(accountPolicyPath("win32", exe)).mode).toBe("invalid");
    },
  );

  it.runIf(process.platform === "darwin")("on macOS, the fixed path whatever the binary's location", () => {
    expect(accountPolicyPath("darwin", "/tmp/copy/helper")).toBe(
      "/Library/Application Support/AI Commander/priv-helper/allowed-accounts.json",
    );
  });

  it("the refusal's command on Windows names the real location of the binary", () => {
    expect(formatAllowAccountCommand(A, "win32", accountPolicyDir("win32", EXE))).toContain(`"${EXE}"`);
  });
});

describe("the refusal's command, per platform", () => {
  it("macOS", () => {
    expect(
      formatAllowAccountCommand(A, "darwin", "/Library/Application Support/AI Commander/priv-helper"),
    ).toBe(
      `sudo "/Library/Application Support/AI Commander/priv-helper/aicommander-priv-helper" allow-account ${A}`,
    );
  });

  it("Windows", () => {
    expect(
      formatAllowAccountCommand(A, "win32", "C:\\Program Files\\AI Commander Privileged Helper"),
    ).toContain(
      `"C:\\Program Files\\AI Commander Privileged Helper\\aicommander-priv-helper.exe" allow-account ${A}`,
    );
  });
});

describe("changeAccountPolicy", () => {
  beforeEach(stageInstallMarker);

  it("the first allow on a legacy machine creates the file and says it is now enforced", () => {
    expect(changeAccountPolicy("allow", A, deps())).toMatch(/now ENFORCED/);
    expect(stored()).toEqual({ version: 1, accounts: [A] });
    expect(leftovers()).toEqual([]);
  });

  it("allow is idempotent and keeps other accounts", () => {
    changeAccountPolicy("allow", A, deps());
    changeAccountPolicy("allow", B, deps());
    expect(changeAccountPolicy("allow", A, deps())).toMatch(/no change/);
    expect(stored()).toEqual({ version: 1, accounts: [A, B] });
  });

  it("denying the last account leaves an empty list and never deletes the file", () => {
    changeAccountPolicy("allow", A, deps());
    changeAccountPolicy("deny", A, deps());
    expect(stored()).toEqual({ version: 1, accounts: [] });
    expect(readAccountPolicy(file)).toEqual({ mode: "enforced", accounts: [] });
  });

  it("denying an unlisted account changes nothing", () => {
    changeAccountPolicy("allow", A, deps());
    expect(changeAccountPolicy("deny", B, deps())).toMatch(/no change/);
    expect(stored()).toEqual({ version: 1, accounts: [A] });
  });

  it("deny on a legacy machine is refused and does not create a policy", () => {
    expect(() => changeAccountPolicy("deny", A, deps())).toThrow(/legacy mode/);
    expect(fs.existsSync(file)).toBe(false);
  });

  it("an unprivileged run fails clearly and changes nothing", () => {
    expect(() =>
      changeAccountPolicy("allow", A, { ...deps(), isPrivileged: () => false }),
    ).toThrow(/run this as root/);
    expect(fs.existsSync(file)).toBe(false);
  });

  it("an invalid file is never overwritten", () => {
    fs.writeFileSync(file, "{nope");
    expect(() => changeAccountPolicy("allow", A, deps())).toThrow(/invalid/);
    expect(fs.readFileSync(file, "utf8")).toBe("{nope");
  });

  it("rejects a malformed id before touching anything", () => {
    expect(() => changeAccountPolicy("allow", "acct-1", deps())).toThrow(/invalid account id/);
    expect(fs.existsSync(file)).toBe(false);
  });

  it("never runs icacls: the Windows path executes nothing derived from the environment", () => {
    const source = fs.readFileSync(new URL("../account-policy.ts", import.meta.url), "utf8");
    expect(source).not.toContain("node:child_process");
    expect(source).not.toContain("process.env");
  });

  it("failing to secure the staged file changes nothing and leaves no temp behind", () => {
    changeAccountPolicy("allow", A, deps());
    expect(() =>
      changeAccountPolicy("allow", B, {
        ...deps(),
        secureStagedFile: () => {
          throw new Error("secure failed");
        },
      }),
    ).toThrow(/secure failed/);
    expect(stored()).toEqual({ version: 1, accounts: [A] });
    expect(leftovers()).toEqual([]);
  });

  it("refuses a missing directory as a non-installed copy, naming where it looked", () => {
    const missing = path.join(dir, "nope");
    expect(() =>
      changeAccountPolicy("allow", A, { ...deps(), policyPath: path.join(missing, "f.json") }),
    ).toThrow(`no VERSION file in ${missing}`);
    expect(fs.existsSync(missing)).toBe(false);
  });

  it("prints the file's absolute path on every successful outcome", () => {
    expect(changeAccountPolicy("allow", A, deps())).toContain(file); // legacy -> enforced
    expect(changeAccountPolicy("allow", B, deps())).toContain(file); // added
    expect(changeAccountPolicy("allow", B, deps())).toContain(file); // no change
    expect(changeAccountPolicy("deny", B, deps())).toContain(file); // removed
    expect(changeAccountPolicy("deny", B, deps())).toContain(file); // no change
  });

  describe("without a VERSION file beside the policy path", () => {
    beforeEach(() => fs.rmSync(path.join(dir, "VERSION")));

    it.each(["allow", "deny"] as const)("%s refuses and does not create a policy", (action) => {
      expect(() => changeAccountPolicy(action, A, deps())).toThrow(
        `this copy is not the installed helper: no VERSION file in ${dir}`,
      );
      expect(fs.readdirSync(dir)).toEqual([]);
    });

    it.each(["allow", "deny"] as const)("%s refuses and leaves a policy unchanged", (action) => {
      const body = JSON.stringify({ version: 1, accounts: [A] });
      fs.writeFileSync(file, body);
      // B for allow and A for deny: both would otherwise rewrite the file.
      const id = action === "allow" ? B : A;
      expect(() => changeAccountPolicy(action, id, deps())).toThrow(/not the installed helper/);
      expect(fs.readFileSync(file, "utf8")).toBe(body);
      expect(fs.readdirSync(dir)).toEqual(["allowed-accounts.json"]);
    });
  });
});

describe("the first account of a fresh install", () => {
  const HOUR = 60 * 60_000;
  let marker: string;
  const claim = (id = A) => claimFirstAccount(id, file, () => {});
  const setAge = (ms: number) => {
    const at = new Date(Date.now() - ms);
    fs.utimesSync(marker, at, at);
  };
  beforeEach(() => {
    stageInstallMarker();
    marker = path.join(dir, "first-account.pending");
    fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [] }));
    fs.writeFileSync(marker, "pending");
  });

  it("is allowed once, and the marker is gone", () => {
    expect(claim(A)).toBe(true);
    expect(claim(B)).toBe(false);
    expect(stored()).toEqual({ version: 1, accounts: [A] });
    expect(leftovers()).toEqual([]);
  });

  it("is allowed until 24 hours after the install", () => {
    setAge(23 * HOUR);
    expect(claim()).toBe(true);
  });

  it.each([
    ["the marker is too old", () => setAge(25 * HOUR)],
    ["the marker is from the future", () => setAge(-HOUR)],
    ["there is no marker", () => fs.rmSync(marker)],
    ["the marker is a directory", () => (fs.rmSync(marker), fs.mkdirSync(marker))],
    ["an account is already allowed", () => fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [B] }))],
    ["the machine is in legacy mode", () => fs.rmSync(file)],
    ["the list is invalid", () => fs.writeFileSync(file, "{nope")],
  ])("is refused, changing nothing, when %s", (_name, arrange) => {
    arrange();
    const snapshot = () =>
      [fs.readdirSync(dir), fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null] as const;
    const before = snapshot();
    expect(claim()).toBe(false);
    expect(snapshot()).toEqual(before);
  });

  it.skipIf(process.platform === "win32")("is refused when the marker is a symlink", () => {
    fs.rmSync(marker);
    fs.symlinkSync(path.join(dir, "VERSION"), marker);
    expect(claim()).toBe(false);
    expect(stored()).toEqual({ version: 1, accounts: [] });
  });

  it("is refused for a malformed id", () => {
    expect(claim("acct-1")).toBe(false);
    expect(fs.existsSync(marker)).toBe(true);
  });

  it("a failed write is a refusal, with the list unchanged and nothing left behind", () => {
    const failing = () => {
      throw new Error("secure failed");
    };
    expect(claimFirstAccount(A, file, failing)).toBe(false);
    expect(stored()).toEqual({ version: 1, accounts: [] });
    expect(leftovers()).toEqual([]);
  });

  describe("when an administrator changes the list during a claim", () => {
    const claiming = () => path.join(dir, "first-account.claiming");
    afterEach(() => vi.restoreAllMocks());

    /** Run a claim for A and call `interrupt` at one point of it. */
    const claimInterruptedAt = (point: string, interrupt: () => void): boolean => {
      const rename = fs.renameSync;
      const at = (here: string) => {
        if (here !== point) return;
        point = "";
        interrupt();
      };
      vi.spyOn(fs, "renameSync").mockImplementation((from, to) => {
        if (from === claiming()) at("before the publish");
        rename(from, to);
        if (to === claiming()) at("after the marker is taken");
        if (from === claiming()) at("after the publish");
      });
      const claimed = claimFirstAccount(A, file, () => at("after the write"));
      expect(point).toBe("");
      return claimed;
    };

    it.each(["after the marker is taken", "after the write", "before the publish"])(
      "%s: the claim fails and the administrator's list stands",
      (point) => {
        for (const [action, id, accounts] of [["deny", A, []], ["allow", B, [B]]] as const) {
          fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [] }));
          fs.writeFileSync(marker, "pending");
          const claimed = claimInterruptedAt(point, () => void changeAccountPolicy(action, id, deps()));
          expect(claimed).toBe(false);
          expect(stored()).toEqual({ version: 1, accounts });
          expect(leftovers()).toEqual([]);
          vi.restoreAllMocks();
        }
      },
    );

    it.each([
      ["deny", A, []],
      ["allow", B, [A, B]],
    ] as const)("after the publish: %s sees the granted account", (action, id, accounts) => {
      const claimed = claimInterruptedAt("after the publish", () => void changeAccountPolicy(action, id, deps()));
      expect(claimed).toBe(true);
      expect(stored()).toEqual({ version: 1, accounts });
      expect(leftovers()).toEqual([]);
    });

    it("a list edited by hand meanwhile is not overwritten", () => {
      const byHand = () => fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [B] }));
      expect(claimInterruptedAt("after the write", byHand)).toBe(false);
      expect(stored()).toEqual({ version: 1, accounts: [B] });
      expect(leftovers()).toEqual([]);
    });

    it("a crashed claim's leftover allows nothing, and allow/deny removes it", () => {
      fs.rmSync(marker);
      fs.writeFileSync(claiming(), JSON.stringify({ version: 1, accounts: [A] }));
      expect(claim()).toBe(false);
      expect(stored()).toEqual({ version: 1, accounts: [] });
      changeAccountPolicy("deny", B, deps());
      expect(leftovers()).toEqual([]);
    });

    it("a leftover does not matter after a fresh install", () => {
      fs.writeFileSync(claiming(), "a much longer leftover ".repeat(20));
      expect(claim()).toBe(true);
      expect(stored()).toEqual({ version: 1, accounts: [A] });
      expect(leftovers()).toEqual([]);
    });
  });

  it.each(["allow", "deny"] as const)("ends with an administrator's %s", (action) => {
    // `deny` of an unlisted account changes no list, but it is still a decision.
    changeAccountPolicy(action, A, deps());
    expect(fs.existsSync(marker)).toBe(false);
    changeAccountPolicy("deny", A, deps());
    expect(claim()).toBe(false);
    expect(stored()).toEqual({ version: 1, accounts: [] });
  });
});

describe("the refusal", () => {
  it("names the app first, then the command, after the pinned prefix", () => {
    expect(() => assertAccountAllowed(A, { mode: "enforced", accounts: [] })).toThrow(
      `elevated command refused: account ${A} is not on this machine's allowlist. ` +
        "On that computer, open AI Commander → Linked Accounts and allow administrator commands " +
        "for this account, or have an administrator run: ",
    );
  });
});

describe("doctor", () => {
  const doctor = () =>
    runHelperDoctor({
      probe: async () => ({ ok: false, reason: "query-relaunch-task" }),
      scan: async () => ({ ok: false, reason: "no-manifest-found" }),
      endpointTimeoutMs: 25,
      endpoints: [],
      markerPath: null,
      accountPolicyPath: file,
    });
  beforeEach(() => fs.writeFileSync(path.join(dir, "VERSION"), "1.0.0"));
  const policyCheck = async () => (await doctor()).find((c) => c.id === "helper.account_policy")!;

  it("legacy is a warning with the remedy, and alone is not a failure", async () => {
    const check = await policyCheck();
    expect(check.verdict).toBe("warn");
    expect(check.remedy).toContain("allow-account");
    expect(helperDoctorExitCode([check])).toBe(0);
  });

  it("with no installed helper beside the path, reports nothing about the policy", async () => {
    fs.rmSync(path.join(dir, "VERSION"));
    const check = await policyCheck();
    expect(check.verdict).toBe("skipped");
    expect(check.detail).not.toMatch(/legacy/);
  });

  it("an empty list says every command is refused", async () => {
    fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [] }));
    expect((await policyCheck()).detail).toMatch(/every elevated command is refused/);
  });

  it("an empty list waiting for the first account does not claim everything is refused", async () => {
    fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [] }));
    fs.writeFileSync(path.join(dir, "first-account.pending"), "pending");
    const check = await policyCheck();
    expect(check.verdict).toBe("ok");
    expect(check.detail).toMatch(/first account linked within 24 hours/);
    expect(check.detail).not.toMatch(/refused/);
  });

  it("enforced reports a count and no ids", async () => {
    fs.writeFileSync(file, JSON.stringify({ version: 1, accounts: [A, B] }));
    const check = await policyCheck();
    expect(check.verdict).toBe("ok");
    expect(check.detail).toContain("2 accounts");
    expect(JSON.stringify(check)).not.toContain(A);
  });

  it("invalid is a failure", async () => {
    fs.writeFileSync(file, "{nope");
    const check = await policyCheck();
    expect(check.verdict).toBe("fail");
    expect(helperDoctorExitCode([check])).toBe(1);
  });
});
