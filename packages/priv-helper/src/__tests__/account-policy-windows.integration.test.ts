// Windows-only runtime contract for the registrar's allowlist writer: the REAL
// function in win-privhelper-task.ps1, run in real PowerShell, read back by the real
// parser. A PowerShell runtime error here would block every fresh Windows install,
// and text assertions cannot see one.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { firstAccountSince, readAccountPolicy } from "../account-policy.js";

const packageRoot = fileURLToPath(new URL("../..", import.meta.url));
const registrar = join(packageRoot, "..", "desktop", "build", "win-privhelper-task.ps1");
const powershell = join(
  process.env["SystemRoot"] ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe",
);

describe.runIf(process.platform === "win32")("built helper", () => {
  it("ignores NODE_OPTIONS", () => {
    const dir = mkdtempSync(join(tmpdir(), "aic-win-node-options-"));
    try {
      const marker = join(dir, "probe-ran");
      const probe = join(dir, "probe.js");
      writeFileSync(probe, `require("fs").writeFileSync(${JSON.stringify(marker)}, "x");`);
      const result = spawnSync(join(packageRoot, "dist-bin", "aicommander-priv-helper.exe"), ["--version"], {
        encoding: "utf8",
        env: { ...process.env, NODE_OPTIONS: `--require ${probe}` },
      });
      expect(result.status, result.stderr).toBe(0);
      expect(existsSync(marker)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe.runIf(process.platform === "win32")("registrar allowlist writer", () => {
  let dir: string;
  let file: string;
  const runWriter = () =>
    spawnSync(powershell, [
      "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
      "-File", registrar, "-WriteInitialAccountPolicyOnly", "-HelperDir", dir,
    ], { encoding: "utf8" });

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "aic-win-policy-"));
    file = join(dir, "allowed-accounts.json");
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("writes the exact empty list the helper parses as enforced, with no temp left", () => {
    const result = runWriter();
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
    expect(readFileSync(file).toString("latin1")).toBe('{"version":1,"accounts":[]}');
    const policy = readAccountPolicy(file);
    expect(policy).toEqual({ mode: "enforced", accounts: [] });
    // The marker depends on whether this runner has a desktop session of its own.
    const marker = existsSync(join(dir, "first-account.pending"));
    expect(readdirSync(dir).sort()).toEqual(
      marker ? ["allowed-accounts.json", "first-account.pending"] : ["allowed-accounts.json"],
    );
    expect(firstAccountSince(file, policy) !== null).toBe(marker);
  });

  it.each([
    ["the installer's own user", "[pscustomobject]@{ ReturnValue = 0; Sid = $self }", "1", "True"],
    ["another user", "[pscustomobject]@{ ReturnValue = 0; Sid = 'S-1-5-21-1-2-3-1001' }", "1", "False"],
    ["unknown", "[pscustomobject]@{ ReturnValue = 2; Sid = $null }", "1", "False"],
    ["unreadable", "throw 'denied'", "1", "False"],
    ["absent", "throw 'unreachable'", "", "False"],
  ])("session check: the desktop shell's owner is %s", (_name, owner, shells, expected) => {
    const source = readFileSync(registrar, "utf8").replaceAll("\r\n", "\n");
    const start = source.indexOf("function Test-InstallerIsSessionUser");
    const check = source.slice(start, source.indexOf("\n}\n", start) + 3);
    // Functions win over cmdlets, so only the two process queries are replaced.
    const script = join(dir, "check.ps1");
    writeFileSync(script, [
      "$self = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
      `function Get-CimInstance { ${shells} }`,
      `function Invoke-CimMethod { ${owner} }`,
      check,
      "Test-InstallerIsSessionUser",
    ].join("\n"));
    const result = spawnSync(powershell, [
      "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
    ], { encoding: "utf8" });
    expect(result.stdout.trim(), result.stderr).toBe(expected);
  });

  it("leaves SYSTEM and Administrators full control and Users read-only, not inherited", () => {
    expect(runWriter().status).toBe(0);
    const sddl = execFileSync(powershell, [
      "-NoProfile", "-NonInteractive", "-Command",
      // .NET directly, not Get-Acl: under a runner's pwsh step the inherited
      // PSModulePath stops Windows PowerShell autoloading its Security module.
      `[System.IO.File]::GetAccessControl('${file}').GetSecurityDescriptorSddlForm('Access')`,
    ], { encoding: "utf8" });
    expect(sddl).toContain("D:P");
    expect(sddl).toContain("(A;;FA;;;SY)");
    expect(sddl).toContain("(A;;FA;;;BA)");
    expect(sddl).toContain("(A;;FR;;;BU)");
    // The hosted runner's account is the built-in Administrator (LA), which keeps its
    // own entry. Under LocalSystem in Program Files the result is exactly these three.
    expect(sddl.replace("(A;;FA;;;LA)", "").match(/\(A;/g), sddl).toHaveLength(3);
  });

  it("fails and keeps what is already there, leaving no temp", () => {
    writeFileSync(file, "kept");
    expect(runWriter().status).not.toBe(0);
    expect(readFileSync(file, "utf8")).toBe("kept");
    expect(readdirSync(dir)).toEqual(["allowed-accounts.json"]);
  });
});
