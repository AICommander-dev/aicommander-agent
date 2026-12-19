import { describe, expect, it } from "vitest";
import { addMachineUrl, aliasSuffixFromHostname } from "../ctl/add-machine-link.js";

describe("aliasSuffixFromHostname", () => {
  it("keeps the lowercase first DNS label", () => {
    expect(aliasSuffixFromHostname("Build-Box.example.com")).toBe("build-box");
  });
  it("strips a leading aic- prefix", () => {
    expect(aliasSuffixFromHostname("aic-nas")).toBe("nas");
  });
  it("replaces invalid characters and trims dashes", () => {
    expect(aliasSuffixFromHostname("my_box!!")).toBe("my-box");
    expect(aliasSuffixFromHostname("--office  pc--")).toBe("office-pc");
  });
  it("caps the suffix at 56 characters without a trailing dash", () => {
    const out = aliasSuffixFromHostname("a".repeat(55) + "-bcdef");
    expect(out).toBe("a".repeat(55));
    expect(aliasSuffixFromHostname("x".repeat(80))).toHaveLength(56);
  });
  it("returns empty for a hostname with nothing usable", () => {
    expect(aliasSuffixFromHostname("___")).toBe("");
    expect(aliasSuffixFromHostname("")).toBe("");
  });
});

describe("addMachineUrl", () => {
  it("builds the dashboard deep link from the server URL", () => {
    expect(addMachineUrl("https://aicommander.dev/", "office-pc.lan")).toBe(
      "https://aicommander.dev/dashboard/#/machines?add=1&alias=office-pc",
    );
  });
  it("omits the alias when the hostname yields none", () => {
    expect(addMachineUrl("http://localhost:8787", "!!!")).toBe(
      "http://localhost:8787/dashboard/#/machines?add=1",
    );
  });
});
