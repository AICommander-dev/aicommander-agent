import { describe, it, expect } from "vitest";
import { FIRST_REAL_ARG_INDEX, launchShape, realArgs, selfReexecArgs } from "../self-argv.js";

const BUN = ["/usr/local/bin/aicommander-agent", "/$bunfs/root/aicommander-agent-linux-x64", "status"];
const NODE = ["/usr/bin/node", "/opt/aic/dist/bin/agent.js", "status"];
const SHIM = ["/usr/bin/node", "/usr/local/bin/aicommander-agent", "status"];

describe("self-argv", () => {
  it("detects each launch shape", () => {
    expect(launchShape(BUN)).toBe("bun-compiled");
    expect(launchShape(NODE)).toBe("script");
    expect(launchShape(SHIM)).toBe("script");
  });

  it("finds the real arguments at argv[2] for each shape", () => {
    expect(FIRST_REAL_ARG_INDEX).toBe(2);
    expect(realArgs(BUN)).toEqual(["status"]);
    expect(realArgs(NODE)).toEqual(["status"]);
    expect(realArgs(SHIM)).toEqual(["status"]);
  });

  it("re-passes the script only for `node <script>`", () => {
    expect(selfReexecArgs(["run"], NODE)).toEqual(["/opt/aic/dist/bin/agent.js", "run"]);
    expect(selfReexecArgs(["run"], SHIM)).toEqual(["/usr/local/bin/aicommander-agent", "run"]);
    expect(selfReexecArgs(["run"], BUN)).toEqual(["run"]);
  });

  it("omits a missing script in the script shape", () => {
    expect(selfReexecArgs(["run"], ["/usr/bin/node"])).toEqual(["run"]);
  });
});
