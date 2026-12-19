import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

// Round trip: what buildDropReexec produces, after the runtime builds the child's
// argv from it, must be recognised by maybeRunSecureExecDrop in that child.
vi.mock("node:child_process", () => ({ spawn: vi.fn() }));

import { buildDropReexec, maybeRunSecureExecDrop } from "../secure-exec-drop.js";

// A username other than the sandbox user fails validation BEFORE any syscall, so
// the drop exits 127 without ever touching this runner's privileges (even as root).
// Reaching that exit proves the sentinel was RECOGNISED: an unrecognised one
// returns false instead.
const EXTRA = ["999", "999", "not-the-sandbox-user", "id"];
const savedArgv = process.argv;

/** The child's argv as each runtime builds it from `spawn(cmd, args)`. */
const shapes = {
  // Bun-compiled: the runtime prepends its embedded entry on every exec.
  bun: {
    parent: ["/usr/local/bin/aicommander-agent", "/$bunfs/root/aicommander-agent-linux-x64", "run"],
    exec: (cmd: string, args: string[]) => [cmd, "/$bunfs/root/aicommander-agent-linux-x64", ...args],
  },
  node: {
    parent: ["/usr/bin/node", "/opt/aic/dist/bin/agent.js", "run"],
    exec: (cmd: string, args: string[]) => [cmd, ...args],
  },
};

class ExitCalled extends Error {}

describe("secure-exec drop round trip", () => {
  let exitSpy: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    exitSpy = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new ExitCalled();
    });
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  });
  afterEach(() => {
    process.argv = savedArgv;
    vi.restoreAllMocks();
  });

  for (const [name, shape] of Object.entries(shapes)) {
    it(`recognises the sentinel in the re-exec'd child (${name})`, () => {
      process.argv = shape.parent;
      const { cmd, args } = buildDropReexec(EXTRA);
      const childArgv = shape.exec(cmd, args);
      expect(() => maybeRunSecureExecDrop(childArgv)).toThrow(ExitCalled);
      expect(exitSpy).toHaveBeenCalledWith(127);
    });
  }
});
