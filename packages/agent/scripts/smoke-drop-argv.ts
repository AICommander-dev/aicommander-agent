// Smoke-test helper (scripts/smoke-compiled.sh), never shipped: compiled with the
// same `bun build --compile` as the agent, it prints the argv the agent's own
// buildDropReexec produces INSIDE a Bun-compiled process, as a JSON array.
import { buildDropReexec } from "../src/secure-exec-drop.js";

console.log(JSON.stringify(buildDropReexec(process.argv.slice(2)).args));
