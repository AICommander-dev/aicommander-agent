#!/usr/bin/env bash
# Smoke-test the REAL compiled Linux x64 agent binary (release + CI gate).
# Usage: packages/agent/scripts/smoke-compiled.sh [path-to-binary]
# Needs: Linux x64, bun (same version as the release build), jq, sudo (root for
# the secure-exec drop; creates the system user aicommander-exec if missing).
set -euo pipefail

AGENT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=$(realpath "${1:-$AGENT_DIR/dist-bin/aicommander-agent-linux-x64}")
EXEC_USER=aicommander-exec
fail() { echo "SMOKE FAIL: $*" >&2; exit 1; }

[[ -x "$BIN" ]] || fail "binary not found or not executable: $BIN"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# 1. Basic CLI
expected=$(node -p "require('$AGENT_DIR/package.json').version")
actual=$("$BIN" --version)
[[ "$actual" == "$expected" ]] || fail "--version printed '$actual', expected '$expected'"
"$BIN" --help >/dev/null || fail "--help exited non-zero"
if "$BIN" bogus >"$WORK/bogus.out" 2>&1; then fail "unknown command 'bogus' exited 0"; fi
grep -q "unknown command" "$WORK/bogus.out" || fail "unknown command not reported: $(cat "$WORK/bogus.out")"
echo "ok: --version ($actual), --help, unknown command rejected"

# 2. Secure-exec drop through the real launch shape. The argv comes from the
# agent's own buildDropReexec running inside a Bun-compiled process; the child
# is the real agent binary, run as root, exactly as the secure executor does.
if ! id -u "$EXEC_USER" >/dev/null 2>&1; then
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$EXEC_USER"
fi
uid=$(id -u "$EXEC_USER")
gid=$(id -g "$EXEC_USER")

(cd "$AGENT_DIR" && bun build ./scripts/smoke-drop-argv.ts --compile --target=bun-linux-x64-baseline \
  --outfile "$WORK/smoke-drop-argv" >/dev/null)

drop() { # drop <bin> [args…] → stdout of the target run as $EXEC_USER
  local -a args
  local json
  json=$("$WORK/smoke-drop-argv" "$uid" "$gid" "$EXEC_USER" "$@")
  mapfile -t args < <(jq -r '.[]' <<<"$json")
  # Fail closed on an unexpected shape rather than launching a bare agent as root.
  [[ "${args[0]:-}" == "__secure-exec-drop" ]] || fail "unexpected drop argv: $json"
  sudo timeout 30 "$BIN" "${args[@]}"
}

out=$(drop id)
echo "drop: $out"
got_uid=$(drop id -u)
[[ "$got_uid" == "$uid" ]] || fail "dropped child ran as uid '$got_uid', expected $uid ($EXEC_USER)"
got_groups=$(drop id -G)
for g in $got_groups; do [[ "$g" != 0 ]] || fail "dropped child kept group 0 (groups: $got_groups)"; done
echo "ok: secure-exec drop runs as $EXEC_USER (uid $got_uid, groups $got_groups)"
