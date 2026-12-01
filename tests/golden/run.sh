#!/usr/bin/env bash
# Unprivileged golden JSON-shape checks for commands that do not need root or
# a running daemon. Container-shaped outputs (inspect, stats, logs, context,
# events) are covered by tests/daemon/run.sh against a live fixture.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}

if [[ ! -x "$bin" ]]; then
    echo "golden: binary not found at $bin (run 'cargo build' first)" >&2
    exit 1
fi

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export VESSEL_ROOT="$root/root"
export XDG_DATA_HOME="$root/data"
export XDG_RUNTIME_DIR="$root/run"
export VESSEL_SOCKET="$root/run/vessel.sock"
export VESSEL_NO_IDLE=1
mkdir -p "$VESSEL_ROOT" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR"

failures=0
pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; failures=$((failures + 1)); }

# Checks one command against tests/golden/<name>.shape.json.
# The daemon-status probe intentionally exits non-zero when no daemon is
# running; every other command must succeed so a broken command cannot pass
# with an empty or error shape.
check() {
    local name=$1 expected_status=$2
    shift 2
    local output status diff_file
    set +e
    output=$("$@" 2>"$root/$name.err")
    status=$?
    set -e
    if [[ $status -ne $expected_status ]]; then
        fail "$name exited $status (expected $expected_status): $(head -c 300 "$root/$name.err")"
        return
    fi
    printf '%s' "$output" | python3 "$repo_root/tests/golden/shape.py" >"$root/$name.shape"
    diff_file="$root/$name.diff"
    if [[ ${UPDATE_GOLDEN:-0} == 1 ]]; then
        cp "$root/$name.shape" "$repo_root/tests/golden/$name.shape.json"
        pass "$name shape updated"
    elif diff -u "$repo_root/tests/golden/$name.shape.json" "$root/$name.shape" >"$diff_file"; then
        pass "JSON shape: $name"
    else
        fail "JSON shape changed: $name"
        head -40 "$diff_file" >&2
    fi
}

# Stable, host-independent shapes. Doctor is excluded on purpose: its checks
# depend on the host kernel and installed tools; tests/e2e/run.sh asserts its
# required keys instead.
check overview 0 "$bin" overview --depth 0 --json
check system-df 0 "$bin" system df --json
check policy-show 0 "$bin" policy show --as me --json
check audit-denials 0 "$bin" audit --denials --json
check agent-report 0 "$bin" agent report --json
check commands 0 "$bin" commands --json
check guide 0 "$bin" guide --format json
check explain 0 "$bin" explain E_POLICY_DENIED --json
check daemon-status 1 "$bin" daemon status --json
check images 0 "$bin" images --json
check ps 0 "$bin" ps -a --json
check network-ls 0 "$bin" network ls --json
check volume-ls 0 "$bin" volume ls --json
check secret-ls 0 "$bin" secret ls --json
check trust-ls 0 "$bin" trust ls --json
check mcp-config 0 "$bin" mcp --print-config

if [[ $failures -ne 0 ]]; then
    printf 'golden: %d check(s) failed\n' "$failures" >&2
    exit 1
fi
echo "golden: all checks passed"
