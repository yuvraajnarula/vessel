#!/usr/bin/env bash
# Phase 5.9 persistence check: an unattended container survives an idle window
# with the same daemon, shim and container processes.
#
# This test proves that nothing is tied to a client terminal: before waiting it
# checks that the daemon, shim and container have no controlling TTY, then waits
# `VESSEL_PERSIST_SECONDS` (default 60) without touching them. The literal
# "close every WSL terminal" variant was run by hand on 2026-11-13 (10 minutes,
# no WSL client; daemon and container PIDs unchanged); setting
# VESSEL_PERSIST_SECONDS=600 reproduces that duration. This script itself runs
# inside one shell session, so it cannot remove the last WSL client.
#
# Root-only and isolated: never touches /var/lib/vessel.
set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}
daemon_bin=${VESSELD_BIN:-"$repo_root/target/debug/vesseld"}
shim_bin=${VESSEL_SHIM_BIN:-"$repo_root/target/debug/vessel-shim"}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}
seconds=${VESSEL_PERSIST_SECONDS:-60}

if [[ $(id -u) -ne 0 ]]; then
    echo "persistence: must run as root (use 'make test-persist')" >&2
    exit 1
fi
if ! [[ $seconds =~ ^[0-9]+$ ]] || ((seconds < 1)); then
    echo "persistence: VESSEL_PERSIST_SECONDS must be a positive integer" >&2
    exit 1
fi
for binary in "$bin" "$daemon_bin" "$shim_bin"; do
    if [[ ! -x $binary ]]; then
        echo "persistence: missing binary $binary (run 'cargo build' first)" >&2
        exit 1
    fi
done
if [[ ! -d $test_root/images/alpine/rootfs ]]; then
    echo "persistence: missing alpine rootfs at $test_root/images/alpine/rootfs" >&2
    exit 1
fi

work=$(mktemp -d /tmp/vessel-persist.XXXXXX)
export VESSEL_ROOT="$work/data"
export VESSEL_RUNTIME_DIR="$work/run"
export VESSEL_EXEC_DIR="$work/exec"
export VESSELD_BIN="$daemon_bin"
export VESSEL_SHIM_BIN="$shim_bin"
export VESSEL_LOG=error
export PATH="$repo_root/target/debug:$PATH"
mkdir -p "$VESSEL_ROOT/images/alpine" "$VESSEL_RUNTIME_DIR"
cp -a "$test_root/images/alpine/rootfs" "$VESSEL_ROOT/images/alpine/rootfs"

cleanup() {
    "$bin" rm -f persist >/dev/null 2>&1 || true
    "$bin" daemon stop >/dev/null 2>&1 || true
    if [[ -f $VESSEL_RUNTIME_DIR/vesseld.pid ]]; then
        kill -9 "$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid")" 2>/dev/null || true
    fi
    if [[ -n ${container_pid:-} ]]; then
        kill -9 "$container_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

failures=0
pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; failures=$((failures + 1)); }

field() {
    sed -n "s/.*\"$1\": \\([0-9]*\\).*/\\1/p" "$work/inspect.json" | head -1
}

tty_nr() {
    awk '{print $7}' "/proc/$1/stat" 2>/dev/null
}

echo "persistence: idle window ${seconds}s, isolated root $VESSEL_ROOT"

out=$("$bin" run -d --restart always --name persist alpine \
    sh -c 'echo persist-alive; sleep 3600' 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
    pass "container started under the daemon"
else
    fail "run -d rc=$rc: $out"
fi

"$bin" inspect persist --json >"$work/inspect.json" 2>/dev/null
container_pid=$(field pid)
started_at=$(field started_at)
restart_count=$(field restart_count)
if [[ -n $container_pid && -n $started_at ]]; then
    pass "captured container pid $container_pid and started_at $started_at"
else
    fail "inspect did not expose the container pid/started_at"
fi

daemon_pid=$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid" 2>/dev/null || true)
shim_pid=$(ps -o pid= --ppid "${daemon_pid:-0}" 2>/dev/null | head -1 | tr -d ' ')
if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    pass "daemon is running (pid $daemon_pid)"
else
    fail "daemon pid is missing or not alive"
fi
if [[ -n $shim_pid ]] && kill -0 "$shim_pid" 2>/dev/null; then
    pass "shim is running (pid $shim_pid)"
else
    fail "shim pid is missing or not alive"
fi

# No client is attached: all three processes must have no controlling tty.
tty_ok=1
for pair in "daemon:$daemon_pid" "shim:$shim_pid" "container:$container_pid"; do
    name=${pair%%:*}
    pid=${pair#*:}
    [[ -n $pid ]] || continue
    tty=$(tty_nr "$pid")
    if [[ -n $tty && $tty != "0" ]]; then
        fail "$name (pid $pid) still has controlling tty $tty"
        tty_ok=0
    fi
done
if [[ $tty_ok -eq 1 ]]; then
    pass "daemon, shim and container have no controlling TTY"
fi

# Wait without connecting to the daemon or container.
sleep "$seconds"

if kill -0 "${daemon_pid:-0}" 2>/dev/null; then
    pass "daemon survived the ${seconds}s idle window"
else
    fail "daemon died during the idle window"
fi
if kill -0 "${shim_pid:-0}" 2>/dev/null; then
    pass "shim survived the ${seconds}s idle window"
else
    fail "shim died during the idle window"
fi
if kill -0 "${container_pid:-0}" 2>/dev/null; then
    pass "container pid $container_pid survived the idle window"
else
    fail "container died during the idle window"
fi

"$bin" inspect persist --json >"$work/inspect-after.json" 2>/dev/null
after_pid=$(sed -n 's/.*"pid": \([0-9]*\).*/\1/p' "$work/inspect-after.json" | head -1)
after_started=$(sed -n 's/.*"started_at": \([0-9]*\).*/\1/p' "$work/inspect-after.json" | head -1)
after_restarts=$(sed -n 's/.*"restart_count": \([0-9]*\).*/\1/p' "$work/inspect-after.json" | head -1)
if [[ $after_pid == "$container_pid" && $after_started == "$started_at" ]]; then
    pass "state kept the same pid and started_at"
else
    fail "state changed: pid $container_pid -> ${after_pid:-missing}, started_at $started_at -> ${after_started:-missing}"
fi
if [[ ${after_restarts:-missing} == "0" ]]; then
    pass "restart_count stayed 0 (no restart hid a crash)"
else
    fail "restart_count is ${after_restarts:-missing}"
fi

if "$bin" ps -a 2>/dev/null | grep -q 'persist'; then
    pass "ps still lists the container"
else
    fail "ps no longer lists the container"
fi

exec_out=$("$bin" exec persist sh -c 'echo persist-exec-ok' 2>&1)
if [[ $exec_out == *persist-exec-ok* ]]; then
    pass "exec still works after the idle window"
else
    fail "exec after the idle window: $exec_out"
fi

log_out=$("$bin" logs persist 2>/dev/null)
if [[ $log_out == *persist-alive* ]]; then
    pass "logs are intact"
else
    fail "logs lost the startup line"
fi

if [[ $failures -ne 0 ]]; then
    echo "persistence: $failures check(s) failed" >&2
    exit 1
fi
echo "persistence: all checks passed"
