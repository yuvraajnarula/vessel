#!/usr/bin/env bash
# Phase 14.7 failure and fault-injection checks. Root-only and isolated from
# the developer's real Vessel state. Run with `make test-fault`.
set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}
daemon_bin=${VESSELD_BIN:-"$repo_root/target/debug/vesseld"}
shim_bin=${VESSEL_SHIM_BIN:-"$repo_root/target/debug/vessel-shim"}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}

if [[ $(id -u) -ne 0 ]]; then
    echo "fault: must run as root (use 'make test-fault')" >&2
    exit 1
fi
for binary in "$bin" "$daemon_bin" "$shim_bin"; do
    if [[ ! -x $binary ]]; then
        echo "fault: missing binary $binary (run 'cargo build' first)" >&2
        exit 1
    fi
done
if [[ ! -d $test_root/images/alpine/rootfs ]]; then
    echo "fault: missing alpine rootfs at $test_root/images/alpine/rootfs" >&2
    exit 1
fi

work=$(mktemp -d /tmp/vessel-fault.XXXXXX)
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
    "$bin" daemon stop >/dev/null 2>&1 || true
    if [[ -f $VESSEL_RUNTIME_DIR/vesseld.pid ]]; then
        kill -9 "$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid")" 2>/dev/null || true
    fi
    for state in "$VESSEL_ROOT"/containers/*/state.json; do
        [[ -f $state ]] || continue
        id=$(basename "$(dirname "$state")")
        pid=$(sed -n 's/.*"pid": \([0-9]*\).*/\1/p' "$state" | head -1)
        [[ -n ${pid:-} ]] && kill -9 "$pid" 2>/dev/null || true
        pkill -9 -f "vessel-shim.*--id $id" 2>/dev/null || true
    done
    rm -rf "$work"
}
trap cleanup EXIT

failures=0
pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; failures=$((failures + 1)); }

# 1. Disk-pressure enforcement refuses creates with E_DISK_FULL.
out=$(VESSEL_MIN_FREE=999999999999999 "$bin" run -d --json --name diskfull alpine true 2>&1)
rc=$?
if [[ $rc -ne 0 && $out == *E_DISK_FULL* ]]; then
    pass "disk-pressure refusal returns E_DISK_FULL"
else
    fail "disk pressure rc=$rc out=$out"
fi
# The fault env vars are inherited by the daemon the CLI auto-starts. Stop it
# so the next scenario starts a daemon with only its own fault injection.
"$bin" daemon stop >/dev/null 2>&1 || true

# 2. Injected write failure follows the same error path.
out=$(VESSEL_FAULT_WRITE_FAIL=1 "$bin" run -d --json --name faultwrite alpine true 2>&1)
rc=$?
if [[ $rc -ne 0 && $out == *E_DISK_FULL* ]]; then
    pass "injected state-write failure returns E_DISK_FULL"
else
    fail "write-fault rc=$rc out=$out"
fi
"$bin" daemon stop >/dev/null 2>&1 || true

# 3. Slow state writes must not corrupt or hang the create path.
start=$(date +%s)
VESSEL_FAULT_IO_DELAY_MS=250 "$bin" run -d --name slowdisk alpine true >/dev/null 2>&1
rc=$?
elapsed=$(( $(date +%s) - start ))
if [[ $rc -eq 0 && $elapsed -lt 15 ]]; then
    pass "slow disk (250ms state writes) still completes"
else
    fail "slow disk rc=$rc elapsed=${elapsed}s"
fi
"$bin" daemon stop >/dev/null 2>&1 || true

# 4. Kill the daemon while containers are running.
"$bin" daemon start >/dev/null 2>&1
"$bin" run -d --name survivor alpine sh -c 'sleep 120' >/dev/null 2>&1
pid_before=$("$bin" inspect survivor --json 2>/dev/null | sed -n 's/.*"pid": \([0-9]*\).*/\1/p' | head -1)
daemon_pid=$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid" 2>/dev/null || true)
[[ -n $daemon_pid ]] && kill -9 "$daemon_pid" 2>/dev/null
sleep 1
pid_after=$("$bin" inspect survivor --json 2>/dev/null | sed -n 's/.*"pid": \([0-9]*\).*/\1/p' | head -1)
if [[ -n $pid_before && $pid_before == "$pid_after" ]]; then
    pass "container survives a daemon SIGKILL"
else
    fail "container pid changed across daemon kill: '$pid_before' -> '$pid_after'"
fi

# 5. Random daemon kills during churn must leave parseable state.
churn_ok=1
"$bin" daemon start >/dev/null 2>&1
for i in 1 2 3; do
    "$bin" run -d --rm --name "churn-$i" alpine sh -c 'sleep 1' >/dev/null 2>&1 &
    sleep "0.$(( (RANDOM % 3) + 1 ))"
    daemon_pid=$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid" 2>/dev/null || true)
    [[ -n $daemon_pid ]] && kill -9 "$daemon_pid" 2>/dev/null
    wait 2>/dev/null
    if ! "$bin" ps -a --json >/dev/null 2>&1; then
        churn_ok=0
    fi
    "$bin" daemon start >/dev/null 2>&1
done
if [[ $churn_ok -eq 1 ]]; then
    pass "state stays parseable across random daemon kills"
else
    fail "ps failed after a random daemon kill"
fi

# 6. Killing a shim leaves a readable record instead of a corrupt one.
"$bin" daemon start >/dev/null 2>&1
"$bin" run -d --name shimkill alpine sleep 60 >/dev/null 2>&1
shim_container=$("$bin" inspect shimkill --json 2>/dev/null | sed -n 's/.*"id": "\([0-9a-f]*\)".*/\1/p' | head -1)
shim_pid=""
if [[ -n $shim_container ]]; then
    shim_pid=$(pgrep -f "vessel-shim.*--id $shim_container" | head -1)
fi
[[ -n $shim_pid ]] && kill -9 "$shim_pid" 2>/dev/null
sleep 1
"$bin" daemon start >/dev/null 2>&1
if "$bin" inspect shimkill --json >/dev/null 2>&1; then
    pass "record survives a shim SIGKILL"
else
    fail "inspect failed after shim kill"
fi
"$bin" rm -f shimkill >/dev/null 2>&1

# 7. ENOMEM/OOM still records oom_killed after the failure injection.
"$bin" daemon start >/dev/null 2>&1
"$bin" run -d --memory 8m --name oomfault alpine sh -c 'dd if=/dev/zero of=/dev/shm/balloon bs=1M count=64' >/dev/null 2>&1
oom_seen=0
for _ in $(seq 1 30); do
    if "$bin" inspect oomfault --json 2>/dev/null | grep -q '"oom_killed": true'; then
        oom_seen=1
        break
    fi
    sleep 0.2
done
if [[ $oom_seen -eq 1 ]]; then
    pass "OOM is detected after a memory-pressure failure"
else
    fail "oom_killed was not recorded"
fi

# 8. Junk temp files and corrupt records do not break listing.
"$bin" run -d --name junk alpine sh -c 'sleep 5' >/dev/null 2>&1
container_dir=$(ls -d "$VESSEL_ROOT"/containers/*/ | head -1)
[[ -n $container_dir ]] && printf 'garbage' > "$container_dir/.state.json.tmp.999.1"
mkdir -p "$VESSEL_ROOT/containers/$(printf 'a%.0s' $(seq 1 64))"
printf '{broken' > "$VESSEL_ROOT/containers/$(printf 'a%.0s' $(seq 1 64))/config.json"
if "$bin" ps -a --json >/dev/null 2>&1; then
    pass "corrupt records and temp files do not break ps"
else
    fail "ps broke on corrupt records"
fi

# 9. Remove what this run created.
"$bin" rm -f survivor oomfault junk slowdisk >/dev/null 2>&1

if [[ $failures -ne 0 ]]; then
    printf '\n%d fault check(s) failed\n' "$failures" >&2
    exit 1
fi
echo "all fault-injection checks passed"
