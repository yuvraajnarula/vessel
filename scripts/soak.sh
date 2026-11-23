#!/usr/bin/env bash
# Phase 14.7 churn soak. Starts and stops containers for SOAK_SECONDS while
# sampling daemon and shim RSS and file-descriptor counts. Exits non-zero when
# growth exceeds the configured thresholds.
#
#   sudo -E SOAK_SECONDS=86400 make soak      # nightly
#   sudo -E SOAK_SECONDS=60 make soak         # quick check
set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}
daemon_bin=${VESSELD_BIN:-"$repo_root/target/debug/vesseld"}
shim_bin=${VESSEL_SHIM_BIN:-"$repo_root/target/debug/vessel-shim"}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}
duration=${SOAK_SECONDS:-60}
warmup=${SOAK_WARMUP:-4}
max_rss_growth_kb=${MAX_RSS_GROWTH_KB:-65536}
max_fd_growth=${MAX_FD_GROWTH:-32}

if [[ $(id -u) -ne 0 ]]; then
    echo "soak: must run as root" >&2
    exit 1
fi
for binary in "$bin" "$daemon_bin" "$shim_bin"; do
    if [[ ! -x $binary ]]; then
        echo "soak: missing binary $binary" >&2
        exit 1
    fi
done
if [[ ! -d $test_root/images/alpine/rootfs ]]; then
    echo "soak: missing alpine rootfs at $test_root/images/alpine/rootfs" >&2
    exit 1
fi

work=$(mktemp -d /tmp/vessel-soak.XXXXXX)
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
    for state in "$VESSEL_ROOT"/containers/*/state.json; do
        [[ -f $state ]] || continue
        id=$(basename "$(dirname "$state")")
        pkill -9 -f "vessel-shim.*--id $id" 2>/dev/null || true
    done
    rm -rf "$work"
}
trap cleanup EXIT

rss_kb() {
    local pid=$1
    awk '/VmRSS/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0
}

fd_count() {
    local pid=$1
    find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l
}

shim_pids() {
    local state id
    for state in "$VESSEL_ROOT"/containers/*/state.json; do
        [[ -f $state ]] || continue
        id=$(basename "$(dirname "$state")")
        pgrep -f "vessel-shim.*--id $id" 2>/dev/null || true
    done
}

sample_shims() {
    local total_rss=0 total_fd=0 pid
    for pid in $(shim_pids); do
        total_rss=$((total_rss + $(rss_kb "$pid")))
        total_fd=$((total_fd + $(fd_count "$pid")))
    done
    echo "$total_rss $total_fd"
}

"$bin" daemon start >/dev/null 2>&1 || {
    echo "soak: daemon failed to start" >&2
    exit 1
}

# Warm up so caches and thread pools exist before the baseline sample.
for i in $(seq 1 "$warmup"); do
    "$bin" run -d --name "soak-warm-$i" alpine sleep 600 >/dev/null 2>&1 || true
done
sleep 2

daemon_pid=$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid" 2>/dev/null || true)
if [[ -z ${daemon_pid:-} ]]; then
    echo "soak: no daemon pid" >&2
    exit 1
fi

base_daemon_rss=$(rss_kb "$daemon_pid")
base_daemon_fd=$(fd_count "$daemon_pid")
read -r base_shim_rss base_shim_fd <<<"$(sample_shims)"

echo "soak: duration=${duration}s warmup=${warmup} containers"
echo "baseline daemon rss=${base_daemon_rss}KB fd=${base_daemon_fd} shims rss=${base_shim_rss}KB fd=${base_shim_fd}"

deadline=$(( $(date +%s) + duration ))
cycle=0
while [[ $(date +%s) -lt $deadline ]]; do
    cycle=$((cycle + 1))
    name="soak-$cycle"
    "$bin" run -d --rm --name "$name" alpine true >/dev/null 2>&1 || true
    sleep 0.1
    "$bin" stop "$name" >/dev/null 2>&1 || true
    if (( cycle % 20 == 0 )); then
        echo "soak: cycle=${cycle} daemon_rss=$(rss_kb "$daemon_pid")KB daemon_fd=$(fd_count "$daemon_pid")"
    fi
done

# Let shims and the daemon settle after the last cycle.
sleep 3
final_daemon_rss=$(rss_kb "$daemon_pid")
final_daemon_fd=$(fd_count "$daemon_pid")
read -r final_shim_rss final_shim_fd <<<"$(sample_shims)"

daemon_rss_growth=$((final_daemon_rss - base_daemon_rss))
daemon_fd_growth=$((final_daemon_fd - base_daemon_fd))
shim_rss_growth=$((final_shim_rss - base_shim_rss))
shim_fd_growth=$((final_shim_fd - base_shim_fd))

cat <<EOF
soak: cycles=${cycle}
daemon  rss ${base_daemon_rss}KB -> ${final_daemon_rss}KB (delta ${daemon_rss_growth}KB), fd ${base_daemon_fd} -> ${final_daemon_fd} (delta ${daemon_fd_growth})
shims   rss ${base_shim_rss}KB -> ${final_shim_rss}KB (delta ${shim_rss_growth}KB), fd ${base_shim_fd} -> ${final_shim_fd} (delta ${shim_fd_growth})
thresholds: rss delta <= ${max_rss_growth_kb}KB, fd delta <= ${max_fd_growth}
EOF

status=0
if (( daemon_rss_growth > max_rss_growth_kb || shim_rss_growth > max_rss_growth_kb )); then
    echo "soak: FAIL rss growth above threshold" >&2
    status=1
fi
if (( daemon_fd_growth > max_fd_growth || shim_fd_growth > max_fd_growth )); then
    echo "soak: FAIL fd growth above threshold" >&2
    status=1
fi
if [[ $status -eq 0 ]]; then
    echo "soak: PASS"
fi
exit $status
