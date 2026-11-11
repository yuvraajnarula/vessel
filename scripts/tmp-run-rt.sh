#!/usr/bin/env bash
set -uo pipefail
cd /tmp/runtime-tools
export RUNTIME=/home/yuvraaj/vessel/target/debug/vessel-oci
export VESSEL_LOG=error
rm -rf /run/vessel-oci
tests=("$@")
if [[ ${#tests[@]} -eq 0 ]]; then
    tests=(
        validation/create/create.t
    )
fi
for test in "${tests[@]}"; do
    name=$(basename "$test" .t)
    out="/tmp/rt-${name}.out"
    echo "===== $test"
    timeout 120 "$test" >"$out" 2>&1
    rc=$?
    ok=$(grep -c '^ok ' "$out" || true)
    bad=$(grep -c '^not ok' "$out" || true)
    skip=$(grep -c '# SKIP' "$out" || true)
    echo "exit=$rc ok=$ok fail=$bad skip=$skip"
    if [[ $bad -gt 0 ]]; then
        grep -n '^not ok' "$out" | head -20
    fi
done
echo "===== leftover cgroups"
find /sys/fs/cgroup/vessel -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null || true
