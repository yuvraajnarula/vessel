#!/usr/bin/env bash
set -uo pipefail
# Kill any orphaned vessel containers left by validation runs.
for pid in $(pgrep -f 'vessel-oci create' || true); do
    echo "killing $pid"
    kill -9 "$pid" 2>/dev/null || true
done
sleep 1
# Kill any remaining vessel-init processes.
for pid in $(pgrep -x vessel-init || true); do
    echo "killing init $pid"
    kill -9 "$pid" 2>/dev/null || true
done
sleep 1
rm -rf /run/vessel-oci
for d in /sys/fs/cgroup/vessel/*/; do
    [[ -d "$d" ]] || continue
    echo "removing cgroup $d"
    rmdir "$d" 2>/dev/null || {
        cat "$d/cgroup.procs" 2>/dev/null || true
        rmdir "$d" 2>/dev/null || true
    }
done
echo "remaining:"
ls -d /sys/fs/cgroup/vessel/*/ 2>/dev/null || true
