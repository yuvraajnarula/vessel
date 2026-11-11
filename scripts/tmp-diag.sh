#!/usr/bin/env bash
set -uo pipefail
sed -n '1,80p' /tmp/rt-linux_rootfs_propagation.out
echo "===CGROUPS==="
for d in /sys/fs/cgroup/vessel/*/; do
    [[ -d "$d" ]] || continue
    echo "-- $d"
    cat "$d/cgroup.procs" 2>/dev/null || true
done
echo "===PIDFILE-TEST==="
sed -n '60,140p' /tmp/runtime-tools/validation/pidfile/pidfile.go
