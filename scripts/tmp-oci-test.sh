#!/usr/bin/env bash
set -euo pipefail
ROOT=/var/lib/vessel-test/oci
BUNDLE=/tmp/vessel-oci-bundle
BIN=/home/yuvraaj/vessel/target/debug/vessel-oci

rm -rf "$ROOT" "$BUNDLE"
mkdir -p "$ROOT"
python3 /home/yuvraaj/vessel/scripts/tmp-make-bundle.py "$BUNDLE" /var/lib/vessel-test/images/alpine/rootfs /bin/sh -c 'echo oci-ok; id -u; grep -E "^(CapEff|NoNewPrivs|Seccomp):" /proc/self/status; ip link'

echo "== create"
"$BIN" --root "$ROOT" create --bundle "$BUNDLE" --pid-file "$ROOT/pid" test1
echo "== state created"
"$BIN" --root "$ROOT" state test1
echo "== pid $(cat "$ROOT/pid")"
echo "== start"
"$BIN" --root "$ROOT" start test1
echo "== state running?"
"$BIN" --root "$ROOT" state test1
sleep 1
echo "== state after exit"
"$BIN" --root "$ROOT" state test1
echo "== delete"
"$BIN" --root "$ROOT" delete test1
echo "== cgroups"
ls /sys/fs/cgroup/vessel/ || true
cat /sys/fs/cgroup/vessel/cgroup.procs
