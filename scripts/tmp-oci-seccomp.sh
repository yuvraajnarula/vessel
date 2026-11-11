#!/usr/bin/env bash
set -euo pipefail
ROOT=/var/lib/vessel-test/oci
BUNDLE=/tmp/vessel-oci-bundle
BIN=/home/yuvraaj/vessel/target/debug/vessel-oci

rm -rf "$ROOT" "$BUNDLE"
mkdir -p "$ROOT"
WITH_SECCOMP=1 python3 /home/yuvraaj/vessel/scripts/tmp-make-bundle.py "$BUNDLE" /var/lib/vessel-test/images/alpine/rootfs /bin/sh -c 'grep -E "^(Seccomp|Seccomp_filters):" /proc/self/status; unshare -m true; echo unshare-m-rc=$?; unshare -U true; echo unshare-U-rc=$?'

"$BIN" --root "$ROOT" create --bundle "$BUNDLE" sec1
"$BIN" --root "$ROOT" start sec1
sleep 1
"$BIN" --root "$ROOT" state sec1
"$BIN" --root "$ROOT" delete sec1
