#!/usr/bin/env bash
set -euo pipefail
ROOT=/var/lib/vessel-test/oci
BUNDLE=/tmp/vessel-oci-hooks
BIN=/home/yuvraaj/vessel/target/debug/vessel-oci

rm -rf "$ROOT" "$BUNDLE"
mkdir -p "$ROOT"
WITH_HOOKS=1 python3 /home/yuvraaj/vessel/scripts/tmp-make-bundle.py "$BUNDLE" /var/lib/vessel-test/images/alpine/rootfs /bin/true

"$BIN" --root "$ROOT" create --bundle "$BUNDLE" hooks1
"$BIN" --root "$ROOT" start hooks1
sleep 1
"$BIN" --root "$ROOT" state hooks1
"$BIN" --root "$ROOT" delete hooks1
echo "=== output"
cat "$BUNDLE/output" || true
