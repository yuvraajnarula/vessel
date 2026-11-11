#!/usr/bin/env bash
set -euo pipefail
cd /tmp/runtime-tools
count=0
fail=0
while IFS= read -r file; do
    out=${file%.go}.t
    if ! /tmp/go/bin/go build -o "$out" "$file"; then
        echo "FAILED: $file" >&2
        fail=$((fail + 1))
    fi
    count=$((count + 1))
done < <(find validation -mindepth 2 -name '*.go' -not -path 'validation/util/*')
echo "built $count test binaries ($fail failed)"
