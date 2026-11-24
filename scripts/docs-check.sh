#!/usr/bin/env bash
# Verify that generated documentation matches the source tree without writing
# into the repository. Run by `make docs-check`.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

bash scripts/codemap.sh >"$tmp/CODEMAP.md"
bash scripts/state.sh >"$tmp/STATE.md"

status=0
if ! diff -u docs/CODEMAP.md "$tmp/CODEMAP.md"; then
    echo "docs/CODEMAP.md is out of date; run 'make codemap'" >&2
    status=1
fi
if ! diff -u docs/STATE.md "$tmp/STATE.md"; then
    echo "docs/STATE.md is out of date; run 'make state'" >&2
    status=1
fi
if [[ $status -eq 0 ]]; then
    echo "generated docs are up to date"
fi
exit $status
