#!/usr/bin/env bash
# Generate docs/CODEMAP.md from cargo metadata and crate-level docs.
# Deterministic: the same source tree always produces the same output.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

metadata=$(cargo metadata --no-deps --format-version 1)

echo "# Vessel code map"
echo

for name in vessel-core vessel-image vessel-runtime vessel-engine vessel vessel-oci vessel-shim vessel-compat vessel-mcp; do
    manifest=$(jq -r --arg name "$name" \
        '.packages[] | select(.name == $name) | .manifest_path' <<<"$metadata")
    dir=$(dirname "$manifest")
    echo "## $name"
    echo
    root_doc=""
    if [[ -f "$dir/src/lib.rs" ]]; then
        root_doc=$(sed -n 's|^//! \{0,1\}||p' "$dir/src/lib.rs" | head -n 1)
    fi
    if [[ -n "$root_doc" ]]; then
        echo "$root_doc"
    else
        echo "_No crate-level documentation yet._"
    fi
    echo
done
