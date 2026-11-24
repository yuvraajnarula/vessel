#!/usr/bin/env bash
# Print the first unchecked roadmap task with its phase acceptance checks.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

roadmap=Roadmap.md
phase=$(awk '
    /^## Phase [0-9]+:/ { current = $0 }
    /^- \[ \]/ && current != "" && $0 !~ /\[deferred\]|\[skipped\]|\[stretch\]/ { print current; exit }
' "$roadmap")
task=$(awk '
    /^- \[ \]/ && $0 !~ /\[deferred\]|\[skipped\]|\[stretch\]/ { print; exit }
' "$roadmap")

if [[ -z "$task" ]]; then
    echo "All roadmap tasks are checked."
    exit 0
fi

echo "Phase: $phase"
echo "Task:  ${task#- \[ \] }"
echo
echo "Acceptance:"
awk -v phase="$phase" '
    $0 == phase { inside = 1; next }
    inside && /^## / { exit }
    inside && /^\*\*Acceptance:\*\*/ { acc = 1; next }
    acc && /^```/ { if (block) exit; block = 1; next }
    acc && block { print }
' "$roadmap"
