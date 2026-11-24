#!/usr/bin/env bash
# Compact briefing for an agent starting a session in this repository.
# Kept short on purpose: `make next-task` prints one task and its acceptance.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

roadmap=Roadmap.md
branch=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)
changed=$(git status --short 2>/dev/null | wc -l | tr -d ' ')

phase=$(awk '
    /^## Phase [0-9]+:/ { current = $0 }
    /^- \[ \]/ && current != "" && $0 !~ /\[deferred\]|\[skipped\]|\[stretch\]/ { print current; exit }
' "$roadmap")
if [[ -z "$phase" ]]; then
    phase="all roadmap tasks are checked"
fi

echo "=== Vessel agent context ==="
echo "Branch: $branch"
echo "Status: $changed changed file(s)"
echo "Phase:  $phase"
echo
echo "Next tasks:"
awk -v phase="$phase" '
    $0 == phase { inside = 1; next }
    inside && /^## / { exit }
    inside && /^- \[ \]/ && $0 !~ /\[deferred\]|\[skipped\]|\[stretch\]/ { print "  " $0 }
' "$roadmap" | head -n 8
echo
echo "Acceptance:"
awk -v phase="$phase" '
    $0 == phase { inside = 1; next }
    inside && /^## / { exit }
    inside && /^\*\*Acceptance:\*\*/ { acc = 1; next }
    acc && /^```/ { if (block) exit; block = 1; next }
    acc && block { print "  " $0 }
' "$roadmap" | head -n 20
echo

if [[ -x target/debug/vessel ]]; then
    doctor=$(target/debug/vessel doctor --json 2>/dev/null || true)
    if [[ -n "$doctor" ]] && jq -e . >/dev/null 2>&1 <<<"$doctor"; then
        summary=$(jq -r '.summary | "ok=\(.ok) warnings=\(.warnings) failures=\(.failures)"' <<<"$doctor")
        echo "Doctor: $summary"
    else
        echo "Doctor: unavailable"
    fi
else
    echo "Doctor: binary not built"
fi

ignored=$(grep -r --include='*.rs' -l '^#\[ignore\]' crates 2>/dev/null | wc -l | tr -d ' ' || true)
echo "Ignored test files: $ignored (root-only; run 'make test-root')"

if [[ "${VESSEL_AGENT_CONTEXT_TESTS:-1}" != "0" ]]; then
    test_output=$(timeout 180 cargo test --workspace --quiet 2>&1 || true)
    test_tail=$(tail -n 3 <<<"$test_output")
    echo "Tests: $test_tail"
fi
