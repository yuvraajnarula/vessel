#!/usr/bin/env bash
# Rough token count for agent-facing output. This is intentionally dependency
# free: it counts whitespace-separated words, which tracks JSON token counts
# closely enough for the roadmap budgets.
set -euo pipefail
wc -w | tr -d ' '
