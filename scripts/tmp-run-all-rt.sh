#!/usr/bin/env bash
set -uo pipefail
cd /tmp/runtime-tools
mapfile -t tests < <(find validation -mindepth 2 -maxdepth 2 -name '*.t' | sort)
echo "running ${#tests[@]} validation executables" >&2
exec bash /home/yuvraaj/vessel/scripts/tmp-run-rt.sh "${tests[@]}"
