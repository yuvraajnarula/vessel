#!/usr/bin/env bash
set -euo pipefail
curl -fsSL https://raw.githubusercontent.com/moby/profiles/main/seccomp/default.json -o /tmp/default.json
wc -c /tmp/default.json
head -30 /tmp/default.json
echo "== conditions =="
grep -n 'clone3\|"includes"\|"excludes"\|defaultErrnoRet' /tmp/default.json | head -80
