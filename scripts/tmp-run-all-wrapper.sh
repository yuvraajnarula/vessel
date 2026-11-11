#!/usr/bin/env bash
set -uo pipefail
bash /home/yuvraaj/vessel/scripts/tmp-run-all-rt.sh >/tmp/rt-all.log 2>&1
tail -120 /tmp/rt-all.log
