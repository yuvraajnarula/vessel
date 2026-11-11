#!/usr/bin/env bash
set -uo pipefail
for pid in 21787 21789 26970 26972; do
    if [[ -d /proc/$pid ]]; then
        echo "=== $pid $(cat /proc/$pid/comm) ppid=$(awk '{print $4}' /proc/$pid/stat)"
        echo "wchan: $(cat /proc/$pid/wchan 2>/dev/null)"
        cat /proc/$pid/status | grep -E 'State|Uid|Gid|NSpid|Seccomp'
        echo "fds:"
        ls -l /proc/$pid/fd 2>/dev/null
        echo "stack:"
        cat /proc/$pid/stack 2>/dev/null | head -10
    fi
done
echo "=== parent 21570 / 26749"
ps -o pid,ppid,stat,cmd -p 21570,26749 2>/dev/null
