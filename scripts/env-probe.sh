#!/usr/bin/env bash
set -u
echo "== kernel =="; uname -r
echo "== landlock abi =="; ls /sys/kernel/security 2>/dev/null || true
cat /proc/sys/kernel/landlock_restrict_self 2>/dev/null || true
echo "== tools =="
for t in go docker podman runc crun oci-runtime-tool cargo rustc jq; do
  printf '%s: ' "$t"; command -v "$t" || echo missing
done
echo "== cargo registry cache =="
ls ~/.cargo/registry/src/*/ 2>/dev/null | grep -E '^(seccompiler|oci-spec|landlock|syscalls|serde|rustix)-' | sort -u || true
echo "== git status =="
cd /home/yuvraaj/vessel && git status --short
echo "== cgroup =="
cat /sys/fs/cgroup/cgroup.controllers
echo "== proc dirs =="
ls -ld /proc/scsi /proc/asound /proc/bus /proc/fs /proc/irq /proc/sys /proc/sysrq-trigger /proc/kcore 2>&1 || true
