# 0014: Rootless single-ID bootstrap before cgroup delegation

## Status

Accepted for Phase 10.2; the cgroup limitation was superseded by ADR 0015 and
Phase 10.5 (2026-11-17).

## Context

The WSL2 user can create a user namespace, but the current systemd user service
does not delegate a writable cgroup subtree. A rootless run with no resource
limits therefore cannot create or join a per-container cgroup. The first
single-ID mapping run also showed that `PR_SET_DUMPABLE=0` must happen after
writing the user namespace maps, or proc mapping files can reject the write.

## Decision

- Support a single uid/gid mapping where container ID 0 maps to the invoking
  host uid/gid. Do not imply that other image file owners are mapped.
- Apply `PR_SET_DUMPABLE=0` after writing `setgroups`, `uid_map`, and `gid_map`.
- Until systemd delegation is implemented, unlimited rootless runs omit the
  per-container cgroup path. A run requesting resource limits still requires
  cgroup creation and fails if delegation does not permit it.
- Keep unmapped supplementary groups as the kernel's overflow group; report
  this as a known limitation pending broader UID/GID mapping work.

## Consequences

- Basic rootless execution can be validated independently of systemd cgroup
  delegation.
- Unlimited runs intentionally omit cgroup membership; Phase 10.5 (ADR 0015)
  added per-container cgroups and limits for the delegated user subtree.
- Multi-ID image ownership, supplementary group policy, rootless storage,
  networking, and daemon support were completed later in Phase 10.
