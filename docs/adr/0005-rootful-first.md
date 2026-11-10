# 0005: Rootful first, rootless designed in

## Context

Roadmap decision gate DG1 asks whether to build rootful first or pivot to a
rootless engine. Rootless is the stronger security boundary, but cgroups,
networking, overlay storage and the daemon are all needed first to make the
engine useful, and each is harder to bring up rootless.

## Decision

DG1 was put to the user on 2026-11-10; the user chose **rootful-first** as the
roadmap plans. Phases 1-9 run as root. Phase 10 implements the per-user
rootless daemon. Every path, mount and policy decision must preserve a rootless
option: prefer bind mounts over `mknod` for devices, keep runtime paths
configurable, and do not assume uid 0 in policy types.

## Consequences

- The roadmap order stands; phase 2 starts with the workspace and cgroups.
- Rootless remains a first-class target, not a rewrite. Phase 10 re-diagnoses
  user namespaces rather than assuming the old WSL2 failure.
- Security-sensitive defaults (capabilities, seccomp, policy) still land in
  phase 3 and are not deferred to phase 10.
