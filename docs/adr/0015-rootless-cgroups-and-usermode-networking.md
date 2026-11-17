# 0015: Rootless cgroups and host-side usermode networking

## Status

Accepted for Phase 10.5 and 10.6.

## Context

Rootless containers need a writable cgroup subtree and a network path that does
not require root. Two constraints shaped the implementation:

- The cgroup subtree is delegated by `systemd --user`. A process already inside
  the delegated subtree can create child cgroups and write `memory.max`/`pids.max`.
  A process outside it (for example the Windows-interop WSL2 shell in `/`) cannot
  migrate itself in.
- A usermode network helper started inside the container's network namespace
  binds its "host" sockets in that namespace, so published ports are not
  reachable from the real host. `slirp4netns` 1.0.1, the version in Ubuntu 22.04,
  also has no `--port` flag. Finally, `PR_SET_DUMPABLE=0` makes
  `/proc/<pid>/ns/net` inaccessible to a same-uid helper.

## Decision

- Run `vesseld` as a `systemd --user` service with `Delegate=yes`; create
  per-container cgroups under `user@<uid>.service/<id>` and apply memory/pids
  limits there. `vessel doctor` reports the delegated controllers.
- Use the existing netns gate for rootless bridge runs. The setup child pauses
  after creating its network namespace; the supervisor starts
  `slirp4netns`/`pasta` in the **host** network namespace against the child PID,
  waits for slirp's ready fd, and only then releases the gate.
- Publish ports through the slirp4netns JSON API (`add_hostfwd`) after startup.
  Stop the helper with the container and arm `PR_SET_PDEATHSIG` so a crashed
  supervisor cannot leave it behind.
- Keep the setup child dumpable until the helper has opened
  `/proc/<pid>/ns/net`, then set `PR_SET_DUMPABLE=0` before mounts and payload
  execution.
- Prefer `slirp4netns`; keep `pasta` as the fallback when available.

## Consequences

- Rootless `-p host:container` works from the host and through WSL2's Windows
  localhost forwarding.
- Rootless cgroup limits work for containers started through the user daemon or
  a shell inside the delegated subtree. Foreground runs from an interop shell in
  the root cgroup still fail with `E_CGROUP`; use `-d` or enter the user slice.
- The helper's lifetime is tied to the shim/supervisor. Rootless user-defined
  networks are not supported; only the default slirp bridge is.
- The slirp API is version-specific. Pasta port publishing is implemented but
  was not verifiable on this host because `passt` is unavailable.
