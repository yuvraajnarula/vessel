# 0009: OCI runtime interface

## Context

Task 3.10 exposes Vessel through the OCI runtime CLI so Docker, Podman and
containerd can drive it. The runtime layer already had the post-fork work:
namespaces, mounts, hooks, cgroups and the create/start pause FIFO. The OCI
binary must map an arbitrary `config.json` onto that layer without weakening
the isolation defaults established by ADR 0008.

## Decision

- **Thin binary, no daemon.** `vessel-oci` is a synchronous CLI over
  `vessel-runtime`; it does not use tokio and does not keep a detached monitor.
  `create` leaves the setup child (the parent of the container's PID 1) alive so
  it can reap PID 1. `state` derives `stopped` from PID liveness instead of
  waiting for a monitor to update a file.
- **Pause before pivot.** `create` opens the start FIFO before `pivot_root` and
  carries the descriptor into the payload. The init stub reports the payload PID
  over the ready pipe, then blocks on the FIFO. `start` writes to the other end
  and returns; the payload applies seccomp and execs the process.
- **Lifecycle hooks.** `createRuntime` runs on the host during create;
  `createContainer` runs in the child before pivot; `prestart` runs on the host
  at start; `startContainer` runs in the child after mounts and before security;
  `poststart` and `poststop` run on the host and are best-effort. Hook `args`
  include argv[0], so the runtime replaces argv[0] rather than appending a
  duplicate. The state document for `createContainer` and `startContainer`
  reports `created`; `poststart` reports `running` and `poststop` reports
  `stopped`.
- **Rootfs propagation after pivot.** `linux.rootfsPropagation` is applied to
  `/` after `pivot_root`, not to the rootfs bind mount before it. The kernel
  rejects `pivot_root` when the new root is shared. The bind clone is made
  private first, so marking it shared cannot leak mounts back to the host.
- **Optional process.** OCI permits `create` without `process`. Vessel converts
  such a config with an inert placeholder, saves `hasProcess=false`, and makes
  `start` tear the container down and fail. This matches the OCI spec. The
  runtime-tools assertion for this case is inverted and is documented in
  `docs/COMPAT.md`.
- **Unsupported by design.** Host namespace inheritance and joining,
  user namespaces/UID mappings (phase 10), AppArmor profiles and SELinux labels
  are refused rather than silently ignored. Vessel always creates fresh
  namespaces, and its cgroup driver is cgroup v2 only.
- **Validation.** `tests/oci/run.sh` exercises the lifecycle, pid file, hooks and
  their order/state, read-only rootfs, user switching, capability sets, seccomp
  and cgroup cleanup as root. The external runtime-tools run and its counts live
  in `docs/COMPAT.md`.

## Consequences

- Containers are visible to OCI tooling without adopting runc's detached
  monitor model or its cgroup v1 assumptions.
- `startContainer` hooks must use container paths; `createContainer` hooks run
  before pivot and use host paths. This follows the OCI namespace semantics.
- Features that need userns, AppArmor or namespace joining remain unavailable
  until their phases; callers get a clear error instead of a partial setup.
- The external runtime-tools suite is not part of `make test-root`; it needs a
  runtime-tools checkout and a statically linked `runtimetest`.
