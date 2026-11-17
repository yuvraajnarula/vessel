# Architecture decision records

One file per decision: `NNNN-title.md` with context, decision and consequences.
Keep entries short. Number monotonically.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-make-and-bash-e2e.md) | Make plus a dependency-free bash e2e harness | Accepted |
| [0002](0002-pid1-init-stub.md) | PID 1 init stub with a double fork | Accepted |
| [0003](0003-child-error-pipe.md) | Child-to-parent error pipe | Accepted |
| [0004](0004-data-root-and-image-paths.md) | Data root and image name validation | Accepted |
| [0005](0005-rootful-first.md) | Rootful first, rootless designed in (DG1) | Accepted |
| [0006](0006-memory-limit-disables-swap.md) | A memory limit disables swap by default | Accepted |
| [0007](0007-state-store-and-cgroup-driver.md) | JSON state store and the cgroupfs driver | Accepted |
| [0008](0008-isolation-and-security-defaults.md) | Isolation and security defaults | Accepted |
| [0009](0009-oci-runtime-interface.md) | OCI runtime interface | Accepted |
| [0010](0010-image-store-and-overlayfs.md) | Image store and per-container overlayfs | Accepted |
| [0011](0011-daemon-shim-supervision.md) | Daemon plus one shim per container | Accepted |
| [0012](0012-network-backend-and-container-netns.md) | Network backend boundary and container network namespaces | Accepted |
| [0013](0013-compose-via-docker-gateway.md) | Use Docker Compose through the compatibility gateway | Accepted |
| [0014](0014-rootless-single-id-bootstrap.md) | Rootless single-ID bootstrap before cgroup delegation | Accepted |
| [0015](0015-rootless-cgroups-and-usermode-networking.md) | Rootless cgroups and host-side usermode networking | Accepted |
