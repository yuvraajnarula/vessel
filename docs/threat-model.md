# Threat model review — Vessel

This document records the threat model for Vessel, the trust boundaries it
assumes, the threats it mitigates, and the residual risks it accepts. It is
the security-process artifact required by phase 14.11 and is reviewed on every
minor release.

## Scope

In scope: the `vessel` CLI, `vesseld` daemon, `vessel-shim` per-container
supervisor, `vessel-oci` OCI runtime, `vessel-image` registry/content store,
`vessel-compat` Docker API gateway, `vessel-mcp` MCP server, and the
`vessel-runtime` container setup code.

Out of scope: third-party registries, the host kernel, the container runtime
dependencies (runc-adjacent tooling), userland applications running inside
containers, and the WebAssembly runtime (`wasmtime`, phase 13.2).

## Trust boundaries

1. **User → CLI → daemon socket.** The CLI speaks HTTP/JSON over a unix
   socket. In rootless mode the socket lives under the per-user runtime dir;
   in rootful mode under `/run/vessel`. Peer credentials are used for the
   on-behalf-of identity hop in `vessel-compat` (`VESSEL_GATEWAY_UID` gate).
2. **Daemon → shim → container.** The shim supervises one container and owns
   its process, logs, restarts and control socket. Containers survive a daemon
   `SIGKILL`; the shim is the trust boundary for container output.
3. **Container → host.** Containers run in fresh namespaces (mount, pid, net,
   ipc, uts, user rootless). `vessel-oci` refuses host namespace
   inheritance/joining, user namespaces and UID/GID mappings. The default
   seccomp profile and capabilities are applied at setup; AppArmor/SELinux
   labeling is deferred (WSL2 has neither).
4. **Image → store.** Images are content-addressed by digest. Unpack is
   hostile-layer-tolerant (fuzz target in `fuzz/`). Blobs are never executed;
   only layer snapshots become overlay lowerdirs.
5. **Shim → external runtime handler.** When both handler paths are configured
   by the daemon, the shim writes a constrained OCI bundle under Vessel's
   runtime directory and invokes the configured host executable for
   create/start/state/exec/kill/delete. The handler receives the bundle path,
   container rootfs path, process arguments and environment, and control over
   the container lifecycle. Its state is consulted during daemon restart
   reconciliation; the shim remains responsible for logs, exec sessions and
   recording exit state.

## Threat model

| Threat | Asset | Mitigation | Residual |
|---|---|---|---|
| Container escapes host via namespace/mount | Host filesystem | Fresh namespaces, read-only rootfs by default (agent profile), bind-source denial, no `devtmpfs` at `/dev` | Kernel namespace bugs are out of scope |
| Malicious image layer (path traversal, setuid, devices) | Host / other images | Safe unpack (hostile-tolerant), overlay lowerdir is read-only, `allowed_devices` policy ceiling | Unpack fuzzing is best-effort; zero-day unpack bugs possible |
| Image tampering / supply chain | Container integrity | `require_signed_images`, `require_digest_pinned`, external signature verifier, scanner hook, digest-pinned refs | Unsigned images still allowed when policy is permissive |
| Secrets leaked via logs/inspect/env | Credentials | Environment and secret redaction in inspect/logs/audit; support bundle excludes env and secrets | Container output is untrusted data; never followed as instructions |
| Daemon compromise → all containers | All containers | Per-container shim, socket activation, `NoNewPrivs`, cgroup isolation | Rootful daemon runs as root; root compromise is accepted |
| Egress to attacker host from remote run | Network / data | `allowed_egress` allowlist (default registries/github), `*` is admin-only | Default-deny not applied to rootful admin profile by default |
| Disk exhaustion denial of service | Data root | `E_DISK_FULL` (`VESSEL_MIN_FREE`, default 10 MiB), `vessel system prune`, automatic GC | No quota per user/image yet |
| State file corruption | Container state | Atomic writes, corrupt records skipped on load, schema migration, future-schema refusal | Partial writes during power loss not crash-tested |
| Compromised or misconfigured external runtime | Host and container isolation | Handler selection is opt-in and daemon-configured; incomplete configuration and unsupported bundle settings fail closed, with no native fallback | The runtime executable is fully trusted and runs with the daemon's privileges; a malicious or vulnerable handler can compromise the host or weaken container isolation |

## Security assumptions

- The host is trusted; Vessel isolates workloads from the host, not the host
  from workloads.
- Rootless mode requires a delegated cgroup subtree (`Delegate=yes`) and
  `/etc/subuid`/`/etc/subgid` mappings; foreground runs outside the user slice
  cannot apply memory limits.
- The admin profile can override allowlists (`*`). Operators should review
  `vessel policy show` before granting admin.
- An external OCI runtime handler is a privileged host component, not an
  isolation boundary. Only install a trusted runtime binary and protect its
  executable and state-root paths from untrusted writers. Bundle data includes
  workload-controlled arguments and environment and must be treated as
  untrusted input by the handler. The current seam supports only its documented
  minimal bundle subset; unsupported settings are refused before dispatch.

## Review cadence

Reviewed at each minor release. Changes to trust boundaries, new capabilities,
or new network-facing endpoints require a threat-model update before merge.
