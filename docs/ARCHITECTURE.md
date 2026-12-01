# Architecture

This is the short version. The generated crate map is in
[`CODEMAP.md`](CODEMAP.md); decisions and their rationale are in
[`adr/`](adr/); known gaps are in [`STATE.md`](STATE.md).

## Process model

```text
vessel CLI
  ├─ foreground: owns the container in-process
  └─ -d / API: vesseld (daemon) ── vessel-engine ── vessel-runtime
                                      │                 └─ namespaces, cgroups, seccomp, landlock
                                      ├─ vessel-shim (per container: stdio, logs, sessions)
                                      └─ vessel-oci  (OCI runtime: create/start/state/kill/delete)

vessel-compat  Docker Engine API gateway ── vessel-engine
vessel-mcp     MCP stdio server for agents ── vessel CLI / daemon
```

The CLI is synchronous. `vessel-runtime` and `vessel-shim` are synchronous and
single-threaded; tokio is limited to `vesseld`, `vessel-compat` and `vessel-mcp`.
The daemon never calls raw `fork()`; it starts helper binaries with
`std::process::Command`. Child setup code reports errors to the parent through a
close-on-exec pipe and then calls `libc::_exit`.

Foreground `vessel run` owns its container in-process. Daemon containers are
supervised by `vessel-shim`, which owns stdio, logs, sessions and events.
`ps`, `inspect` and `rm` read the durable state store directly, so they also see
foreground containers.

## State and images

- **State:** a durable JSON store under the data root, with a versioned schema
  and a documented migration path. There is no database (ADR 0007).
- **Images:** content-addressed blobs plus per-image layer snapshots. A
  per-container overlayfs mounts the image layers read-only and a writable upper
  layer. Unpacking is bounded and treated as hostile input.
- **Build plans:** the `--auto-generate` path emits a versioned, schema-validated
  JSON plan. It is data, never shell; see ADR 0016/0019.

## Networking

- The default bridge uses `ip`/`nft` on the host. Rootless mode supports the
  default slirp bridge; user-defined networks are rejected in rootless mode.
- `.vessel.local` names resolve from persisted network state
  (`vessel network dns`) and appear as FQDN aliases in the generated
  `/etc/hosts`.
- Phase 18 runs an HTTPS reverse proxy in the daemon (tokio/rustls) with a local
  CA. The proxy CA key is not visible inside containers.

## Security boundary

Container processes are untrusted. The default profile and opt-in hardening
cover:

- Linux namespaces (UTS, PID, mount, IPC, network and cgroup; user in rootless
  mode, with a private time namespace on request);
- cgroup v2 limits with a separate subtree per container;
- Docker's default seccomp profile and `no_new_privs`;
- Docker's default 14-capability set, with `--cap-add`/`--cap-drop` overrides;
- masked and read-only `/proc` and `/sys` paths;
- `--read-only` and `--landlock` as opt-in hardening;
- a minimal device set (never host `devtmpfs`).

The policy layer (`vessel-core::policy`) maps principals and profiles to
allowed mounts, capabilities, network modes, isolation levels and audit rules.
The agent profile is the default for untrusted code until stronger isolation
lands. Rootless mode reduces host privilege but is not a sandbox for hostile
code; see [`threat-model.md`](threat-model.md).

The planned T3 isolation ladder delegates to existing OCI runtimes (`runsc`,
`kata-runtime`) through a runtime-handler seam. It is not implemented yet; the
stage gates and sequencing are in [`T3-FUNNEL.md`](T3-FUNNEL.md) (ADR 0020).

## Observability and agents

- Every command supports `--json`; stdout carries data, stderr carries logs.
- Errors use stable `E_*` codes and the shape
  `{"error":{"code","message","details","hint","next_steps"}}`.
- `vessel overview`, `guide`, `commands`, `schema` and `explain` are the agent
  entry points. `vessel-mcp` exposes the same surface over MCP.
- Container output is untrusted data. Agent-facing output labels it and never
  follows instructions found in logs, environment values or container files.

## Compatibility surfaces

- `vessel-oci` implements the OCI runtime interface used by the engine and by
  external callers.
- `vessel-compat` implements the Docker Engine API subset documented in
  [`COMPAT.md`](COMPAT.md).
- The `--json` shapes, error codes and build-plan schema are public contracts;
  breaking them needs a changelog entry and an API version bump.

## Extension points

- **Isolation backends (planned):** `native`, `gvisor`, `kata`, behind the
  runtime-handler seam. Default-off; a missing handler fails rather than falling
  back to `native`.
- **Kubernetes (planned):** a containerd shim v2, not a CRI server. Pod
  namespace joining needs its own ADR and policy gate.
- **Image builder:** native and deterministic; external BuildKit is not used.
