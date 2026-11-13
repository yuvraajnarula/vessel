# 0011: Daemon plus one shim per container

## Context

Phases 1-4 run containers as children of the foreground CLI. That is enough to
prove the runtime, but a container dies with the terminal and no process can
answer `logs`, `stop` or `events` while it runs. Phase 5 needs background
containers that survive a CLI exit and a daemon crash, a durable lifecycle
history, and restart policies without turning the daemon into an async
container runtime.

## Decision

- `vesseld` owns the API, the durable state store and reconciliation. It never
  creates containers: it writes a run request into the data root and starts
  `vessel-shim` with `std::process::Command`.
- One shim supervises one container. It calls `vessel-engine`'s
  prepare/start/wait phases, captures stdout/stderr, serves a per-container
  control socket, records `state.json`, appends events, and applies the restart
  policy with exponential backoff. It is synchronous, single-threaded and uses
  `poll(2)`; no tokio and no threads.
- The daemon spawns shims with the container marked detached, which suppresses
  the parent-death signal. A shim crash therefore does not kill its container;
  the next daemon reconciliation sees a running process it does not own and, if
  the process really disappeared, marks the record `dead`.
- The engine is split into `prepare` (record, overlay, cgroup, spec), `start`
  (fork and record `running`) and `Running::wait`/`try_wait` (final state and
  cgroup cleanup). Foreground `vessel run` keeps the in-process path; the shim
  uses the same phases, so there is one implementation of the lifecycle.
- Lifecycle events are an append-only NDJSON log under
  `<data-root>/events/events.ndjson` with a monotonic `seq` kept beside it.
  Writers serialise on `flock`. `GET /v1/events?since=<seq>` replays and
  optionally follows.
- Container output is written by the shim as JSON lines
  `{time, stream, text}` with size-capped rotation. The API streams the same
  lines, so `--json` needs no second representation.
- `vesseld` listens on `/run/vessel/vessel.sock` (mode 0660, group `vessel`),
  versioned under `/v1`. It also accepts a socket passed by systemd through
  `LISTEN_FDS`. It exits after an idle period unless a container is running or
  has a restart policy.
- Phase 5 admission is minimal: socket permissions are the authentication,
  peer credentials are logged, and `--privileged` is denied unless
  `VESSEL_ALLOW_PRIVILEGED=1`.

## Consequences

- `kill -9 vesseld` leaves containers running; the next client starts a fresh
  daemon and state is unchanged. `systemctl stop vesseld` uses
  `KillMode=process` for the same reason.
- `ps`, `inspect` and `rm` still read the store directly, so they work while the
  daemon is down and the unprivileged e2e suite does not need a daemon.
- Exec, attach and TTY resize, plus the full admission policy, remain for phase
  6/9. Foreground `run` still owns its container in-process instead of streaming
  through the API.
- The event log grows without bound until phase 14 adds rotation.
