# 0002: PID 1 init stub with a double fork

## Context

The old run path unshared a PID namespace and exec'd the payload directly. The
payload therefore was not PID 1; its first fork became PID 1, and when that
process exited every later fork failed with ENOMEM. PID 1 must also reap
orphans, because the kernel refuses to reap them for a dead namespace.

## Decision

After `unshare(CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNS)`, fork again. The
second child is PID 1: it performs the mounts and root switch, then forks the
payload and stays alive as a reaper. PID 1 forwards SIGTERM, SIGINT, SIGHUP and
SIGQUIT to the payload, reaps every child, and exits with the payload's status
(`128 + signal` when the payload was killed by a signal).

`--no-init` keeps the exec-directly mode: the payload becomes PID 1 and no
stub is present. This is an escape hatch, not the default.

## Consequences

- The P0 ENOMEM fork bug is gone.
- `ps` inside the container shows the stub as PID 1 and the payload as PID 2.
- The container has one extra tiny process; phase 12 can revisit `clone()`.
- Signal forwarding is best-effort: a signal that arrives before the payload
  exists is dropped, and only the four listed signals are forwarded.
