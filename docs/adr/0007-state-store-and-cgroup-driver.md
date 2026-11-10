# 0007: JSON state store and the cgroupfs driver

## Context

Phase 2 needs durable container records before a daemon exists, and a cgroup
layout that works on systemd hosts without asking systemd to manage Vessel
containers. A crashed or killed foreground CLI must leave enough information for
the next command to reconcile the record.

## Decision

- Each container lives in `$VESSEL_ROOT/containers/<id>/` with immutable
  `config.json` and mutable `state.json`. Records are written to a temporary
  file, fsynced, renamed over the old file and the directory is fsynced.
- A global `flock` serialises create, name checks and removal. Each container
  has its own lock for state updates. Readers never lock because atomic renames
  mean they never observe a partial document.
- Statuses are `created`, `running`, `exited` and `dead`. The running record
  stores `/proc/<pid>/stat` field 22 (start time); identity checks require an
  exact match, so a reused PID is never killed or considered alive.
- Each container gets `/sys/fs/cgroup/vessel/<id>`. The parent keeps no
  processes. Missing controllers are enabled at the cgroup root and then in the
  parent, because cgroup v2 only exposes controllers to children after the
  parent enables them.
- Every command runs reconciliation before reading or removing: `running`
  records whose process is gone become `dead` with a reason, and their cgroups
  are cleaned up. `created` records older than a grace period are treated the
  same way.
- Cgroup removal retries while processes finish exiting. `rm -f` kills the
  recorded supervisor, which cascades through parent-death signals to PID 1 and
  therefore to the namespace.

## Consequences

- There is no daemon yet; a killed CLI is detected lazily by the next command.
- The store is readable and inspectable with ordinary tools, and a corrupt
  record is skipped rather than breaking `vessel ps`.
- The cgroupfs driver requires root (ADR 0005). A systemd driver can be added
  later without changing the public state format.
- `memory.events` is read after the observed exit to set `oom_killed` and the
  `oom` reason, and `memory.oom.group=1` makes the kernel kill the whole
  container cgroup rather than one pipeline stage.
