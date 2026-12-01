# 0008: Isolation and security defaults

## Context

After phase 2 a container had correct PID 1 behaviour and cgroup limits, but it
still ran with full capabilities, no seccomp filter, a writable `/proc/sys`, and
access to host kernel interfaces such as `/proc/kcore`. Phase 3 has to make a
container unable to trivially escape before an API exists, while keeping
ordinary images working.

## Decision

- **Namespaces.** Every CLI container owns UTS, PID, mount, IPC, network and
  cgroup namespaces. Networking is an empty namespace with loopback up until
  phase 7. `--time-namespace` adds a private time namespace.
- **Loopback ordering.** Namespaces other than PID are created first, loopback
  is brought up, and only then is `CLONE_NEWPID` created. Running the short-lived
  `ip` helper before the PID 1 fork made it the namespace's first PID; when it
  exited, every later fork failed with ENOMEM.
- **Capabilities.** The default is Docker's 14-capability set. `--cap-drop` and
  `--cap-add` resolve against it (`ALL` is accepted in either list). Bounding,
  effective and permitted are reduced; inheritable and ambient stay empty.
  `--privileged` widens the profile to every capability for now and logs a loud
  warning; phase 9 policy will refuse it.
- **No new privileges.** `PR_SET_NO_NEW_PRIVS` is set by default.
  `--allow-new-privs` is the explicit opt-out.
- **Seccomp.** Vessel vendors Docker's default profile (Apache-2.0, see
  `resources/seccomp/NOTICE`). `seccompiler` compiles it into stacked BPF
  filters: one filter per non-default action plus a final allow-list filter.
  `--seccomp unconfined`, `--seccomp default` and `--seccomp <file>` are
  supported. The filter is installed in the payload, last, immediately before
  exec.
- **Masked and read-only paths.** Docker's defaults are applied after `/proc`
  exists and after sysctls are written: kernel interfaces such as
  `/proc/kcore`, `/proc/keys`, `/proc/timer_list`, `/proc/sched_debug`,
  `/proc/scsi` and `/sys/firmware` are masked; `/proc/asound`, `/proc/bus`,
  `/proc/fs`, `/proc/irq`, `/proc/sys` and `/proc/sysrq-trigger` are read-only.
- **Read-only rootfs.** `--read-only` remounts the root read-only and provides
  tmpfs on `/tmp` and `/run`.
- **Landlock.** `--landlock` is an opt-in write allow-list for `/tmp`, `/run`
  and `/dev/shm`. It is not on by default because it changes ordinary write
  semantics.
- **Where the policy runs.** Capabilities, no-new-privs, Landlock, user switching
  and seccomp are applied in the payload child. The PID 1 init stub stays
  unconfined so it can reap the payload.
- **OCI groundwork.** The runtime accepts an OCI mount list, lifecycle hooks and
  a create/start pause FIFO, and the launcher reports readiness over a pipe.
  This is the shared post-fork implementation for the `vessel-oci` binary in
  task 3.10.

## Consequences

- Ordinary images still work: the alias, busybox and shell tests pass with the
  default profile, while `mount`, namespace creation, host kernel reads and
  rootfs writes are refused.
- Security-sensitive behaviour has an adversarial test for every check in
  `tests/security/run.sh`; the existing root suite still passes.
- `--privileged` remains a deliberate escape hatch until the policy layer
  exists; it is not silent.
- `ip` remains a host subprocess; the raw-netlink replacement is opt-in and
  tested in an isolated network namespace (`make test-netlink`).
- Rootless is out of scope here; phase 10 revisits user namespaces and cgroup
  delegation.
