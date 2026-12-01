# OCI runtime compatibility

`vessel-oci` is Vessel's OCI runtime interface (`create`, `start`, `state`,
`kill`, `delete`, `features`). This page records the external validation run
and the gaps that are intentional or external to Vessel.

## Validation setup

- Date: 2026-11-12
- Host: WSL2, Linux `6.18.33.2-microsoft-standard-WSL2`, cgroup v2, rootful
- `vessel-oci`: debug build from the phase 3 tree
- `runtime-tools`: commit `bd3b0bd` (master)
- Go: 1.23.0
- `runtimetest`: built static with `make runtimetest`; the validation test
  executables were built with `make validation-executables`
- OCI version range: `1.0.0` through `1.3.0`

To reproduce the external run:

```bash
git clone https://github.com/opencontainers/runtime-tools.git
cd runtime-tools
make runtimetest validation-executables     # runtimetest must be static

export RUNTIME=/path/to/vessel/target/debug/vessel-oci
export VESSEL_LOG=error
for test in $(find validation -mindepth 2 -maxdepth 2 -name '*.t' | sort); do
    echo "===== $test"
    timeout 120 "$test"
done
```

`make test-root` runs Vessel's own root-only OCI checks in `tests/oci/run.sh`;
the external runtime-tools loop is separate because it needs the checkout and
generated binaries.

## Summary

The external loop covers **58 runtime-tools executables**. The last full run
produced **3,501 `ok` assertions, 79 failing assertions and 434 skipped
assertions**. Thirty-three executables are fully green, twenty-four report a
failing assertion or a non-zero exit, and the `hooks` executable has one
upstream TAP assertion bug that emits no counted `not ok` line.

| Result | Executables |
|---|---:|
| Fully green | 33 |
| Failing assertion or non-zero exit | 24 |
| Known upstream `hooks` assertion bug | 1 |
| **Total** | **58** |

The green set covers the important lifecycle and isolation paths:

| Suite | ok | fail | skip |
|---|---:|---:|---:|
| `create` | 4 | 0 | 0 |
| `delete` | 4 | 0 | 0 |
| `state` | 3 | 0 | 0 |
| `kill` / `killsig` / `kill_no_effect` | 9 | 0 | 0 |
| `default` | 309 | 0 | 39 |
| `linux_devices` | 327 | 0 | 40 |
| `linux_masked_paths` | 4 | 0 | 4 |
| `linux_readonly_paths` | 4 | 0 | 4 |
| `linux_mount_label` | 308 | 0 | 38 |
| `linux_rootfs_propagation` | 4 | 0 | 4 |
| `linux_seccomp` | 2 | 0 | 0 |
| `linux_sysctl` | 309 | 0 | 38 |
| `linux_ns_path_type` | 14 | 0 | 0 |
| `mounts` | 320 | 0 | 39 |
| `process` | 311 | 0 | 39 |
| `process_capabilities` | 302 | 0 | 32 |
| `process_oom_score_adj` | 309 | 0 | 38 |
| `process_user` | 310 | 0 | 39 |
| `root_readonly_true` | 310 | 0 | 39 |
| `hooks_stdin` | 3 | 0 | 0 |
| `hostname` | 4 | 0 | 2 |

The remaining green suites each have one or a few assertions (for example
`config_updates_without_affect` 1, `misc_props` 3). Several lifecycle
executables (`prestart`, `poststart`, `poststop`, and their `_fail` variants)
use a zero-assertion TAP plan; their process exit status is the check.

## Known failures and gaps

### External test limitations

- **cgroup v1 discovery.** `delete_resources`, `delete_only_create_resources`
  and the fourteen `linux_cgroups_*` / `linux_cgroups_relative_*` executables
  call runtime-tools' `FindCgroup`, which prints `cgroupv2 is not supported
  yet` and looks under `/sys/fs/cgroup/<controller>`. Vessel uses the unified
  cgroup v2 hierarchy. The same suites are not a statement about Vessel's
  resource handling; Vessel's own root tests cover cgroup creation and cleanup.
- **`pidfile`.** The test waits for `stopped` and then calls `kill` from its
  `PreDelete` hook and returns the error. Vessel, like runc, reports that a
  stopped container is not running. Vessel's own OCI test covers the pid-file
  contents (a bare integer without a newline), the state PID and the full
  lifecycle.
- **`start` without `process`.** The OCI spec says `start` MUST fail when
  `process` is unset. runtime-tools passes `err == nil` to `SpecErrorOK`, so its
  assertion is inverted. Vessel creates the container with an inert placeholder,
  refuses `start`, tears it down and reports the error.
- **`process_rlimits`.** The soft `RLIMIT_NOFILE` assertion sees 4000 instead of
  3000 while the hard limit is 4000. Vessel's own OCI check reads
  `/proc/self/limits` through a shell and observes the requested 3000/4000, so
  this is a runtime-tools/Go observation issue rather than a missing
  `setrlimit`.
- **`hooks`.** The upstream test expects the literal string `post-start1` but
  its hook writes `post-start1 called`; no `ok`/`not ok` line is emitted. Vessel's
  `tests/oci/run.sh` verifies hook order, argv[0], stdin state documents and
  poststart/poststop execution.
- **Docker external check.** Docker Desktop's WSL integration is disabled in
  this environment and there is no `dockerd` inside WSL, so a Docker
  `--runtime vessel` hello-world run could not be produced. The OCI validation
  above exercises the same interface directly.

### Intentional unsupported features

- **Host namespace inheritance or joining.** An omitted namespace entry means
  inherit the runtime's namespace in OCI. `vessel-oci` refuses that and always
  creates fresh PID, mount, IPC, UTS, network and cgroup namespaces. This makes
  `linux_ns_path` (5 assertions), `linux_ns_itype` and `linux_ns_nopath` fail by
  design.
- **User namespaces and UID/GID mappings.** `linux_uid_mappings` is still
  refused by `vessel-oci`. Rootless operation is implemented on the native
  runtime path (phase 10; ADR 0005, ADR 0014, ADR 0015), but it is not exposed
  through the OCI runtime interface.
- **AppArmor.** `linux_process_apparmor_profile` is refused; there is no
  AppArmor profile plumbing yet. SELinux labels are refused for the same reason.
- **Terminal/console.** `terminal: true` is refused. `--console-socket` is
  accepted for CLI compatibility, but Vessel does not allocate a pty.
- **cgroup v1.** Only the unified cgroup v2 hierarchy is supported.

## Vessel-side checks

`tests/oci/run.sh` is part of `make test-root` and covers:

- create, start, state, kill and delete, including the pid file
- default OCI devices and symlinks (`/dev/null`, `/dev/ptmx`, `/dev/stdout`,
  `/dev/fd`, and friends)
- read-only rootfs with a writable bind mount
- process user switching and a reduced capability set
- seccomp denial while `CAP_SYS_ADMIN` is granted
- lifecycle hook order, argv[0], and `created`/`running`/`stopped` state
  documents on hook stdin
- distinct soft/hard `RLIMIT_NOFILE`
- cgroup cleanup after delete and `features` output

These checks use a private state root and a copy of the test image, so they do
not touch `/var/lib/vessel` or the developer's running containers.
