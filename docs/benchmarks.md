# Benchmarks

## Phase 12 baseline (2026-11-18)

Measured against the finished engine (phases 5-11) so later performance work
has a comparable starting point. `scripts/bench-baseline.sh` times
`vessel run alpine /bin/true` end to end.

| Field | Value |
|---|---|
| Date | 2026-11-18 |
| Commit | `43f2417` |
| Kernel | `6.18.33.2-microsoft-standard-WSL2` |
| Rust | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| Host | WSL2, Ubuntu 22.04.5, ext4 data filesystem |
| Command | `vessel run alpine /bin/true` |
| Runs | 100, after 3 warmups |
| Release binary | see below |
| Shim binary | see below |

| Metric | Value |
|---|---|
| Median | _pending (Phase 19.1 benchmark job)_ |
| Mean | _pending (Phase 19.1 benchmark job)_ |
| p95 | _pending (Phase 19.1 benchmark job)_ |
| Min / max | _pending (Phase 19.1 benchmark job)_ |

The harness and thresholds exist (`make targets`), but this host cannot run
them without root. Phase 19.1 runs the benchmark on the self-hosted nightly
runner and uploads the result. Until that job is green, the Phase 12 comparison
against runc/crun/youki is an open evidence gap, not a measured claim.

### Release profile (12.3)

The `shim` profile in `Cargo.toml` is size-optimized for the shim and runtime:
`lto=true`, `codegen-units=1`, `panic="abort"`, `strip=true`,
`opt-level="z"`. The CLI and daemon keep the default release profile.

| Binary | Default release | `shim` profile | Savings |
|---|---|---|---|
| `vessel-shim` | 6,778,784 bytes (6.46 MiB) | 2,852,136 bytes (2.72 MiB) | 58% |
| `vessel-oci` | 5,635,872 bytes (5.37 MiB) | 2,535,512 bytes (2.42 MiB) | 55% |

### Method

`scripts/bench-baseline.sh` builds each command line, runs three warmups, then
times 100 sequential invocations with `time.perf_counter_ns()` in Python and
records wall-clock milliseconds. The run is executed as root with
`VESSEL_TEST_ROOT=/var/lib/vessel-test` and an Alpine rootfs extracted at
`$VESSEL_TEST_ROOT/images/alpine/rootfs`.

### Caveats

- This measures the foreground `vessel run` path (the shortcut that owns its
  container in-process); the daemon-backed path (`vessel run -d`) goes
  through `vesseld` + `vessel-shim` and is slower by construction.
- Re-measure after Phase 12 items 12.3-12.7 and compare like-for-like.

## Phase 0 baseline (2026-11-10)

Recorded before the Phase 1 correctness fixes, so later numbers are comparable
against a known-simple (but incorrect) start path.

| Field | Value |
|---|---|
| Date | 2026-11-10 |
| Commit | `fde3ea6` (plus the Phase 0 working-tree changes) |
| Kernel | `6.18.33.2-microsoft-standard-WSL2` |
| Rust | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| Host | WSL2, Ubuntu 22.04.5, ext4 data filesystem |
| Command | `vessel run alpine /bin/true` |
| Runs | 100, after 3 warmups |
| Release binary | 2,542,816 bytes (2.42 MiB) |

| Metric | Value |
|---|---|
| Median | 3.15 ms |
| Mean | 3.21 ms |
| p95 | 4.27 ms |
| Min / max | 2.21 / 4.86 ms |

### Method

`scripts/bench-baseline.sh` builds each command line, runs three warmups, then
times 100 sequential invocations with `time.perf_counter_ns()` in Python and
records wall-clock milliseconds. The run was executed as root with
`HOME=/home/yuvraaj` and an Alpine rootfs extracted at
`~/.vessel/images/alpine/rootfs` (pre-Phase 4 layout).

### Caveats

- The Phase 0 `run` path has the PID 1 bug and does not cgroup-limit, so these
  numbers measure the old setup cost, not a correct container start.
- Image storage is a plain directory; overlayfs is not used yet.
- No daemon or shim is involved: this is CLI fork + mount + exec only.
- Re-measure after Phases 1, 4, 5 and 12 and compare like-for-like.
