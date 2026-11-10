# Benchmarks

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
