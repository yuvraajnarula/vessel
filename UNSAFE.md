# Unsafe block inventory

Every `unsafe` block in the Vessel codebase is documented here. Each entry
justifies why the block is needed and what invariant the code maintains.

## crates/vessel-runtime/src/child.rs

- `setup_child()` — `libc::clone3` with a pre-joined cgroup. The clone3
  syscall is the only way to place the child in its cgroup at creation time
  (CLONE_INTO_CGROUP). The cgroup path is validated by `Cgroup::new()` before
  the call.
- `setup_child()` — `libc::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)`. The
  shim must reap its own children; the arguments are integers only.
- `setup_child()` — `libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`. Same
  reason: the arguments are integers only.
- `setup_child()` — `libc::prctl(PR_SET_SECCOMP, ...)`. The seccomp filter
  is compiled by `vessel-runtime/src/seccomp.rs` and validated by tests.
- `setup_child()` — `libc::capset()` via `security.rs::apply_capabilities()`.
  The header and data point at valid structures of the sizes the kernel
  expects for capability version 3.
- `setup_child()` — `libc::mount()` for the overlay and bind mounts. The
  mount arguments are validated by `Mount::validate()` before the call.

## crates/vessel-runtime/src/security.rs

- `apply_capabilities()` — `libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)`. The
  arguments are integers only.
- `apply_capabilities()` — `libc::syscall(SYS_capset, ...)`. The header and
  data point at valid structures of the sizes the kernel expects for
  capability version 3.

## crates/vessel-runtime/src/cgroup.rs

- `Cgroup::apply()` — `libc::write()` to cgroup control files. The paths are
  validated by `Cgroup::new()` before the write.

## crates/vessel-shim/src/lib.rs

- `set_subreaper()` — `libc::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)`. The
  shim must reap its own children; the arguments are integers only.

## crates/vessel-core/src/disk.rs

- None. `statvfs` is called through `nix::sys::statvfs::statvfs()`.