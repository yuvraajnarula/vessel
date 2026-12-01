//! The container specification shared by the launcher and the post-fork code.
//!
//! Modelled on the OCI `config.json` fields Vessel needs, so the CLI and the
//! OCI runtime both drive the same post-fork implementation.

use std::fs::File;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::Arc;

use nix::mount::MsFlags;

use crate::seccomp::CompiledSeccomp;

/// What kind of mount setup to perform after the root switch.
#[derive(Debug, Clone)]
pub enum MountPlan {
    /// Vessel's opinionated defaults: proc, a minimal /dev, /dev/pts,
    /// /dev/shm and /tmp.
    Vessel,
    /// Mounts from an OCI `config.json`, applied in order after pivot_root.
    Oci(Vec<MountSpec>),
}

/// A parsed OCI mount. Bind sources may be pinned descriptors used with the
/// new mount API to avoid resolving host paths again after validation.
#[derive(Debug, Clone)]
pub struct MountSpec {
    pub destination: PathBuf,
    pub source: Option<PathBuf>,
    /// Pinned source descriptor for bind mounts created by Vessel.
    pub bind_source_fd: Option<RawFd>,
    pub fstype: Option<String>,
    pub flags: MsFlags,
    pub data: Option<String>,
    pub bind: bool,
    pub recursive: bool,
    pub propagation: Option<MsFlags>,
}

/// A device node from OCI `linux.devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Char,
    Block,
    Fifo,
}

#[derive(Debug, Clone)]
pub struct DeviceSpec {
    pub path: PathBuf,
    pub kind: DeviceKind,
    pub major: u64,
    pub minor: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSpec {
    pub uid: u32,
    pub gid: u32,
    pub additional_gids: Vec<u32>,
}

/// Capability sets as 64-bit masks. CLI containers use the same mask for
/// bounding/effective/permitted and leave inheritable/ambient empty, matching
/// Docker. The OCI runtime can preserve every set from `config.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapabilitySpec {
    pub bounding: u64,
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub ambient: u64,
}

#[derive(Debug, Clone)]
pub struct HookSpec {
    pub path: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RlimitSpec {
    pub resource: libc::c_int,
    pub soft: u64,
    pub hard: u64,
}

/// OverlayFS layers for a per-container writable rootfs. Paths are absolute on
/// the host; the child makes them relative to `data_root` before calling
/// `mount(2)` so the option string stays under one page.
#[derive(Debug, Clone)]
pub struct OverlayMount {
    pub data_root: PathBuf,
    pub lowerdirs: Vec<PathBuf>,
    pub upperdir: PathBuf,
    pub workdir: PathBuf,
    pub merged: PathBuf,
}

/// One secret to materialise in the container. `fd` is positioned at the start
/// of the value when the spec is built.
#[derive(Debug, Clone)]
pub struct SecretMountSpec {
    pub target: PathBuf,
    pub fd: RawFd,
}

#[derive(Debug, Clone)]
pub struct ContainerSpec {
    pub rootfs: PathBuf,
    pub hostname: String,
    /// Only set the hostname when the container owns a UTS namespace.
    pub set_hostname: bool,
    pub command: Vec<String>,
    /// Explicit environment entries (`KEY=VALUE`), already sanitised.
    pub env: Vec<String>,
    /// Add Vessel's default PATH/HOME/HOSTNAME when `env` is empty. With an
    /// explicit environment, default missing HOSTNAME and root HOME. OCI
    /// containers honour their config exactly and set this to false.
    pub default_env: bool,
    pub cwd: PathBuf,
    pub user: Option<UserSpec>,
    pub no_init: bool,
    /// Already-created per-container cgroup that the setup child joins before
    /// unsharing. Its descendants inherit membership.
    pub cgroup_path: Option<PathBuf>,
    /// When true, `spawn` uses `clone3(CLONE_INTO_CGROUP)` to place the setup
    /// child directly into `cgroup_path` at creation time, and `run` skips the
    /// post-fork `cgroup.procs` write. Avoids a window where the process runs
    /// outside its cgroup.
    pub cgroup_prejoined: bool,
    /// `libc::CLONE_*` namespace bits to unshare before forking PID 1.
    pub namespace_flags: i32,
    /// Pause after creating the network namespace so the host can attach a
    /// veth before the payload runs. Only the engine sets this; the OCI
    /// runtime configures networking itself.
    pub netns_gate: bool,
    /// For `container:<id>` network mode: the path to the target container's
    /// network namespace (e.g., /proc/<pid>/ns/net), retained for diagnostics.
    pub netns_target: Option<PathBuf>,
    /// An already-open descriptor for the target network namespace. The
    /// parent keeps the descriptor open through fork, avoiding a PID-reuse
    /// race between resolving the target and joining its namespace.
    pub netns_target_fd: Option<RawFd>,
    /// OCI `linux.rootfsPropagation`. `None` uses Vessel's private default.
    pub rootfs_propagation: Option<MsFlags>,
    /// Mount a per-container OverlayFS at `rootfs` in the child mount
    /// namespace instead of bind-mounting an image rootfs writable.
    pub overlay: Option<OverlayMount>,
    pub mounts: MountPlan,
    /// Extra bind mounts applied after the default Vessel mounts.
    pub extra_mounts: Vec<MountSpec>,
    /// Secrets written into read-only tmpfs mounts after the default mounts.
    pub secret_mounts: Vec<SecretMountSpec>,
    /// File descriptors holding secret values for this start, kept alive until
    /// the setup child has written them and exited.
    pub secret_handles: Vec<Arc<File>>,
    /// O_PATH source and detached mount descriptors backing bind mounts.
    /// Close-on-exec prevents them reaching the payload.
    pub bind_source_handles: Vec<Arc<File>>,
    pub masked_paths: Vec<PathBuf>,
    /// Allocate a controlling terminal for the payload's stdio.
    pub tty: bool,
    pub readonly_paths: Vec<PathBuf>,
    pub devices: Vec<DeviceSpec>,
    pub capabilities: CapabilitySpec,
    pub no_new_privs: bool,
    pub seccomp: Option<CompiledSeccomp>,
    pub read_only_rootfs: bool,
    /// Writable path allow-list. Empty means Landlock is disabled.
    pub landlock_writable: Vec<PathBuf>,
    pub rlimits: Vec<RlimitSpec>,
    pub oom_score_adj: Option<i32>,
    pub sysctls: Vec<(String, String)>,
    /// Size of the `/dev/shm` tmpfs, for example `64m`.
    pub shm_size: Option<String>,
    /// Extra `/etc/hosts` entries: (hostname, ip).
    pub add_hosts: Vec<(String, String)>,
    /// DNS servers.
    pub dns: Vec<String>,
    /// DNS resolver options.
    pub dns_opts: Vec<String>,
    /// DNS search domains.
    pub dns_search: Vec<String>,
    /// OCI `create` waits here for `start` before executing the payload.
    pub pause_fifo: Option<PathBuf>,
    /// OCI `createRuntime` hooks run while the init stub waits on this gate,
    /// so they see the init PID before `createContainer` and the root switch.
    pub create_gate: Option<PathBuf>,
    /// The container must outlive the runtime CLI (OCI `create`). Suppresses
    /// the parent-death signal that `vessel run` uses to clean up on ^C.
    pub detach: bool,
    /// OCI `createContainer` hooks, run in the container namespaces before the
    /// root switch.
    pub create_container_hooks: Vec<HookSpec>,
    /// State document written to createContainer hooks on stdin. Built before
    /// the fork, so the PID is omitted.
    pub create_container_hook_state: Option<String>,
    /// OCI `startContainer` hooks, run inside the container root before exec.
    pub start_hooks: Vec<HookSpec>,
    /// State document written to startContainer hooks on stdin.
    pub start_hook_state: Option<String>,
    /// Rootless mode: run container in user namespace without root privileges.
    pub rootless: bool,
    /// UID map for rootless mode (written to /proc/self/uid_map).
    pub uid_map: Option<String>,
    /// GID map for rootless mode (written to /proc/self/gid_map).
    pub gid_map: Option<String>,
    /// Socket used by PID 1 to pass namespace and root descriptors to the
    /// supervisor for `exec`. Set by the launcher after the spec is built.
    pub namespace_fd_pipe: Option<RawFd>,
}

/// Namespaces a normal `vessel run` container owns. Networking is an empty
/// namespace with only loopback until phase 7.
pub const VESSEL_NAMESPACE_FLAGS: i32 = libc::CLONE_NEWUTS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWCGROUP;

/// Paths hidden from every non-privileged container. They leak host kernel
/// state or let a container disturb the host.
pub const DEFAULT_MASKED_PATHS: &[&str] = &[
    "/proc/kcore",
    "/proc/keys",
    "/proc/timer_list",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
];

/// Paths made read-only inside every non-privileged container. Sysctls are
/// written before these mounts are made read-only.
pub const DEFAULT_READONLY_PATHS: &[&str] = &[
    "/proc/asound",
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// Writable locations allowed by the opt-in Landlock layer. With Landlock on,
/// everything else is read-only, including the container rootfs.
pub const DEFAULT_LANDLOCK_WRITABLE: &[&str] = &["/tmp", "/run", "/dev/shm"];
