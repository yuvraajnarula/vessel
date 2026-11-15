//! Post-fork container setup.
//!
//! Everything in this module runs after `fork()` in the setup child or in the
//! PID 1 init stub. It deliberately avoids `?`, `panic!`, `unwrap` and `expect`;
//! failures are written to a close-on-exec pipe and the process leaves with
//! `libc::_exit`.
#![allow(clippy::question_mark)] // Roadmap rule 5 forbids `?` after fork.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

use nix::errno::Errno;
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{chdir, fork, getpid, getppid, sethostname, ForkResult, Pid};
use std::os::unix::process::CommandExt;

use vessel_core::error::{code_from_wire, VesselError, E_RUNTIME_SETUP};
use vessel_core::units::parse_size;

use crate::hooks;
use crate::security;

const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 4;
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

use crate::spec::{ContainerSpec, DeviceKind, DeviceSpec, MountPlan, MountSpec, OverlayMount};

static FORWARD_PID: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_signal(signal: libc::c_int) {
    let pid = FORWARD_PID.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: kill(2) is async-signal-safe and only takes integer arguments.
        // The pid is an integer snapshot; the worst case is ESRCH after exit.
        unsafe {
            libc::kill(pid, signal);
        }
    }
}

/// Installs forwarding handlers. Safe to call before the forward target is known:
/// signals are ignored until `set_forward_target` runs.
pub fn install_forwarding_handlers() -> Result<(), VesselError> {
    let action = SigAction::new(
        SigHandler::Handler(forward_signal),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    for signal in [
        Signal::SIGTERM,
        Signal::SIGINT,
        Signal::SIGHUP,
        Signal::SIGQUIT,
    ] {
        // SAFETY: `forward_signal` is async-signal-safe and `action` is valid.
        if let Err(error) = unsafe { sigaction(signal, &action) } {
            return Err(VesselError::Internal(format!(
                "cannot install {signal} handler: {error}"
            )));
        }
    }
    Ok(())
}

pub fn set_forward_target(pid: Pid) {
    FORWARD_PID.store(pid.as_raw(), Ordering::Relaxed);
}

/// Runs in the first child: join the cgroup, unshare, fork PID 1, wait for it,
/// propagate status. The ready pipe reports PID 1's host PID to the launcher
/// and later receives one line once the payload has finished setup and is about
/// to exec (or pause for an OCI `start`).
pub fn run(
    spec: &ContainerSpec,
    error_pipe: OwnedFd,
    ready_pipe: OwnedFd,
    status_pipe: OwnedFd,
    gate_pipe: OwnedFd,
) -> ! {
    // If the foreground CLI is killed, the container must not keep running
    // unsupervised (there is no shim until phase 5). This cascades to PID 1.
    // OCI `create` is different: the container must outlive the runtime, so
    // the setup child is intentionally detached from it.
    if !spec.detach {
        let cli = getppid();
        if let Err(error) = die_with_parent(cli) {
            fail(
                &error_pipe,
                &VesselError::RuntimeSetup(format!("cannot arm parent-death signal: {error}")),
            );
        }
    }
    if let Err(error) = set_dumpable_false() {
        fail(
            &error_pipe,
            &VesselError::Internal(format!("PR_SET_DUMPABLE failed: {error}")),
        );
    }
    if let Some(cgroup) = &spec.cgroup_path {
        if let Err(error) = join_cgroup(cgroup) {
            fail(
                &error_pipe,
                &VesselError::Cgroup(format!("cannot join cgroup {}: {error}", cgroup.display())),
            );
        }
    }

    let required = libc::CLONE_NEWPID | libc::CLONE_NEWNS;
    if spec.namespace_flags & required != required {
        fail(
            &error_pipe,
            &VesselError::Internal(
                "container namespace flags must include PID and mount namespaces".into(),
            ),
        );
    }

    // Create every namespace except PID first, so the loopback helper runs in
    // the container's network namespace without becoming the first PID of the
    // new PID namespace (which would make later forks fail with ENOMEM).
    // Use the raw syscall: nix's CloneFlags has no CLONE_NEWTIME bit, so
    // from_bits_truncate would silently drop the optional time namespace.
    let without_pid = spec.namespace_flags & !libc::CLONE_NEWPID;
    if without_pid != 0 {
        // SAFETY: unshare(2) takes only an integer flag word.
        let result = unsafe { libc::unshare(without_pid) };
        if result != 0 {
            fail(
                &error_pipe,
                &VesselError::Namespace(format!(
                    "unshare failed: {}",
                    std::io::Error::last_os_error()
                )),
            );
        }
    }

    // If netns_target is set, join the target container's network namespace
    // instead of creating a new one. This is used for `container:<id>` network mode.
    if let Some(ref target) = spec.netns_target {
        if let Err(error) = join_netns(target) {
            fail(
                &error_pipe,
                &VesselError::Network(format!(
                    "cannot join network namespace {}: {error}",
                    target.display()
                )),
            );
        }
    }

    if spec.set_hostname {
        if let Err(error) = sethostname(&spec.hostname) {
            fail(
                &error_pipe,
                &VesselError::Namespace(format!("sethostname failed: {error}")),
            );
        }
    }
    // Only bring up loopback if we created a new network namespace (CLONE_NEWNET).
    // When joining an existing namespace, the loopback is already configured.
    if spec.namespace_flags & libc::CLONE_NEWNET != 0 {
        if let Err(error) = bring_up_loopback() {
            fail(
                &error_pipe,
                &VesselError::Network(format!("cannot bring up loopback: {error}")),
            );
        }
    }

    // The host attaches the container's veth while the setup child owns the
    // network namespace. Block here until the launcher has finished, so the
    // payload never races the network configuration.
    if spec.netns_gate {
        write_message(status_pipe.as_raw_fd(), b"netns\n");
        let mut byte = [0_u8; 1];
        loop {
            // SAFETY: `byte` is a valid one-byte buffer and the descriptor is
            // open for the lifetime of this call.
            let read = unsafe { libc::read(gate_pipe.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
            if read == 1 {
                break;
            }
            if read < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            fail(
                &error_pipe,
                &VesselError::Network("network setup did not complete".into()),
            );
        }
    }

    // SAFETY: unshare(2) takes only an integer flag word.
    let result = unsafe { libc::unshare(libc::CLONE_NEWPID) };
    if result != 0 {
        fail(
            &error_pipe,
            &VesselError::Namespace(format!(
                "cannot create PID namespace: {}",
                std::io::Error::last_os_error()
            )),
        );
    }

    if let Err(error) = install_forwarding_handlers() {
        fail(&error_pipe, &error);
    }

    let setup_pid = getpid();
    // SAFETY: this process is single-threaded. The child is PID 1 in the new
    // PID namespace; the parent only waits and forwards signals.
    match unsafe { fork() } {
        Ok(ForkResult::Parent { child }) => {
            // PID 1 is the process a supervisor signals. Report its host PID
            // before waiting; the payload writes readiness later.
            let pid_line = format!("{}\n", child.as_raw());
            write_message(ready_pipe.as_raw_fd(), pid_line.as_bytes());
            drop(ready_pipe);
            drop(status_pipe);
            drop(error_pipe);
            set_forward_target(child);
            let code = wait_for_pid(child);
            // SAFETY: _exit is async-signal-safe and never returns.
            unsafe { libc::_exit(code) }
        }
        Ok(ForkResult::Child) => run_pid1(spec, error_pipe, status_pipe, setup_pid),
        Err(error) => fail(
            &error_pipe,
            &VesselError::RuntimeSetup(format!("cannot fork PID 1: {error}")),
        ),
    }
}

fn run_pid1(spec: &ContainerSpec, error_pipe: OwnedFd, status_pipe: OwnedFd, setup_pid: Pid) -> ! {
    // Arm this first: the parent died between fork and here is the only window
    // the signal cannot cover.
    if let Err(error) = die_with_parent(setup_pid) {
        fail(
            &error_pipe,
            &VesselError::RuntimeSetup(format!("cannot arm parent-death signal: {error}")),
        );
    }
    set_process_name(b"vessel-init\0");

    // OCI createRuntime hooks must observe the init PID before createContainer
    // and pivot_root. Report that the gate was reached, then wait for the
    // runtime to finish those hooks.
    if spec.create_gate.is_some() {
        write_message(status_pipe.as_raw_fd(), b"created\n");
        if let Err(message) = wait_for_create_gate(spec.create_gate.as_deref()) {
            fail(&error_pipe, &VesselError::RuntimeSetup(message));
        }
    }

    // OCI createContainer hooks run in the container namespaces but before the
    // root switch, so hook paths are still host paths.
    if !spec.create_container_hooks.is_empty() {
        if let Err(error) = hooks::run_child_hooks_with_state(
            &spec.create_container_hooks,
            &spec.rootfs,
            spec.create_container_hook_state.as_deref(),
        ) {
            fail(&error_pipe, &error);
        }
    }

    // The OCI start FIFO lives on the host filesystem, which is no longer
    // reachable after pivot_root. Open it now and carry the descriptor into the
    // payload. O_NONBLOCK makes the open succeed before `start` writers exist;
    // wait_for_start() then polls it.
    let start_fifo = match open_pause_fifo(spec.pause_fifo.as_deref()) {
        Ok(file) => file,
        Err(message) => fail(&error_pipe, &VesselError::RuntimeSetup(message)),
    };

    if let Err(error) = setup_mounts(spec) {
        fail(&error_pipe, &error);
    }
    // /proc/sys is still writable here. Namespaced sysctls must be applied
    // before read-only paths lock the sysctl tree down.
    if let Err(error) = security::apply_sysctls(spec) {
        fail(&error_pipe, &error);
    }
    if let Err(error) = apply_path_restrictions(spec) {
        fail(&error_pipe, &error);
    }

    // A container started with -t owns a controlling terminal. The PTY slave
    // is already fd 0/1/2; setsid makes PID 1 a session leader so job control
    // and /dev/tty work inside the container.
    if spec.tty {
        // SAFETY: setsid and TIOCSCTTY take only integer arguments. A failure
        // (for example when this process is already a group leader) is not
        // fatal; isatty(0) still reports the PTY correctly.
        unsafe {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY, 0);
        }
    }

    if spec.no_init {
        exec_payload(spec, &error_pipe, Some(&status_pipe), start_fifo);
    }

    // The init stub is ready before it forks the payload. The payload applies
    // its own security policy afterwards, so readiness here only means the
    // namespaces, mounts and path restrictions are in place.
    write_message(status_pipe.as_raw_fd(), b"ready\n");

    if let Err(error) = install_forwarding_handlers() {
        fail(&error_pipe, &error);
    }

    // SAFETY: PID 1 is single-threaded. The payload becomes PID 2 and PID 1
    // remains as the reaper. Exec resets the inherited signal dispositions.
    match unsafe { fork() } {
        Ok(ForkResult::Parent { child }) => {
            set_forward_target(child);
            // Close our copies so the CLI's pipes reach EOF when the payload
            // execs successfully (the write ends are close-on-exec).
            drop(start_fifo);
            drop(status_pipe);
            drop(error_pipe);
            let code = reap_until(child);
            // SAFETY: _exit is async-signal-safe and never returns.
            unsafe { libc::_exit(code) }
        }
        Ok(ForkResult::Child) => exec_payload(spec, &error_pipe, None, start_fifo),
        Err(error) => fail(
            &error_pipe,
            &VesselError::RuntimeSetup(format!("cannot fork payload: {error}")),
        ),
    }
}

fn wait_for_pid(pid: Pid) -> i32 {
    loop {
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, code)) => return code,
            Ok(WaitStatus::Signaled(_, signal, _)) => return 128 + signal as i32,
            Ok(_) => continue,
            Err(Errno::EINTR) => continue,
            Err(_) => return 125,
        }
    }
}

fn reap_until(payload: Pid) -> i32 {
    loop {
        match waitpid(None, None) {
            Ok(WaitStatus::Exited(pid, code)) => {
                if pid == payload {
                    reap_remaining();
                    return code;
                }
            }
            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                if pid == payload {
                    reap_remaining();
                    return 128 + signal as i32;
                }
            }
            Ok(_) => continue,
            Err(Errno::EINTR) => continue,
            Err(Errno::ECHILD) => return 125,
            Err(_) => return 125,
        }
    }
}

fn reap_remaining() {
    loop {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(Errno::ECHILD) => break,
            Ok(_) => continue,
            Err(Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
}

macro_rules! fs_try {
    ($label:expr, $expression:expr) => {
        match $expression {
            Ok(value) => value,
            Err(error) => return Err(VesselError::Filesystem(format!("{}: {error}", $label))),
        }
    };
}

fn setup_overlay(overlay: &OverlayMount) -> Result<(), VesselError> {
    let relative = |path: &Path| -> Result<PathBuf, VesselError> {
        let relative = match path.strip_prefix(&overlay.data_root) {
            Ok(relative) => relative.to_path_buf(),
            Err(_) => {
                return Err(VesselError::RuntimeSetup(format!(
                    "overlay path {} is outside the data root {}",
                    path.display(),
                    overlay.data_root.display()
                )))
            }
        };
        if relative.to_str().is_none()
            || relative
                .as_os_str()
                .as_bytes()
                .iter()
                .any(|byte| matches!(byte, b':' | b',' | b'\n'))
        {
            return Err(VesselError::RuntimeSetup(format!(
                "overlay path {} contains a character that is not safe in mount options",
                path.display()
            )));
        }
        Ok(relative)
    };

    if overlay.lowerdirs.is_empty() {
        return Err(VesselError::RuntimeSetup(
            "overlay mount has no lower directories".into(),
        ));
    }

    let mut lowerdir = String::new();
    for (index, path) in overlay.lowerdirs.iter().enumerate() {
        let relative = match relative(path) {
            Ok(relative) => relative,
            Err(error) => return Err(error),
        };
        if index > 0 {
            lowerdir.push(':');
        }
        lowerdir.push_str(&relative.to_string_lossy());
    }

    let upperdir = match relative(&overlay.upperdir) {
        Ok(path) => path,
        Err(error) => return Err(error),
    };
    let workdir = match relative(&overlay.workdir) {
        Ok(path) => path,
        Err(error) => return Err(error),
    };
    let merged = match relative(&overlay.merged) {
        Ok(path) => path,
        Err(error) => return Err(error),
    };

    let data = format!(
        "lowerdir={lowerdir},upperdir={},workdir={}",
        upperdir.to_string_lossy(),
        workdir.to_string_lossy()
    );
    if data.len() >= 4096 {
        return Err(VesselError::RuntimeSetup(format!(
            "overlay mount options are {} bytes; the kernel limit is one page",
            data.len()
        )));
    }

    fs_try!(
        "chdir to data root for overlay",
        chdir(overlay.data_root.as_path())
    );
    fs_try!(
        "mount overlay",
        mount(
            Some("overlay"),
            merged.as_path(),
            Some("overlay"),
            MsFlags::MS_NODEV | MsFlags::MS_NOSUID,
            Some(data.as_str()),
        )
    );
    fs_try!("chdir to / after overlay", chdir("/"));
    Ok(())
}

fn setup_mounts(spec: &ContainerSpec) -> Result<(), VesselError> {
    // First detach this mount namespace from the host. The rootfs bind below
    // can then be given the OCI rootfsPropagation without touching host mounts.
    fs_try!(
        "make / mount propagation private",
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )
    );

    if let Some(overlay) = &spec.overlay {
        // Mount the per-container overlay inside this mount namespace. The
        // option string is built from paths relative to the data root so a
        // multi-layer image cannot exceed the kernel's one-page limit merely
        // because VESSEL_ROOT is long.
        if let Err(error) = setup_overlay(overlay) {
            return Err(error);
        }
    } else {
        fs_try!(
            "bind rootfs onto itself",
            mount(
                Some(spec.rootfs.as_path()),
                spec.rootfs.as_path(),
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
        );
    }

    fs_try!("chdir to rootfs", chdir(spec.rootfs.as_path()));

    // The hostname is caller-controlled (OCI config.json); keep it out of the
    // pivot directory name so it cannot introduce a path separator.
    let pivot_name = format!(".vessel-pivot-{}", std::process::id());
    if let Err(error) = prepare_pivot_dir(&pivot_name) {
        return Err(error);
    }

    fs_try!(
        "pivot_root",
        nix::unistd::pivot_root(".", pivot_name.as_str())
    );
    fs_try!("chdir to new root", chdir("/"));

    let old_root = format!("/{pivot_name}");

    // pivot_root rejects a shared new root, so apply OCI rootfsPropagation to
    // the new root only after the switch. The bind clone is private (set
    // above), so making it shared cannot leak mounts to the host.
    if let Some(flags) = spec.rootfs_propagation {
        fs_try!(
            "set rootfs propagation",
            mount(None::<&str>, "/", None::<&str>, flags, None::<&str>,)
        );
    }

    match &spec.mounts {
        MountPlan::Vessel => {
            if let Err(error) = setup_vessel_mounts(spec, &old_root) {
                return Err(error);
            }
        }
        MountPlan::Oci(mounts) => {
            if let Err(error) = setup_oci_mounts(mounts, &old_root) {
                return Err(error);
            }
        }
    }

    // Explicit bind mounts from the run flags. They are applied after the
    // default mounts so a shared /tmp or /dev cannot shadow them, and before
    // the old root is detached because host sources are reached through it.
    if !spec.extra_mounts.is_empty() {
        if let Err(error) = setup_oci_mounts(&spec.extra_mounts, &old_root) {
            return Err(error);
        }
    }

    if let Err(error) = create_devices(&spec.devices) {
        return Err(error);
    }
    if matches!(&spec.mounts, MountPlan::Oci(_)) {
        if let Err(error) = create_oci_default_devices() {
            return Err(error);
        }
    }

    fs_try!(
        "unmount old root",
        umount2(old_root.as_str(), MntFlags::MNT_DETACH)
    );
    fs_try!(
        "remove old root directory",
        fs::remove_dir(old_root.as_str())
    );

    Ok(())
}

fn setup_vessel_mounts(spec: &ContainerSpec, old_root: &str) -> Result<(), VesselError> {
    let read_only_rootfs = spec.read_only_rootfs;
    // An OverlayFS root starts with an empty upper layer, and hand-extracted
    // rootfs images may be missing the standard mount targets. Create them
    // before mounting; this also replaces the old pre-fork mutation of the
    // shared image rootfs.
    for directory in ["/proc", "/dev", "/tmp", "/etc", "/run"] {
        fs_try!(
            format!("create mount target {directory}"),
            fs::create_dir_all(directory)
        );
    }

    // Copy the host resolver configuration into this container's upper layer
    // instead of writing into the shared image. The old root is still mounted
    // at `old_root`, so the image file remains reachable. When --dns/--dns-opt
    // /--dns-search are given, generate /etc/resolv.conf from them instead.
    let resolv_content =
        if spec.dns.is_empty() && spec.dns_opts.is_empty() && spec.dns_search.is_empty() {
            fs::read(format!("{old_root}/etc/resolv.conf")).ok()
        } else {
            let mut content = String::new();
            for server in &spec.dns {
                content.push_str(&format!("nameserver {server}\n"));
            }
            if !spec.dns_search.is_empty() {
                content.push_str(&format!("search {}\n", spec.dns_search.join(" ")));
            }
            if !spec.dns_opts.is_empty() {
                content.push_str(&format!("options {}\n", spec.dns_opts.join(" ")));
            }
            Some(content.into_bytes())
        };
    if let Some(contents) = resolv_content {
        let target = Path::new("/etc/resolv.conf");
        if target.symlink_metadata().is_ok() {
            let _ = fs::remove_file(target);
        }
        if let Ok(mut file) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(target)
        {
            let _ = file.write_all(&contents);
        }
    }

    fs_try!(
        "mount /proc",
        mount(
            Some("proc"),
            "/proc",
            Some("proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&str>,
        )
    );

    fs_try!(
        "mount /dev tmpfs",
        mount(
            Some("tmpfs"),
            "/dev",
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_STRICTATIME,
            Some("mode=0755,size=65536k"),
        )
    );

    for directory in ["/dev/pts", "/dev/shm"] {
        fs_try!(format!("create {directory}"), fs::create_dir_all(directory));
    }

    for device in ["null", "zero", "full", "random", "urandom", "tty"] {
        let target = format!("/dev/{device}");
        if !Path::new(&target).exists() {
            fs_try!(
                format!("create {target}"),
                OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o666)
                    .open(&target)
            );
        }
        let source = format!("{old_root}/dev/{device}");
        fs_try!(
            format!("bind {source} to {target}"),
            mount(
                Some(source.as_str()),
                target.as_str(),
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
        );
    }

    fs_try!(
        "mount devpts",
        mount(
            Some("devpts"),
            "/dev/pts",
            Some("devpts"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )
    );

    let shm_options = match &spec.shm_size {
        Some(size) => match parse_size(size) {
            Ok(bytes) => format!("mode=1777,size={bytes}"),
            Err(error) => {
                return Err(VesselError::InvalidArgument(format!(
                    "invalid --shm-size {size:?}: {error}"
                )))
            }
        },
        None => "mode=1777,size=65536k".to_string(),
    };

    fs_try!(
        "mount /dev/shm",
        mount(
            Some("tmpfs"),
            "/dev/shm",
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some(shm_options.as_str()),
        )
    );

    if let Err(error) = replace_symlink("/dev/ptmx", "pts/ptmx") {
        return Err(error);
    }
    if let Err(error) = replace_symlink("/dev/stdin", "/proc/self/fd/0") {
        return Err(error);
    }
    if let Err(error) = replace_symlink("/dev/stdout", "/proc/self/fd/1") {
        return Err(error);
    }
    if let Err(error) = replace_symlink("/dev/stderr", "/proc/self/fd/2") {
        return Err(error);
    }
    if let Err(error) = replace_symlink("/dev/fd", "/proc/self/fd") {
        return Err(error);
    }

    fs_try!(
        "mount /tmp",
        mount(
            Some("tmpfs"),
            "/tmp",
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=1777"),
        )
    );

    if read_only_rootfs {
        // A read-only rootfs is only usable when the conventional writable
        // locations are still writable. /tmp was mounted above; /run is added
        // here before the root is remounted.
        fs_try!("create /run", fs::create_dir_all("/run"));
        fs_try!(
            "mount /run",
            mount(
                Some("tmpfs"),
                "/run",
                Some("tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some("mode=0755"),
            )
        );
    }

    Ok(())
}

/// Applies an OCI `config.json` mount list after `pivot_root`. Bind sources are
/// host paths, so they are reached through the still-mounted old root.
fn setup_oci_mounts(mounts: &[MountSpec], old_root: &str) -> Result<(), VesselError> {
    for entry in mounts {
        let destination = entry.destination.as_path();
        if !destination.is_absolute() {
            return Err(VesselError::InvalidArgument(format!(
                "mount destination {} is not absolute",
                destination.display()
            )));
        }

        let host_source = match (&entry.source, entry.bind) {
            (Some(source), true) => {
                if !source.is_absolute() {
                    return Err(VesselError::InvalidArgument(format!(
                        "bind mount source {} is not absolute",
                        source.display()
                    )));
                }
                Some(host_path(old_root, source))
            }
            _ => entry.source.clone(),
        };

        if let Err(error) = ensure_mount_destination(destination, host_source.as_deref()) {
            return Err(error);
        }

        if entry.bind {
            let source = match host_source.as_deref() {
                Some(source) => source,
                None => {
                    return Err(VesselError::InvalidArgument(format!(
                        "bind mount {} has no source",
                        destination.display()
                    )))
                }
            };
            let mut flags = MsFlags::MS_BIND;
            if entry.recursive {
                flags |= MsFlags::MS_REC;
            }
            fs_try!(
                format!("bind {} to {}", source.display(), destination.display()),
                mount(Some(source), destination, None::<&str>, flags, None::<&str>,)
            );
            if let Some(propagation) = entry.propagation {
                fs_try!(
                    format!("set propagation on {}", destination.display()),
                    mount(
                        None::<&str>,
                        destination,
                        None::<&str>,
                        propagation,
                        None::<&str>,
                    )
                );
            }
            if entry.flags.contains(MsFlags::MS_RDONLY) {
                fs_try!(
                    format!("make {} read-only", destination.display()),
                    mount(
                        Some(source),
                        destination,
                        None::<&str>,
                        MsFlags::MS_BIND | MsFlags::MS_REMOUNT | entry.flags,
                        None::<&str>,
                    )
                );
            }
        } else {
            // Mount read-only filesystems writable for now: a later entry may
            // need to create a mount point beneath one (for example
            // /sys/fs/cgroup under a read-only /sys). The second pass restores
            // the requested read-only state.
            let mut mount_flags = entry.flags;
            mount_flags.remove(MsFlags::MS_RDONLY);
            let fstype = entry.fstype.as_deref();
            let source = host_source
                .as_deref()
                .and_then(Path::to_str)
                .or(fstype)
                .unwrap_or("none");
            fs_try!(
                format!(
                    "mount {} on {}",
                    fstype.unwrap_or("none"),
                    destination.display()
                ),
                mount(
                    Some(source),
                    destination,
                    fstype,
                    mount_flags,
                    entry.data.as_deref(),
                )
            );
        }
    }

    for entry in mounts {
        if entry.bind || !entry.flags.contains(MsFlags::MS_RDONLY) {
            continue;
        }
        // Remounting a filesystem directly would change the superblock and can
        // flip the host's sysfs/cgroup2 mount read-only too, because those
        // filesystems share one superblock. Bind the mountpoint onto itself
        // first so MS_REMOUNT|MS_BIND changes only this mount.
        let destination = entry.destination.as_path();
        fs_try!(
            format!("bind {} onto itself", destination.display()),
            mount(
                Some(destination),
                destination,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
        );
        let flags = entry.flags | MsFlags::MS_REMOUNT | MsFlags::MS_BIND;
        fs_try!(
            format!("remount {} read-only", destination.display()),
            mount(None::<&str>, destination, None::<&str>, flags, None::<&str>,)
        );
    }
    Ok(())
}

fn host_path(old_root: &str, source: &Path) -> PathBuf {
    PathBuf::from(old_root).join(source.strip_prefix("/").unwrap_or(source))
}

fn ensure_mount_destination(destination: &Path, source: Option<&Path>) -> Result<(), VesselError> {
    if destination.exists() {
        return Ok(());
    }
    let source_is_file = source
        .and_then(|path| fs::metadata(path).ok())
        .map(|meta| meta.is_file())
        .unwrap_or(false);
    if let Some(parent) = destination.parent() {
        fs_try!(
            format!("create mount parent {}", parent.display()),
            fs::create_dir_all(parent)
        );
    }
    if source_is_file {
        fs_try!(
            format!("create mount point {}", destination.display()),
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o644)
                .open(destination)
        );
    } else {
        fs_try!(
            format!("create mount point {}", destination.display()),
            fs::create_dir_all(destination)
        );
    }
    Ok(())
}

/// Masks host kernel interfaces, makes sensitive `/proc` trees read-only and
/// remounts the rootfs read-only when requested. Runs after mount setup and
/// after sysctls, because `/proc/sys` must still be writable for those writes.
fn apply_path_restrictions(spec: &ContainerSpec) -> Result<(), VesselError> {
    for path in &spec.masked_paths {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(VesselError::Filesystem(format!(
                    "cannot inspect masked path {}: {error}",
                    path.display()
                )))
            }
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            fs_try!(
                format!("mask directory {}", path.display()),
                mount(
                    Some("tmpfs"),
                    path,
                    Some("tmpfs"),
                    MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                    Some("size=0"),
                )
            );
        } else {
            fs_try!(
                format!("mask {}", path.display()),
                mount(
                    Some("/dev/null"),
                    path,
                    None::<&str>,
                    MsFlags::MS_BIND,
                    None::<&str>,
                )
            );
        }
    }

    for path in &spec.readonly_paths {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(VesselError::Filesystem(format!(
                    "cannot inspect read-only path {}: {error}",
                    path.display()
                )))
            }
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        let mut bind_flags = MsFlags::MS_BIND;
        if metadata.is_dir() {
            bind_flags |= MsFlags::MS_REC;
        }
        fs_try!(
            format!("bind {} onto itself", path.display()),
            mount(Some(path), path, None::<&str>, bind_flags, None::<&str>)
        );
        fs_try!(
            format!("make {} read-only", path.display()),
            mount(
                None::<&str>,
                path,
                None::<&str>,
                MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY,
                None::<&str>,
            )
        );
    }

    if spec.read_only_rootfs {
        fs_try!(
            "remount root read-only",
            mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY,
                None::<&str>,
            )
        );
    }
    Ok(())
}

/// Creates OCI `linux.devices` nodes after the mount list has made their
/// parent directories available. Existing nodes are left alone (a bind-mounted
/// host /dev is authoritative).
fn create_devices(devices: &[DeviceSpec]) -> Result<(), VesselError> {
    for device in devices {
        if !device.path.is_absolute() {
            return Err(VesselError::InvalidArgument(format!(
                "device path {} is not absolute",
                device.path.display()
            )));
        }
        if fs::symlink_metadata(&device.path).is_ok() {
            continue;
        }
        if let Some(parent) = device.path.parent() {
            fs_try!(
                format!("create device parent {}", parent.display()),
                fs::create_dir_all(parent)
            );
        }
        let type_bits = match device.kind {
            DeviceKind::Char => libc::S_IFCHR,
            DeviceKind::Block => libc::S_IFBLK,
            DeviceKind::Fifo => libc::S_IFIFO,
        };
        let mode = type_bits | (device.mode & 0o7777);
        let dev = match device.kind {
            DeviceKind::Fifo => 0,
            _ => libc::makedev(device.major as libc::c_uint, device.minor as libc::c_uint),
        };
        let c_path = match CString::new(device.path.as_os_str().as_bytes()) {
            Ok(path) => path,
            Err(_) => {
                return Err(VesselError::InvalidArgument(format!(
                    "device path {} contains NUL",
                    device.path.display()
                )))
            }
        };
        // SAFETY: c_path is a valid NUL-terminated string and the remaining
        // arguments are integers; mknod(2) does not retain the pointer.
        let result = unsafe { libc::mknod(c_path.as_ptr(), mode as libc::mode_t, dev) };
        if result != 0 {
            return Err(VesselError::Filesystem(format!(
                "mknod {}: {}",
                device.path.display(),
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: the path is a valid NUL-terminated string; chmod/chown only
        // read their integer arguments.
        let result =
            unsafe { libc::chmod(c_path.as_ptr(), (device.mode & 0o7777) as libc::mode_t) };
        if result != 0 {
            return Err(VesselError::Filesystem(format!(
                "chmod {}: {}",
                device.path.display(),
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: as above; the uid/gid are plain integers.
        let result = unsafe { libc::chown(c_path.as_ptr(), device.uid, device.gid) };
        if result != 0 {
            return Err(VesselError::Filesystem(format!(
                "chown {}: {}",
                device.path.display(),
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

/// OCI specifies a set of default devices and symlinks every runtime must
/// provide in addition to `linux.devices`.
fn create_oci_default_devices() -> Result<(), VesselError> {
    let defaults = [
        ("/dev/null", 1, 3),
        ("/dev/zero", 1, 5),
        ("/dev/full", 1, 7),
        ("/dev/random", 1, 8),
        ("/dev/urandom", 1, 9),
        ("/dev/tty", 5, 0),
        ("/dev/ptmx", 5, 2),
    ]
    .map(|(path, major, minor)| DeviceSpec {
        path: PathBuf::from(path),
        kind: DeviceKind::Char,
        major,
        minor,
        mode: 0o666,
        uid: 0,
        gid: 0,
    });
    create_devices(&defaults)?;

    // /dev/ptmx is required to be the devpts multiplexer symlink. The device
    // check follows the link to the /dev/pts/ptmx node created by devpts.
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
        ("/dev/ptmx", "pts/ptmx"),
    ] {
        replace_symlink(link, target)?;
    }
    Ok(())
}

fn prepare_pivot_dir(name: &str) -> Result<(), VesselError> {
    let path = Path::new(name);
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            fs_try!("remove stale pivot symlink", fs::remove_file(path));
        }
        Ok(meta) if meta.is_dir() => {
            fs_try!("remove stale pivot directory", fs::remove_dir(path));
        }
        Ok(_) => {
            fs_try!("remove stale pivot file", fs::remove_file(path));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot inspect pivot directory {name}: {error}"
            )))
        }
    }
    fs_try!("create pivot directory", fs::create_dir(path));
    Ok(())
}

fn replace_symlink(link: &str, target: &str) -> Result<(), VesselError> {
    match fs::symlink_metadata(link) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            fs_try!("remove directory at symlink target", fs::remove_dir(link));
        }
        Ok(_) => {
            fs_try!("remove file at symlink target", fs::remove_file(link));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot inspect symlink target {link}: {error}"
            )))
        }
    }
    fs_try!("create symlink", symlink(target, link));
    Ok(())
}

fn exec_payload(
    spec: &ContainerSpec,
    error_pipe: &OwnedFd,
    status_pipe: Option<&OwnedFd>,
    start: Option<File>,
) -> ! {
    mark_fds_cloexec();

    // The payload is as ready as it can be before security is applied and the
    // OCI create/start pause is released.
    if let Some(pipe) = status_pipe {
        write_message(pipe.as_raw_fd(), b"ready\n");
    }

    if let Some(file) = start {
        if let Err(message) = wait_for_start(&file) {
            fail(error_pipe, &VesselError::RuntimeSetup(message));
        }
    }

    // startContainer hooks run at `start`, not at `create`, and before the
    // container's capabilities, no-new-privs and seccomp policy take effect.
    if !spec.start_hooks.is_empty() {
        if let Err(error) = hooks::run_child_hooks_with_state(
            &spec.start_hooks,
            Path::new("/"),
            spec.start_hook_state.as_deref(),
        ) {
            fail(error_pipe, &error);
        }
    }

    // Capabilities, no-new-privs, Landlock and seccomp belong to the payload,
    // not to the unconfined init stub that reaps it. Seccomp is installed last,
    // immediately before exec.
    if let Err(error) = security::apply(spec) {
        fail(error_pipe, &error);
    }

    let Some((program, arguments)) = spec.command.split_first() else {
        fail(
            error_pipe,
            &VesselError::Internal("payload command is empty".into()),
        );
    };

    let mut command = Command::new(program);
    command.args(arguments);
    command.env_clear();
    if spec.default_env && spec.env.is_empty() {
        command.env("PATH", DEFAULT_PATH);
        command.env("HOME", "/root");
        command.env("HOSTNAME", &spec.hostname);
        if let Ok(term) = std::env::var("TERM") {
            command.env("TERM", term);
        }
    } else {
        for entry in &spec.env {
            if let Some((key, value)) = entry.split_once('=') {
                command.env(key, value);
            }
        }
    }
    command.current_dir(&spec.cwd);

    let error = command.exec();
    let (exit_code, message) = match error.raw_os_error() {
        Some(libc::ENOENT) => (127, format!("command not found: {program}")),
        Some(libc::EACCES) => (126, format!("command is not executable: {program}")),
        _ => (125, format!("exec {program} failed: {error}")),
    };
    write_child_error(error_pipe, E_RUNTIME_SETUP, exit_code, &message);
    // SAFETY: _exit is async-signal-safe and never returns.
    unsafe { libc::_exit(exit_code) }
}

/// Waits for the runtime to finish createRuntime hooks. Opening a FIFO for
/// reading blocks until the writer appears, which is exactly the gate: the
/// child does not advance to createContainer or pivot_root before then.
fn wait_for_create_gate(path: Option<&Path>) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    loop {
        match OpenOptions::new().read(true).open(path) {
            Ok(mut file) => {
                let mut byte = [0_u8; 1];
                // A writer that closes without writing still releases the gate.
                let _ = file.read(&mut byte);
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(format!(
                    "cannot open create gate {}: {error}",
                    path.display()
                ))
            }
        }
    }
}

/// Opens the OCI start FIFO without blocking. It is opened before credentials
/// are dropped, so a non-root container user can still read from it.
fn open_pause_fifo(path: Option<&Path>) -> Result<Option<File>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) => Err(format!(
            "cannot open start fifo {}: {error}",
            path.display()
        )),
    }
}

/// Blocks until `vessel-oci start` opens the other end of the FIFO. A writer
/// that closes without writing still counts as a start, matching OCI runtimes.
fn wait_for_start(file: &File) -> Result<(), String> {
    let fd = file.as_raw_fd();
    loop {
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the pollfd is valid for the duration of the call and poll
        // does not retain the pointer.
        let result = unsafe { libc::poll(&mut descriptor, 1, -1) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("cannot wait for start fifo: {error}"));
        }
        if result == 0 {
            continue;
        }
        let mut byte = [0_u8; 1];
        // SAFETY: `byte` is valid for one byte and the fd is owned by `file`.
        let read = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if read < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("cannot read start fifo: {error}"));
        }
        return Ok(());
    }
}

/// Brings the loopback interface up in the new network namespace. Runs before
/// `pivot_root` while the host's `ip` binary is still reachable; it operates on
/// the container's netns because this process has already unshared
/// `CLONE_NEWNET`. Phase 12 replaces this subprocess with netlink.
pub fn bring_up_loopback() -> std::io::Result<()> {
    let status = match Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status()
    {
        Ok(status) => status,
        Err(error) => {
            return Err(std::io::Error::new(
                error.kind(),
                format!("cannot run `ip link set lo up`: {error}"),
            ))
        }
    };
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "`ip link set lo up` exited with {status}"
        )))
    }
}

/// Asks the kernel to SIGKILL this process when `expected` (its parent) dies.
/// The `getppid` check closes the race where the parent died before `prctl`.
fn die_with_parent(expected: Pid) -> std::io::Result<()> {
    // SAFETY: PR_SET_PDEATHSIG takes integer arguments only and does not
    // retain pointers.
    let result = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let parent = getppid();
    // Inside a new PID namespace a parent outside the namespace has PID 0.
    // There is no way to compare it with the host PID; the death signal still
    // works because the kernel tracks the real parent.
    if parent != expected && parent.as_raw() != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "parent already exited",
        ));
    }
    Ok(())
}

/// Writes this process's PID into the pre-created cgroup. Descendants inherit
/// the membership, so the whole container is covered before the first exec.
fn join_cgroup(path: &Path) -> std::io::Result<()> {
    let mut file = match OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.procs"))
    {
        Ok(file) => file,
        Err(error) => return Err(error),
    };
    file.write_all(b"0\n")
}

/// Joins an existing network namespace by opening its ns file and calling setns.
/// Used for `container:<id>` network mode.
fn join_netns(path: &Path) -> std::io::Result<()> {
    let ns_file = File::open(path)?;
    // SAFETY: setns takes an fd and a flag. CLONE_NEWNET (0x4000000) tells
    // the kernel to join the network namespace.
    let result = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn set_dumpable_false() -> std::io::Result<()> {
    // SAFETY: prctl with PR_SET_DUMPABLE and integer arguments has no pointer
    // arguments and cannot affect memory safety.
    let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if result == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_process_name(name: &'static [u8]) {
    // SAFETY: `name` is a NUL-terminated static byte string of at most 15 bytes
    // (PR_SET_NAME truncates); prctl only reads it during the call.
    unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr() as libc::c_ulong, 0, 0, 0);
    }
}

fn mark_fds_cloexec() {
    // SAFETY: close_range takes only integer arguments; flag 4 marks the range
    // close-on-exec instead of closing it. Passing u32::MAX is the documented
    // "to the end" sentinel.
    let result =
        unsafe { libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, CLOSE_RANGE_CLOEXEC) };
    if result == 0 {
        return;
    }

    // Fallback for kernels without close_range: only trust /proc after proving
    // it is procfs (a hostile bind mount could otherwise redirect the walk).
    if !is_procfs(Path::new("/proc")) {
        return;
    }
    if let Ok(entries) = fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if fd >= 3 {
                // SAFETY: fcntl(F_SETFD) only reads the integer argument.
                unsafe {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
        }
    }
}

fn is_procfs(path: &Path) -> bool {
    matches!(statfs_magic(path), Ok(magic) if magic == PROC_SUPER_MAGIC)
}

fn statfs_magic(path: &Path) -> std::io::Result<i64> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: `statfs` is zero-initialised and valid for writes; `c_path` is a
    // NUL-terminated C string that outlives the syscall.
    let mut statfs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the duration of the syscall.
    let result = unsafe { libc::statfs(c_path.as_ptr(), &mut statfs) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(statfs.f_type as i64)
}

fn fail(error_pipe: &OwnedFd, error: &VesselError) -> ! {
    write_child_error(
        error_pipe,
        error.code(),
        error.exit_code(),
        &error.to_string(),
    );
    // SAFETY: _exit is async-signal-safe and never returns.
    unsafe { libc::_exit(error.exit_code()) }
}

fn write_child_error(error_pipe: &OwnedFd, code: &str, exit_code: i32, message: &str) {
    let message = message.replace(['\n', '\t', '\r'], " ");
    let message: String = message.chars().take(2000).collect();
    let line = format!("{code}\t{exit_code}\t{message}\n");
    write_message(error_pipe.as_raw_fd(), line.as_bytes());
}

/// Async-signal-safe write helper used after `fork()`.
fn write_message(fd: RawFd, bytes: &[u8]) {
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: the slice is valid for the given length and fd is owned by
        // the caller; write(2) does not retain the pointer.
        let result =
            unsafe { libc::write(fd, bytes[written..].as_ptr().cast(), bytes.len() - written) };
        if result > 0 {
            written += result as usize;
        } else if result < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
        {
            continue;
        } else {
            break;
        }
    }
}

/// Parses the single line written by the setup child.
pub fn parse_child_error(bytes: &[u8]) -> Option<VesselError> {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().find(|line| !line.is_empty())?;
    let mut fields = line.splitn(3, '\t');
    let code = code_from_wire(fields.next()?);
    let exit_code = fields.next()?.parse::<i32>().unwrap_or(125);
    let message = fields
        .next()
        .unwrap_or("container setup failed")
        .to_string();
    Some(VesselError::ChildFailure {
        code,
        exit_code,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vessel_core::error::{E_FILESYSTEM, E_INTERNAL, E_NAMESPACE};

    #[test]
    fn parses_child_failure_lines() {
        let error =
            parse_child_error(b"E_NAMESPACE\t125\tunshare failed: EPERM\n").expect("error line");
        match error {
            VesselError::ChildFailure {
                code,
                exit_code,
                message,
            } => {
                assert_eq!(code, E_NAMESPACE);
                assert_eq!(exit_code, 125);
                assert_eq!(message, "unshare failed: EPERM");
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn ignores_empty_error_pipe() {
        assert!(parse_child_error(b"").is_none());
    }

    #[test]
    fn unknown_codes_are_internal() {
        let error = parse_child_error(b"E_BOGUS\t7\tboom\n").expect("error line");
        assert_eq!(error.code(), E_INTERNAL);
        assert_eq!(error.exit_code(), 7);
    }

    #[test]
    fn filesystem_error_code_is_stable() {
        assert_eq!(
            parse_child_error(b"E_FILESYSTEM\t125\tmount failed\n")
                .expect("error line")
                .code(),
            E_FILESYSTEM
        );
    }

    #[test]
    fn bind_sources_are_resolved_through_the_old_root() {
        assert_eq!(
            host_path("/old", Path::new("/var/lib/data")),
            PathBuf::from("/old/var/lib/data")
        );
        assert_eq!(host_path("/old", Path::new("/")), PathBuf::from("/old"));
    }
}
