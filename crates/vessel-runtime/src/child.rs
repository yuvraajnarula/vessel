//! Post-fork container setup.
//!
//! Everything in this module runs after `fork()` in the setup child or in the
//! PID 1 init stub. It deliberately avoids `?`, `panic!`, `unwrap` and `expect`;
//! failures are written to a close-on-exec pipe and the process leaves with
//! `libc::_exit`.
#![allow(clippy::question_mark)] // Roadmap rule 5 forbids `?` after fork.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{IoSlice, Read, Write};

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use nix::errno::Errno;
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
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

use crate::spec::{
    ContainerSpec, DeviceKind, DeviceSpec, MountPlan, MountSpec, OverlayMount, SecretMountSpec,
};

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
    if let Some(cgroup) = &spec.cgroup_path {
        if !spec.cgroup_prejoined {
            if let Err(error) = join_cgroup(cgroup) {
                fail(
                    &error_pipe,
                    &VesselError::Cgroup(format!(
                        "cannot join cgroup {}: {error}",
                        cgroup.display()
                    )),
                );
            }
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

    // Create the user namespace separately. The launcher parent must install
    // uid/gid maps while this child waits; helper binaries need to run outside
    // the new namespace to map subordinate IDs.
    if spec.namespace_flags & libc::CLONE_NEWUSER != 0 {
        // SAFETY: unshare(2) takes only an integer flag word.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            fail(
                &error_pipe,
                &VesselError::Namespace(format!(
                    "unshare user namespace failed: {}",
                    std::io::Error::last_os_error()
                )),
            );
        }
        write_message(status_pipe.as_raw_fd(), b"userns\n");
        let mut byte = [0_u8; 1];
        loop {
            // SAFETY: byte is a valid one-byte writable buffer.
            let read = unsafe { libc::read(gate_pipe.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
            if read == 1 {
                break;
            }
            if read < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            fail(
                &error_pipe,
                &VesselError::Namespace("user namespace mapping was not completed".into()),
            );
        }
    }

    // Create every namespace except PID first, so the loopback helper runs in
    // the container's network namespace without becoming the first PID of the
    // new PID namespace (which would make later forks fail with ENOMEM).
    // Use the raw syscall: nix's CloneFlags has no CLONE_NEWTIME bit, so
    // from_bits_truncate would silently drop the optional time namespace.
    let without_pid = spec.namespace_flags & !(libc::CLONE_NEWPID | libc::CLONE_NEWUSER);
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

    // UID/GID maps have been installed by the launcher while we waited above.
    // Rootless bridge runs must stay dumpable until the supervisor has opened
    // `/proc/<pid>/ns/net` and started the usermode network helper: a
    // non-dumpable process hides its namespace links from same-uid peers.
    let delay_dumpable = spec.rootless && spec.netns_gate;
    if !delay_dumpable {
        if let Err(error) = set_dumpable_false() {
            fail(
                &error_pipe,
                &VesselError::Internal(format!("PR_SET_DUMPABLE failed: {error}")),
            );
        }
    }

    // If netns_target is set, join the target container's network namespace
    // instead of creating a new one. This is used for `container:<id>` network mode.
    if let Some(target_fd) = spec.netns_target_fd {
        if let Err(error) = join_netns(target_fd) {
            fail(
                &error_pipe,
                &VesselError::Network(format!(
                    "cannot join network namespace {}: {error}",
                    spec.netns_target
                        .as_deref()
                        .map(|path| path.display().to_string())
                        .unwrap_or_else(|| format!("fd {target_fd}"))
                )),
            );
        }
        // The setup child has joined the namespace. Do not retain a namespace
        // descriptor in PID 1 or the payload.
        // SAFETY: this descriptor was opened by the parent and is inherited
        // across fork; no Rust owner in this child will close it later.
        unsafe {
            libc::close(target_fd);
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
        if let Err(error) = crate::network::bring_up_loopback() {
            fail(&error_pipe, &error);
        }
    }

    // Rootless bridge runs are configured by the supervisor after this child
    // pauses on the network gate below; the supervisor starts slirp4netns in
    // the host namespace so published ports are reachable from outside.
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

    // The network helper has finished with `/proc/<pid>/ns/net`; hide the
    // process from same-uid peers before any container setup continues.
    if delay_dumpable {
        if let Err(error) = set_dumpable_false() {
            fail(
                &error_pipe,
                &VesselError::Internal(format!("PR_SET_DUMPABLE failed: {error}")),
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

    let mut mount_spec = spec.clone();
    if let Err(error) = prepare_bind_mounts(&mut mount_spec) {
        fail(&error_pipe, &error);
    }
    if let Err(error) = setup_mounts(&mount_spec) {
        fail(&error_pipe, &error);
    }
    drop(mount_spec);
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

    // Hand the supervisor the namespace and root descriptors it needs for
    // `exec`. PID 1 is the only process that can open them after the
    // container makes itself non-dumpable; the supervisor keeps them for the
    // container lifetime and passes them to exec children across fork.
    if let Some(socket) = spec.namespace_fd_pipe {
        if let Err(message) = send_namespace_fds(socket, spec.rootless) {
            fail(&error_pipe, &VesselError::RuntimeSetup(message));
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
    // default mounts so a shared /tmp or /dev cannot shadow them.
    if !spec.extra_mounts.is_empty() {
        if let Err(error) = setup_oci_mounts(&spec.extra_mounts, &old_root) {
            return Err(error);
        }
    }

    // Secrets are mounted after every image/flag mount so a bind mount cannot
    // replace the read-only tmpfs with a writable path. The values never touch
    // the container's overlay upper layer.
    if !spec.secret_mounts.is_empty() {
        if let Err(error) = setup_secret_mounts(spec) {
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

/// Applies an OCI `config.json` mount list after `pivot_root`. Pinned bind
/// sources are mounted by descriptor; other host paths use the still-mounted
/// old root.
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
                if entry.bind_source_fd.is_some() {
                    Some(source.clone())
                } else {
                    Some(host_path(old_root, source))
                }
            }
            _ => entry.source.clone(),
        };

        if let Err(error) =
            ensure_mount_destination(destination, host_source.as_deref(), entry.bind_source_fd)
        {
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
            if let Some(source_fd) = entry.bind_source_fd {
                if let Err(error) = move_mount_from_fd(source_fd, destination) {
                    return Err(VesselError::Filesystem(format!(
                        "bind {} to {}: {error}",
                        source.display(),
                        destination.display()
                    )));
                }
            } else {
                fs_try!(
                    format!("bind {} to {}", source.display(), destination.display()),
                    mount(Some(source), destination, None::<&str>, flags, None::<&str>,)
                );
            }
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
                        Some(destination),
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

fn prepare_bind_mounts(spec: &mut ContainerSpec) -> Result<(), VesselError> {
    let mut source_handles = Vec::new();
    let mut mount_handles = Vec::new();
    if let MountPlan::Oci(mounts) = &mut spec.mounts {
        if let Err(error) = prepare_mount_specs(mounts, &mut source_handles, &mut mount_handles) {
            return Err(error);
        }
    }
    if let Err(error) = prepare_mount_specs(
        &mut spec.extra_mounts,
        &mut source_handles,
        &mut mount_handles,
    ) {
        return Err(error);
    }
    spec.bind_source_handles.extend(source_handles);
    spec.bind_source_handles.extend(
        mount_handles
            .into_iter()
            .map(|handle| Arc::new(File::from(handle))),
    );
    Ok(())
}

fn prepare_mount_specs(
    mounts: &mut [MountSpec],
    source_handles: &mut Vec<Arc<File>>,
    mount_handles: &mut Vec<OwnedFd>,
) -> Result<(), VesselError> {
    for mount in mounts {
        let Some(pinned_source_fd) = mount.bind_source_fd else {
            continue;
        };
        let source = match mount.source.as_deref() {
            Some(source) => source,
            None => {
                return Err(VesselError::InvalidArgument(format!(
                    "bind mount {} has no source",
                    mount.destination.display()
                )))
            }
        };
        let (_, source_handle) = match crate::mounts::pin_bind_source(source) {
            Ok(pinned) => pinned,
            Err(error) => return Err(error),
        };
        let same = match same_inode(pinned_source_fd, source_handle.as_raw_fd()) {
            Ok(same) => same,
            Err(error) => return Err(error),
        };
        if !same {
            return Err(VesselError::InvalidArgument(format!(
                "bind source {} changed while preparing the mount",
                source.display()
            )));
        }
        let mount_fd = match open_tree_from_fd(source_handle.as_raw_fd(), mount.recursive) {
            Ok(mount_fd) => mount_fd,
            Err(error) => return Err(error),
        };
        mount.bind_source_fd = Some(mount_fd.as_raw_fd());
        source_handles.push(source_handle);
        mount_handles.push(mount_fd);
    }
    Ok(())
}

fn same_inode(first_fd: RawFd, second_fd: RawFd) -> Result<bool, VesselError> {
    // SAFETY: libc::stat is a plain C output struct and zero is a valid
    // initial value before fstat fills it.
    let mut first: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: libc::stat is a plain C output struct and zero is a valid
    // initial value before fstat fills it.
    let mut second: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: both descriptors are live and both stat structs are writable.
    if unsafe { libc::fstat(first_fd, &mut first) } != 0 {
        return Err(VesselError::Filesystem(format!(
            "cannot inspect pinned bind source fd {first_fd}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: both descriptors are live and both stat structs are writable.
    if unsafe { libc::fstat(second_fd, &mut second) } != 0 {
        return Err(VesselError::Filesystem(format!(
            "cannot inspect resolved bind source fd {second_fd}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(first.st_dev == second.st_dev
        && first.st_ino == second.st_ino
        && first.st_mode & libc::S_IFMT == second.st_mode & libc::S_IFMT)
}

fn open_tree_from_fd(source_fd: RawFd, recursive: bool) -> Result<OwnedFd, VesselError> {
    const OPEN_TREE_CLONE: libc::c_uint = 1;
    const OPEN_TREE_CLOEXEC: libc::c_uint = libc::O_CLOEXEC as libc::c_uint;
    const AT_EMPTY_PATH: libc::c_uint = 0x1000;
    const AT_RECURSIVE: libc::c_uint = 0x8000;

    let empty_path = c"".as_ptr();
    let mut tree_flags = OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH;
    if recursive {
        // SAFETY: libc::stat is a plain C output struct and zero is a valid
        // initial value before fstat fills it.
        let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: source_fd is the live pinned source, and metadata points to
        // writable storage for fstat.
        if unsafe { libc::fstat(source_fd, &mut metadata) } != 0 {
            return Err(VesselError::Filesystem(format!(
                "cannot inspect bind source fd {source_fd}: {}",
                std::io::Error::last_os_error()
            )));
        }
        if metadata.st_mode & libc::S_IFMT == libc::S_IFDIR {
            tree_flags |= AT_RECURSIVE;
        }
    }

    // SAFETY: source_fd is a live O_PATH descriptor retained through setup;
    // empty_path is NUL-terminated and the flags request a detached clone.
    let tree_fd =
        unsafe { libc::syscall(libc::SYS_open_tree, source_fd, empty_path, tree_flags) as RawFd };
    if tree_fd < 0 {
        return Err(VesselError::Filesystem(format!(
            "open_tree failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: open_tree returned a new descriptor on success.
    Ok(unsafe { OwnedFd::from_raw_fd(tree_fd) })
}

fn move_mount_from_fd(mount_fd: RawFd, destination: &Path) -> Result<(), VesselError> {
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;

    let destination = match CString::new(destination.as_os_str().as_bytes()) {
        Ok(destination) => destination,
        Err(error) => {
            return Err(VesselError::InvalidArgument(format!(
                "mount destination contains NUL: {error}"
            )))
        }
    };
    let empty_path = c"".as_ptr();
    // SAFETY: mount_fd is the detached mount returned by open_tree; destination
    // is a NUL-terminated absolute path in the current mount namespace.
    let moved = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mount_fd,
            empty_path,
            libc::AT_FDCWD,
            destination.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    let move_error = if moved < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    if let Some(error) = move_error {
        return Err(VesselError::Filesystem(format!(
            "move_mount failed: {error}"
        )));
    }
    Ok(())
}

/// Opens a directory under the container root, creating missing components
/// without following symlinks. Used for secret mount targets.
fn open_create_dir_nofollow(path: &Path) -> Result<File, VesselError> {
    if !path.is_absolute() {
        return Err(VesselError::InvalidArgument(format!(
            "secret target parent {} is not absolute",
            path.display()
        )));
    }

    // SAFETY: the path is a static NUL-terminated string and open does not
    // retain the pointer.
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(VesselError::RuntimeSetup(format!(
            "cannot open / for secret mount: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: open returned a new descriptor on success.
    let mut current = unsafe { File::from_raw_fd(root_fd) };

    for component in path.components() {
        let name = match component {
            std::path::Component::RootDir => continue,
            std::path::Component::Normal(name) => name,
            _ => {
                return Err(VesselError::InvalidArgument(format!(
                    "secret target parent {} contains . or ..",
                    path.display()
                )))
            }
        };
        let c_name = match CString::new(name.as_bytes()) {
            Ok(name) => name,
            Err(_) => {
                return Err(VesselError::InvalidArgument(format!(
                    "secret target parent {} contains a NUL byte",
                    path.display()
                )))
            }
        };
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: current is an open directory descriptor and c_name is
        // NUL-terminated; openat does not retain either pointer.
        let mut fd = unsafe { libc::openat(current.as_raw_fd(), c_name.as_ptr(), flags) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(VesselError::RuntimeSetup(format!(
                    "cannot open secret mount parent component {}: {error}",
                    name.to_string_lossy()
                )));
            }
            // SAFETY: current and c_name are valid and owned for this call.
            let created = unsafe { libc::mkdirat(current.as_raw_fd(), c_name.as_ptr(), 0o755) };
            if created != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EEXIST) {
                    return Err(VesselError::RuntimeSetup(format!(
                        "cannot create secret mount parent {}: {error}",
                        path.display()
                    )));
                }
            }
            // SAFETY: same as above; this now targets the directory we just
            // created (or one created concurrently).
            fd = unsafe { libc::openat(current.as_raw_fd(), c_name.as_ptr(), flags) };
            if fd < 0 {
                return Err(VesselError::RuntimeSetup(format!(
                    "cannot open secret mount parent {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                )));
            }
        }
        // SAFETY: openat returned a new descriptor on success.
        current = unsafe { File::from_raw_fd(fd) };
    }

    Ok(current)
}

/// Copies one secret value from its memfd into the tmpfs file. Runs after fork
/// and therefore avoids `?`, `panic!`, `unwrap` and `expect`.
fn copy_secret_value(source: RawFd, destination: RawFd) -> Result<(), VesselError> {
    // SAFETY: source is a live descriptor owned by the spec.
    if unsafe { libc::lseek(source, 0, libc::SEEK_SET) } < 0 {
        return Err(VesselError::RuntimeSetup(format!(
            "cannot rewind secret value: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut buffer = [0u8; 64 * 1024];
    loop {
        // SAFETY: buffer is writable and its length is passed exactly.
        let read = unsafe { libc::read(source, buffer.as_mut_ptr().cast(), buffer.len()) };
        if read < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(VesselError::RuntimeSetup(format!(
                "cannot read secret value: {error}"
            )));
        }
        if read == 0 {
            return Ok(());
        }
        let mut written = 0usize;
        while written < read as usize {
            // SAFETY: the slice starts at written and has the remaining length.
            let count = unsafe {
                libc::write(
                    destination,
                    buffer.as_ptr().add(written).cast(),
                    read as usize - written,
                )
            };
            if count < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(VesselError::RuntimeSetup(format!(
                    "cannot write secret value: {error}"
                )));
            }
            if count == 0 {
                return Err(VesselError::RuntimeSetup(
                    "short write while storing a secret".into(),
                ));
            }
            written += count as usize;
        }
    }
}

/// Mounts each secret target's parent as a small read-only tmpfs and writes the
/// secret file with mode 0400. Grouping by parent avoids hiding an earlier
/// secret when two targets share `/run/secrets`.
fn setup_secret_mounts(spec: &ContainerSpec) -> Result<(), VesselError> {
    let mut groups: Vec<(PathBuf, Vec<&SecretMountSpec>)> = Vec::new();
    for secret in &spec.secret_mounts {
        if !secret.target.is_absolute() {
            return Err(VesselError::InvalidArgument(format!(
                "secret target {} is not absolute",
                secret.target.display()
            )));
        }
        if secret.target.components().any(|component| {
            !matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        }) {
            return Err(VesselError::InvalidArgument(format!(
                "secret target {} contains . or ..",
                secret.target.display()
            )));
        }
        let parent = match secret.target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => {
                return Err(VesselError::InvalidArgument(format!(
                    "secret target {} has no file name",
                    secret.target.display()
                )))
            }
        };
        match groups
            .iter_mut()
            .find(|(candidate, _)| *candidate == parent)
        {
            Some((_, entries)) => entries.push(secret),
            None => groups.push((parent, vec![secret])),
        }
    }

    for (parent, secrets) in groups {
        let original = match open_create_dir_nofollow(&parent) {
            Ok(directory) => directory,
            Err(error) => return Err(error),
        };
        // /proc is mounted by setup_vessel_mounts before secrets. The magic
        // link lets us mount on the exact inode we validated, so a renamed or
        // replaced directory in the image cannot redirect the mount.
        let mount_target = format!("/proc/self/fd/{}", original.as_raw_fd());
        fs_try!(
            format!("mount secret tmpfs at {}", parent.display()),
            mount(
                Some("tmpfs"),
                mount_target.as_str(),
                Some("tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                Some("mode=0755,size=16m"),
            )
        );
        // Resolve the path after mounting. The fd magic link still names the
        // original directory inode, now hidden beneath the tmpfs mount.
        let mounted = match File::open(&parent) {
            Ok(file) => file,
            Err(error) => {
                return Err(VesselError::RuntimeSetup(format!(
                    "cannot open secret tmpfs at {}: {error}",
                    parent.display()
                )))
            }
        };

        for secret in secrets {
            let name = match secret.target.file_name() {
                Some(name) => name,
                None => {
                    return Err(VesselError::InvalidArgument(format!(
                        "secret target {} has no file name",
                        secret.target.display()
                    )))
                }
            };
            if name == "." || name == ".." {
                return Err(VesselError::InvalidArgument(format!(
                    "secret target {} is not a file name",
                    secret.target.display()
                )));
            }
            let c_name = match CString::new(name.as_bytes()) {
                Ok(name) => name,
                Err(_) => {
                    return Err(VesselError::InvalidArgument(format!(
                        "secret target {} contains a NUL byte",
                        secret.target.display()
                    )))
                }
            };
            // SAFETY: mounted is an open directory descriptor and c_name is
            // NUL-terminated; openat does not retain either pointer.
            let fd = unsafe {
                libc::openat(
                    mounted.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o400,
                )
            };
            if fd < 0 {
                return Err(VesselError::RuntimeSetup(format!(
                    "cannot create secret file {}: {}",
                    secret.target.display(),
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: openat returned a new descriptor on success.
            let file = unsafe { File::from_raw_fd(fd) };
            if let Err(error) = copy_secret_value(secret.fd, file.as_raw_fd()) {
                return Err(error);
            }
            // The mode passed to openat is filtered by the process umask.
            // Force exactly 0400 so the container user cannot widen it.
            // SAFETY: file is a live descriptor.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o400) } != 0 {
                return Err(VesselError::RuntimeSetup(format!(
                    "cannot set secret file mode {}: {}",
                    secret.target.display(),
                    std::io::Error::last_os_error()
                )));
            }
        }

        // The validated parent path cannot be modified by a payload until
        // setup completes. Use it for remount: `/proc/self/fd/<original>`
        // refers to the covered directory, which some kernels reject as a
        // remount target even though it was accepted for the initial mount.
        fs_try!(
            format!("make secret tmpfs read-only at {}", parent.display()),
            mount(
                None::<&str>,
                parent.as_path(),
                None::<&str>,
                MsFlags::MS_REMOUNT
                    | MsFlags::MS_RDONLY
                    | MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV
                    | MsFlags::MS_NOEXEC,
                None::<&str>,
            )
        );
    }

    Ok(())
}

fn ensure_mount_destination(
    destination: &Path,
    source: Option<&Path>,
    source_fd: Option<RawFd>,
) -> Result<(), VesselError> {
    if destination.exists() {
        return Ok(());
    }
    let source_is_file = if let Some(fd) = source_fd {
        // SAFETY: libc::stat is a plain C output struct and zero is a valid
        // initial value before fstat fills it.
        let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is a live pinned source descriptor, and metadata points
        // to writable storage for fstat.
        if unsafe { libc::fstat(fd, &mut metadata) } != 0 {
            return Err(VesselError::Filesystem(format!(
                "cannot inspect bind source fd {fd}: {}",
                std::io::Error::last_os_error()
            )));
        }
        metadata.st_mode & libc::S_IFMT == libc::S_IFREG
    } else {
        source
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.is_file())
            .unwrap_or(false)
    };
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
        let is_root_user = spec.user.as_ref().is_none_or(|user| user.uid == 0);
        let has_home = spec.env.iter().any(|entry| entry.starts_with("HOME="));
        let has_hostname = spec.env.iter().any(|entry| entry.starts_with("HOSTNAME="));
        if spec.default_env && !has_hostname {
            command.env("HOSTNAME", &spec.hostname);
        }
        if spec.default_env && is_root_user && !has_home {
            command.env("HOME", "/root");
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

/// Joins an already-open network namespace descriptor.
fn join_netns(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: setns takes an fd and a flag. CLONE_NEWNET (0x4000000) tells
    // the kernel to join the network namespace.
    let result = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Sends the descriptors needed to enter this container from the supervisor:
/// `[user (rootless only), mnt, uts, ipc, net, cgroup, pid, root]`.
fn send_namespace_fds(socket: RawFd, rootless: bool) -> Result<(), String> {
    let mut handles = Vec::with_capacity(8);
    if rootless {
        match open_self_path("/proc/self/ns/user") {
            Ok(handle) => handles.push(handle),
            Err(error) => return Err(error),
        }
    }
    for name in ["mnt", "uts", "ipc", "net", "cgroup", "pid"] {
        let path = format!("/proc/self/ns/{name}");
        match open_self_path(&path) {
            Ok(handle) => handles.push(handle),
            Err(error) => return Err(error),
        }
    }
    match open_self_path("/proc/self/root") {
        Ok(handle) => handles.push(handle),
        Err(error) => return Err(error),
    }

    let fds: Vec<RawFd> = handles.iter().map(AsRawFd::as_raw_fd).collect();
    let marker = b"N";
    let iov = [IoSlice::new(marker)];
    match sendmsg::<()>(
        socket,
        &iov,
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    ) {
        Ok(_) => Ok(()),
        Err(error) => Err(format!("cannot send namespace descriptors: {error}")),
    }
}

fn open_self_path(path: &str) -> Result<OwnedFd, String> {
    match File::open(path) {
        Ok(file) => Ok(OwnedFd::from(file)),
        Err(error) => Err(format!("cannot open {path}: {error}")),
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
