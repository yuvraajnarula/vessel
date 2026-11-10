//! Post-fork container setup.
//!
//! Everything in this module runs after `fork()` in the setup child or in the
//! PID 1 init stub. It deliberately avoids `?`, `panic!`, `unwrap` and `expect`;
//! failures are written to a close-on-exec pipe and the process leaves with
//! `libc::_exit`.
#![allow(clippy::question_mark)] // Roadmap rule 5 forbids `?` after fork.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

use nix::errno::Errno;
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sched::{unshare, CloneFlags};
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{chdir, fork, getpid, getppid, sethostname, ForkResult, Pid};
use std::os::unix::process::CommandExt;

use vessel_core::error::{code_from_wire, VesselError, E_RUNTIME_SETUP};

const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 4;
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

use crate::spec::ContainerSpec;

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
/// propagate status.
pub fn run(spec: &ContainerSpec, error_pipe: OwnedFd) -> ! {
    // If the foreground CLI is killed, the container must not keep running
    // unsupervised (there is no shim until phase 5). This cascades to PID 1.
    let cli = getppid();
    if let Err(error) = die_with_parent(cli) {
        fail(
            &error_pipe,
            &VesselError::RuntimeSetup(format!("cannot arm parent-death signal: {error}")),
        );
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
    if let Err(error) =
        unshare(CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWNS)
    {
        fail(
            &error_pipe,
            &VesselError::Namespace(format!("unshare failed: {error}")),
        );
    }
    if let Err(error) = sethostname(&spec.hostname) {
        fail(
            &error_pipe,
            &VesselError::Namespace(format!("sethostname failed: {error}")),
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
            drop(error_pipe);
            set_forward_target(child);
            let code = wait_for_pid(child);
            // SAFETY: _exit is async-signal-safe and never returns.
            unsafe { libc::_exit(code) }
        }
        Ok(ForkResult::Child) => run_pid1(spec, error_pipe, setup_pid),
        Err(error) => fail(
            &error_pipe,
            &VesselError::RuntimeSetup(format!("cannot fork PID 1: {error}")),
        ),
    }
}

fn run_pid1(spec: &ContainerSpec, error_pipe: OwnedFd, setup_pid: Pid) -> ! {
    // Arm this first: the parent died between fork and here is the only window
    // the signal cannot cover.
    if let Err(error) = die_with_parent(setup_pid) {
        fail(
            &error_pipe,
            &VesselError::RuntimeSetup(format!("cannot arm parent-death signal: {error}")),
        );
    }
    set_process_name(b"vessel-init\0");
    if let Err(error) = setup_mounts(spec) {
        fail(&error_pipe, &error);
    }

    if spec.no_init {
        exec_payload(spec, &error_pipe);
    }

    if let Err(error) = install_forwarding_handlers() {
        fail(&error_pipe, &error);
    }

    // SAFETY: PID 1 is single-threaded. The payload becomes PID 2 and PID 1
    // remains as the reaper. Exec resets the inherited signal dispositions.
    match unsafe { fork() } {
        Ok(ForkResult::Parent { child }) => {
            set_forward_target(child);
            // Close our copy so the CLI's error pipe reaches EOF when the
            // payload execs successfully (the write end is close-on-exec).
            drop(error_pipe);
            let code = reap_until(child);
            // SAFETY: _exit is async-signal-safe and never returns.
            unsafe { libc::_exit(code) }
        }
        Ok(ForkResult::Child) => exec_payload(spec, &error_pipe),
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

fn setup_mounts(spec: &ContainerSpec) -> Result<(), VesselError> {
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
    fs_try!("chdir to rootfs", chdir(spec.rootfs.as_path()));

    let pivot_name = format!(".vessel-pivot-{}-{}", spec.hostname, std::process::id());
    if let Err(error) = prepare_pivot_dir(&pivot_name) {
        return Err(error);
    }

    fs_try!(
        "pivot_root",
        nix::unistd::pivot_root(".", pivot_name.as_str())
    );
    fs_try!("chdir to new root", chdir("/"));

    let old_root = format!("/{pivot_name}");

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

    fs_try!(
        "mount /dev/shm",
        mount(
            Some("tmpfs"),
            "/dev/shm",
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("mode=1777,size=65536k"),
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

fn exec_payload(spec: &ContainerSpec, error_pipe: &OwnedFd) -> ! {
    mark_fds_cloexec();

    let Some((program, arguments)) = spec.command.split_first() else {
        fail(
            error_pipe,
            &VesselError::Internal("payload command is empty".into()),
        );
    };

    let mut command = Command::new(program);
    command.args(arguments);
    command.env_clear();
    command.env("PATH", DEFAULT_PATH);
    command.env("HOME", "/root");
    command.env("HOSTNAME", &spec.hostname);
    if let Ok(term) = std::env::var("TERM") {
        command.env("TERM", term);
    }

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
    let mut file = OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.procs"))?;
    file.write_all(b"0\n")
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
    let bytes = line.as_bytes();
    let fd = error_pipe.as_raw_fd();
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: the slice is valid for the given length and fd is owned by
        // `error_pipe`; write(2) does not retain the pointer.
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
}
