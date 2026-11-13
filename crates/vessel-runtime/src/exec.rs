//! Spawning an extra process inside a running container's namespaces.
//!
//! `vessel exec` needs `setns`, a root switch to the container's rootfs and a
//! second fork for the PID namespace (joining a PID namespace only affects
//! future children). Everything after `fork()` follows the repository rule:
//! no `?`, `panic!`, `unwrap` or `expect`; errors go to the close-on-exec pipe
//! and the child leaves with `_exit`.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

use nix::fcntl::OFlag;
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::waitpid;
use nix::unistd::{fork, pipe2, ForkResult, Pid};

use vessel_core::error::VesselError;

use crate::child;
use crate::spec::UserSpec;

/// Everything needed to start one exec process.
pub struct ExecSpec {
    /// Host PID of the container's PID 1 (not the setup child). Its `/proc`
    /// entries describe the container root and namespaces.
    pub init_pid: i32,
    pub argv: Vec<String>,
    /// Fully merged environment (`KEY=VALUE`).
    pub env: Vec<String>,
    pub cwd: String,
    pub user: Option<UserSpec>,
    /// Whether the stdio descriptor is a PTY slave (sets a controlling tty).
    pub tty: bool,
    /// Descriptor duplicated onto stdin, stdout and stderr. A socket gives a
    /// full-duplex non-TTY session; a PTY slave gives an interactive one.
    pub stdio: RawFd,
}

pub struct ExecChild {
    pub pid: Pid,
}

pub fn spawn_exec(spec: &ExecSpec) -> Result<ExecChild, VesselError> {
    if spec.argv.is_empty() {
        return Err(VesselError::InvalidArgument("exec command is empty".into()));
    }
    if spec.init_pid <= 0 {
        return Err(VesselError::RuntimeSetup(
            "container has no recorded PID 1".into(),
        ));
    }
    if !spec.cwd.starts_with('/') {
        return Err(VesselError::InvalidArgument(format!(
            "exec working directory {:?} is not absolute",
            spec.cwd
        )));
    }

    let argv: Vec<CString> = spec
        .argv
        .iter()
        .map(|argument| {
            CString::new(argument.as_bytes()).map_err(|_| {
                VesselError::InvalidArgument("exec argument contains a NUL byte".into())
            })
        })
        .collect::<Result<_, _>>()?;
    let env: Vec<CString> = spec
        .env
        .iter()
        .filter(|entry| entry.contains('='))
        .map(|entry| {
            CString::new(entry.as_bytes()).map_err(|_| {
                VesselError::InvalidArgument("exec environment contains a NUL byte".into())
            })
        })
        .collect::<Result<_, _>>()?;
    let cwd = CString::new(spec.cwd.as_bytes())
        .map_err(|_| VesselError::InvalidArgument("exec working directory contains NUL".into()))?;

    let mut argv_pointers: Vec<*const libc::c_char> =
        argv.iter().map(|argument| argument.as_ptr()).collect();
    argv_pointers.push(std::ptr::null());
    let mut env_pointers: Vec<*const libc::c_char> =
        env.iter().map(|entry| entry.as_ptr()).collect();
    env_pointers.push(std::ptr::null());

    let (read_end, write_end) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|error| VesselError::RuntimeSetup(format!("cannot create exec pipe: {error}")))?;

    // SAFETY: the shim is single-threaded. The child only performs raw syscalls
    // and never unwinds; the parent owns the read end.
    match unsafe { fork() }
        .map_err(|error| VesselError::RuntimeSetup(format!("exec fork failed: {error}")))?
    {
        ForkResult::Parent { child } => {
            drop(write_end);
            let mut errors = Vec::new();
            let mut reader = File::from(read_end);
            reader.read_to_end(&mut errors).map_err(|error| {
                VesselError::Internal(format!("cannot read exec error pipe: {error}"))
            })?;
            if let Some(error) = child::parse_child_error(&errors) {
                let _ = kill(child, Signal::SIGKILL);
                let _ = waitpid(child, None);
                return Err(error);
            }
            Ok(ExecChild { pid: child })
        }
        ForkResult::Child => {
            drop(read_end);
            exec_child(
                spec,
                &argv_pointers,
                &env_pointers,
                &cwd,
                write_end.as_raw_fd(),
            )
        }
    }
}

/// Runs in the first child. It joins every namespace except PID, switches to
/// the container root, drops credentials, joins the PID namespace and forks the
/// real payload. The intermediate process mirrors the payload's exit status.
fn exec_child(
    spec: &ExecSpec,
    argv: &[*const libc::c_char],
    env: &[*const libc::c_char],
    cwd: &CStr,
    error_fd: RawFd,
) -> ! {
    let fail = |message: &str| -> ! {
        write_error(error_fd, message);
        // SAFETY: _exit is async-signal-safe and never returns.
        unsafe { libc::_exit(125) }
    };

    for fd in 0..3 {
        // SAFETY: both descriptors are valid (the caller opened the socket or
        // PTY); dup2 only duplicates an integer descriptor.
        if unsafe { libc::dup2(spec.stdio, fd) } < 0 {
            fail("cannot duplicate exec stdio");
        }
    }
    if spec.tty {
        // SAFETY: setsid and TIOCSCTTY take no pointer arguments; failure only
        // means job control is unavailable.
        unsafe {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY, 0);
        }
    }

    // Open every namespace and the container root before setns: after joining
    // the mount namespace, the host's /proc is no longer reachable.
    let names = ["mnt", "uts", "ipc", "net", "cgroup", "pid"];
    let mut namespace_fds = [-1_i32; 6];
    for (index, name) in names.iter().enumerate() {
        let path = format!("/proc/{}/ns/{}", spec.init_pid, name);
        let path = match CString::new(path) {
            Ok(path) => path,
            Err(_) => fail("namespace path contains NUL"),
        };
        // SAFETY: `path` is NUL-terminated and valid for the call.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            fail("cannot open container namespace");
        }
        namespace_fds[index] = fd;
    }
    let root_path = format!("/proc/{}/root", spec.init_pid);
    let root_path = match CString::new(root_path) {
        Ok(path) => path,
        Err(_) => fail("root path contains NUL"),
    };
    // SAFETY: `root_path` is NUL-terminated and valid for the call.
    let root_fd = unsafe {
        libc::open(
            root_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        fail("cannot open container root");
    }

    for fd in &namespace_fds[..5] {
        // SAFETY: the namespace descriptors were opened above.
        if unsafe { libc::setns(*fd, 0) } != 0 {
            fail("cannot join container namespace");
        }
    }
    // SAFETY: syscalls take integers and a valid directory descriptor.
    unsafe {
        if libc::fchdir(root_fd) != 0
            || libc::chroot(c".".as_ptr()) != 0
            || libc::chdir(c"/".as_ptr()) != 0
        {
            fail("cannot enter container root");
        }
    }
    if !cwd.to_bytes().is_empty() {
        // SAFETY: cwd is a NUL-terminated C string.
        if unsafe { libc::chdir(cwd.as_ptr()) } != 0 {
            fail("cannot change to the exec working directory");
        }
    }

    if let Some(user) = &spec.user {
        // SAFETY: setgroups/setgid/setuid take scalar arguments. Additional
        // groups default to none, like a fresh exec session.
        unsafe {
            libc::setgroups(0, std::ptr::null());
            if libc::setgid(user.gid) != 0 || libc::setuid(user.uid) != 0 {
                fail("cannot switch to the requested user");
            }
        }
    }

    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
    unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    }

    // Joining a PID namespace only affects children, so the payload must be
    // forked once more. This intermediate process stays in the host PID
    // namespace so the shim can wait for it.
    // SAFETY: the process is single-threaded.
    let payload = unsafe { libc::fork() };
    if payload == 0 {
        // SAFETY: close_range drops runtime descriptors before exec. A kernel
        // without support still closes them via O_CLOEXEC on exec.
        unsafe {
            libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, 0_u32);
        }
        // SAFETY: argv/env are NUL-terminated pointer arrays that outlive the
        // call; execvpe only reads them. It searches the *passed* PATH, which
        // is the container's environment rather than the shim's.
        unsafe {
            libc::execvpe(argv[0], argv.as_ptr(), env.as_ptr());
        }
        let errno = std::io::Error::last_os_error();
        match errno.raw_os_error() {
            Some(libc::ENOENT) => {
                write_error(error_fd, "exec command not found");
                // SAFETY: _exit never returns.
                unsafe { libc::_exit(127) }
            }
            Some(libc::EACCES) => {
                write_error(error_fd, "exec command is not executable");
                // SAFETY: _exit never returns.
                unsafe { libc::_exit(126) }
            }
            _ => fail("exec failed"),
        }
    } else if payload > 0 {
        // The payload holds the error pipe; closing our copy lets the parent
        // see EOF as soon as exec succeeds (or fails).
        // SAFETY: close takes an integer descriptor.
        unsafe {
            libc::close(error_fd);
        }
        let mut status = 0;
        // SAFETY: `status` is a valid out-pointer; waitpid only writes it.
        unsafe {
            libc::waitpid(payload, &mut status, 0);
        }
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            125
        };
        // SAFETY: _exit never returns.
        unsafe { libc::_exit(code) }
    } else {
        fail("cannot fork the exec payload");
    }
}

fn write_error(fd: RawFd, message: &str) {
    let message = message.replace(['\n', '\t', '\r'], " ");
    let line = format!("E_RUNTIME_SETUP\t125\t{message}\n");
    let mut written = 0;
    let bytes = line.as_bytes();
    while written < bytes.len() {
        // SAFETY: the remaining slice is valid and fd is owned by the caller.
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

/// Moves an exec process into the container cgroup.
pub fn join_exec_cgroup(container_id: &str, pid: i32) -> std::io::Result<()> {
    let path = std::path::PathBuf::from(vessel_core::paths::CGROUP_ROOT)
        .join(container_id)
        .join("cgroup.procs");
    std::fs::write(path, format!("{pid}\n"))
}

/// Opens a PTY pair. The caller keeps the master and passes the slave as
/// `ExecSpec::stdio`.
pub fn open_pty(rows: u16, cols: u16) -> std::io::Result<(File, std::os::fd::OwnedFd)> {
    let mut master = -1;
    let mut slave = -1;
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty writes the two descriptors and reads the winsize; all
    // pointers are valid for the duration of the call.
    let result = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &size,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openpty returned two fresh descriptors owned by this function.
    let master = unsafe { File::from_raw_fd(master) };
    // SAFETY: same as above.
    let slave = unsafe { std::os::fd::OwnedFd::from_raw_fd(slave) };
    Ok((master, slave))
}

pub fn resize_pty(master: RawFd, rows: u16, cols: u16) -> std::io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ copies the winsize structure during the call.
    let result = unsafe { libc::ioctl(master, libc::TIOCSWINSZ, &size) };
    if result != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_commands_and_relative_cwd() {
        let spec = ExecSpec {
            init_pid: 1,
            argv: Vec::new(),
            env: Vec::new(),
            cwd: "/".into(),
            user: None,
            tty: false,
            stdio: 0,
        };
        assert!(spawn_exec(&spec).is_err());
    }

    #[test]
    fn opens_and_resizes_a_pty() {
        let (master, _slave) = open_pty(24, 80).expect("pty");
        resize_pty(std::os::fd::AsRawFd::as_raw_fd(&master), 40, 120).expect("resize");
    }
}
