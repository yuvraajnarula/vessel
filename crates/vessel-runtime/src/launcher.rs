//! Parent-side launcher: fork, wait, and read the child error pipe.

#![allow(clippy::undocumented_unsafe_blocks)]

use std::fs::File;
use std::io::{IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::time::{Duration, Instant};

use libc::{c_long, c_ulonglong, pid_t};
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::signal::{kill, Signal};
use nix::sys::socket::{
    recvmsg, socketpair, AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockType,
};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{fork, pipe2, ForkResult, Pid};

use vessel_core::error::VesselError;

use crate::child;
use crate::exec::ContainerNamespaces;
use crate::process;
use crate::spec::ContainerSpec;

/// How long `create` waits for the setup child to report readiness.
const READY_TIMEOUT: Duration = Duration::from_secs(60);

/// `clone3(2)` syscall number: 435 on x86_64 and aarch64 (64-bit Linux).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_CLONE3: c_long = 435;

/// `CLONE_INTO_CGROUP` flag value (0x200000000 on 64-bit Linux).
const CLONE_INTO_CGROUP: c_ulonglong = 0x200000000;

/// Arguments to `clone3(2)`, matching the kernel's `struct clone_args`.
#[repr(C)]
struct CloneArgs {
    flags: c_ulonglong,
    pidfd: c_ulonglong,
    child_tid: c_ulonglong,
    parent_tid: c_ulonglong,
    exit_signal: c_ulonglong,
    stack: c_ulonglong,
    stack_size: c_ulonglong,
    tls: c_ulonglong,
    set_tid: c_ulonglong,
    set_tid_size: c_ulonglong,
    cgroup: c_ulonglong,
}

/// Calls `clone3(CLONE_INTO_CGROUP)` to create a child directly inside the
/// target cgroup. Returns the child PID in the parent and 0 in the child,
/// mirroring `fork(2)`.
fn clone3_into_cgroup(cgroup_fd: RawFd) -> Result<pid_t, std::io::Error> {
    // SAFETY: clone3 with CLONE_INTO_CGROUP places the child directly into the
    // target cgroup at creation time, avoiding a post-fork cgroup.procs write.
    // The child gets a copy-on-write address space and starts at the same
    // instruction as the parent (returns 0 in child, PID in parent).
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as c_ulonglong,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: cgroup_fd as c_ulonglong,
    };
    // SAFETY: clone3 with CLONE_INTO_CGROUP places the child directly into the
    // target cgroup at creation time, avoiding a post-fork cgroup.procs write.
    // The child gets a copy-on-write address space and starts at the same
    // instruction as the parent (returns 0 in child, PID in parent).
    let result = unsafe {
        libc::syscall(
            SYS_CLONE3,
            &args as *const CloneArgs,
            std::mem::size_of::<CloneArgs>() as c_ulonglong,
        )
    };
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(result as pid_t)
    }
}

/// Observed exit of the setup child (which mirrors PID 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    /// Container-style code: the payload code, or `128 + signal`.
    pub code: i32,
    pub signal: Option<i32>,
}

impl Exit {
    pub fn success(self) -> bool {
        self.code == 0
    }
}

pub struct ChildHandle {
    pid: Pid,
    init_pid: Option<i32>,
    start_time: Option<u64>,
    error_pipe: File,
    ready_pipe: File,
    status_pipe: File,
    gate_pipe: File,
    /// Receiving end of the socket PID 1 uses to pass namespace descriptors.
    namespace_pipe: Option<File>,
    namespaces: Option<ContainerNamespaces>,
    reaped: bool,
}

impl ChildHandle {
    /// Host PID of the setup child (the parent of the container's PID 1).
    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    /// Host PID of the container's PID 1, available after `wait_ready`.
    pub fn init_pid(&self) -> Option<i32> {
        self.init_pid
    }

    /// Namespace and root descriptors captured by PID 1 at startup. Available
    /// after the payload is ready.
    pub fn namespaces(&self) -> Option<&ContainerNamespaces> {
        self.namespaces.as_ref()
    }

    /// `/proc/<pid>/stat` start time, for PID-reuse detection.
    pub fn start_time(&self) -> Option<u64> {
        self.start_time
    }

    /// Reads the init PID reported by the setup child. OCI `create` calls this
    /// before running createRuntime hooks, so they receive a real PID.
    pub fn wait_pid(&mut self) -> Result<i32, VesselError> {
        match read_line(&mut self.ready_pipe, READY_TIMEOUT) {
            ReadOutcome::Line(line) => match line.trim().parse::<i32>() {
                Ok(pid) => {
                    self.init_pid = Some(pid);
                    Ok(pid)
                }
                Err(_) => self.fail_ready_err("container setup reported an invalid init pid"),
            },
            ReadOutcome::Eof => {
                Err(self.fail_ready_error("container setup exited before reporting a pid"))
            }
            ReadOutcome::Timeout => {
                let _ = kill(self.pid, Signal::SIGKILL);
                Err(self.fail_ready_error("timed out waiting for container setup"))
            }
        }
    }

    fn fail_ready_err(&mut self, context: &str) -> Result<i32, VesselError> {
        Err(VesselError::RuntimeSetup(context.to_string()))
    }

    /// Waits until the container has finished setup and is about to exec, or is
    /// paused waiting for `vessel-oci start`. OCI `create` uses this so setup
    /// failures are reported synchronously instead of at `start`.
    pub fn wait_ready(&mut self) -> Result<(), VesselError> {
        self.wait_pid()?;
        self.wait_payload_ready()
    }

    /// Waits until the setup child has created the network namespace and is
    /// paused at the gate. Only used when `spec.netns_gate` is set.
    pub fn wait_netns(&mut self) -> Result<(), VesselError> {
        self.expect_status_line("container setup did not reach the network gate")
    }

    /// Releases the setup child to continue after the host finished attaching
    /// the container network.
    pub fn allow_network(&mut self) -> Result<(), VesselError> {
        self.gate_pipe.write_all(b"go").map_err(|error| {
            VesselError::RuntimeSetup(format!("cannot open network gate: {error}"))
        })
    }

    /// Waits until the init stub reaches the OCI create gate (before
    /// `createContainer` hooks and the root switch).
    pub fn wait_created(&mut self) -> Result<(), VesselError> {
        self.expect_status_line("container setup did not reach the create gate")
    }

    /// Waits until the payload has applied its security policy and is about to
    /// pause for `start` (or exec).
    pub fn wait_payload_ready(&mut self) -> Result<(), VesselError> {
        self.receive_namespaces();
        self.expect_status_line("container payload exited before becoming ready")
    }

    /// Reads the descriptors PID 1 sent just before reporting readiness.
    /// EOF means setup failed; the status pipe then carries the real error.
    fn receive_namespaces(&mut self) {
        if self.namespaces.is_some() {
            return;
        }
        let Some(pipe) = self.namespace_pipe.take() else {
            return;
        };
        let mut marker = [0_u8; 1];
        let mut iov = [IoSliceMut::new(&mut marker)];
        let mut control = nix::cmsg_space!([RawFd; 8]);
        let message = match recvmsg::<()>(
            pipe.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Ok(message) => message,
            Err(Errno::ECONNRESET | Errno::ENOTCONN) => return,
            Err(_) => return,
        };
        let mut received = Vec::new();
        if let Ok(messages) = message.cmsgs() {
            for message in messages {
                if let ControlMessageOwned::ScmRights(fds) = message {
                    received.extend(fds);
                }
            }
        }
        let rootless = received.len() == 8;
        if received.len() != 7 && !rootless {
            return;
        }
        let mut fds = received.into_iter();
        let take = |fds: &mut std::vec::IntoIter<RawFd>| -> Option<OwnedFd> {
            // SAFETY: SCM_RIGHTS transfers ownership of every descriptor to
            // the receiver.
            fds.next().map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        };
        let user = if rootless { take(&mut fds) } else { None };
        let (Some(mnt), Some(uts), Some(ipc), Some(net), Some(cgroup), Some(pid), Some(root)) = (
            take(&mut fds),
            take(&mut fds),
            take(&mut fds),
            take(&mut fds),
            take(&mut fds),
            take(&mut fds),
            take(&mut fds),
        ) else {
            return;
        };
        self.namespaces = Some(ContainerNamespaces {
            user,
            mnt,
            uts,
            ipc,
            net,
            cgroup,
            pid,
            root,
        });
    }

    fn expect_status_line(&mut self, context: &str) -> Result<(), VesselError> {
        match read_line(&mut self.status_pipe, READY_TIMEOUT) {
            ReadOutcome::Line(_) => Ok(()),
            ReadOutcome::Eof => self.fail_ready(context),
            ReadOutcome::Timeout => {
                let _ = kill(self.pid, Signal::SIGKILL);
                self.fail_ready(context)
            }
        }
    }

    /// Waits for the container and returns its status. A setup failure written
    /// to the error pipe takes precedence over the exit status.
    pub fn wait(mut self) -> Result<Exit, VesselError> {
        self.wait_blocking()
    }

    /// Blocks until the container exits, reusing a previous `try_wait` result
    /// when one is already pending.
    pub fn wait_blocking(&mut self) -> Result<Exit, VesselError> {
        if let Some(exit) = self.try_wait()? {
            return Ok(exit);
        }
        let exit = wait_for(self.pid)?;
        self.reaped = true;
        self.reap_result(exit)
    }

    /// Non-blocking exit check used by the shim's supervision loop.
    pub fn try_wait(&mut self) -> Result<Option<Exit>, VesselError> {
        if self.reaped {
            return Ok(None);
        }
        loop {
            match waitpid(self.pid, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => return Ok(None),
                Ok(WaitStatus::Exited(_, code)) => {
                    self.reaped = true;
                    return self.reap_result(Exit { code, signal: None }).map(Some);
                }
                Ok(WaitStatus::Signaled(_, signal, _)) => {
                    self.reaped = true;
                    return self
                        .reap_result(Exit {
                            code: 128 + signal as i32,
                            signal: Some(signal as i32),
                        })
                        .map(Some);
                }
                Ok(_) => continue,
                Err(Errno::EINTR) => continue,
                Err(error) => {
                    return Err(VesselError::Internal(format!(
                        "waitpid for {} failed: {error}",
                        self.pid
                    )))
                }
            }
        }
    }

    /// Reads the setup error pipe and turns a child-reported failure into a
    /// typed error. Must only run after the setup child has been reaped.
    fn reap_result(&mut self, exit: Exit) -> Result<Exit, VesselError> {
        let mut error_bytes = Vec::new();
        self.error_pipe
            .read_to_end(&mut error_bytes)
            .map_err(|error| {
                VesselError::Internal(format!("cannot read setup error pipe: {error}"))
            })?;
        if let Some(error) = child::parse_child_error(&error_bytes) {
            return Err(error);
        }
        Ok(exit)
    }

    fn fail_ready(&mut self, context: &str) -> Result<(), VesselError> {
        Err(self.fail_ready_error(context))
    }

    fn fail_ready_error(&mut self, context: &str) -> VesselError {
        let mut error_bytes = Vec::new();
        let read_error = self.error_pipe.read_to_end(&mut error_bytes);
        let _ = waitpid(self.pid, None);
        if let Some(error) = child::parse_child_error(&error_bytes) {
            return error;
        }
        if let Err(error) = read_error {
            return VesselError::Internal(format!("cannot read setup error pipe: {error}"));
        }
        VesselError::RuntimeSetup(context.to_string())
    }
}

/// Forks the setup child. The parent keeps the read ends of the error and
/// readiness pipes; the child owns the write ends and never returns.
pub fn spawn(spec: &ContainerSpec) -> Result<ChildHandle, VesselError> {
    // Install handlers before the fork so SIGTERM cannot kill the CLI and
    // leave an unreaped container. The target starts at 0 (ignored).
    child::install_forwarding_handlers()?;

    let (read_fd, write_fd): (OwnedFd, OwnedFd) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|error| VesselError::RuntimeSetup(format!("cannot create error pipe: {error}")))?;
    let (ready_read, ready_write): (OwnedFd, OwnedFd) =
        pipe2(OFlag::O_CLOEXEC).map_err(|error| {
            VesselError::RuntimeSetup(format!("cannot create readiness pipe: {error}"))
        })?;
    let (status_read, status_write): (OwnedFd, OwnedFd) =
        pipe2(OFlag::O_CLOEXEC).map_err(|error| {
            VesselError::RuntimeSetup(format!("cannot create status pipe: {error}"))
        })?;
    let (gate_read, gate_write): (OwnedFd, OwnedFd) = pipe2(OFlag::O_CLOEXEC).map_err(|error| {
        VesselError::RuntimeSetup(format!("cannot create network gate pipe: {error}"))
    })?;
    let (namespace_read, namespace_write) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .map_err(|error| {
        VesselError::RuntimeSetup(format!(
            "cannot create namespace descriptor socket: {error}"
        ))
    })?;
    let mut child_spec = spec.clone();
    child_spec.namespace_fd_pipe = Some(namespace_write.as_raw_fd());

    // SAFETY: fork/clone3 is called on a single-threaded process; the child
    // only runs async-signal-safe setup code and never unwinds.
    let (is_parent, child_pid) = if spec.cgroup_prejoined {
        let cgroup_path = spec.cgroup_path.as_deref().ok_or_else(|| {
            VesselError::RuntimeSetup("cgroup_prejoined requires cgroup_path".into())
        })?;
        // SAFETY: cgroup_path is a valid directory created by Cgroup::create.
        let cgroup_fd = std::fs::File::open(cgroup_path).map_err(|error| {
            VesselError::RuntimeSetup(format!("cannot open cgroup directory: {error}"))
        })?;
        match clone3_into_cgroup(cgroup_fd.as_raw_fd()) {
            Ok(0) => (false, Pid::from_raw(0)),
            Ok(pid) => (true, Pid::from_raw(pid)),
            // WSL2 and some seccomp profiles deny clone3 even for an
            // unprivileged process. Fall back to fork and let the child join
            // the cgroup after setup, which is the pre-clone3 path.
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPERM)
                        | Some(libc::EACCES)
                        | Some(libc::EINVAL)
                        | Some(libc::ENOSYS)
                ) =>
            {
                child_spec.cgroup_prejoined = false;
                match unsafe { fork() }
                    .map_err(|error| VesselError::RuntimeSetup(format!("fork failed: {error}")))?
                {
                    ForkResult::Parent { child } => (true, child),
                    ForkResult::Child => (false, Pid::from_raw(0)),
                }
            }
            Err(error) => {
                return Err(VesselError::RuntimeSetup(format!("clone3 failed: {error}")));
            }
        }
    } else {
        match unsafe { fork() }
            .map_err(|error| VesselError::RuntimeSetup(format!("fork failed: {error}")))?
        {
            ForkResult::Parent { child } => (true, child),
            ForkResult::Child => (false, Pid::from_raw(0)),
        }
    };

    if is_parent {
        child::set_forward_target(child_pid);
        drop(write_fd);
        drop(ready_write);
        drop(status_write);
        drop(gate_read);
        drop(namespace_write);
        let mut status_file = File::from(status_read);
        let mut gate_file = File::from(gate_write);
        if spec.rootless {
            let mapping = match read_line(&mut status_file, READY_TIMEOUT) {
                ReadOutcome::Line(line) if line.trim() == "userns" => {
                    install_userns_maps(child_pid.as_raw(), spec)
                }
                ReadOutcome::Line(line) => Err(VesselError::Namespace(format!(
                    "unexpected user namespace setup message: {}",
                    line.trim()
                ))),
                ReadOutcome::Eof => {
                    let mut bytes = Vec::new();
                    let mut buffer = [0_u8; 4096];
                    loop {
                        // SAFETY: read_fd is a valid read end owned by this
                        // process; buffer is a writable slice.
                        let read = unsafe {
                            libc::read(
                                read_fd.as_raw_fd(),
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                            )
                        };
                        if read > 0 {
                            bytes.extend_from_slice(&buffer[..read as usize]);
                        } else {
                            break;
                        }
                    }
                    Err(child::parse_child_error(&bytes).unwrap_or_else(|| {
                        VesselError::Namespace(
                            "setup child exited before creating its user namespace".into(),
                        )
                    }))
                }
                ReadOutcome::Timeout => Err(VesselError::Namespace(
                    "timed out waiting for user namespace setup".into(),
                )),
            };
            if let Err(error) = mapping {
                let _ = kill(child_pid, Signal::SIGKILL);
                let _ = waitpid(child_pid, None);
                return Err(error);
            }
            gate_file.write_all(b"m").map_err(|error| {
                let _ = kill(child_pid, Signal::SIGKILL);
                let _ = waitpid(child_pid, None);
                VesselError::Namespace(format!("cannot release user namespace setup: {error}"))
            })?;
        }
        Ok(ChildHandle {
            pid: child_pid,
            init_pid: None,
            start_time: process::start_time(child_pid.as_raw()),
            error_pipe: File::from(read_fd),
            ready_pipe: File::from(ready_read),
            status_pipe: status_file,
            gate_pipe: gate_file,
            namespace_pipe: Some(File::from(namespace_read)),
            namespaces: None,
            reaped: false,
        })
    } else {
        drop(read_fd);
        drop(ready_read);
        drop(status_read);
        drop(gate_write);
        drop(namespace_read);
        child::run(&child_spec, write_fd, ready_write, status_write, gate_read)
    }
}

fn install_userns_maps(pid: i32, spec: &ContainerSpec) -> Result<(), VesselError> {
    let proc = format!("/proc/{pid}");
    let setgroups = format!("{proc}/setgroups");
    if std::path::Path::new(&setgroups).exists() {
        std::fs::write(&setgroups, "deny").map_err(|error| {
            VesselError::Namespace(format!("cannot deny setgroups for namespace: {error}"))
        })?;
    }
    install_one_map(pid, "uid_map", "newuidmap", spec.uid_map.as_deref())?;
    install_one_map(pid, "gid_map", "newgidmap", spec.gid_map.as_deref())
}

fn install_one_map(
    pid: i32,
    proc_file: &str,
    helper: &str,
    mapping: Option<&str>,
) -> Result<(), VesselError> {
    let mapping = mapping.ok_or_else(|| {
        VesselError::Namespace(format!("rootless setup has no {proc_file} mapping"))
    })?;
    let fields: Vec<&str> = mapping.split_whitespace().collect();
    if fields.is_empty()
        || !fields.len().is_multiple_of(3)
        || fields.iter().any(|field| field.parse::<u32>().is_err())
    {
        return Err(VesselError::Namespace(format!(
            "invalid {proc_file} mapping {mapping:?}"
        )));
    }
    let path = format!("/proc/{pid}/{proc_file}");
    if fields.len() == 3 {
        return std::fs::write(path, format!("{} {} {}\n", fields[0], fields[1], fields[2]))
            .map_err(|error| {
                VesselError::Namespace(format!("cannot write {proc_file} for pid {pid}: {error}"))
            });
    }

    let output = Command::new(helper)
        .arg(pid.to_string())
        .args(&fields)
        .output()
        .map_err(|error| {
            VesselError::Namespace(format!("cannot run {helper} for subordinate IDs: {error}"))
        })?;
    if !output.status.success() {
        return Err(VesselError::Namespace(format!(
            "{helper} rejected the {proc_file} mapping: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn wait_for(child: Pid) -> Result<Exit, VesselError> {
    loop {
        match waitpid(child, None) {
            Ok(WaitStatus::Exited(_, code)) => {
                return Ok(Exit { code, signal: None });
            }
            Ok(WaitStatus::Signaled(_, signal, _)) => {
                return Ok(Exit {
                    code: 128 + signal as i32,
                    signal: Some(signal as i32),
                });
            }
            Ok(_) => continue,
            Err(Errno::EINTR) => continue,
            Err(error) => {
                return Err(VesselError::Internal(format!(
                    "waitpid for {child} failed: {error}"
                )))
            }
        }
    }
}

enum ReadOutcome {
    Line(String),
    Eof,
    Timeout,
}

/// Reads one newline-terminated message from a pipe with a deadline. Runs in the
/// launcher (parent) process, so ordinary error handling is available.
fn read_line(file: &mut File, timeout: Duration) -> ReadOutcome {
    let fd = file.as_raw_fd();
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return ReadOutcome::Timeout;
        }
        let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the pollfd is valid for the duration of the call and poll
        // does not retain the pointer.
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return ReadOutcome::Timeout;
        }
        if result == 0 {
            continue;
        }
        // Read one byte at a time to avoid reading multiple lines at once.
        let mut byte = [0_u8; 1];
        // SAFETY: `byte` is a valid writable one-byte buffer.
        let read = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if read < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return ReadOutcome::Timeout;
        }
        if read == 0 {
            return ReadOutcome::Eof;
        }
        bytes.push(byte[0]);
        if byte[0] == b'\n' {
            return ReadOutcome::Line(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
}
