//! Parent-side launcher: fork, wait, and read the child error pipe.

use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;

use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::{fork, pipe2, ForkResult, Pid};

use vessel_core::error::VesselError;

use crate::child;
use crate::process;
use crate::spec::ContainerSpec;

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
    start_time: Option<u64>,
    error_pipe: File,
}

impl ChildHandle {
    /// Host PID of the setup child (the parent of the container's PID 1).
    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    /// `/proc/<pid>/stat` start time, for PID-reuse detection.
    pub fn start_time(&self) -> Option<u64> {
        self.start_time
    }

    /// Waits for the container and returns its status. A setup failure written
    /// to the error pipe takes precedence over the exit status.
    pub fn wait(mut self) -> Result<Exit, VesselError> {
        let mut error_bytes = Vec::new();
        self.error_pipe
            .read_to_end(&mut error_bytes)
            .map_err(|error| {
                VesselError::Internal(format!("cannot read setup error pipe: {error}"))
            })?;
        let exit = wait_for(self.pid)?;
        if let Some(error) = child::parse_child_error(&error_bytes) {
            return Err(error);
        }
        Ok(exit)
    }
}

/// Forks the setup child. The parent keeps the read end of the error pipe; the
/// child owns the write end and never returns.
pub fn spawn(spec: &ContainerSpec) -> Result<ChildHandle, VesselError> {
    // Install handlers before the fork so SIGTERM cannot kill the CLI and
    // leave an unreaped container. The target starts at 0 (ignored).
    child::install_forwarding_handlers()?;

    let (read_fd, write_fd): (OwnedFd, OwnedFd) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|error| VesselError::RuntimeSetup(format!("cannot create error pipe: {error}")))?;

    // SAFETY: fork is called on a single-threaded process; the child only runs
    // async-signal-safe setup code and never unwinds.
    match unsafe { fork() }
        .map_err(|error| VesselError::RuntimeSetup(format!("fork failed: {error}")))?
    {
        ForkResult::Parent { child } => {
            child::set_forward_target(child);
            drop(write_fd);
            Ok(ChildHandle {
                pid: child,
                start_time: process::start_time(child.as_raw()),
                error_pipe: File::from(read_fd),
            })
        }
        ForkResult::Child => {
            drop(read_fd);
            child::run(spec, write_fd)
        }
    }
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
