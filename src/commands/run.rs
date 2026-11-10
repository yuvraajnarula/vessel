//! `vessel run`: parent/side of the container start path.
//!
//! The parent validates arguments, prepares the rootfs, forks a setup child and
//! waits. The child (and PID 1) lives in `crate::runtime::child`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nix::fcntl::OFlag;
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::{fork, pipe2, ForkResult, Pid};
use tracing::{debug, info};

use crate::error::VesselError;
use crate::runtime::child::{self, ContainerSpec};
use crate::runtime::paths;

pub fn execute(
    image: &str,
    hostname: Option<String>,
    no_init: bool,
    command: &[String],
) -> Result<i32, VesselError> {
    paths::validate_image_name(image)?;
    let rootfs = paths::resolve_rootfs(image)?;
    prepare_rootfs(&rootfs)?;

    let hostname = match hostname {
        Some(hostname) => {
            paths::validate_hostname(&hostname)?;
            hostname
        }
        None => paths::short_id()?,
    };

    let payload = if command.is_empty() {
        vec!["/bin/sh".to_string()]
    } else {
        command.to_vec()
    };

    info!(
        image = %image,
        rootfs = %rootfs.display(),
        hostname = %hostname,
        no_init,
        "starting container"
    );
    debug!(?payload, "payload command");

    let spec = ContainerSpec {
        rootfs,
        hostname,
        command: payload,
        no_init,
    };

    // Install handlers before the fork so there is no window where SIGTERM
    // kills the CLI and leaves an unreaped container. The target starts at 0
    // (ignored) and is set immediately after the fork.
    child::install_forwarding_handlers()?;

    // SAFETY: the CLI is single-threaded at this point. The child only calls
    // async-signal-safe setup code and ends with exec or _exit.
    let (read_fd, write_fd): (OwnedFd, OwnedFd) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|error| VesselError::RuntimeSetup(format!("cannot create error pipe: {error}")))?;

    // SAFETY: fork is called on a single-threaded process; the child does not
    // use allocator-unsafe code before exec and never unwinds.
    match unsafe { fork() }
        .map_err(|error| VesselError::RuntimeSetup(format!("fork failed: {error}")))?
    {
        ForkResult::Parent { child } => {
            child::set_forward_target(child);
            drop(write_fd);
            let mut error_bytes = Vec::new();
            let mut error_pipe = File::from(read_fd);
            let read_result = error_pipe.read_to_end(&mut error_bytes);
            let status = wait_for(child);
            read_result.map_err(|error| {
                VesselError::Internal(format!("cannot read setup error pipe: {error}"))
            })?;
            if let Some(error) = child::parse_child_error(&error_bytes) {
                return Err(error);
            }
            status
        }
        ForkResult::Child => {
            drop(read_fd);
            child::run(&spec, write_fd)
        }
    }
}

fn wait_for(child: Pid) -> Result<i32, VesselError> {
    loop {
        match waitpid(child, None) {
            Ok(WaitStatus::Exited(_, code)) => return Ok(code),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as i32),
            Ok(_) => continue,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => {
                return Err(VesselError::Internal(format!(
                    "waitpid for {child} failed: {error}"
                )))
            }
        }
    }
}

/// Creates the directories the mount setup needs and refreshes resolv.conf.
///
/// Until phase 4 (overlayfs) this writes into the shared image rootfs, so
/// concurrent containers can still see each other's changes. That is a known
/// phase 0/1 shortcut, not an invariant.
fn prepare_rootfs(rootfs: &Path) -> Result<(), VesselError> {
    for directory in ["proc", "dev", "tmp", "etc"] {
        fs::create_dir_all(rootfs.join(directory)).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create {}/{}: {error}",
                rootfs.display(),
                directory
            ))
        })?;
    }

    let resolv = fs::read("/etc/resolv.conf").map_err(|error| {
        VesselError::Filesystem(format!("cannot read host /etc/resolv.conf: {error}"))
    })?;
    let destination = rootfs.join("etc").join("resolv.conf");
    if fs::symlink_metadata(&destination)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        fs::remove_file(&destination).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot replace symlink {}: {error}",
                destination.display()
            ))
        })?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&destination)
        .map_err(|error| {
            VesselError::Filesystem(format!("cannot write {}: {error}", destination.display()))
        })?;
    file.write_all(&resolv).map_err(|error| {
        VesselError::Filesystem(format!("cannot write {}: {error}", destination.display()))
    })?;
    Ok(())
}
