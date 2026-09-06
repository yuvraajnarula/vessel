use anyhow::{Context, Result};
use nix::mount::{mount, MsFlags};
use nix::sched::{unshare, CloneFlags};
use nix::unistd::{chdir, chroot, fork, sethostname, ForkResult};
use nix::sys::wait::waitpid;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use tracing::{info, debug};

pub fn execute(image: &str, command: &[String]) -> Result<()> {
    info!(image = %image, "starting container");

    // 1. Resolve the rootfs path from the image name.
    let home = std::env::var("HOME").context("HOME environment variable not set")?;
    let rootfs = PathBuf::from(home)
        .join(".vessel")
        .join("images")
        .join(image)
        .join("rootfs");

    if !rootfs.exists() {
        anyhow::bail!(
            "rootfs not found at {}\nRun: vessel pull {} (coming in Phase 5)\n\
             Or manually extract a rootfs to that path.",
            rootfs.display(),
            image
        );
    }

    info!(rootfs = %rootfs.display(), "resolved rootfs path");

    // 2. Unshare ALL three namespaces at once.
    info!("creating UTS, PID, and Mount namespaces");
    unshare(
        CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWNS,
    )
    .context("failed to unshare namespaces (do you have root?)")?;

    let (cmd, args) = if command.is_empty() {
        ("/bin/sh", vec![])
    } else {
        (command[0].as_str(), command[1..].to_vec())
    };

    debug!(cmd = %cmd, args = ?args, "payload command");

    // 3. Fork so the child lands in the new PID namespace as PID 1.
    // SAFETY: We invoke fork immediately after unsharing namespaces while the application 
    // is still single-threaded, avoiding potential thread deadlocks or lock corruption.
    let fork_result = unsafe { fork() };

    match fork_result.context("failed to fork")? {
        ForkResult::Parent { child } => {
            info!(pid = %child, "container started, parent waiting");
            let status = waitpid(child, None).context("waitpid failed")?;
            info!(status = ?status, "container exited");
            Ok(())
        }
        ForkResult::Child => {
            // --- CHILD: We are PID 1 in the new PID namespace. ---

            // 3a. Isolate the hostname.
            sethostname("vessel-container").context("sethostname failed")?;

            // 3b. Make all existing mounts PRIVATE.
            mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                None::<&str>,
            )
            .context("failed to make mounts private")?;

            // 3c. Mount the rootfs onto itself via bind mount.
            mount(
                Some(rootfs.as_path()),
                rootfs.as_path(),
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .context("failed to bind mount rootfs")?;

            // 3d. Change root into the container filesystem.
            chroot(&rootfs).context("chroot failed")?;

            // 3e. Change working directory to the new root.
            chdir("/").context("chdir to / failed")?;

            // 3f. Mount a fresh, isolated /proc.
            mount(
                Some("proc"),
                "/proc",
                Some("proc"),
                MsFlags::empty(),
                None::<&str>,
            )
            .context("failed to mount /proc")?;

            info!("filesystem isolation complete, executing payload");

            // 3g. Replace ourselves with the user's command.
            let err = Command::new(cmd).args(&args).exec();
            panic!("exec failed: {}", err);
        }
    }
}
