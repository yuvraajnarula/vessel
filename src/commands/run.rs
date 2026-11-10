use anyhow::{Context, Result};
use nix::mount::{mount, MsFlags};
use nix::sched::{unshare, CloneFlags};
use nix::sys::wait::waitpid;
use nix::unistd::{chdir, chroot, fork, sethostname, ForkResult};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use tracing::{debug, info};

pub fn execute(image: &str, command: &[String]) -> Result<()> {
    info!(image = %image, "starting container");

    let home = std::env::var("SUDO_HOME")
        .or_else(|_| std::env::var("HOME"))
        .context("Could not determine home directory")?;

    let rootfs = PathBuf::from(home)
        .join(".vessel")
        .join("images")
        .join(image)
        .join("rootfs");

    if !rootfs.exists() {
        anyhow::bail!("rootfs not found at {}", rootfs.display());
    }

    info!(rootfs = %rootfs.display(), "resolved rootfs path");

    // --- DETERMINE PAYLOAD COMMAND ---
    let (cmd, args) = if command.is_empty() {
        ("/bin/sh", vec![])
    } else {
        (command[0].as_str(), command[1..].to_vec())
    };

    debug!(cmd = %cmd, args = ?args, "payload command");

    // --- FORK (no cgroup) ---
    // SAFETY: this is still the single-threaded CLI process; no other thread can
    // hold a lock across fork(), and the child immediately execs or _exits.
    match unsafe { fork() }.context("failed to fork")? {
        ForkResult::Parent { child } => {
            info!(pid = %child, "container started, parent waiting");
            let status = waitpid(child, None).context("waitpid failed")?;
            info!(status = ?status, "container exited");
            Ok(())
        }
        ForkResult::Child => {
            // ============================================
            // NAMESPACE ISOLATION
            // ============================================
            info!("creating UTS, PID, and Mount namespaces");
            unshare(CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWNS)
                .context("failed to unshare namespaces")?;

            // ============================================
            // HOSTNAME ISOLATION
            // ============================================
            sethostname("vessel-container").context("sethostname failed")?;

            // ============================================
            // FILESYSTEM ISOLATION
            // ============================================

            // 1. Make all existing mounts PRIVATE
            mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                None::<&str>,
            )
            .context("failed to make mounts private")?;

            // 2. Bind mount the rootfs onto itself
            mount(
                Some(rootfs.as_path()),
                rootfs.as_path(),
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .context("failed to bind mount rootfs")?;

            // 3. Change root into the container filesystem
            chroot(&rootfs).context("chroot failed")?;
            chdir("/").context("chdir to / failed")?;

            // 4. Mount a fresh, isolated /proc filesystem
            mount(
                Some("proc"),
                "/proc",
                Some("proc"),
                MsFlags::empty(),
                None::<&str>,
            )
            .context("failed to mount /proc")?;

            // 5. Mount a fresh /dev filesystem (devtmpfs)
            mount(
                Some("dev"),
                "/dev",
                Some("devtmpfs"),
                MsFlags::empty(),
                None::<&str>,
            )
            .context("failed to mount /dev")?;

            // 6. Mount a tmpfs at /tmp
            mount(
                Some("tmpfs"),
                "/tmp",
                Some("tmpfs"),
                MsFlags::empty(),
                None::<&str>,
            )
            .context("failed to mount /tmp as tmpfs")?;

            info!("filesystem isolation complete, executing payload");

            // ============================================
            // EXEC PAYLOAD
            // ============================================
            let err = Command::new(cmd).args(&args).exec();
            panic!("exec failed: {}", err);
        }
    }
}
