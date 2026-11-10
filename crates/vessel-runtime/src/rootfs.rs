//! Filesystem preparation performed before the fork.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use vessel_core::error::VesselError;

/// Creates the mount points the post-fork setup needs and refreshes
/// `/etc/resolv.conf` from the host.
///
/// Until phase 4 (overlayfs) this writes into the shared image rootfs, so
/// concurrent containers can still see each other's changes. That is a known
/// phase 0/1 shortcut, not an invariant.
pub fn prepare(rootfs: &Path) -> Result<(), VesselError> {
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
