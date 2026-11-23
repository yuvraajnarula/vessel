//! Disk space accounting and enforcement.

use std::path::Path;

use crate::error::VesselError;
use crate::paths;
use nix::sys::statvfs;

/// Default free-space threshold in bytes. Pulls and creates are refused when
/// fewer than this many bytes remain on the data root filesystem.
pub const DEFAULT_MIN_FREE: u64 = 10 * 1024 * 1024;

/// Returns the total and available bytes on the filesystem backing `path`.
pub fn statvfs_for(path: &Path) -> Result<(u64, u64), VesselError> {
    let stat = statvfs::statvfs(path).map_err(|error| {
        VesselError::Filesystem(format!("cannot statfs {}: {error}", path.display()))
    })?;
    let total = stat.blocks() as u64 * stat.block_size() as u64;
    let available = stat.blocks_available() as u64 * stat.block_size() as u64;
    Ok((total, available))
}

/// Returns the configured minimum free-space threshold (bytes).
pub fn min_free_bytes() -> u64 {
    match std::env::var("VESSEL_MIN_FREE") {
        Ok(value) => value.parse::<u64>().unwrap_or(DEFAULT_MIN_FREE),
        Err(_) => DEFAULT_MIN_FREE,
    }
}

/// Checks that the filesystem backing `path` has at least `min_free` bytes
/// available. Returns `Ok(())` or `Err(VesselError::DiskFull)`.
pub fn ensure_free(path: &Path, min_free: u64) -> Result<(), VesselError> {
    if min_free == 0 {
        return Ok(());
    }
    let (_, available) = statvfs_for(path)?;
    if available < min_free {
        return Err(VesselError::DiskFull(format!(
            "only {} bytes free on {} (need at least {min_free})",
            available,
            path.display()
        )));
    }
    Ok(())
}

/// Checks the default data root has enough free space for a pull or create.
pub fn ensure_free_for(rootless: bool) -> Result<(), VesselError> {
    let data_root = paths::data_root_for(rootless);
    // Make sure the data root exists before statfs; statvfs on a missing
    // path returns ENOENT, which would be a confusing E_FILESYSTEM.
    let _ = std::fs::create_dir_all(&data_root);
    ensure_free(&data_root, min_free_bytes())
}
