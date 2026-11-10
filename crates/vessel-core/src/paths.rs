//! Data root and image-store paths.

use std::env;
use std::path::{Path, PathBuf};

use crate::error::VesselError;
use crate::name::validate_image_name;

/// cgroup v2 mount point used by the rootful runtime.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup/vessel";

/// Rootful data root, overridable with `VESSEL_ROOT` for development/tests.
pub fn data_root() -> PathBuf {
    env::var_os("VESSEL_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/vessel"))
}

pub fn images_dir() -> PathBuf {
    data_root().join("images")
}

pub fn containers_dir() -> PathBuf {
    data_root().join("containers")
}

pub fn container_dir(id: &str) -> PathBuf {
    containers_dir().join(id)
}

/// Resolves `<data-root>/images/<name>/rootfs`.
///
/// While the image store is still hand-extracted, a missing primary store falls
/// back to `$HOME/.vessel` (documented dev fallback, removed in phase 4).
pub fn resolve_rootfs(image: &str) -> Result<PathBuf, VesselError> {
    validate_image_name(image)?;

    let root = data_root();
    let primary = root.join("images").join(image).join("rootfs");
    if primary.is_dir() {
        return canonical_rootfs(&primary, &root, image);
    }

    if root == Path::new("/var/lib/vessel") {
        if let Some(home) = env::var_os("HOME") {
            let legacy_root = PathBuf::from(home).join(".vessel");
            let legacy = legacy_root.join("images").join(image).join("rootfs");
            if legacy.is_dir() {
                tracing::warn!(
                    path = %legacy.display(),
                    "using legacy ~/.vessel image store; set VESSEL_ROOT to silence this warning"
                );
                return canonical_rootfs(&legacy, &legacy_root, image);
            }
        }
    }

    Err(VesselError::ImageNotFound(format!(
        "{image} (looked under {})",
        root.join("images").join(image).join("rootfs").display()
    )))
}

fn canonical_rootfs(rootfs: &Path, base: &Path, image: &str) -> Result<PathBuf, VesselError> {
    let canonical = rootfs.canonicalize().map_err(|e| {
        VesselError::Filesystem(format!("cannot resolve rootfs {}: {e}", rootfs.display()))
    })?;
    if !canonical.is_dir() {
        return Err(VesselError::ImageNotFound(format!(
            "{image} (rootfs {} is not a directory)",
            canonical.display()
        )));
    }
    if let Ok(base) = base.canonicalize() {
        if !canonical.starts_with(&base) {
            return Err(VesselError::Filesystem(format!(
                "image rootfs {} escapes the data root {}",
                canonical.display(),
                base.display()
            )));
        }
    }
    Ok(canonical)
}
