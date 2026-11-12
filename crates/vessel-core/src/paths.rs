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

pub fn image_records_dir() -> PathBuf {
    images_dir().join("records")
}

pub fn image_index_path() -> PathBuf {
    images_dir().join("index.json")
}

pub fn image_lock_path() -> PathBuf {
    images_dir().join(".lock")
}

pub fn content_dir() -> PathBuf {
    data_root().join("content")
}

pub fn blobs_dir() -> PathBuf {
    content_dir().join("sha256")
}

/// Returns the content path for a `sha256:<hex>` digest. Only the hex portion
/// is used as a filename, so a registry-controlled digest cannot escape the
/// store.
pub fn blob_path(digest: &str) -> Result<PathBuf, VesselError> {
    let hex = digest_hex(digest)?;
    Ok(blobs_dir().join(hex))
}

pub fn layers_dir() -> PathBuf {
    data_root().join("layers")
}

pub fn layer_dir(chain_id: &str) -> Result<PathBuf, VesselError> {
    let hex = digest_hex(chain_id)?;
    Ok(layers_dir().join(hex))
}

pub fn containers_dir() -> PathBuf {
    data_root().join("containers")
}

pub fn container_dir(id: &str) -> PathBuf {
    containers_dir().join(id)
}

pub fn overlay_dir(id: &str) -> PathBuf {
    container_dir(id).join("overlay")
}

pub fn overlay_upper(id: &str) -> PathBuf {
    overlay_dir(id).join("upper")
}

pub fn overlay_work(id: &str) -> PathBuf {
    overlay_dir(id).join("work")
}

pub fn overlay_merged(id: &str) -> PathBuf {
    overlay_dir(id).join("merged")
}

/// Returns the hex portion of a `sha256:<64 hex>` digest.
pub fn digest_hex(digest: &str) -> Result<&str, VesselError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(VesselError::InvalidArgument(format!(
            "unsupported digest algorithm in {digest:?}; only sha256 is supported"
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(VesselError::InvalidArgument(format!(
            "invalid sha256 digest {digest:?}"
        )));
    }
    Ok(hex)
}

pub fn ensure_data_root() -> Result<PathBuf, VesselError> {
    let root = data_root();
    for directory in [
        root.clone(),
        images_dir(),
        image_records_dir(),
        content_dir(),
        blobs_dir(),
        layers_dir(),
        containers_dir(),
    ] {
        std::fs::create_dir_all(&directory).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create image store directory {}: {error}",
                directory.display()
            ))
        })?;
    }
    Ok(root)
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
