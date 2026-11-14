//! Data root and image-store paths.

use std::env;
use std::path::{Path, PathBuf};

use crate::error::VesselError;
use crate::name::validate_image_name;

/// cgroup v2 mount point used by the rootful runtime.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup/vessel";

/// Runtime directory for sockets and pid files (`VESSEL_RUNTIME_DIR` for
/// tests and development). Containers must survive a daemon restart, so this
/// directory never holds durable state.
pub fn runtime_dir() -> PathBuf {
    env::var_os("VESSEL_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/vessel"))
}

pub fn daemon_socket() -> PathBuf {
    runtime_dir().join("vessel.sock")
}

pub fn daemon_pid_path() -> PathBuf {
    runtime_dir().join("vesseld.pid")
}

pub fn container_runtime_dir(id: &str) -> PathBuf {
    runtime_dir().join(id)
}

pub fn shim_socket(id: &str) -> PathBuf {
    container_runtime_dir(id).join("shim.sock")
}

pub fn container_log_path(id: &str) -> PathBuf {
    container_dir(id).join("log.jsonl")
}

pub fn exec_dir(id: &str) -> PathBuf {
    container_runtime_dir(id).join("exec")
}

/// Directory for exec/attach sockets. Kept short because a unix socket path
/// must fit in `sun_path` (108 bytes), and the per-container runtime
/// directory may already be long when `VESSEL_RUNTIME_DIR` is customized.
pub fn exec_socket_dir() -> PathBuf {
    std::env::var_os("VESSEL_EXEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/vessel/exec"))
}

pub fn exec_socket_path(token: &str) -> PathBuf {
    exec_socket_dir().join(format!("{token}.sock"))
}

pub fn exec_status_path(id: &str, token: &str) -> PathBuf {
    exec_dir(id).join(format!("{token}.json"))
}

pub fn events_log_path() -> PathBuf {
    data_root().join("events").join("events.ndjson")
}

pub fn shim_request_path(id: &str) -> PathBuf {
    data_root().join("shim-requests").join(format!("{id}.json"))
}

/// Creates the runtime directory with mode 0755. Sockets inside it are 0660.
pub fn ensure_runtime_dir() -> Result<PathBuf, VesselError> {
    let directory = runtime_dir();
    std::fs::create_dir_all(&directory).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot create runtime directory {}: {error}",
            directory.display()
        ))
    })?;
    Ok(directory)
}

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

pub fn network_dir() -> PathBuf {
    data_root().join("networks")
}

pub fn network_state_path() -> PathBuf {
    network_dir().join("bridge.json")
}

/// State file for a user-defined network. The caller validates the name.
pub fn user_network_path(name: &str) -> PathBuf {
    network_dir().join(format!("{name}.json"))
}

/// Generated `/etc/hosts` content for a user-defined network.
pub fn network_hosts_path(name: &str) -> PathBuf {
    network_dir().join(format!("{name}.hosts"))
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
        network_dir(),
        data_root().join("events"),
        data_root().join("shim-requests"),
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

    // A hand-extracted `<data-root>/images/<name>/rootfs` is still accepted
    // while the root, security and OCI suites migrate to `vessel import`.
    // The old `~/.vessel` fallback was removed in phase 4.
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

pub fn volumes_dir() -> PathBuf {
    data_root().join("volumes")
}

pub fn volume_dir(name: &str) -> PathBuf {
    volumes_dir().join(name)
}

pub fn volume_data_dir(name: &str) -> PathBuf {
    volume_dir(name).join("_data")
}
