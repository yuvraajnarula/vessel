//! Data root and image-store paths.

use std::env;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::error::VesselError;
use crate::name::validate_image_name;

/// cgroup v2 mount point used by the rootful runtime.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup/vessel";

/// cgroup v2 mount point used by the rootless runtime (systemd delegation).
pub fn rootless_cgroup_root() -> PathBuf {
    // Systemd delegates cgroups to the user slice
    let uid = nix::unistd::Uid::current().as_raw();
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"
    ))
}

/// Returns the cgroup root based on rootless mode.
/// Returns the cgroup root based on rootless mode. `VESSEL_CGROUP_ROOT`
/// isolates test runs (and developer experiments) from the real Vessel
/// subtree, including containers started by a production daemon.
pub fn cgroup_root_for(rootless: bool) -> PathBuf {
    if let Some(root) = env::var_os("VESSEL_CGROUP_ROOT") {
        return PathBuf::from(root);
    }
    if rootless {
        rootless_cgroup_root()
    } else {
        PathBuf::from(CGROUP_ROOT)
    }
}

/// Runtime directory for sockets and pid files (`VESSEL_RUNTIME_DIR` for
/// tests and development). Containers must survive a daemon restart, so this
/// directory never holds durable state.
pub fn runtime_dir() -> PathBuf {
    env::var_os("VESSEL_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/vessel"))
}

/// Rootless runtime directory (per-user).
pub fn rootless_runtime_dir() -> PathBuf {
    env::var_os("XDG_RUNTIME_DIR")
        .map(|p| PathBuf::from(p).join("vessel"))
        .unwrap_or_else(|| {
            // Fallback if XDG_RUNTIME_DIR is not set
            env::var_os("HOME")
                .map(|p| PathBuf::from(p).join(".local/run/vessel"))
                .unwrap_or_else(|| PathBuf::from("/run/user/1000/vessel"))
        })
}

/// Returns the runtime directory based on rootless mode.
pub fn runtime_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_runtime_dir()
    } else {
        runtime_dir()
    }
}

pub fn daemon_socket() -> PathBuf {
    runtime_dir().join("vessel.sock")
}

/// Rootless daemon socket path.
pub fn rootless_daemon_socket() -> PathBuf {
    rootless_runtime_dir().join("vessel.sock")
}

/// Returns the daemon socket path based on rootless mode.
pub fn daemon_socket_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_daemon_socket()
    } else {
        daemon_socket()
    }
}

pub fn daemon_pid_path() -> PathBuf {
    runtime_dir().join("vesseld.pid")
}

pub fn container_runtime_dir(id: &str) -> PathBuf {
    runtime_dir().join(id)
}

/// Container runtime directory for rootless mode.
pub fn container_runtime_dir_for(id: &str, rootless: bool) -> PathBuf {
    runtime_dir_for(rootless).join(id)
}

pub fn shim_socket(id: &str) -> PathBuf {
    container_runtime_dir(id).join("shim.sock")
}

/// Shim socket path for rootless mode.
pub fn shim_socket_for(id: &str, rootless: bool) -> PathBuf {
    container_runtime_dir_for(id, rootless).join("shim.sock")
}

pub fn container_log_path(id: &str) -> PathBuf {
    container_dir(id).join("log.jsonl")
}

/// Container log path for rootless mode.
pub fn container_log_path_for(id: &str, rootless: bool) -> PathBuf {
    container_dir_for(id, rootless).join("log.jsonl")
}

pub fn exec_dir(id: &str) -> PathBuf {
    container_runtime_dir(id).join("exec")
}

/// Exec directory for rootless mode.
pub fn exec_dir_for(id: &str, rootless: bool) -> PathBuf {
    container_runtime_dir_for(id, rootless).join("exec")
}

/// Directory for exec/attach sockets. Kept short because a unix socket path
/// must fit in `sun_path` (108 bytes), and the per-container runtime
/// directory may already be long when `VESSEL_RUNTIME_DIR` is customized.
pub fn exec_socket_dir() -> PathBuf {
    std::env::var_os("VESSEL_EXEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/vessel/exec"))
}

/// Rootless exec socket directory.
pub fn rootless_exec_socket_dir() -> PathBuf {
    env::var_os("XDG_RUNTIME_DIR")
        .map(|p| PathBuf::from(p).join("vessel/exec"))
        .unwrap_or_else(|| {
            env::var_os("HOME")
                .map(|p| PathBuf::from(p).join(".local/run/vessel/exec"))
                .unwrap_or_else(|| PathBuf::from("/run/user/1000/vessel/exec"))
        })
}

/// Returns the exec socket directory based on rootless mode.
pub fn exec_socket_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_exec_socket_dir()
    } else {
        exec_socket_dir()
    }
}

pub fn exec_socket_path(token: &str) -> PathBuf {
    exec_socket_dir().join(format!("{token}.sock"))
}

/// Exec socket path for rootless mode.
pub fn exec_socket_path_for(token: &str, rootless: bool) -> PathBuf {
    exec_socket_dir_for(rootless).join(format!("{token}.sock"))
}

pub fn exec_status_path(id: &str, token: &str) -> PathBuf {
    exec_dir(id).join(format!("{token}.json"))
}

/// Exec status path for rootless mode.
pub fn exec_status_path_for(id: &str, token: &str, rootless: bool) -> PathBuf {
    exec_dir_for(id, rootless).join(format!("{token}.json"))
}

pub fn events_log_path() -> PathBuf {
    data_root().join("events").join("events.ndjson")
}

/// Events log path for rootless mode.
pub fn events_log_path_for(rootless: bool) -> PathBuf {
    data_root_for(rootless).join("events").join("events.ndjson")
}

pub fn shim_request_path(id: &str) -> PathBuf {
    data_root().join("shim-requests").join(format!("{id}.json"))
}

/// Shim request path for rootless mode.
pub fn shim_request_path_for(id: &str, rootless: bool) -> PathBuf {
    data_root_for(rootless)
        .join("shim-requests")
        .join(format!("{id}.json"))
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

/// Creates the rootless runtime directory.
pub fn ensure_rootless_runtime_dir() -> Result<PathBuf, VesselError> {
    let directory = rootless_runtime_dir();
    std::fs::create_dir_all(&directory).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot create rootless runtime directory {}: {error}",
            directory.display()
        ))
    })?;
    Ok(directory)
}

/// Creates the runtime directory based on rootless mode.
pub fn ensure_runtime_dir_for(rootless: bool) -> Result<PathBuf, VesselError> {
    if rootless {
        ensure_rootless_runtime_dir()
    } else {
        ensure_runtime_dir()
    }
}

/// Rootful data root, overridable with `VESSEL_ROOT` for development/tests.
pub fn data_root() -> PathBuf {
    env::var_os("VESSEL_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/vessel"))
}

/// Rootless data root, uses XDG data directory.
pub fn rootless_data_root() -> PathBuf {
    env::var_os("XDG_DATA_HOME")
        .map(|p| PathBuf::from(p).join("vessel"))
        .unwrap_or_else(|| {
            env::var_os("HOME")
                .map(|p| PathBuf::from(p).join(".local/share/vessel"))
                .unwrap_or_else(|| PathBuf::from("/var/lib/vessel"))
        })
}

/// Returns the data root based on rootless mode.
pub fn data_root_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_data_root()
    } else {
        data_root()
    }
}

/// Rootless images directory.
pub fn rootless_images_dir() -> PathBuf {
    rootless_data_root().join("images")
}

/// Returns the images directory based on rootless mode.
pub fn images_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_images_dir()
    } else {
        images_dir()
    }
}

pub fn images_dir() -> PathBuf {
    data_root().join("images")
}

/// Rootless image records directory.
pub fn rootless_image_records_dir() -> PathBuf {
    rootless_images_dir().join("records")
}

/// Returns the image records directory based on rootless mode.
pub fn image_records_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_image_records_dir()
    } else {
        image_records_dir()
    }
}

pub fn image_records_dir() -> PathBuf {
    images_dir().join("records")
}

/// Rootless image index path.
pub fn rootless_image_index_path() -> PathBuf {
    rootless_images_dir().join("index.json")
}

/// Returns the image index path based on rootless mode.
pub fn image_index_path_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_image_index_path()
    } else {
        image_index_path()
    }
}

pub fn image_index_path() -> PathBuf {
    images_dir().join("index.json")
}

/// Rootless image lock path.
pub fn rootless_image_lock_path() -> PathBuf {
    rootless_images_dir().join(".lock")
}

/// Returns the image lock path based on rootless mode.
pub fn image_lock_path_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_image_lock_path()
    } else {
        image_lock_path()
    }
}

pub fn image_lock_path() -> PathBuf {
    images_dir().join(".lock")
}

/// Rootless content directory.
pub fn rootless_content_dir() -> PathBuf {
    rootless_data_root().join("content")
}

/// Returns the content directory based on rootless mode.
pub fn content_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_content_dir()
    } else {
        content_dir()
    }
}

pub fn content_dir() -> PathBuf {
    data_root().join("content")
}

/// Rootless blobs directory.
pub fn rootless_blobs_dir() -> PathBuf {
    rootless_content_dir().join("sha256")
}

/// Returns the blobs directory based on rootless mode.
pub fn blobs_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_blobs_dir()
    } else {
        blobs_dir()
    }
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

/// Blob path for rootless mode.
pub fn blob_path_for(digest: &str, rootless: bool) -> Result<PathBuf, VesselError> {
    let hex = digest_hex(digest)?;
    Ok(blobs_dir_for(rootless).join(hex))
}

/// Rootless layers directory.
pub fn rootless_layers_dir() -> PathBuf {
    rootless_data_root().join("layers")
}

/// Returns the layers directory based on rootless mode.
pub fn layers_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_layers_dir()
    } else {
        layers_dir()
    }
}

pub fn layers_dir() -> PathBuf {
    data_root().join("layers")
}

/// Layer directory for rootless mode.
pub fn layer_dir_for(chain_id: &str, rootless: bool) -> Result<PathBuf, VesselError> {
    let hex = digest_hex(chain_id)?;
    Ok(layers_dir_for(rootless).join(hex))
}

pub fn layer_dir(chain_id: &str) -> Result<PathBuf, VesselError> {
    let hex = digest_hex(chain_id)?;
    Ok(layers_dir().join(hex))
}

/// Rootless containers directory.
pub fn rootless_containers_dir() -> PathBuf {
    rootless_data_root().join("containers")
}

/// Returns the containers directory based on rootless mode.
pub fn containers_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_containers_dir()
    } else {
        containers_dir()
    }
}

pub fn containers_dir() -> PathBuf {
    data_root().join("containers")
}

/// Rootless network directory.
pub fn rootless_network_dir() -> PathBuf {
    rootless_data_root().join("networks")
}

/// Returns the network directory based on rootless mode.
pub fn network_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_network_dir()
    } else {
        network_dir()
    }
}

pub fn network_dir() -> PathBuf {
    data_root().join("networks")
}

/// Rootless network state path.
pub fn rootless_network_state_path() -> PathBuf {
    rootless_network_dir().join("bridge.json")
}

/// Returns the network state path based on rootless mode.
pub fn network_state_path_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_network_state_path()
    } else {
        network_state_path()
    }
}

pub fn network_state_path() -> PathBuf {
    network_dir().join("bridge.json")
}

/// Rootless user network path.
pub fn rootless_user_network_path(name: &str) -> PathBuf {
    rootless_network_dir().join(format!("{name}.json"))
}

/// Returns the user network path based on rootless mode.
pub fn user_network_path_for(name: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_user_network_path(name)
    } else {
        user_network_path(name)
    }
}

/// State file for a user-defined network. The caller validates the name.
pub fn user_network_path(name: &str) -> PathBuf {
    network_dir().join(format!("{name}.json"))
}

/// Rootless network hosts path.
pub fn rootless_network_hosts_path(name: &str) -> PathBuf {
    rootless_network_dir().join(format!("{name}.hosts"))
}

/// Returns the network hosts path based on rootless mode.
pub fn network_hosts_path_for(name: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_network_hosts_path(name)
    } else {
        network_hosts_path(name)
    }
}

/// Generated `/etc/hosts` content for a user-defined network.
pub fn network_hosts_path(name: &str) -> PathBuf {
    network_dir().join(format!("{name}.hosts"))
}

/// Rootless container directory.
pub fn rootless_container_dir(id: &str) -> PathBuf {
    rootless_containers_dir().join(id)
}

/// Returns the container directory based on rootless mode.
pub fn container_dir_for(id: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_container_dir(id)
    } else {
        container_dir(id)
    }
}

pub fn container_dir(id: &str) -> PathBuf {
    containers_dir().join(id)
}

/// Rootless overlay directory.
pub fn rootless_overlay_dir(id: &str) -> PathBuf {
    rootless_container_dir(id).join("overlay")
}

/// Returns the overlay directory based on rootless mode.
pub fn overlay_dir_for(id: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_overlay_dir(id)
    } else {
        overlay_dir(id)
    }
}

pub fn overlay_dir(id: &str) -> PathBuf {
    container_dir(id).join("overlay")
}

/// Rootless overlay upper directory.
pub fn rootless_overlay_upper(id: &str) -> PathBuf {
    rootless_overlay_dir(id).join("upper")
}

/// Returns the overlay upper directory based on rootless mode.
pub fn overlay_upper_for(id: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_overlay_upper(id)
    } else {
        overlay_upper(id)
    }
}

pub fn overlay_upper(id: &str) -> PathBuf {
    overlay_dir(id).join("upper")
}

/// Rootless overlay work directory.
pub fn rootless_overlay_work(id: &str) -> PathBuf {
    rootless_overlay_dir(id).join("work")
}

/// Returns the overlay work directory based on rootless mode.
pub fn overlay_work_for(id: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_overlay_work(id)
    } else {
        overlay_work(id)
    }
}

pub fn overlay_work(id: &str) -> PathBuf {
    overlay_dir(id).join("work")
}

/// Rootless overlay merged directory.
pub fn rootless_overlay_merged(id: &str) -> PathBuf {
    rootless_overlay_dir(id).join("merged")
}

/// Returns the overlay merged directory based on rootless mode.
pub fn overlay_merged_for(id: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_overlay_merged(id)
    } else {
        overlay_merged(id)
    }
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

/// Rootless ensure data root.
pub fn ensure_rootless_data_root() -> Result<PathBuf, VesselError> {
    let root = rootless_data_root();
    for directory in [
        root.clone(),
        rootless_images_dir(),
        rootless_image_records_dir(),
        rootless_content_dir(),
        rootless_blobs_dir(),
        rootless_layers_dir(),
        rootless_containers_dir(),
        rootless_network_dir(),
        rootless_data_root().join("events"),
        rootless_data_root().join("shim-requests"),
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

/// Ensures the data root based on rootless mode.
pub fn ensure_data_root_for(rootless: bool) -> Result<PathBuf, VesselError> {
    if rootless {
        ensure_rootless_data_root()
    } else {
        ensure_data_root()
    }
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
        volumes_dir(),
        secrets_dir(),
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
    // Secret values are root-only; keep the directory itself unreadable to
    // other users even though the files inside are also mode 0600.
    let secrets = secrets_dir();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).map_err(
        |error| {
            VesselError::Filesystem(format!(
                "cannot restrict secret directory {}: {error}",
                secrets.display()
            ))
        },
    )?;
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

/// Resolves rootfs for rootless mode.
pub fn resolve_rootfs_for(image: &str, rootless: bool) -> Result<PathBuf, VesselError> {
    validate_image_name(image)?;

    let root = data_root_for(rootless);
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

/// Rootless volumes directory.
pub fn rootless_volumes_dir() -> PathBuf {
    rootless_data_root().join("volumes")
}

/// Returns the volumes directory based on rootless mode.
pub fn volumes_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_volumes_dir()
    } else {
        volumes_dir()
    }
}

pub fn volumes_dir() -> PathBuf {
    data_root().join("volumes")
}

/// Rootless volume directory.
pub fn rootless_volume_dir(name: &str) -> PathBuf {
    rootless_volumes_dir().join(name)
}

/// Returns the volume directory based on rootless mode.
pub fn volume_dir_for(name: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_volume_dir(name)
    } else {
        volume_dir(name)
    }
}

pub fn volume_dir(name: &str) -> PathBuf {
    volumes_dir().join(name)
}

/// Rootless volume data directory.
pub fn rootless_volume_data_dir(name: &str) -> PathBuf {
    rootless_volume_dir(name).join("_data")
}

/// Returns the volume data directory based on rootless mode.
pub fn volume_data_dir_for(name: &str, rootless: bool) -> PathBuf {
    if rootless {
        rootless_volume_data_dir(name)
    } else {
        volume_data_dir(name)
    }
}

pub fn volume_data_dir(name: &str) -> PathBuf {
    volume_dir(name).join("_data")
}

/// Root-only secret store. Values live in one file per secret with mode 0600.
pub fn secrets_dir() -> PathBuf {
    data_root().join("secrets")
}

/// Rootless secret store lives under the rootless data root so a non-root
/// daemon never touches `/var/lib/vessel/secrets`.
pub fn secrets_dir_for(rootless: bool) -> PathBuf {
    if rootless {
        rootless_data_root().join("secrets")
    } else {
        secrets_dir()
    }
}

/// Path of one secret's value file.
pub fn secret_path(name: &str) -> PathBuf {
    secrets_dir().join(name)
}

/// Rootless-aware variant of [`secret_path`].
pub fn secret_path_for(rootless: bool, name: &str) -> PathBuf {
    secrets_dir_for(rootless).join(name)
}
