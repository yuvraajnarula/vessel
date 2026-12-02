use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use serde_json::{json, Value};
use vessel_core::config::{ContainerConfig, NetworkMode, SeccompPolicy};
use vessel_core::error::VesselError;
use vessel_core::id::is_full_id;
use vessel_runtime::spec::{DEFAULT_MASKED_PATHS, DEFAULT_READONLY_PATHS};

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Writes an OCI bundle for the explicitly supported external-runtime subset.
///
/// Unsupported settings are rejected before creating the bundle so external
/// runtimes never silently run a weaker version of a Vessel configuration.
pub fn write_oci_bundle(config: &ContainerConfig, bundle: &Path) -> Result<(), VesselError> {
    validate_config(config, bundle)?;

    let rootfs = fs::canonicalize(&config.rootfs).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot resolve container rootfs {}: {error}",
            config.rootfs.display()
        ))
    })?;
    if !rootfs.is_dir() {
        return Err(VesselError::InvalidArgument(format!(
            "container rootfs is not a directory: {}",
            rootfs.display()
        )));
    }
    let rootfs = rootfs.to_str().ok_or_else(|| {
        VesselError::InvalidArgument("container rootfs path is not valid UTF-8".into())
    })?;

    let (uid, gid) = parse_user(config.user.as_deref())?;
    let mut env = config.env.clone();
    add_default_env(&mut env, uid, &config.hostname);
    let capabilities = vessel_core::caps::resolve_names(&config.security.capabilities)?
        .iter()
        .map(|name| format!("CAP_{}", name.to_ascii_uppercase()))
        .collect::<Vec<_>>();
    let cwd = config.working_dir.as_deref().unwrap_or("/");
    let document = build_config_json(config, rootfs, uid, gid, env, capabilities, cwd)?;

    let mut bundle_builder = fs::DirBuilder::new();
    bundle_builder.mode(0o700);
    bundle_builder.create(bundle).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot create OCI bundle directory {}: {error}",
            bundle.display()
        ))
    })?;

    let result = (|| {
        let path = bundle.join("config.json");
        let bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
            VesselError::RuntimeSetup(format!("cannot encode OCI bundle config: {error}"))
        })?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create OCI bundle config {}: {error}",
                    path.display()
                ))
            })?;
        file.write_all(&bytes).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot write OCI bundle config {}: {error}",
                path.display()
            ))
        })?;
        Ok(())
    })();

    if result.is_err() {
        cleanup_bundle(bundle);
    }
    result
}

fn validate_config(config: &ContainerConfig, bundle: &Path) -> Result<(), VesselError> {
    let unsupported = |setting: &str| {
        VesselError::InvalidArgument(format!(
            "external OCI runtime does not support container setting {setting}"
        ))
    };

    if !is_full_id(&config.id) {
        return Err(VesselError::InvalidArgument(format!(
            "invalid OCI bundle container id {:?}",
            config.id
        )));
    }
    if !bundle.is_absolute() || bundle.exists() {
        return Err(VesselError::InvalidArgument(format!(
            "OCI bundle path must be absolute and not already exist: {}",
            bundle.display()
        )));
    }
    if !config.rootfs.is_absolute() {
        return Err(VesselError::InvalidArgument(format!(
            "container rootfs path must be absolute: {}",
            config.rootfs.display()
        )));
    }
    if config.network != NetworkMode::None {
        return Err(unsupported("network mode (only network=none is supported)"));
    }
    if config.network_name.is_some()
        || !config.ports.is_empty()
        || config.rootless.unwrap_or(false)
        || !config.mounts.is_empty()
        || !config.secrets.is_empty()
        || config.health.is_some()
        || !config.sysctls.is_empty()
        || !config.add_hosts.is_empty()
        || !config.dns.is_empty()
        || !config.dns_opts.is_empty()
        || !config.dns_search.is_empty()
        || !config.ulimits.is_empty()
        || config.shm_size.is_some()
        || config.tty
        || config.overlay_lowerdir.is_some()
    {
        return Err(unsupported(
            "custom mounts, health checks, sysctls, network extensions, custom ulimits/shared memory, rootless mode, overlays, or console options",
        ));
    }
    if !config.init.map(|init| !init).unwrap_or(config.no_init) {
        return Err(unsupported(
            "Vessel's init stub (the external runtime runs the payload as PID 1)",
        ));
    }
    if config.security.privileged || config.security.landlock || config.security.time_namespace {
        return Err(unsupported(
            "privileged mode, Landlock, or a time namespace",
        ));
    }
    if !matches!(config.security.seccomp, SeccompPolicy::Unconfined) {
        return Err(unsupported(
            "seccomp policy (only explicit seccomp=unconfined is supported)",
        ));
    }
    if config.command.is_empty() {
        return Err(VesselError::InvalidArgument(
            "OCI bundle process args cannot be empty".into(),
        ));
    }
    if config.command.iter().any(|arg| arg.contains('\0')) {
        return Err(VesselError::InvalidArgument(
            "OCI bundle process args cannot contain NUL bytes".into(),
        ));
    }
    for entry in &config.env {
        if !entry.split_once('=').is_some_and(|(key, value)| {
            !key.is_empty() && !key.contains('=') && !key.contains('\0') && !value.contains('\0')
        }) {
            return Err(VesselError::InvalidArgument(
                "OCI bundle environment entries must be valid KEY=VALUE strings".into(),
            ));
        }
    }
    if Path::new(config.working_dir.as_deref().unwrap_or("/")).is_relative() {
        return Err(VesselError::InvalidArgument(
            "OCI bundle working directory must be absolute".into(),
        ));
    }
    if config.working_dir.as_deref().unwrap_or("/").contains('\0') || config.hostname.contains('\0')
    {
        return Err(VesselError::InvalidArgument(
            "OCI bundle working directory and hostname cannot contain NUL bytes".into(),
        ));
    }
    if config.limits.memory_swap_max.is_some() && config.limits.memory_max.is_none() {
        return Err(VesselError::InvalidArgument(
            "OCI bundle swap limit requires a memory limit".into(),
        ));
    }
    if config.limits.cpu_quota.is_some() && config.limits.cpu_period == 0 {
        return Err(VesselError::InvalidArgument(
            "OCI bundle CPU period must be greater than zero".into(),
        ));
    }
    Ok(())
}

fn build_config_json(
    config: &ContainerConfig,
    rootfs: &str,
    uid: u32,
    gid: u32,
    env: Vec<String>,
    capabilities: Vec<String>,
    cwd: &str,
) -> Result<Value, VesselError> {
    let mut mounts = vec![
        json!({"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "nodev", "noexec"]}),
        json!({"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=0755", "size=65536k"]}),
        json!({"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]}),
        json!({"destination": "/dev/shm", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "noexec", "mode=1777", "size=65536k"]}),
        json!({"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "mode=1777"]}),
    ];
    if config.security.read_only_rootfs {
        mounts.push(json!({
            "destination": "/run",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "nodev", "mode=0755"]
        }));
    }

    let mut linux = json!({
        "namespaces": [
            {"type": "pid"},
            {"type": "mount"},
            {"type": "ipc"},
            {"type": "uts"},
            {"type": "network"},
            {"type": "cgroup"}
        ],
        "maskedPaths": DEFAULT_MASKED_PATHS,
        "readonlyPaths": DEFAULT_READONLY_PATHS,
        "devices": [
            {"path": "/dev/null", "type": "c", "major": 1, "minor": 3, "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/zero", "type": "c", "major": 1, "minor": 5, "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/full", "type": "c", "major": 1, "minor": 7, "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/random", "type": "c", "major": 1, "minor": 8, "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/urandom", "type": "c", "major": 1, "minor": 9, "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/tty", "type": "c", "major": 5, "minor": 0, "fileMode": 438, "uid": 0, "gid": 0}
        ],
        "resources": {
            "devices": [
                {"allow": true, "type": "c", "major": 1, "minor": 3, "access": "rwm"},
                {"allow": true, "type": "c", "major": 1, "minor": 5, "access": "rwm"},
                {"allow": true, "type": "c", "major": 1, "minor": 7, "access": "rwm"},
                {"allow": true, "type": "c", "major": 1, "minor": 8, "access": "rwm"},
                {"allow": true, "type": "c", "major": 1, "minor": 9, "access": "rwm"},
                {"allow": true, "type": "c", "major": 5, "minor": 0, "access": "rwm"}
            ]
        }
    });

    add_resource_limits(&mut linux, config)?;

    Ok(json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": {
                "uid": uid,
                "gid": gid,
                "additionalGids": []
            },
            "args": config.command,
            "env": env,
            "cwd": cwd,
            "capabilities": {
                "bounding": capabilities,
                "effective": capabilities,
                "permitted": capabilities,
                "inheritable": [],
                "ambient": []
            },
            "noNewPrivileges": config.security.no_new_privs
        },
        "root": {
            "path": rootfs,
            "readonly": config.security.read_only_rootfs
        },
        "hostname": config.hostname,
        "mounts": mounts,
        "linux": linux
    }))
}

fn add_resource_limits(linux: &mut Value, config: &ContainerConfig) -> Result<(), VesselError> {
    let limits = &config.limits;
    let resources = linux
        .get_mut("resources")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| VesselError::Internal("OCI resources object is missing".into()))?;

    let mut memory = serde_json::Map::new();
    if let Some(limit) = limits.memory_max {
        memory.insert("limit".into(), json!(to_i64(limit, "memory limit")?));
    }
    if let Some(swap) = limits.memory_swap_max {
        let total = limits
            .memory_max
            .unwrap_or(0)
            .checked_add(swap)
            .ok_or_else(|| VesselError::InvalidArgument("memory+swap limit overflows".into()))?;
        memory.insert("swap".into(), json!(to_i64(total, "memory+swap limit")?));
    }
    if !memory.is_empty() {
        resources.insert("memory".into(), Value::Object(memory));
    }
    if let Some(quota) = limits.cpu_quota {
        resources.insert(
            "cpu".into(),
            json!({
                "quota": to_i64(quota, "CPU quota")?,
                "period": to_i64(limits.cpu_period, "CPU period")?
            }),
        );
    }
    if let Some(pids) = limits.pids_max {
        resources.insert("pids".into(), json!({"limit": to_i64(pids, "pids limit")?}));
    }
    Ok(())
}

fn to_i64(value: u64, setting: &str) -> Result<i64, VesselError> {
    i64::try_from(value).map_err(|_| {
        VesselError::InvalidArgument(format!("OCI {setting} exceeds the supported range"))
    })
}

fn parse_user(user: Option<&str>) -> Result<(u32, u32), VesselError> {
    let Some(user) = user.filter(|user| !user.is_empty()) else {
        return Ok((0, 0));
    };
    let (uid, gid) = user.split_once(':').ok_or_else(|| {
        VesselError::InvalidArgument(format!(
            "OCI bundle requires a resolved numeric uid:gid, got {user:?}"
        ))
    })?;
    let uid = uid
        .parse::<u32>()
        .map_err(|_| VesselError::InvalidArgument(format!("OCI bundle has invalid uid {uid:?}")))?;
    let gid = gid
        .parse::<u32>()
        .map_err(|_| VesselError::InvalidArgument(format!("OCI bundle has invalid gid {gid:?}")))?;
    Ok((uid, gid))
}

fn add_default_env(env: &mut Vec<String>, uid: u32, hostname: &str) {
    let env_was_empty = env.is_empty();
    let has_key = |key: &str| {
        env.iter()
            .any(|entry| entry.split_once('=').is_some_and(|(name, _)| name == key))
    };
    let (has_home, has_hostname) = (has_key("HOME"), has_key("HOSTNAME"));
    if env_was_empty {
        env.push(format!("PATH={DEFAULT_PATH}"));
    }
    if (env_was_empty || uid == 0) && !has_home {
        env.push("HOME=/root".into());
    }
    if !has_hostname {
        env.push(format!("HOSTNAME={hostname}"));
    }
}

fn cleanup_bundle(bundle: &Path) {
    let config = bundle.join("config.json");
    if let Err(error) = fs::remove_file(&config) {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %config.display(), %error, "cannot clean up incomplete OCI bundle");
        }
    }
    if let Err(error) = fs::remove_dir(bundle) {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %bundle.display(), %error, "cannot remove incomplete OCI bundle directory");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir() -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vessel-oci-bundle-{}-{timestamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn config(rootfs: &Path) -> ContainerConfig {
        serde_json::from_value(json!({
            "id": "a".repeat(64),
            "name": "bundle-test",
            "image": "test",
            "rootfs": rootfs,
            "command": ["/bin/true"],
            "hostname": "test-host",
            "no_init": true,
            "remove_on_exit": false,
            "created_at": 1,
            "network": "none",
            "security": {
                "seccomp": {"mode": "unconfined"}
            }
        }))
        .unwrap()
    }

    #[test]
    fn writes_supported_oci_bundle_with_default_environment_and_limits() {
        let root = temp_dir();
        let rootfs = root.join("image");
        fs::create_dir(&rootfs).unwrap();
        let bundle = root.join("bundle");
        let mut config = config(&rootfs);
        config.user = Some("1000:1000".into());
        config.security.read_only_rootfs = true;
        config.limits = vessel_core::config::CgroupLimits::from_values(
            Some(64 * 1024 * 1024),
            None,
            Some((50_000, 100_000)),
            Some(32),
        )
        .unwrap();

        write_oci_bundle(&config, &bundle).unwrap();

        let document: Value =
            serde_json::from_slice(&fs::read(bundle.join("config.json")).unwrap()).unwrap();
        assert_eq!(document["ociVersion"], "1.0.2");
        assert_eq!(
            document["root"]["path"],
            fs::canonicalize(rootfs.clone()).unwrap().to_str().unwrap()
        );
        assert_eq!(document["process"]["user"]["uid"], 1000);
        assert!(document["root"]["readonly"].as_bool().unwrap());
        assert!(document["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|mount| mount["destination"] == "/run"));
        assert_eq!(
            document["process"]["env"][0],
            format!("PATH={DEFAULT_PATH}")
        );
        assert!(document["process"]["env"]
            .as_array()
            .unwrap()
            .contains(&json!("HOME=/root")));
        assert!(document["process"]["env"]
            .as_array()
            .unwrap()
            .contains(&json!("HOSTNAME=test-host")));
        assert_eq!(
            document["linux"]["resources"]["memory"]["limit"],
            64 * 1024 * 1024
        );
        assert_eq!(
            document["linux"]["resources"]["memory"]["swap"],
            64 * 1024 * 1024
        );
        assert_eq!(document["linux"]["resources"]["cpu"]["quota"], 50_000);
        assert_eq!(document["linux"]["resources"]["pids"]["limit"], 32);
        assert_eq!(
            fs::metadata(&bundle).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(bundle.join("config.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_unrepresentable_runtime_settings_before_writing_bundle() {
        let root = temp_dir();
        let rootfs = root.join("image");
        fs::create_dir(&rootfs).unwrap();
        let bundle = root.join("bundle");
        let mut config = config(&rootfs);
        config.security.seccomp = SeccompPolicy::Default;

        assert!(write_oci_bundle(&config, &bundle).is_err());
        assert!(!bundle.exists());

        config.security.seccomp = SeccompPolicy::Unconfined;
        config.network = NetworkMode::Bridge;
        assert!(write_oci_bundle(&config, &bundle).is_err());
        assert!(!bundle.exists());

        config.network = NetworkMode::None;
        config.mounts.push(vessel_core::config::Mount::tmpfs(
            PathBuf::from("/data"),
            None,
        ));
        assert!(write_oci_bundle(&config, &bundle).is_err());
        assert!(!bundle.exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preserves_explicit_environment_without_adding_default_path() {
        let root = temp_dir();
        let rootfs = root.join("image");
        fs::create_dir(&rootfs).unwrap();
        let bundle = root.join("bundle");
        let mut config = config(&rootfs);
        config.env = vec!["APP_MODE=prod".into()];

        write_oci_bundle(&config, &bundle).unwrap();

        let document: Value =
            serde_json::from_slice(&fs::read(bundle.join("config.json")).unwrap()).unwrap();
        let env = document["process"]["env"].as_array().unwrap();
        assert!(env.contains(&json!("APP_MODE=prod")));
        assert!(!env
            .iter()
            .any(|entry| entry.as_str().unwrap().starts_with("PATH=")));
        assert!(env.contains(&json!("HOME=/root")));
        assert!(env.contains(&json!("HOSTNAME=test-host")));

        fs::remove_dir_all(root).unwrap();
    }
}
