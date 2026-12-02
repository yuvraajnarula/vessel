//! Per-container state on disk.
//!
//! Layout: `<data-root>/containers/<id>/{config.json,state.json}`.
//! Writes are atomic (temp file, fsync, rename, fsync directory). A global
//! `flock` serialises create/remove and name checks; each container has its own
//! lock for state updates. Readers rely on atomic renames, so they never see a
//! partial document.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::{Flock, FlockArg};
use serde::de::DeserializeOwned;
use serde::Serialize;

use vessel_core::config::{Container, ContainerConfig, ContainerState, HealthStatus};
use vessel_core::error::VesselError;
use vessel_core::id::is_full_id;
use vessel_core::time::now_unix;

const CONFIG_FILE: &str = "config.json";
const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "lock";

#[derive(Clone)]
pub struct ContainerStore {
    root: PathBuf,
}

impl ContainerStore {
    pub fn new(root: PathBuf) -> Self {
        ContainerStore { root }
    }

    pub fn open_default() -> Self {
        ContainerStore::new(vessel_core::paths::containers_dir())
    }

    pub fn open_rootless() -> Self {
        ContainerStore::new(vessel_core::paths::rootless_containers_dir())
    }

    /// Returns whether this store is the rootless (per-user) one.
    pub fn rootless(&self) -> bool {
        self.root == vessel_core::paths::rootless_containers_dir()
    }

    pub fn open_for(rootless: bool) -> Self {
        if rootless {
            ContainerStore::open_rootless()
        } else {
            ContainerStore::open_default()
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Creates the container directory and its initial records. Refuses a name
    /// that is still in use by any container, including an exited one.
    pub fn create(
        &self,
        config: &ContainerConfig,
        state: &ContainerState,
    ) -> Result<(), VesselError> {
        if !is_full_id(&config.id) {
            return Err(VesselError::Internal(format!(
                "generated invalid container id {:?}",
                config.id
            )));
        }
        self.ensure_root()?;
        let _lock = self.lock_global()?;

        for existing in self.scan_configs()? {
            if existing.name == config.name {
                return Err(VesselError::ContainerNameConflict(config.name.clone()));
            }
        }

        let directory = self.root.join(&config.id);
        if directory.exists() {
            return Err(VesselError::Internal(format!(
                "container directory {} already exists",
                directory.display()
            )));
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create container directory {}: {error}",
                    directory.display()
                ))
            })?;

        if let Err(error) = write_json(&directory, CONFIG_FILE, config)
            .and_then(|()| write_json(&directory, STATE_FILE, state))
            .and_then(|()| sync_dir(&directory))
        {
            let _ = fs::remove_dir_all(&directory);
            return Err(error);
        }
        sync_dir(&self.root)?;
        Ok(())
    }

    /// Loads every well-formed container. Corrupt directories are logged and
    /// skipped so one bad record cannot break `vessel ps`.
    pub fn list(&self) -> Result<Vec<Container>, VesselError> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut containers = Vec::new();
        let entries = fs::read_dir(&self.root).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read container store {}: {error}",
                self.root.display()
            ))
        })?;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    tracing::warn!(%error, "cannot read container store entry");
                    continue;
                }
            };
            let name = entry.file_name();
            let Some(id) = name.to_str() else {
                continue;
            };
            if !is_full_id(id) || !entry.path().is_dir() {
                continue;
            }
            match self.load_dir(&entry.path()) {
                Ok(container) => containers.push(container),
                Err(error) => {
                    tracing::warn!(id, %error, "skipping unreadable container record");
                }
            }
        }
        containers.sort_by(|a, b| {
            b.config
                .created_at
                .cmp(&a.config.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(containers)
    }

    /// Finds by full ID, name, or an unambiguous ID prefix.
    pub fn find(&self, selector: &str) -> Result<Container, VesselError> {
        if selector.is_empty() {
            return Err(VesselError::InvalidArgument(
                "container identifier is empty".into(),
            ));
        }
        let containers = self.list()?;
        if let Some(found) = containers
            .iter()
            .find(|container| container.id == selector || container.name == selector)
        {
            return Ok(found.clone());
        }

        let matches: Vec<&Container> = containers
            .iter()
            .filter(|container| container.id.starts_with(selector))
            .collect();
        match matches.as_slice() {
            [found] => Ok((*found).clone()),
            [] => Err(VesselError::ContainerNotFound(selector.to_string())),
            _ => Err(VesselError::InvalidArgument(format!(
                "container identifier {selector:?} is ambiguous"
            ))),
        }
    }

    /// Replaces `state.json` under the container's lock.
    pub fn update_state(&self, id: &str, state: &ContainerState) -> Result<(), VesselError> {
        if !is_full_id(id) {
            return Err(VesselError::InvalidArgument(format!(
                "invalid container id {id:?}"
            )));
        }
        let directory = self.root.join(id);
        if !directory.is_dir() {
            return Err(VesselError::ContainerNotFound(id.to_string()));
        }
        let lock = open_lock(&directory.join(LOCK_FILE))?;
        let _guard = Flock::lock(lock, FlockArg::LockExclusive).map_err(|(_, error)| {
            VesselError::Filesystem(format!("cannot lock container {id}: {error}"))
        })?;
        write_json(&directory, STATE_FILE, state)
    }

    /// Updates only the health-related fields in `state.json`.
    pub fn update_health(
        &self,
        id: &str,
        health: HealthStatus,
        check_count: Option<u64>,
        consecutive_failures: Option<u32>,
        last_exit_code: Option<i32>,
        last_output: Option<String>,
    ) -> Result<(), VesselError> {
        if !is_full_id(id) {
            return Err(VesselError::InvalidArgument(format!(
                "invalid container id {id:?}"
            )));
        }
        let directory = self.root.join(id);
        if !directory.is_dir() {
            return Err(VesselError::ContainerNotFound(id.to_string()));
        }
        let lock = open_lock(&directory.join(LOCK_FILE))?;
        let _guard = Flock::lock(lock, FlockArg::LockExclusive).map_err(|(_, error)| {
            VesselError::Filesystem(format!("cannot lock container {id}: {error}"))
        })?;
        let mut state: ContainerState = read_json(&directory, STATE_FILE)?;
        state.health = Some(health);
        if let Some(c) = check_count {
            state.health_check_count = c;
        }
        if let Some(f) = consecutive_failures {
            state.health_consecutive_failures = f;
        }
        state.health_last_check = Some(now_unix());
        if let Some(e) = last_exit_code {
            state.health_last_exit_code = Some(e);
        }
        if let Some(o) = last_output {
            state.health_last_output = Some(o);
        }
        write_json(&directory, STATE_FILE, &state)
    }

    /// Deletes the container directory. The caller must stop it first.
    pub fn remove(&self, id: &str) -> Result<(), VesselError> {
        if !is_full_id(id) {
            return Err(VesselError::InvalidArgument(format!(
                "invalid container id {id:?}"
            )));
        }
        let _lock = self.lock_global()?;
        let directory = self.root.join(id);
        if !directory.is_dir() {
            return Err(VesselError::ContainerNotFound(id.to_string()));
        }
        // OverlayFS creates `overlay/work/work/` with mode 0000. Root can still
        // remove it (CAP_DAC_OVERRIDE) but an unprivileged user gets EACCES, so
        // restore owner rwx on the overlay work tree before deleting it.
        relax_overlay_permissions(&directory);
        fs::remove_dir_all(&directory).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot remove container directory {}: {error}",
                directory.display()
            ))
        })?;
        sync_dir(&self.root)
    }

    fn ensure_root(&self) -> Result<(), VesselError> {
        fs::create_dir_all(&self.root).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create container store {}: {error}",
                self.root.display()
            ))
        })?;
        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700)).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot set permissions on {}: {error}",
                self.root.display()
            ))
        })
    }

    fn lock_global(&self) -> Result<Flock<File>, VesselError> {
        self.ensure_root()?;
        let file = open_lock(&self.root.join(".lock"))?;
        Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, error)| {
            VesselError::Filesystem(format!(
                "cannot lock container store {}: {error}",
                self.root.display()
            ))
        })
    }

    fn load_dir(&self, directory: &Path) -> Result<Container, VesselError> {
        let config: ContainerConfig = read_json(directory, CONFIG_FILE)?;
        let state: ContainerState = read_json(directory, STATE_FILE)?;
        let state = state.migrate()?;
        Ok(Container::new(config, state))
    }

    fn scan_configs(&self) -> Result<Vec<ContainerConfig>, VesselError> {
        let mut configs = Vec::new();
        if !self.root.exists() {
            return Ok(configs);
        }
        for entry in fs::read_dir(&self.root).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read container store {}: {error}",
                self.root.display()
            ))
        })? {
            let entry = entry.map_err(|error| {
                VesselError::Filesystem(format!("cannot read container store entry: {error}"))
            })?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_full_id(&id) || !entry.path().is_dir() {
                continue;
            }
            match read_json::<ContainerConfig>(&entry.path(), CONFIG_FILE) {
                Ok(config) => configs.push(config),
                Err(error) => {
                    tracing::warn!(id, %error, "skipping unreadable container config");
                }
            }
        }
        Ok(configs)
    }
}

fn open_lock(path: &Path) -> Result<File, VesselError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|error| {
            VesselError::Filesystem(format!("cannot open lock {}: {error}", path.display()))
        })
}

fn read_json<T: DeserializeOwned>(directory: &Path, file: &str) -> Result<T, VesselError> {
    let path = directory.join(file);
    let bytes = fs::read(&path).map_err(|error| {
        VesselError::Filesystem(format!("cannot read {}: {error}", path.display()))
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        VesselError::Filesystem(format!("cannot parse {}: {error}", path.display()))
    })
}

fn write_json<T: Serialize>(directory: &Path, file: &str, value: &T) -> Result<(), VesselError> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| VesselError::Internal(format!("cannot serialize {file}: {error}")))?;
    atomic_write(directory, file, &bytes)
}

/// Env-gated fault injection for the 14.7 failure suite. It is inert unless
/// the test harness sets one of these variables:
///
/// - `VESSEL_FAULT_IO_DELAY_MS`: sleep before every state write (slow disk).
/// - `VESSEL_FAULT_WRITE_FAIL`: fail the write with `E_DISK_FULL`.
fn fault_injection() -> Result<(), VesselError> {
    if let Ok(value) = std::env::var("VESSEL_FAULT_IO_DELAY_MS") {
        if let Ok(millis) = value.parse::<u64>() {
            std::thread::sleep(std::time::Duration::from_millis(millis));
        }
    }
    if std::env::var("VESSEL_FAULT_WRITE_FAIL").is_ok() {
        return Err(VesselError::DiskFull(
            "fault injection: simulated write failure".into(),
        ));
    }
    Ok(())
}

fn atomic_write(directory: &Path, file: &str, bytes: &[u8]) -> Result<(), VesselError> {
    fault_injection()?;
    let temporary = directory.join(format!(
        ".{file}.tmp.{}.{}",
        std::process::id(),
        vessel_core::time::now_unix()
    ));
    let result = (|| {
        let mut handle = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create temporary file {}: {error}",
                    temporary.display()
                ))
            })?;
        handle.write_all(bytes).map_err(|error| {
            VesselError::Filesystem(format!("cannot write {}: {error}", temporary.display()))
        })?;
        handle.sync_all().map_err(|error| {
            VesselError::Filesystem(format!("cannot fsync {}: {error}", temporary.display()))
        })?;
        fs::rename(&temporary, directory.join(file)).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot rename {} to {}: {error}",
                temporary.display(),
                directory.join(file).display()
            ))
        })?;
        sync_dir(directory)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn sync_dir(directory: &Path) -> Result<(), VesselError> {
    let handle = File::open(directory).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot open directory {} for fsync: {error}",
            directory.display()
        ))
    })?;
    handle.sync_all().map_err(|error| {
        VesselError::Filesystem(format!("cannot fsync {}: {error}", directory.display()))
    })
}

/// OverlayFS creates `<container>/overlay/work/work/` with mode 0000. An
/// unprivileged user cannot open or delete it, so restore owner rwx on every
/// directory under the overlay tree before removal. Best-effort: failures are
/// ignored so a missing overlay does not block removal.
fn relax_overlay_permissions(container_dir: &Path) {
    let overlay = container_dir.join("overlay");
    let Ok(entries) = fs::read_dir(&overlay) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            relax_dir_permissions(&path);
        }
    }
}

fn relax_dir_permissions(dir: &Path) {
    if let Ok(metadata) = fs::metadata(dir) {
        let mut permissions = metadata.permissions();
        let mode = permissions.mode();
        // Add owner rwx without removing any existing bits.
        permissions.set_mode(mode | 0o700);
        let _ = fs::set_permissions(dir, permissions);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                relax_dir_permissions(&path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use vessel_core::config::{CgroupLimits, ContainerStatus};
    use vessel_core::time::now_unix;

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_store() -> (ContainerStore, PathBuf) {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "vessel-store-test-{}-{}-{unique}",
            std::process::id(),
            now_unix()
        ));
        let _ = fs::remove_dir_all(&root);
        (ContainerStore::new(root.clone()), root)
    }

    fn config(id: &str, name: &str) -> ContainerConfig {
        ContainerConfig {
            id: id.into(),
            name: name.into(),
            image: "alpine".into(),
            rootfs: PathBuf::from("/tmp/rootfs"),
            command: vec!["/bin/true".into()],
            image_digest: None,
            env: Vec::new(),
            working_dir: None,
            user: None,
            hostname: id[..12].into(),
            no_init: false,
            remove_on_exit: false,
            created_at: now_unix(),
            limits: CgroupLimits::default(),
            security: vessel_core::config::ContainerSecurity::default(),
            restart: vessel_core::config::RestartPolicy::default(),
            tty: false,
            network: vessel_core::config::NetworkMode::default(),
            network_name: None,
            mounts: Vec::new(),
            secrets: Vec::new(),
            ports: Vec::new(),
            labels: std::collections::BTreeMap::new(),
            env_files: Vec::new(),
            init: None,
            ulimits: Vec::new(),
            sysctls: Vec::new(),
            shm_size: None,
            add_hosts: Vec::new(),
            dns: Vec::new(),
            dns_opts: Vec::new(),
            dns_search: Vec::new(),
            health: None,
            log_driver: None,
            stop_signal: None,
            stop_timeout: None,
            overlay_lowerdir: None,
            creator_uid: None,
            creator_gid: None,
            rootless: None,
            runtime_handler_binary: None,
            runtime_handler_root: None,
        }
    }

    #[test]
    fn creates_and_lists_containers() {
        let (store, root) = temp_store();
        let id = "a".repeat(64);
        store
            .create(&config(&id, "one"), &ContainerState::created())
            .unwrap();
        let containers = store.list().unwrap();
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].id, id);
        assert_eq!(containers[0].state.status, ContainerStatus::Created);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_duplicate_names() {
        let (store, root) = temp_store();
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        store
            .create(&config(&first, "same"), &ContainerState::created())
            .unwrap();
        let error = store
            .create(&config(&second, "same"), &ContainerState::created())
            .unwrap_err();
        assert_eq!(error.code(), "E_CONTAINER_NAME_CONFLICT");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn finds_by_name_and_prefix() {
        let (store, root) = temp_store();
        let id = format!("{}{}", "a".repeat(63), "b");
        store
            .create(&config(&id, "named"), &ContainerState::created())
            .unwrap();
        assert_eq!(store.find("named").unwrap().id, id);
        assert_eq!(store.find(&id[..10]).unwrap().id, id);
        assert_eq!(
            store.find("missing").unwrap_err().code(),
            "E_CONTAINER_NOT_FOUND"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn updates_state_and_removes() {
        let (store, root) = temp_store();
        let id = "c".repeat(64);
        store
            .create(&config(&id, "stateful"), &ContainerState::created())
            .unwrap();
        let mut state = ContainerState::created();
        state.status = ContainerStatus::Exited;
        state.exit_code = Some(7);
        store.update_state(&id, &state).unwrap();
        assert_eq!(store.find(&id).unwrap().state.exit_code, Some(7));
        store.remove(&id).unwrap();
        assert!(store.list().unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ignores_junk_directories() {
        let (store, root) = temp_store();
        fs::create_dir_all(root.join("not-a-container")).unwrap();
        store
            .create(&config(&"d".repeat(64), "real"), &ContainerState::created())
            .unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn corrupt_state_is_skipped_but_other_records_survive() {
        let (store, root) = temp_store();
        let good = "e".repeat(64);
        let bad = "f".repeat(64);
        store
            .create(&config(&good, "good"), &ContainerState::created())
            .unwrap();
        store
            .create(&config(&bad, "bad"), &ContainerState::created())
            .unwrap();
        fs::write(root.join(&bad).join("state.json"), b"{not json").unwrap();
        let containers = store.list().unwrap();
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].id, good);
        assert!(store.find(&bad).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn random_state_versions_migrate_and_round_trip() {
        let (store, root) = temp_store();
        let id = "1".repeat(64);
        store
            .create(&config(&id, "property"), &ContainerState::created())
            .unwrap();

        // Deterministic xorshift values keep the test reproducible.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..128 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let version = (seed % 2) as u32; // 0 (legacy) or 1 (current)
            let status = match seed % 5 {
                0 => ContainerStatus::Created,
                1 => ContainerStatus::Running,
                2 => ContainerStatus::Exited,
                3 => ContainerStatus::Dead,
                _ => ContainerStatus::Checkpointed,
            };
            let state = ContainerState {
                schema_version: version,
                status,
                pid: Some((seed % 65_535) as i32),
                exit_code: Some((seed % 256) as i32),
                signal: Some(9),
                oom_killed: seed & 1 == 1,
                reason: Some("exited".into()),
                reason_detail: Some("property".into()),
                started_at: Some(seed % 1_000_000),
                finished_at: Some(seed % 1_000_000),
                restart_count: (seed % 7) as u32,
                error_code: None,
                ..ContainerState::created()
            };
            store.update_state(&id, &state).unwrap();
            let loaded = store.find(&id).unwrap();
            assert_eq!(loaded.state.schema_version, 1);
            assert_eq!(loaded.state.exit_code, state.exit_code);
            assert_eq!(loaded.state.signal, state.signal);
            assert_eq!(loaded.state.oom_killed, state.oom_killed);
            assert_eq!(loaded.state.restart_count, state.restart_count);
            assert_eq!(loaded.state.status, state.status);
        }

        // A future schema is refused rather than silently downgraded: the
        // record is skipped by `list` (and therefore not found), not mistaken
        // for a current record.
        let mut future = ContainerState::created();
        future.schema_version = 99;
        store.update_state(&id, &future).unwrap();
        let error = store.find(&id).unwrap_err();
        assert_eq!(error.code(), "E_CONTAINER_NOT_FOUND");
        fs::remove_dir_all(root).unwrap();
    }
}
