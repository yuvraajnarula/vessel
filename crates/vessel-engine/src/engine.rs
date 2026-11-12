//! Container lifecycle above the runtime: create, run, list, inspect, remove,
//! and startup reconciliation.
//!
//! There is no daemon yet (phase 5). The foreground CLI owns the child and is
//! therefore also the supervisor; if it dies, PID 1 is killed through the
//! parent-death signal and a later command reconciles the stale record.

use std::fs;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

use vessel_core::caps;
use vessel_core::config::{
    CgroupLimits, Container, ContainerConfig, ContainerSecurity, ContainerState, ContainerStatus,
    SeccompPolicy,
};
use vessel_core::error::VesselError;
use vessel_core::name::{validate_container_name, validate_hostname};
use vessel_core::paths;
use vessel_core::time::now_unix;
use vessel_core::{id, name};
use vessel_image::pull::{effective_command, merged_env};
use vessel_image::store::ImageConfig;
use vessel_image::ImageStore;
use vessel_runtime::cgroup::{self, Cgroup};
use vessel_runtime::seccomp::{self, CompiledSeccomp};
use vessel_runtime::spec::{
    CapabilitySpec, ContainerSpec, MountPlan, OverlayMount, DEFAULT_LANDLOCK_WRITABLE,
    DEFAULT_MASKED_PATHS, DEFAULT_READONLY_PATHS, VESSEL_NAMESPACE_FLAGS,
};
use vessel_runtime::{process, security, spawn};

use crate::store::ContainerStore;

const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_POLL: Duration = Duration::from_millis(20);
const CREATED_GRACE_SECONDS: u64 = 60;

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub image: String,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub no_init: bool,
    pub remove_on_exit: bool,
    pub command: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: Option<String>,
    pub user: Option<String>,
    pub entrypoint: Option<String>,
    pub limits: CgroupLimits,
    pub security: ContainerSecurity,
}

pub struct Engine {
    store: ContainerStore,
}

impl Engine {
    pub fn new(store: ContainerStore) -> Self {
        Engine { store }
    }

    pub fn open_default() -> Self {
        Engine::new(ContainerStore::open_default())
    }

    pub fn store(&self) -> &ContainerStore {
        &self.store
    }

    /// Creates, starts and waits for one container, returning its exit code.
    pub fn run(&self, options: RunOptions) -> Result<i32, VesselError> {
        name::validate_image_name(&options.image)?;
        if let Some(name) = &options.name {
            validate_container_name(name)?;
        }
        if let Some(hostname) = &options.hostname {
            validate_hostname(hostname)?;
        }

        let image_store = ImageStore::open_default()?;
        let stored_image = match image_store.resolve(&options.image) {
            Ok(image) => Some(image),
            Err(VesselError::ImageNotFound(_)) => None,
            Err(error) => return Err(error),
        };

        let id = id::full_id()?;
        let short = id[..12].to_string();
        let name = options.name.unwrap_or_else(|| short.clone());
        let hostname = options.hostname.unwrap_or(short);

        let (rootfs, user_root, overlay, image_digest, image_config, command, env, cwd, user) =
            if let Some(ref image) = stored_image {
                let layer = image.layer_path()?;
                if !layer.is_dir() {
                    return Err(VesselError::ImagePullFailed(format!(
                        "image {} has no unpacked layers; pull it again",
                        image.reference
                    )));
                }
                let merged = image_store.prepare_overlay(&id)?;
                let overlay = OverlayMount {
                    data_root: paths::data_root(),
                    lowerdirs: vec![layer.clone()],
                    upperdir: paths::overlay_upper(&id),
                    workdir: paths::overlay_work(&id),
                    merged: merged.clone(),
                };
                let command = effective_command(
                    &image.config,
                    &options.command,
                    options.entrypoint.as_deref(),
                );
                let env = merged_env(&image.config, &options.env)?;
                let cwd = options
                    .working_dir
                    .clone()
                    .or_else(|| image.config.working_dir.clone())
                    .unwrap_or_else(|| "/".to_string());
                let user = options.user.clone().or_else(|| image.config.user.clone());
                (
                    merged,
                    layer,
                    Some(overlay),
                    Some(image.manifest_digest.clone()),
                    image.config.clone(),
                    command,
                    env,
                    cwd,
                    user,
                )
            } else {
                let rootfs = paths::resolve_rootfs(&options.image)?;
                let image_config = ImageConfig::default();
                let command = effective_command(
                    &image_config,
                    &options.command,
                    options.entrypoint.as_deref(),
                );
                let env = merged_env(&image_config, &options.env)?;
                let cwd = options
                    .working_dir
                    .clone()
                    .unwrap_or_else(|| "/".to_string());
                (
                    rootfs.clone(),
                    rootfs,
                    None,
                    None,
                    image_config,
                    command,
                    env,
                    cwd,
                    options.user.clone(),
                )
            };

        let user = user
            .filter(|value| !value.is_empty())
            .map(|value| resolve_user(&value, &user_root, &image_config))
            .transpose()?;
        let cwd = PathBuf::from(cwd);

        let (security, compiled_seccomp) = resolve_security(options.security.clone())?;

        let config = ContainerConfig {
            id: id.clone(),
            name,
            image: options.image.clone(),
            rootfs: rootfs.clone(),
            command: command.clone(),
            image_digest,
            env: env.clone(),
            working_dir: Some(cwd.display().to_string()),
            user: user
                .as_ref()
                .map(|user| format!("{}:{}", user.uid, user.gid)),
            hostname: hostname.clone(),
            no_init: options.no_init,
            remove_on_exit: options.remove_on_exit,
            created_at: now_unix(),
            limits: options.limits.clone(),
            security: security.clone(),
        };
        if let Err(error) = self.store.create(&config, &ContainerState::created()) {
            let _ = fs::remove_dir_all(paths::overlay_dir(&id));
            return Err(error);
        }

        let cgroup = match Cgroup::create(&id, &options.limits) {
            Ok(cgroup) => cgroup,
            Err(error) => {
                self.finish_failed(&config, &error);
                return Err(error);
            }
        };

        let mask = caps::mask_from_names(&security.capabilities)?;
        let capabilities = CapabilitySpec {
            bounding: mask,
            effective: mask,
            permitted: mask,
            inheritable: 0,
            ambient: 0,
        };
        // Masked and read-only paths are part of Docker's default isolation.
        // --privileged keeps the old, fully open behaviour for this phase; the
        // policy layer in phase 9 refuses it instead.
        let (masked_paths, readonly_paths) = if security.privileged {
            (Vec::new(), Vec::new())
        } else {
            (
                DEFAULT_MASKED_PATHS.iter().map(PathBuf::from).collect(),
                DEFAULT_READONLY_PATHS.iter().map(PathBuf::from).collect(),
            )
        };
        let landlock_writable = if security.landlock {
            DEFAULT_LANDLOCK_WRITABLE
                .iter()
                .map(PathBuf::from)
                .collect()
        } else {
            Vec::new()
        };
        let mut namespace_flags = VESSEL_NAMESPACE_FLAGS;
        if security.time_namespace {
            namespace_flags |= libc::CLONE_NEWTIME;
        }

        let spec = ContainerSpec {
            rootfs,
            hostname,
            set_hostname: true,
            command,
            env,
            default_env: true,
            cwd,
            user,
            no_init: options.no_init,
            cgroup_path: Some(cgroup.path().to_path_buf()),
            namespace_flags,
            rootfs_propagation: None,
            overlay,
            mounts: MountPlan::Vessel,
            masked_paths,
            readonly_paths,
            devices: Vec::new(),
            capabilities,
            no_new_privs: security.no_new_privs,
            seccomp: compiled_seccomp,
            read_only_rootfs: security.read_only_rootfs,
            landlock_writable,
            rlimits: Vec::new(),
            oom_score_adj: None,
            sysctls: Vec::new(),
            pause_fifo: None,
            create_gate: None,
            detach: false,
            create_container_hooks: Vec::new(),
            create_container_hook_state: None,
            start_hooks: Vec::new(),
            start_hook_state: None,
        };
        let handle = match spawn(&spec) {
            Ok(handle) => handle,
            Err(error) => {
                let _ = cgroup.remove();
                self.finish_failed(&config, &error);
                return Err(error);
            }
        };

        let Some(start_time) = handle.start_time() else {
            let _ = kill(Pid::from_raw(handle.pid()), Signal::SIGKILL);
            let _ = handle.wait();
            let _ = cgroup.remove();
            let error =
                VesselError::RuntimeSetup("cannot read the container process start time".into());
            self.finish_failed(&config, &error);
            return Err(error);
        };
        let running = ContainerState::running(handle.pid(), Some(start_time), now_unix());
        if let Err(error) = self.store.update_state(&id, &running) {
            // Never leave an unrecorded container behind.
            let _ = kill(Pid::from_raw(handle.pid()), Signal::SIGKILL);
            let _ = handle.wait();
            let _ = cgroup.remove();
            return Err(VesselError::Filesystem(format!(
                "cannot record running state for {id}: {error}"
            )));
        }

        let result = handle.wait();
        let oom_killed = cgroup.oom_killed().unwrap_or_else(|error| {
            tracing::warn!(id, %error, "cannot read cgroup OOM events");
            false
        });
        let mut final_state = running;
        final_state.finished_at = Some(now_unix());
        final_state.oom_killed = oom_killed;

        let exit_result = match result {
            Ok(exit) => {
                final_state.status = ContainerStatus::Exited;
                final_state.exit_code = Some(exit.code);
                final_state.signal = exit.signal;
                final_state.reason = Some(
                    if oom_killed {
                        "oom"
                    } else if exit.signal.is_some() {
                        "signaled"
                    } else {
                        "exited"
                    }
                    .to_string(),
                );
                if oom_killed {
                    final_state.reason_detail =
                        Some("kernel OOM killer terminated the cgroup".into());
                }
                Ok(exit.code)
            }
            Err(error) => {
                final_state.status = ContainerStatus::Dead;
                final_state.exit_code = Some(error.exit_code());
                final_state.reason = Some("runtime_error".into());
                final_state.reason_detail = Some(error.to_string());
                Err(error)
            }
        };

        if let Err(error) = self.store.update_state(&id, &final_state) {
            tracing::warn!(id, %error, "cannot record final container state");
        }
        if let Err(error) = cgroup.remove() {
            tracing::warn!(id, %error, "cannot remove container cgroup");
        }
        if config.remove_on_exit {
            if let Err(error) = self.store.remove(&id) {
                tracing::warn!(id, %error, "cannot remove --rm container");
            }
        }

        exit_result
    }

    /// Lists containers, reconciling stale `running` records first. Without
    /// `all`, only running containers are returned (like `docker ps`).
    pub fn list(&self, all: bool) -> Result<Vec<Container>, VesselError> {
        self.reconcile()?;
        let mut containers = self.store.list()?;
        if !all {
            containers.retain(|container| container.state.status == ContainerStatus::Running);
        }
        Ok(containers)
    }

    pub fn inspect(&self, selector: &str) -> Result<Container, VesselError> {
        self.reconcile()?;
        self.store.find(selector)
    }

    /// Removes a stopped container, or kills a running one when `force` is set.
    pub fn remove(&self, selector: &str, force: bool) -> Result<(), VesselError> {
        self.reconcile()?;
        let container = self.store.find(selector)?;
        if container.state.status == ContainerStatus::Running {
            if !force {
                return Err(VesselError::InvalidArgument(format!(
                    "container {} is running; stop it or use --force",
                    container.name
                )));
            }
            let pid = container.state.pid.ok_or_else(|| {
                VesselError::RuntimeSetup(format!(
                    "container {} is marked running without a pid",
                    container.name
                ))
            })?;
            let start_time = container.state.pid_start_time.ok_or_else(|| {
                VesselError::RuntimeSetup(format!(
                    "container {} has no recorded process start time; refusing to kill by pid",
                    container.name
                ))
            })?;
            if process::is_same_process(pid, Some(start_time)) {
                match kill(Pid::from_raw(pid), Signal::SIGKILL) {
                    Ok(()) => {}
                    Err(nix::errno::Errno::ESRCH) => {}
                    Err(error) => {
                        return Err(VesselError::RuntimeSetup(format!(
                            "cannot kill container {} (pid {pid}): {error}",
                            container.name
                        )))
                    }
                }
                wait_until_gone(pid, container.state.pid_start_time)?;
            }
        }

        if let Err(error) = cgroup::remove_by_id(&container.id) {
            tracing::warn!(id = %container.id, %error, "cannot remove container cgroup");
        }
        self.store.remove(&container.id)
    }

    /// Marks containers whose process disappeared as dead and cleans up their
    /// cgroups. This is the phase 2 substitute for daemon startup recovery.
    pub fn reconcile(&self) -> Result<(), VesselError> {
        for mut container in self.store.list()? {
            let lost = match container.state.status {
                ContainerStatus::Running => !container
                    .state
                    .pid
                    .map(|pid| process::is_same_process(pid, container.state.pid_start_time))
                    .unwrap_or(false),
                ContainerStatus::Created => {
                    now_unix().saturating_sub(container.config.created_at) > CREATED_GRACE_SECONDS
                }
                ContainerStatus::Exited | ContainerStatus::Dead => false,
            };
            if !lost {
                continue;
            }

            container.state.status = ContainerStatus::Dead;
            container.state.reason = Some("runtime_error".into());
            container.state.reason_detail = Some(if container.state.pid.is_some() {
                "container process disappeared before Vessel recorded an exit".into()
            } else {
                "container was never started".into()
            });
            container.state.finished_at = Some(now_unix());
            if let Err(error) = self.store.update_state(&container.id, &container.state) {
                tracing::warn!(id = %container.id, %error, "cannot mark container dead");
                continue;
            }
            if let Err(error) = cgroup::remove_by_id(&container.id) {
                tracing::warn!(id = %container.id, %error, "cannot clean up stale cgroup");
            }
        }
        Ok(())
    }

    fn finish_failed(&self, config: &ContainerConfig, error: &VesselError) {
        let state = ContainerState {
            status: ContainerStatus::Dead,
            exit_code: Some(error.exit_code()),
            reason: Some("runtime_error".into()),
            reason_detail: Some(error.to_string()),
            finished_at: Some(now_unix()),
            ..ContainerState::created()
        };
        if let Err(update) = self.store.update_state(&config.id, &state) {
            tracing::warn!(id = %config.id, %update, "cannot record setup failure");
        }
        if let Err(remove) = cgroup::remove_by_id(&config.id) {
            tracing::warn!(id = %config.id, %remove, "cannot remove failed container cgroup");
        }
        if config.remove_on_exit {
            if let Err(remove) = self.store.remove(&config.id) {
                tracing::warn!(id = %config.id, %remove, "cannot remove --rm container after failure");
            }
        }
    }
}

/// Resolves the security profile and compiles its seccomp filter in the parent,
/// before the fork. `--privileged` is deliberately still allowed in phase 3 but
/// announces itself loudly; phase 9 turns this into a policy denial.
fn resolve_security(
    mut security: ContainerSecurity,
) -> Result<(ContainerSecurity, Option<CompiledSeccomp>), VesselError> {
    if security.privileged {
        tracing::warn!(
            "--privileged disables container isolation and is not permitted by default policy; \
             phase 9 will refuse it"
        );
        security.capabilities = caps::ALL_CAPABILITIES
            .iter()
            .map(|(name, _)| (*name).to_string())
            .collect();
        security.no_new_privs = false;
        security.seccomp = SeccompPolicy::Unconfined;
        security.landlock = false;
    } else {
        security.capabilities = caps::resolve_names(&security.capabilities)?;
    }

    if security.landlock && !security::landlock_supported() {
        return Err(VesselError::InvalidArgument(
            "Landlock is not available on this kernel".into(),
        ));
    }

    let compiled = seccomp::compile_policy(&security.seccomp, &security.capabilities)?;
    Ok((security, compiled))
}

fn wait_until_gone(pid: i32, recorded_start_time: Option<u64>) -> Result<(), VesselError> {
    let deadline = std::time::Instant::now() + STOP_TIMEOUT;
    while std::time::Instant::now() < deadline {
        if !process::is_same_process(pid, recorded_start_time) {
            return Ok(());
        }
        sleep(STOP_POLL);
    }
    Err(VesselError::RuntimeSetup(format!(
        "container process {pid} did not exit after SIGKILL"
    )))
}

/// Resolves a user string (uid, uid:gid, username, or user:group) to a UserSpec.
fn resolve_user(
    user: &str,
    rootfs: &Path,
    image_config: &ImageConfig,
) -> Result<vessel_runtime::spec::UserSpec, VesselError> {
    // If the image config has a user, use it as a fallback for username lookups
    let image_user = image_config.user.as_deref().unwrap_or("0");

    // Try to parse as uid:gid or uid
    if let Some((uid_str, gid_str)) = user.split_once(':') {
        let uid = uid_str.parse::<u32>().map_err(|_| {
            VesselError::InvalidArgument(format!("invalid uid in user spec: {user}"))
        })?;
        let gid = gid_str.parse::<u32>().map_err(|_| {
            VesselError::InvalidArgument(format!("invalid gid in user spec: {user}"))
        })?;
        return Ok(vessel_runtime::spec::UserSpec {
            uid,
            gid,
            additional_gids: Vec::new(),
        });
    }

    // Try to parse as just uid
    if let Ok(uid) = user.parse::<u32>() {
        return Ok(vessel_runtime::spec::UserSpec {
            uid,
            gid: 0,
            additional_gids: Vec::new(),
        });
    }

    // Try to look up username in /etc/passwd inside the rootfs
    let passwd_path = rootfs.join("etc/passwd");
    if passwd_path.is_file() {
        let contents = fs::read_to_string(&passwd_path).map_err(|e| {
            VesselError::Filesystem(format!("cannot read {}: {e}", passwd_path.display()))
        })?;
        for line in contents.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 && parts[0] == user {
                let uid = parts[2].parse::<u32>().map_err(|_| {
                    VesselError::InvalidArgument(format!(
                        "invalid uid in /etc/passwd for user {user}"
                    ))
                })?;
                let gid = parts[3].parse::<u32>().map_err(|_| {
                    VesselError::InvalidArgument(format!(
                        "invalid gid in /etc/passwd for user {user}"
                    ))
                })?;
                return Ok(vessel_runtime::spec::UserSpec {
                    uid,
                    gid,
                    additional_gids: Vec::new(),
                });
            }
        }
    }

    // Fallback to image config user
    if let Ok(uid) = image_user.parse::<u32>() {
        return Ok(vessel_runtime::spec::UserSpec {
            uid,
            gid: 0,
            additional_gids: Vec::new(),
        });
    }

    Err(VesselError::InvalidArgument(format!(
        "user {user} not found in container"
    )))
}

/// Convenience used by the CLI: build limits and execute.
pub fn run(options: RunOptions) -> Result<i32, VesselError> {
    Engine::open_default().run(options)
}

/// The rootfs of a container is stored in its config; this helper exists for
/// callers that only need the resolved host path.
pub fn resolve_rootfs(image: &str) -> Result<PathBuf, VesselError> {
    paths::resolve_rootfs(image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use vessel_core::config::ContainerState;

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn engine() -> (Engine, PathBuf) {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "vessel-engine-test-{}-{}-{unique}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = ContainerStore::new(root.join("containers"));
        (Engine::new(store), root)
    }

    fn config(id: &str, name: &str) -> ContainerConfig {
        ContainerConfig {
            id: id.into(),
            name: name.into(),
            image: "alpine".into(),
            rootfs: PathBuf::from("/tmp/rootfs"),
            command: vec!["true".into()],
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
        }
    }

    #[test]
    fn default_profile_compiles_a_seccomp_filter() {
        let (security, compiled) = resolve_security(ContainerSecurity::default()).unwrap();
        assert_eq!(security.capabilities.len(), 14);
        assert!(security.no_new_privs);
        assert!(compiled.is_some(), "the default profile must compile");
    }

    #[test]
    fn privileged_profile_opens_everything() {
        let (security, compiled) = resolve_security(ContainerSecurity {
            privileged: true,
            ..ContainerSecurity::default()
        })
        .unwrap();
        assert_eq!(security.capabilities.len(), caps::ALL_CAPABILITIES.len());
        assert!(!security.no_new_privs);
        assert_eq!(security.seccomp, SeccompPolicy::Unconfined);
        assert!(compiled.is_none());
    }

    #[test]
    fn reconciliation_marks_vanished_process_dead() {
        let (engine, root) = engine();
        let id = "e".repeat(64);
        engine
            .store()
            .create(&config(&id, "gone"), &ContainerState::created())
            .unwrap();
        let mut running = ContainerState::running(1, Some(0), now_unix());
        running.pid = Some(999_999_999);
        engine.store().update_state(&id, &running).unwrap();

        engine.reconcile().unwrap();
        let container = engine.store().find(&id).unwrap();
        assert_eq!(container.state.status, ContainerStatus::Dead);
        assert_eq!(container.state.reason.as_deref(), Some("runtime_error"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fresh_created_records_are_not_reaped() {
        let (engine, root) = engine();
        let id = "f".repeat(64);
        engine
            .store()
            .create(&config(&id, "fresh"), &ContainerState::created())
            .unwrap();
        engine.reconcile().unwrap();
        assert_eq!(
            engine.store().find(&id).unwrap().state.status,
            ContainerStatus::Created
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
