//! Container lifecycle above the runtime: create, start, wait, list, inspect,
//! remove and restart.
//!
//! The engine is split into three phases so both the foreground CLI and the
//! per-container shim can drive it:
//!
//! - [`Engine::prepare`] resolves the image, records the container and creates
//!   its cgroup and container spec.
//! - [`Engine::start`] forks the runtime and records `running`.
//! - [`Running::wait`] (or [`Running::try_wait`] from the shim loop) records the
//!   final state and cleans up the cgroup.
//!
//! Foreground `vessel run` calls all three in a row. The shim owns the
//! `Running` value across its supervision loop, which is what lets containers
//! survive a daemon restart (phase 5).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};

use vessel_core::caps;
use vessel_core::config::{
    CgroupLimits, Container, ContainerConfig, ContainerSecurity, ContainerState, ContainerStatus,
    HealthConfig, HealthStatus, Mount, NetworkMode, PortMapping, RestartPolicy, SeccompPolicy,
    UlimitSpec,
};
use vessel_core::error::VesselError;
use vessel_core::events::EventLog;
use vessel_core::name::{validate_container_name, validate_hostname};
use vessel_core::paths;
use vessel_core::policy::{PolicyEngine, Principal};
use vessel_core::time::now_unix;
use vessel_core::{id, name};
use vessel_image::pull::{effective_command, merged_env};
use vessel_image::store::ImageConfig;
use vessel_image::ImageStore;
use vessel_runtime::cgroup::{self, Cgroup};
use vessel_runtime::mounts::parse_mount;
use vessel_runtime::network::{self, Allocation, BridgeNetwork};
use vessel_runtime::portproxy::Proxy;
use vessel_runtime::seccomp::{self, CompiledSeccomp};
use vessel_runtime::spec::{
    CapabilitySpec, ContainerSpec, MountPlan, OverlayMount, RlimitSpec, UserSpec,
    DEFAULT_LANDLOCK_WRITABLE, DEFAULT_MASKED_PATHS, DEFAULT_READONLY_PATHS,
    VESSEL_NAMESPACE_FLAGS,
};
use vessel_runtime::{process, security, spawn, ChildHandle, Exit};

use crate::store::ContainerStore;

const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_POLL: Duration = Duration::from_millis(20);
const CREATED_GRACE_SECONDS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOptions {
    pub image: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub no_init: bool,
    #[serde(default)]
    pub remove_on_exit: bool,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub limits: CgroupLimits,
    #[serde(default)]
    pub security: ContainerSecurity,
    #[serde(default)]
    pub restart: RestartPolicy,
    /// Allocate a PTY for the container console (enables `vessel attach`).
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub network: NetworkMode,
    /// User-defined network name. `None` means the default bridge.
    #[serde(default)]
    pub network_name: Option<String>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// Ports published to the host.
    #[serde(default)]
    pub ports: Vec<PortMapping>,
    /// Metadata attached to the container and filterable by the API.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// The principal making the request (for policy enforcement).
    #[serde(skip)]
    pub principal: Option<Principal>,
    /// The container must outlive the process that created it (daemon mode).
    /// Suppresses the parent-death signal so a shim crash does not kill it.
    #[serde(default)]
    pub detach: bool,
    /// Environment files loaded before `-e`/`--env` overrides.
    #[serde(default)]
    pub env_files: Vec<PathBuf>,
    /// Whether to run an init process as PID 1. `None` means the default
    /// (true: Vessel's init stub runs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init: Option<bool>,
    /// Process resource limits from `--ulimit`.
    #[serde(default)]
    pub ulimits: Vec<UlimitSpec>,
    /// Namespaced sysctls applied before `/proc/sys` is locked down.
    #[serde(default)]
    pub sysctls: Vec<(String, String)>,
    /// Size of the `/dev/shm` tmpfs, for example `64m`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size: Option<String>,
    /// Extra `/etc/hosts` entries: (hostname, ip).
    #[serde(default)]
    pub add_hosts: Vec<(String, String)>,
    /// DNS servers.
    #[serde(default)]
    pub dns: Vec<String>,
    /// DNS resolver options.
    #[serde(default)]
    pub dns_opts: Vec<String>,
    /// DNS search domains.
    #[serde(default)]
    pub dns_search: Vec<String>,
    /// Health check configuration. `None` means no health check runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthConfig>,
}

pub struct Engine {
    store: ContainerStore,
}

/// A fully prepared container: its record exists, the overlay is ready and a
/// cgroup has been created. Nothing is running yet, so the caller can still
/// redirect stdio before [`Engine::start`].
pub struct Prepared {
    pub config: ContainerConfig,
    spec: ContainerSpec,
    cgroup: Cgroup,
}

/// A running (or already exited) container owned by this process.
pub struct Running {
    id: String,
    config: ContainerConfig,
    init_pid: Option<i32>,
    store: ContainerStore,
    handle: ChildHandle,
    cgroup: Cgroup,
    state: ContainerState,
    network: Option<Allocation>,
    proxies: Vec<Proxy>,
    finished: bool,
    /// Signaled to stop the health check loop when the container exits.
    health_stop: Arc<AtomicBool>,
    /// The background health check loop, if a health check is configured.
    health_handle: Option<thread::JoinHandle<()>>,
}

impl Running {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn config(&self) -> &ContainerConfig {
        &self.config
    }

    pub fn state(&self) -> &ContainerState {
        &self.state
    }

    pub fn pid(&self) -> i32 {
        self.state.pid.unwrap_or(-1)
    }

    /// Host PID of the container's PID 1, used to join its namespaces for
    /// `exec` and `attach`.
    pub fn init_pid(&self) -> Option<i32> {
        self.init_pid
    }

    /// Non-blocking check used by the shim's supervision loop.
    pub fn try_wait(&mut self) -> Result<Option<i32>, VesselError> {
        if self.finished {
            return Ok(None);
        }
        match self.handle.try_wait()? {
            None => Ok(None),
            Some(exit) => self.finish(Ok(exit)).map(Some),
        }
    }

    /// Blocks until the container exits and records the final state.
    pub fn wait(mut self) -> Result<i32, VesselError> {
        let result = self.handle.wait_blocking();
        match result {
            Ok(exit) => self.finish(Ok(exit)),
            Err(error) => self.finish(Err(error)),
        }
    }

    fn finish(&mut self, result: Result<Exit, VesselError>) -> Result<i32, VesselError> {
        if self.finished {
            return Err(VesselError::Internal(
                "container was already finalized".into(),
            ));
        }
        self.finished = true;

        // Stop health check loop
        self.health_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.health_handle.take() {
            let _ = handle.join();
        }

        let oom_killed = self.cgroup.oom_killed().unwrap_or_else(|error| {
            tracing::warn!(id = %self.id, %error, "cannot read cgroup OOM events");
            false
        });
        let mut final_state = self.state.clone();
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
                final_state.error_code = Some(error.code().to_string());
                Err(error)
            }
        };

        if let Err(error) = self.store.update_state(&self.id, &final_state) {
            tracing::warn!(id = %self.id, %error, "cannot record final container state");
        }
        if let Err(error) = self.cgroup.remove() {
            tracing::warn!(id = %self.id, %error, "cannot remove container cgroup");
        }
        for proxy in &mut self.proxies {
            proxy.stop();
        }
        self.proxies.clear();
        if self.network.is_some() {
            if let Err(error) = network::detach(&self.id, self.config.network_name.as_deref()) {
                tracing::warn!(id = %self.id, %error, "cannot release container network");
            }
            self.network = None;
        }
        if self.config.remove_on_exit {
            if let Err(error) = self.store.remove(&self.id) {
                tracing::warn!(id = %self.id, %error, "cannot remove --rm container");
            }
        }
        self.state = final_state;
        exit_result
    }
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
        let prepared = self.prepare(options)?;
        self.start(prepared)?.wait()
    }

    pub fn prepare(&self, options: RunOptions) -> Result<Prepared, VesselError> {
        let id = id::full_id()?;
        self.prepare_with_id(id, options)
    }

    /// Prepares a container with a caller-chosen ID. The daemon generates the
    /// ID before starting the shim so both sides can find the same socket and
    /// record paths.
    pub fn prepare_with_id(
        &self,
        id: String,
        options: RunOptions,
    ) -> Result<Prepared, VesselError> {
        if !vessel_core::id::is_full_id(&id) {
            return Err(VesselError::InvalidArgument(format!(
                "invalid container id {id:?}"
            )));
        }
        name::validate_image_name(&options.image)?;
        if let Some(name) = &options.name {
            validate_container_name(name)?;
        }
        if let Some(hostname) = &options.hostname {
            validate_hostname(hostname)?;
        }

        // The image store may be unreadable for an unprivileged caller that is
        // only probing a missing image. In that case the legacy rootfs lookup
        // below still produces the stable E_IMAGE_NOT_FOUND error instead of a
        // permission-denied filesystem error.
        let image_store = ImageStore::open_default();
        let stored_image = match image_store.as_ref() {
            Ok(store) => match store.resolve(&options.image) {
                Ok(image) => Some(image),
                Err(VesselError::ImageNotFound(_)) => None,
                Err(error) => return Err(error),
            },
            Err(error) => {
                tracing::debug!(%error, "image store is not available; trying legacy rootfs");
                None
            }
        };

        let short = id[..12].to_string();
        let name = options.name.clone().unwrap_or_else(|| short.clone());
        let hostname = options.hostname.clone().unwrap_or(short);

        let (rootfs, user_root, overlay_lowerdir, image_digest, command, env, cwd, user) =
            if let Some(ref image) = stored_image {
                let layer = image.layer_path()?;
                if !layer.is_dir() {
                    return Err(VesselError::ImagePullFailed(format!(
                        "image {} has no unpacked layers; pull it again",
                        image.reference
                    )));
                }
                let merged = paths::overlay_merged(&id);
                let command = effective_command(
                    &image.config,
                    &options.command,
                    options.entrypoint.as_deref(),
                );
                let env = resolve_env(&image.config, &options.env_files, &options.env)?;
                let cwd = options
                    .working_dir
                    .clone()
                    .or_else(|| image.config.working_dir.clone())
                    .unwrap_or_else(|| "/".to_string());
                let user = options.user.clone().or_else(|| image.config.user.clone());
                (
                    merged,
                    layer.clone(),
                    Some(layer),
                    Some(image.manifest_digest.clone()),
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
                let env = resolve_env(&image_config, &options.env_files, &options.env)?;
                let cwd = options
                    .working_dir
                    .clone()
                    .unwrap_or_else(|| "/".to_string());
                (
                    rootfs.clone(),
                    rootfs,
                    None,
                    None,
                    command,
                    env,
                    cwd,
                    options.user.clone(),
                )
            };

        let user = user
            .filter(|value| !value.is_empty())
            .map(|value| resolve_user(&value, &user_root))
            .transpose()?;
        let cwd = PathBuf::from(cwd);

        for key in options.labels.keys() {
            vessel_core::labels::validate_key(key)?;
        }
        validate_ports(&options.ports)?;
        let config = ContainerConfig {
            id: id.clone(),
            name,
            image: options.image.clone(),
            rootfs: rootfs.clone(),
            command,
            image_digest,
            env,
            env_files: options.env_files.clone(),
            working_dir: Some(cwd.display().to_string()),
            user: user
                .as_ref()
                .map(|user| format!("{}:{}", user.uid, user.gid)),
            hostname,
            no_init: options.no_init,
            init: options.init,
            remove_on_exit: options.remove_on_exit,
            created_at: now_unix(),
            limits: options.limits.clone(),
            security: options.security.clone(),
            restart: options.restart.clone(),
            tty: options.tty,
            network: options.network,
            network_name: options.network_name.clone(),
            mounts: options.mounts.clone(),
            ports: options.ports.clone(),
            labels: options.labels.clone(),
            ulimits: options.ulimits.clone(),
            sysctls: options.sysctls.clone(),
            shm_size: options.shm_size.clone(),
            add_hosts: options.add_hosts.clone(),
            dns: options.dns.clone(),
            dns_opts: options.dns_opts.clone(),
            dns_search: options.dns_search.clone(),
            health: options.health.clone(),
            overlay_lowerdir,
            creator_uid: options.principal.as_ref().map(|p| p.uid),
            creator_gid: options.principal.as_ref().map(|p| p.gid),
        };

        // Policy enforcement
        let policy_engine = PolicyEngine::global();
        if let Some(ref principal) = options.principal {
            let decision = policy_engine.check_create(
                principal,
                &options.security,
                &options.network,
                &options.mounts,
                &options.limits,
                &options.image,
            );
            policy_engine.audit(
                principal,
                "create".to_string(),
                serde_json::json!({
                    "image": &options.image,
                    "name": &options.name,
                    "network": &options.network,
                    "mounts": &options.mounts,
                }),
                &decision,
            );
            if let PolicyDecision::Deny { rule } = decision {
                return Err(VesselError::PolicyDenied(format!(
                    "policy denied: {}",
                    rule
                )));
            }
        }

        if let Err(error) = self.store.create(&config, &ContainerState::created()) {
            let _ = fs::remove_dir_all(paths::overlay_dir(&id));
            return Err(error);
        }
        if config.overlay_lowerdir.is_some() {
            let Ok(image_store) = &image_store else {
                let error = VesselError::Internal(
                    "overlay image selected without an accessible image store".into(),
                );
                self.finish_failed(&config, &error);
                return Err(error);
            };
            if let Err(error) = image_store.prepare_overlay(&id) {
                self.finish_failed(&config, &error);
                return Err(error);
            }
        }

        let cgroup = match Cgroup::create(&id, &config.limits) {
            Ok(cgroup) => cgroup,
            Err(error) => {
                self.finish_failed(&config, &error);
                return Err(error);
            }
        };

        let hosts_file = if config.network == NetworkMode::Bridge {
            match network::prepare_hosts(config.network_name.as_deref()) {
                Ok(hosts) => hosts,
                Err(error) => {
                    self.finish_failed(&config, &error);
                    return Err(error);
                }
            }
        } else {
            None
        };

        let netns_target = if let NetworkMode::Container(target_id) = &config.network {
            Some(self.get_netns_path(target_id)?)
        } else {
            None
        };

        let spec = match build_spec(
            &config,
            Some(cgroup.path()),
            options.detach,
            hosts_file.as_deref(),
            netns_target,
        ) {
            Ok(spec) => spec,
            Err(error) => {
                self.finish_failed(&config, &error);
                return Err(error);
            }
        };

        Ok(Prepared {
            config,
            spec,
            cgroup,
        })
    }

    /// Prepares a restart of an existing container in place, reusing its
    /// configuration and writable overlay. The caller may redirect stdio again
    /// before [`Engine::start`].
    pub fn prepare_restart(&self, selector: &str) -> Result<Prepared, VesselError> {
        let container = self.store.find(selector)?;
        if !matches!(
            container.state.status,
            ContainerStatus::Exited | ContainerStatus::Dead
        ) {
            return Err(VesselError::InvalidArgument(format!(
                "container {} is not stopped (status: {})",
                container.name, container.state.status
            )));
        }
        let cgroup = Cgroup::create(&container.id, &container.config.limits)?;
        let hosts_file = if container.config.network == NetworkMode::Bridge {
            network::prepare_hosts(container.config.network_name.as_deref())?
        } else {
            None
        };

        let netns_target = if let NetworkMode::Container(target_id) = &container.config.network {
            Some(self.get_netns_path(target_id)?)
        } else {
            None
        };

        let spec = match build_spec(
            &container.config,
            Some(cgroup.path()),
            true,
            hosts_file.as_deref(),
            netns_target,
        ) {
            Ok(spec) => spec,
            Err(error) => {
                let _ = cgroup.remove();
                return Err(error);
            }
        };
        Ok(Prepared {
            config: container.config,
            spec,
            cgroup,
        })
    }

    /// Forks the prepared container and records `running`.
    pub fn start(&self, prepared: Prepared) -> Result<Running, VesselError> {
        let Prepared {
            config,
            spec,
            cgroup,
        } = prepared;
        let mut handle = match spawn(&spec) {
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

        let restart_count = self
            .store
            .find(&config.id)
            .map(|container| container.state.restart_count)
            .unwrap_or(0);

        // When the engine owns networking, the setup child pauses after
        // creating the network namespace. Attach the veth before letting it
        // continue, so the payload cannot run before the interface is up.
        let network = if spec.netns_gate {
            if let Err(error) = handle.wait_netns() {
                let _ = kill(Pid::from_raw(handle.pid()), Signal::SIGKILL);
                let _ = handle.wait();
                let _ = cgroup.remove();
                self.finish_failed(&config, &error);
                return Err(error);
            }
            let netns_pid = handle.pid();
            match self.attach_network(&config, netns_pid) {
                Ok(network) => {
                    if let Err(error) = handle.allow_network() {
                        let _ = kill(Pid::from_raw(netns_pid), Signal::SIGKILL);
                        let _ = handle.wait();
                        let _ = cgroup.remove();
                        let _ = network::detach(&config.id, config.network_name.as_deref());
                        self.finish_failed(&config, &error);
                        return Err(error);
                    }
                    network
                }
                Err(error) => {
                    let _ = kill(Pid::from_raw(netns_pid), Signal::SIGKILL);
                    let _ = handle.wait();
                    let _ = cgroup.remove();
                    self.finish_failed(&config, &error);
                    return Err(error);
                }
            }
        } else {
            None
        };

        // Wait for PID 1 to finish mounts, path restrictions and the root
        // switch before reporting the container as running. `exec` and bind
        // mounts otherwise race the setup child and see an incomplete rootfs.
        let init_pid = match handle.wait_pid() {
            Ok(pid) => {
                if let Err(error) = handle.wait_payload_ready() {
                    let _ = cgroup.remove();
                    if network.is_some() {
                        let _ = network::detach(&config.id, config.network_name.as_deref());
                    }
                    self.finish_failed(&config, &error);
                    return Err(error);
                }
                pid
            }
            Err(error) => {
                let _ = cgroup.remove();
                if network.is_some() {
                    let _ = network::detach(&config.id, config.network_name.as_deref());
                }
                self.finish_failed(&config, &error);
                return Err(error);
            }
        };

        let proxies = match start_proxies(&config, network.as_ref()) {
            Ok(proxies) => proxies,
            Err(error) => {
                let _ = kill(Pid::from_raw(init_pid), Signal::SIGKILL);
                let _ = handle.wait();
                let _ = cgroup.remove();
                if network.is_some() {
                    let _ = network::detach(&config.id, config.network_name.as_deref());
                }
                self.finish_failed(&config, &error);
                return Err(error);
            }
        };

        // Record PID 1, not the setup child. Signals must reach the process the
        // container actually runs, and reconciliation must track its lifetime.
        let payload_start_time = process::start_time(init_pid).or(Some(start_time));
        let mut running = ContainerState::running(init_pid, payload_start_time, now_unix());
        running.restart_count = restart_count;
        if let Err(error) = self.store.update_state(&config.id, &running) {
            // Never leave an unrecorded container behind.
            let _ = kill(Pid::from_raw(init_pid), Signal::SIGKILL);
            let _ = handle.wait();
            let _ = cgroup.remove();
            if let Some(allocation) = &network {
                let _ = network::detach(&config.id, config.network_name.as_deref());
                let _ = allocation;
            }
            return Err(VesselError::Filesystem(format!(
                "cannot record running state for {}: {error}",
                config.id
            )));
        }

        Ok({
            let mut running = Running {
                id: config.id.clone(),
                config,
                init_pid: Some(init_pid),
                store: self.store.clone(),
                handle,
                cgroup,
                state: running,
                network,
                proxies,
                finished: false,
                health_stop: Arc::new(AtomicBool::new(false)),
                health_handle: None,
            };
            spawn_health_check_loop(&mut running);
            running
        })
    }

    fn attach_network(
        &self,
        config: &ContainerConfig,
        init_pid: i32,
    ) -> Result<Option<Allocation>, VesselError> {
        if config.network != NetworkMode::Bridge {
            return Ok(None);
        }
        let mut bridge = BridgeNetwork::open_named(config.network_name.as_deref())?;
        let allocation = bridge.attach(
            &config.id,
            init_pid,
            &config.hostname,
            Some(&config.name),
            &config.ports,
        )?;
        if let Err(error) = network::refresh_hosts(config.network_name.as_deref()) {
            tracing::warn!(id = %config.id, %error, "cannot refresh container hosts file");
        }
        Ok(Some(allocation))
    }

    /// Restarts a stopped container in place. The shim uses the prepare/start
    /// pair so it can redirect logs; this convenience is used by the API.
    pub fn restart(&self, selector: &str) -> Result<Running, VesselError> {
        let prepared = self.prepare_restart(selector)?;
        self.start(prepared)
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
        // Deliberately no reconciliation here: the shim owns the authoritative
        // exit transition, and a per-call reconcile races it (PID 1 can be
        // gone for a few milliseconds before the shim records the exit).
        self.store.find(selector)
    }

    /// Sends a signal to a running container after checking PID identity.
    pub fn signal(&self, selector: &str, signal: Signal) -> Result<(), VesselError> {
        let container = self.store.find(selector)?;
        if container.state.status != ContainerStatus::Running {
            return Err(VesselError::ContainerNotRunning(container.name));
        }
        let pid = container.state.pid.ok_or_else(|| {
            VesselError::RuntimeSetup(format!(
                "container {} is marked running without a pid",
                container.name
            ))
        })?;
        let start_time = container.state.pid_start_time.ok_or_else(|| {
            VesselError::RuntimeSetup(format!(
                "container {} has no recorded process start time; refusing to signal by pid",
                container.name
            ))
        })?;
        if !process::is_same_process(pid, Some(start_time)) {
            return Err(VesselError::ContainerNotRunning(format!(
                "{} (process {pid} is gone)",
                container.name
            )));
        }
        match kill(Pid::from_raw(pid), signal) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
            Err(error) => Err(VesselError::RuntimeSetup(format!(
                "cannot signal container {} (pid {pid}): {error}",
                container.name
            ))),
        }
    }

    /// Removes a stopped container, or kills a running one when `force` is set.
    pub fn remove(&self, selector: &str, force: bool) -> Result<(), VesselError> {
        let container = self.store.find(selector)?;
        if container.state.status == ContainerStatus::Running && force {
            // Tell a supervising shim not to restart this container after the
            // kill. The marker disappears with the container directory below.
            let marker = paths::container_dir(&container.id).join(".removed");
            let _ = fs::write(&marker, b"");
        }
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
        if let Err(error) = network::detach(&container.id, container.config.network_name.as_deref())
        {
            tracing::warn!(id = %container.id, %error, "cannot release container network");
        }
        let _ = fs::remove_dir_all(paths::container_runtime_dir(&container.id));
        self.store.remove(&container.id)
    }

    /// Marks containers whose process disappeared as dead and cleans up their
    /// cgroups. This is the daemon's startup reconciliation.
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
            if let Err(error) =
                network::detach(&container.id, container.config.network_name.as_deref())
            {
                tracing::warn!(id = %container.id, %error, "cannot clean up stale network");
            }
        }
        Ok(())
    }

    /// Drops network allocations that no running container owns. Runs at daemon
    /// startup, after container reconciliation, to clean up veths and state left
    /// behind by a crash or a `--rm` container.
    pub fn reconcile_networks(&self) -> Result<(), VesselError> {
        let live: BTreeSet<String> = self
            .store
            .list()?
            .into_iter()
            .filter(|container| container.state.status == ContainerStatus::Running)
            .filter(|container| {
                container
                    .state
                    .pid
                    .map(|pid| process::is_same_process(pid, container.state.pid_start_time))
                    .unwrap_or(false)
            })
            .map(|container| container.id)
            .collect();
        network::reconcile(&live)
    }

    /// Returns the path to the network namespace of a running container.
    /// Used for `container:<id>` network mode to join the target's network namespace.
    fn get_netns_path(&self, target_id: &str) -> Result<PathBuf, VesselError> {
        let target = self.store.find(target_id)?;
        if target.state.status != ContainerStatus::Running {
            return Err(VesselError::InvalidArgument(format!(
                "target container {} is not running",
                target.name
            )));
        }
        let pid = target.state.pid.ok_or_else(|| {
            VesselError::InvalidArgument(format!("target container {} has no PID", target.name))
        })?;
        let path = PathBuf::from(format!("/proc/{}/ns/net", pid));
        if !path.exists() {
            return Err(VesselError::InvalidArgument(format!(
                "target container {} network namespace not found",
                target.name
            )));
        }
        Ok(path)
    }

    fn finish_failed(&self, config: &ContainerConfig, error: &VesselError) {
        let state = ContainerState {
            status: ContainerStatus::Dead,
            exit_code: Some(error.exit_code()),
            reason: Some("runtime_error".into()),
            reason_detail: Some(error.to_string()),
            finished_at: Some(now_unix()),
            error_code: Some(error.code().to_string()),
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

/// Resolves the container environment: image config, then `--env-file`
/// entries, then `-e`/`--env` overrides (later entries win, matching Docker).
fn resolve_env(
    image_config: &ImageConfig,
    env_files: &[PathBuf],
    overrides: &[String],
) -> Result<Vec<String>, VesselError> {
    let mut config = image_config.clone();
    for env_file in env_files {
        let contents = fs::read_to_string(env_file).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read env file {}: {error}",
                env_file.display()
            ))
        })?;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            config.env.push(line.to_string());
        }
    }
    merged_env(&config, overrides)
}

/// Builds the runtime spec from a stored configuration. Shared by first start
/// and in-place restart.
/// Builds a ContainerSpec for a new container or a restart.
/// `netns_target` is the path to the target container's network namespace
/// (e.g., /proc/<pid>/ns/net) for `container:<id>` network mode.
fn build_spec(
    config: &ContainerConfig,
    cgroup_path: Option<&Path>,
    detach: bool,
    hosts_file: Option<&Path>,
    netns_target: Option<PathBuf>,
) -> Result<ContainerSpec, VesselError> {
    let (security, compiled_seccomp) = resolve_security(config.security.clone())?;
    let mask = caps::mask_from_names(&security.capabilities)?;
    let capabilities = CapabilitySpec {
        bounding: mask,
        effective: mask,
        permitted: mask,
        inheritable: 0,
        ambient: 0,
    };
    // Masked and read-only paths are part of Docker's default isolation.
    // --privileged keeps the fully open behaviour for phase 3; phase 5's
    // admission policy refuses it at the API boundary.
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
    let network_mode = config.network.clone();
    if matches!(network_mode, NetworkMode::Host | NetworkMode::Container(_)) {
        // Host networking shares the host's namespace.
        // Container networking joins an existing container's namespace.
        // In both cases, we don't create a new network namespace.
        namespace_flags &= !libc::CLONE_NEWNET;
    }

    let mut extra_mounts = Vec::with_capacity(config.mounts.len() + 1);
    for mount in &config.mounts {
        match mount {
            Mount::Bind {
                source,
                destination,
                read_only,
                named,
            } => {
                let host_source = if *named {
                    crate::volume::ensure(source)?
                } else {
                    crate::volume::resolve_bind_source(Path::new(source))?
                };
                let mut options = vec!["rbind".to_string()];
                if *read_only {
                    options.push("ro".to_string());
                }
                extra_mounts.push(parse_mount(
                    destination,
                    Some(&host_source),
                    Some("bind"),
                    &options,
                )?);
            }
            Mount::Tmpfs {
                destination,
                options,
            } => {
                let mut opts = vec![
                    "nosuid".to_string(),
                    "nodev".to_string(),
                    "mode=1777".to_string(),
                ];
                if let Some(extra) = options {
                    let extra = extra.trim();
                    if !extra.is_empty() {
                        opts.push(extra.to_string());
                    }
                }
                extra_mounts.push(parse_mount(
                    destination,
                    Some(Path::new("tmpfs")),
                    Some("tmpfs"),
                    &opts,
                )?);
            }
        }
    }
    // Build /etc/hosts when networking provides one or --add-host is given. A
    // container-local copy is written so --add-host entries never mutate a
    // shared network hosts file.
    let hosts_content = if hosts_file.is_none() && config.add_hosts.is_empty() {
        None
    } else {
        let mut content = String::new();
        if let Some(hosts) = &hosts_file {
            if let Ok(contents) = fs::read_to_string(hosts) {
                content.push_str(&contents);
            }
        } else {
            content.push_str("# Generated by Vessel; do not edit.\n");
            content.push_str("127.0.0.1\tlocalhost\n");
            content.push_str("::1\tlocalhost\n");
        }
        for (hostname, ip) in &config.add_hosts {
            content.push_str(&format!("{ip}\t{hostname}\n"));
        }
        let hosts_path = paths::container_dir(&config.id).join("hosts");
        if let Err(error) = fs::write(&hosts_path, &content) {
            return Err(VesselError::Filesystem(format!(
                "cannot write /etc/hosts for {}: {error}",
                config.id
            )));
        }
        Some(hosts_path)
    };
    if let Some(hosts_path) = hosts_content {
        extra_mounts.push(parse_mount(
            Path::new("/etc/hosts"),
            Some(hosts_path.as_path()),
            Some("bind"),
            &["bind".to_string(), "ro".to_string()],
        )?);
    }

    let overlay = config.overlay_lowerdir.as_ref().map(|lower| OverlayMount {
        data_root: paths::data_root(),
        lowerdirs: vec![lower.clone()],
        upperdir: paths::overlay_upper(&config.id),
        workdir: paths::overlay_work(&config.id),
        merged: config.rootfs.clone(),
    });

    Ok(ContainerSpec {
        rootfs: config.rootfs.clone(),
        hostname: config.hostname.clone(),
        set_hostname: true,
        command: config.command.clone(),
        env: config.env.clone(),
        default_env: true,
        cwd: PathBuf::from(config.working_dir.as_deref().unwrap_or("/")),
        user: parse_user_spec(config.user.as_deref())?,
        no_init: config.init.map(|init| !init).unwrap_or(config.no_init),
        cgroup_path: cgroup_path.map(Path::to_path_buf),
        namespace_flags,
        netns_gate: config.network == NetworkMode::Bridge,
        netns_target,
        rootfs_propagation: None,
        overlay,
        mounts: MountPlan::Vessel,
        extra_mounts,
        tty: config.tty,
        masked_paths,
        readonly_paths,
        devices: Vec::new(),
        capabilities,
        no_new_privs: security.no_new_privs,
        seccomp: compiled_seccomp,
        read_only_rootfs: security.read_only_rootfs,
        landlock_writable,
        rlimits: build_rlimits(&config.ulimits)?,
        oom_score_adj: None,
        sysctls: config.sysctls.clone(),
        shm_size: config.shm_size.clone(),
        add_hosts: config.add_hosts.clone(),
        dns: config.dns.clone(),
        dns_opts: config.dns_opts.clone(),
        dns_search: config.dns_search.clone(),
        pause_fifo: None,
        create_gate: None,
        detach,
        create_container_hooks: Vec::new(),
        create_container_hook_state: None,
        start_hooks: Vec::new(),
        start_hook_state: None,
    })
}

fn validate_ports(ports: &[PortMapping]) -> Result<(), VesselError> {
    for port in ports {
        if port.host_port == 0 || port.container_port == 0 {
            return Err(VesselError::InvalidArgument(
                "published ports must not be zero".into(),
            ));
        }
        if let Some(host_ip) = port.host_ip.as_deref() {
            if host_ip.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(VesselError::InvalidArgument(format!(
                    "invalid host IP {host_ip:?} for published port {}",
                    port.host_port
                )));
            }
        }
    }
    Ok(())
}

/// Converts `--ulimit` specs into the `RlimitSpec`s the runtime applies.
fn build_rlimits(ulimits: &[UlimitSpec]) -> Result<Vec<RlimitSpec>, VesselError> {
    let mut out = Vec::new();
    for spec in ulimits {
        let resource = ulimit_name_to_resource(&spec.name)?;
        let soft = spec.soft.unwrap_or(spec.hard.unwrap_or(0));
        let hard = spec.hard.unwrap_or(soft);
        out.push(RlimitSpec {
            resource,
            soft,
            hard,
        });
    }
    Ok(out)
}

/// Maps a `--ulimit` name to a libc resource constant.
fn ulimit_name_to_resource(name: &str) -> Result<libc::c_int, VesselError> {
    let resource = match name.to_ascii_lowercase().as_str() {
        "as" => libc::RLIMIT_AS,
        "core" => libc::RLIMIT_CORE,
        "cpu" => libc::RLIMIT_CPU,
        "data" => libc::RLIMIT_DATA,
        "fsize" => libc::RLIMIT_FSIZE,
        "locks" => libc::RLIMIT_LOCKS,
        "memlock" => libc::RLIMIT_MEMLOCK,
        "msgqueue" => libc::RLIMIT_MSGQUEUE,
        "nice" => libc::RLIMIT_NICE,
        "nofile" => libc::RLIMIT_NOFILE,
        "nproc" => libc::RLIMIT_NPROC,
        "rss" => libc::RLIMIT_RSS,
        "rtprio" => libc::RLIMIT_RTPRIO,
        "rttime" => libc::RLIMIT_RTTIME,
        "sigpending" => libc::RLIMIT_SIGPENDING,
        "stack" => libc::RLIMIT_STACK,
        other => {
            return Err(VesselError::InvalidArgument(format!(
                "unknown ulimit name {other:?}"
            )))
        }
    };
    Ok(resource as libc::c_int)
}

fn start_proxies(
    config: &ContainerConfig,
    network: Option<&Allocation>,
) -> Result<Vec<Proxy>, VesselError> {
    if config.ports.is_empty() {
        return Ok(Vec::new());
    }
    let Some(allocation) = network else {
        return Err(VesselError::InvalidArgument(
            "published ports require bridge networking".into(),
        ));
    };
    let mut proxies = Vec::new();
    for port in &config.ports {
        let host_ip = port.host_ip.as_deref().unwrap_or("127.0.0.1");
        // A wildcard bind is served by the userland proxy on loopback only;
        // external clients are handled by the nftables DNAT rule.
        let bind_ip = if host_ip.is_empty() || host_ip == "0.0.0.0" {
            "127.0.0.1"
        } else {
            host_ip
        };
        let started = match port.protocol {
            vessel_core::config::PortProtocol::Tcp => Proxy::start_tcp(
                bind_ip,
                port.host_port,
                &allocation.address,
                port.container_port,
            ),
            vessel_core::config::PortProtocol::Udp => Proxy::start_udp(
                bind_ip,
                port.host_port,
                &allocation.address,
                port.container_port,
            ),
        };
        match started {
            Ok(proxy) => proxies.push(proxy),
            Err(error) => {
                for mut proxy in proxies {
                    proxy.stop();
                }
                return Err(VesselError::Network(format!(
                    "cannot publish port {}: {error}",
                    port.host_port
                )));
            }
        }
    }
    Ok(proxies)
}

fn parse_user_spec(user: Option<&str>) -> Result<Option<UserSpec>, VesselError> {
    let Some(user) = user.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let (uid, gid) = user
        .split_once(':')
        .ok_or_else(|| VesselError::Internal(format!("stored user spec {user:?} has no gid")))?;
    let uid = uid
        .parse::<u32>()
        .map_err(|_| VesselError::Internal(format!("stored uid {uid:?} is invalid")))?;
    let gid = gid
        .parse::<u32>()
        .map_err(|_| VesselError::Internal(format!("stored gid {gid:?} is invalid")))?;
    Ok(Some(UserSpec {
        uid,
        gid,
        additional_gids: Vec::new(),
    }))
}

/// Resolves the security profile and compiles its seccomp filter in the parent,
/// before the fork. `--privileged` is deliberately still allowed here but
/// announces itself loudly; the daemon's admission policy refuses it.
fn resolve_security(
    mut security: ContainerSecurity,
) -> Result<(ContainerSecurity, Option<CompiledSeccomp>), VesselError> {
    if security.privileged {
        tracing::warn!(
            "--privileged disables container isolation; the daemon refuses it unless \
             VESSEL_ALLOW_PRIVILEGED=1"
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
    let deadline = Instant::now() + STOP_TIMEOUT;
    while Instant::now() < deadline {
        if !process::is_same_process(pid, recorded_start_time) {
            return Ok(());
        }
        sleep(STOP_POLL);
    }
    Err(VesselError::RuntimeSetup(format!(
        "container process {pid} did not exit after SIGKILL"
    )))
}

/// Resolves a user string (uid, uid:gid, username, or user:group) to a
/// `UserSpec` using the image's `/etc/passwd` and `/etc/group` files. The image
/// files are read from the read-only lower layer, never from the empty overlay
/// upper directory.
fn resolve_user(user: &str, rootfs: &Path) -> Result<UserSpec, VesselError> {
    let (user_part, group_part) = match user.split_once(':') {
        Some((user, group)) => (user, Some(group)),
        None => (user, None),
    };
    if user_part.is_empty() {
        return Err(VesselError::InvalidArgument(
            "user spec has an empty user".into(),
        ));
    }

    let (uid, passwd_gid) = if let Ok(uid) = user_part.parse::<u32>() {
        let gid = lookup_passwd_uid(rootfs, uid)?
            .map(|entry| entry.1)
            .unwrap_or(0);
        (uid, gid)
    } else {
        let entry = lookup_passwd_name(rootfs, user_part)?.ok_or_else(|| {
            VesselError::InvalidArgument(format!(
                "user {user_part} not found in the image /etc/passwd"
            ))
        })?;
        (entry.0, entry.1)
    };

    let gid = match group_part {
        None => passwd_gid,
        Some("") => passwd_gid,
        Some(group) => match group.parse::<u32>() {
            Ok(gid) => gid,
            Err(_) => lookup_group_name(rootfs, group)?.ok_or_else(|| {
                VesselError::InvalidArgument(format!(
                    "group {group} not found in the image /etc/group"
                ))
            })?,
        },
    };

    Ok(UserSpec {
        uid,
        gid,
        additional_gids: Vec::new(),
    })
}

fn lookup_passwd_name(rootfs: &Path, name: &str) -> Result<Option<(u32, u32)>, VesselError> {
    let entries = read_passwd(rootfs)?;
    Ok(entries
        .into_iter()
        .find(|entry| entry.0 == name)
        .map(|entry| (entry.2, entry.3)))
}

/// Spawns the health check loop if a health check is configured.
fn spawn_health_check_loop(running: &mut Running) {
    let health = match &running.config.health {
        Some(h) if !h.cmd.is_empty() => h.clone(),
        _ => return,
    };

    let id = running.id.clone();
    let store = running.store.clone();
    let init_pid = running.init_pid;
    let health_stop = running.health_stop.clone();

    let handle = thread::spawn(move || {
        let mut consecutive_failures = 0u32;
        let mut check_count = 0u64;
        let mut in_start_period = true;
        let start_time = now_unix();
        let start_period = health.start_period.as_secs();

        // Initial state: starting
        if let Err(e) = store.update_health(&id, HealthStatus::Starting, None, None, None, None) {
            tracing::warn!(id = %id, %e, "failed to set initial health status");
        }

        loop {
            if health_stop.load(Ordering::Relaxed) {
                break;
            }

            // Check if we're past the start period
            let elapsed = now_unix().saturating_sub(start_time);
            if in_start_period && elapsed >= start_period {
                in_start_period = false;
                // Transition to healthy if we had any successful checks during start period
                if check_count > 0 && consecutive_failures == 0 {
                    if let Err(e) = store.update_health(
                        &id,
                        HealthStatus::Healthy,
                        Some(check_count),
                        Some(consecutive_failures),
                        None,
                        None,
                    ) {
                        tracing::warn!(id = %id, %e, "failed to update health status after start period");
                    }
                }
            }

            // Run the health check
            let check_start = Instant::now();
            let result = run_health_check(init_pid, &health);
            let check_duration = check_start.elapsed();

            check_count += 1;
            let exit_code = result.as_ref().map(|r| r.exit_code).unwrap_or(-1);
            let output = result.as_ref().ok().and_then(|r| {
                let out = r.output.trim().to_string();
                if out.is_empty() {
                    None
                } else {
                    Some(out)
                }
            });

            let is_healthy = result.map(|r| r.success).unwrap_or(false);

            if is_healthy {
                consecutive_failures = 0;
            } else {
                if !in_start_period {
                    consecutive_failures += 1;
                }
            }

            let new_status = if in_start_period {
                HealthStatus::Starting
            } else if consecutive_failures >= health.retries {
                HealthStatus::Unhealthy
            } else {
                HealthStatus::Healthy
            };

            // Update state
            if let Err(e) = store.update_health(
                &id,
                new_status,
                Some(check_count),
                Some(consecutive_failures),
                Some(exit_code),
                output.clone(),
            ) {
                tracing::warn!(id = %id, %e, "failed to update health status");
            }

            // Emit event
            let mut attrs = BTreeMap::new();
            attrs.insert("exit_code".to_string(), exit_code.to_string());
            attrs.insert("output".to_string(), output.unwrap_or_default());
            attrs.insert("check_count".to_string(), check_count.to_string());
            attrs.insert(
                "consecutive_failures".to_string(),
                consecutive_failures.to_string(),
            );

            if let Err(e) = EventLog::open_default().append(
                "health",
                Some(&id),
                Some(&id), // use container ID as name
                attrs,
            ) {
                tracing::warn!(id = %id, %e, "failed to append health event");
            }

            // If unhealthy, stop checking
            if new_status == HealthStatus::Unhealthy {
                break;
            }

            // Sleep until next check
            let sleep_duration = health.interval.saturating_sub(check_duration);
            if sleep_duration > Duration::ZERO {
                let mut slept = Duration::ZERO;
                while slept < sleep_duration {
                    if health_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let chunk = sleep_duration
                        .saturating_sub(slept)
                        .min(Duration::from_secs(1));
                    sleep(chunk);
                    slept += chunk;
                }
            }
        }
    });

    running.health_handle = Some(handle);
}

/// Runs a single health check in the container's namespaces.
fn run_health_check(
    init_pid: Option<i32>,
    health: &HealthConfig,
) -> Result<HealthCheckResult, VesselError> {
    let pid =
        init_pid.ok_or_else(|| VesselError::RuntimeSetup("container has no init PID".into()))?;

    let (stdout_r, stdout_w) = nix::unistd::pipe()?;
    let (stderr_r, stderr_w) = nix::unistd::pipe()?;

    // SAFETY: fork is safe to call in this context as we immediately handle both
    // parent and child branches, and the child either execs or exits.
    let fork_result = unsafe { nix::unistd::fork() }
        .map_err(|e| VesselError::RuntimeSetup(format!("fork failed: {e}")))?;
    let child = match fork_result {
        nix::unistd::ForkResult::Parent { child } => child,
        nix::unistd::ForkResult::Child => {
            // Child process - join namespaces and exec
            nix::unistd::close(stdout_r.as_raw_fd()).ok();
            nix::unistd::close(stderr_r.as_raw_fd()).ok();

            // Join container namespaces
            if let Err(e) = join_namespaces(pid) {
                let msg = format!("namespace join failed: {e}");
                let _ = nix::unistd::write(stdout_w, msg.as_bytes());
                // SAFETY: _exit is safe to call in the child process to terminate immediately.
                unsafe {
                    libc::_exit(1);
                }
            }

            // Redirect stdout/stderr
            nix::unistd::dup2(stdout_w.as_raw_fd(), 1).ok();
            nix::unistd::dup2(stderr_w.as_raw_fd(), 2).ok();
            nix::unistd::close(stdout_w.as_raw_fd()).ok();
            nix::unistd::close(stderr_w.as_raw_fd()).ok();

            // Execute health command
            let mut args: Vec<*const libc::c_char> = health
                .cmd
                .iter()
                .map(|s| {
                    std::ffi::CString::new(s.as_str()).unwrap().into_raw() as *const libc::c_char
                })
                .collect();
            args.push(std::ptr::null());
            let env: Vec<*const libc::c_char> = vec![std::ptr::null()];
            // SAFETY: execvpe is safe to call with valid pointers; we only reach here if exec fails.
            unsafe { libc::execvpe(args[0], args.as_ptr(), env.as_ptr()) };
            // SAFETY: _exit is safe to call in the child process to terminate immediately.
            unsafe {
                libc::_exit(127);
            }
        }
    };

    // Parent process
    nix::unistd::close(stdout_w.as_raw_fd()).ok();
    nix::unistd::close(stderr_w.as_raw_fd()).ok();

    // Read output with timeout
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let stdout_read = stdout_r;
    let stderr_read = stderr_r;

    let timeout = health.timeout;
    let start = Instant::now();
    let mut timed_out = false;

    loop {
        if start.elapsed() >= timeout {
            timed_out = true;
            break;
        }

        let mut buf = [0u8; 1024];
        match nix::unistd::read(stdout_read.as_raw_fd(), &mut buf) {
            Ok(0) => break, // EOF
            Ok(n) => stdout.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
        match nix::unistd::read(stderr_read.as_raw_fd(), &mut buf) {
            Ok(0) => break, // EOF
            Ok(n) => stderr.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }

    if timed_out {
        let _ = kill(child, Signal::SIGKILL);
    }

    // Wait for child
    let status = waitpid(child, Some(WaitPidFlag::WNOHANG))?;
    let exit_code = match status {
        WaitStatus::Exited(_, code) => code,
        WaitStatus::Signaled(_, sig, _) => 128 + sig as i32,
        _ => -1,
    };

    let success = exit_code == 0 && !timed_out;
    let output = String::from_utf8_lossy(&stdout).to_string();

    Ok(HealthCheckResult {
        success,
        exit_code,
        output,
    })
}

/// Result of a health check execution.
struct HealthCheckResult {
    success: bool,
    exit_code: i32,
    output: String,
}

/// Joins the container's namespaces for health check execution.
fn join_namespaces(pid: i32) -> Result<(), VesselError> {
    let ns_paths = [
        ("net", libc::CLONE_NEWNET),
        ("uts", libc::CLONE_NEWUTS),
        ("ipc", libc::CLONE_NEWIPC),
        ("pid", libc::CLONE_NEWPID),
        ("mnt", libc::CLONE_NEWNS),
    ];

    for (ns, flag) in ns_paths {
        let path = format!("/proc/{}/ns/{}", pid, ns);
        let fd = nix::fcntl::open(
            path.as_str(),
            nix::fcntl::OFlag::O_RDONLY,
            nix::sys::stat::Mode::empty(),
        )
        .map_err(|e| VesselError::RuntimeSetup(format!("cannot open {} namespace: {e}", ns)))?;
        // SAFETY: setns is called with a valid file descriptor and namespace flag.
        // The fd is opened by us and we own it, so it's safe to pass to setns.
        let result = unsafe { libc::setns(fd.as_raw_fd(), flag) };
        // fd is dropped here, closing the file descriptor
        if result != 0 {
            return Err(VesselError::RuntimeSetup(format!(
                "setns {} failed: {}",
                ns,
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

fn lookup_passwd_uid(rootfs: &Path, uid: u32) -> Result<Option<(u32, u32)>, VesselError> {
    let entries = read_passwd(rootfs)?;
    Ok(entries
        .into_iter()
        .find(|entry| entry.2 == uid)
        .map(|entry| (entry.2, entry.3)))
}

fn read_passwd(rootfs: &Path) -> Result<Vec<(String, String, u32, u32)>, VesselError> {
    let path = rootfs.join("etc/passwd");
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot read {}: {error}",
                path.display()
            )))
        }
    };
    let mut entries = Vec::new();
    for line in contents.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 4 || parts[0].starts_with('#') {
            continue;
        }
        let Ok(uid) = parts[2].parse::<u32>() else {
            continue;
        };
        let Ok(gid) = parts[3].parse::<u32>() else {
            continue;
        };
        entries.push((parts[0].to_string(), parts[1].to_string(), uid, gid));
    }
    Ok(entries)
}

fn lookup_group_name(rootfs: &Path, name: &str) -> Result<Option<u32>, VesselError> {
    let path = rootfs.join("etc/group");
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot read {}: {error}",
                path.display()
            )))
        }
    };
    for line in contents.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[0] == name {
            return parts[2].parse::<u32>().map(Some).map_err(|_| {
                VesselError::InvalidArgument(format!("invalid gid for group {name}"))
            });
        }
    }
    Ok(None)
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
            restart: RestartPolicy::default(),
            tty: false,
            network: NetworkMode::default(),
            network_name: None,
            mounts: Vec::new(),
            ports: Vec::new(),
            labels: BTreeMap::new(),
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
            overlay_lowerdir: None,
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

    #[test]
    fn user_specs_round_trip() {
        let user = parse_user_spec(Some("1000:1000")).unwrap().unwrap();
        assert_eq!(user.uid, 1000);
        assert_eq!(user.gid, 1000);
        assert!(parse_user_spec(Some("1000")).is_err());
        assert!(parse_user_spec(None).unwrap().is_none());
    }
}
