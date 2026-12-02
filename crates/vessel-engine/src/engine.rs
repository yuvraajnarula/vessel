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
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{ForkResult, Pid};
use serde::{Deserialize, Serialize};

use crate::oci_bundle::write_oci_bundle;
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::runtime_handler::{OciRuntimeHandler, RuntimeHandler};
use crate::store::ContainerStore;
use vessel_core::caps;
use vessel_core::config::{
    CgroupLimits, Container, ContainerConfig, ContainerSecurity, ContainerState, ContainerStatus,
    HealthConfig, HealthStatus, Mount, NetworkMode, PortMapping, RestartPolicy, SeccompPolicy,
    SecretRef, UlimitSpec,
};
use vessel_core::error::VesselError;
use vessel_core::events::EventLog;
use vessel_core::name::{validate_container_name, validate_hostname, validate_secret_name};
use vessel_core::paths;
use vessel_core::policy::{PolicyConfig, Principal};
use vessel_core::time::now_unix;
use vessel_core::units::parse_size;
use vessel_core::{id, name};
use vessel_image::config::RegistryConfig;
use vessel_image::pull::{effective_command, ensure_layers, merged_env};
use vessel_image::signing::verify_signature;
use vessel_image::store::ImageConfig;
use vessel_image::ImageStore;
use vessel_runtime::cgroup::{self, Cgroup};
use vessel_runtime::mounts::parse_mount;
use vessel_runtime::network::{self, Allocation, BridgeNetwork};
use vessel_runtime::portproxy::Proxy;
use vessel_runtime::rootless_net;
use vessel_runtime::seccomp::{self, CompiledSeccomp};
use vessel_runtime::spec::{
    CapabilitySpec, ContainerSpec, MountPlan, OverlayMount, RlimitSpec, SecretMountSpec, UserSpec,
    DEFAULT_LANDLOCK_WRITABLE, DEFAULT_MASKED_PATHS, DEFAULT_READONLY_PATHS,
    VESSEL_NAMESPACE_FLAGS,
};
use vessel_runtime::{process, security, spawn, ChildHandle, Exit};

const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_POLL: Duration = Duration::from_millis(20);
const CREATED_GRACE_SECONDS: u64 = 60;
const DEFAULT_HEALTH_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Health output is untrusted and unbounded; state and events keep at most 4 KiB.
const MAX_HEALTH_OUTPUT: usize = 4096;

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
    /// Secrets mounted into the container. The value is resolved from the
    /// root-only store at start time and is never serialized here.
    #[serde(default)]
    pub secrets: Vec<SecretRef>,
    /// Ports published to the host.
    #[serde(default)]
    pub ports: Vec<PortMapping>,
    /// Metadata attached to the container and filterable by the API.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// The principal validated by the daemon from peer credentials. The
    /// daemon overwrites client-provided values before writing the shim
    /// request so the engine can enforce policy in the shim process.
    #[serde(default)]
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
    /// Rootless mode: run container in user namespace without root privileges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootless: Option<bool>,
    /// Container log driver. `None` means the default `json-file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_driver: Option<String>,
    /// Signal to send on stop (default SIGTERM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_signal: Option<String>,
    /// Seconds to wait after the stop signal before SIGKILL (default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_timeout: Option<u64>,
    /// Opt-in external OCI runtime handler. Neither field activates the
    /// handler unless both binary and state-root paths are configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_handler_binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_handler_root: Option<PathBuf>,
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
    store: ContainerStore,
    _netns_target: Option<NetnsTarget>,
}

struct NetnsTarget {
    path: PathBuf,
    file: File,
}

/// Mutable state for the tick-driven health checker. All fields are plain data
/// so the check can run from `Running::try_wait` without a helper thread.
struct HealthRuntime {
    config: HealthConfig,
    security: security::ExecSecurity,
    cwd: PathBuf,
    env: Vec<String>,
    started: Instant,
    next_check: Instant,
    checks: u64,
    failures: u32,
    status: HealthStatus,
    start_period_done: bool,
    pending: Option<PendingHealth>,
}

struct PendingHealth {
    pid: Pid,
    output_fd: OwnedFd,
    deadline: Instant,
    output: Vec<u8>,
}

impl PendingHealth {
    fn poll(&mut self) -> Option<Result<HealthCheckResult, String>> {
        let mut buffer = [0u8; 4096];
        loop {
            // SAFETY: the owned descriptor and writable buffer are valid.
            let count = unsafe {
                libc::read(
                    self.output_fd.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if count <= 0 {
                break;
            }
            let count = count as usize;
            let room = MAX_HEALTH_OUTPUT.saturating_sub(self.output.len());
            self.output.extend_from_slice(&buffer[..count.min(room)]);
        }
        match waitpid(self.pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) if Instant::now() < self.deadline => None,
            Ok(WaitStatus::StillAlive) => {
                // SAFETY: the child establishes this process group before setup.
                unsafe {
                    libc::kill(-self.pid.as_raw(), libc::SIGKILL);
                }
                // SAFETY: pid is the health worker child owned by this value.
                unsafe {
                    libc::kill(self.pid.as_raw(), libc::SIGKILL);
                }
                loop {
                    match waitpid(self.pid, None) {
                        Ok(_) => break,
                        Err(Errno::EINTR) => continue,
                        Err(error) => {
                            return Some(Err(format!("cannot reap health check: {error}")))
                        }
                    }
                }
                Some(Ok(HealthCheckResult {
                    success: false,
                    exit_code: -1,
                    output: String::from_utf8_lossy(&self.output).into_owned(),
                }))
            }
            Ok(status) => {
                let exit_code = match status {
                    WaitStatus::Exited(_, code) => code,
                    WaitStatus::Signaled(_, signal, _) => 128 + signal as i32,
                    _ => -1,
                };
                Some(Ok(HealthCheckResult {
                    success: exit_code == 0,
                    exit_code,
                    output: String::from_utf8_lossy(&self.output).into_owned(),
                }))
            }
            Err(Errno::EINTR) => None,
            Err(error) => Some(Err(format!("cannot reap health check: {error}"))),
        }
    }
}

impl HealthRuntime {
    fn new(
        config: HealthConfig,
        security: security::ExecSecurity,
        cwd: PathBuf,
        env: Vec<String>,
    ) -> Self {
        HealthRuntime {
            config,
            security,
            cwd,
            env,
            started: Instant::now(),
            next_check: Instant::now(),
            checks: 0,
            failures: 0,
            status: HealthStatus::Starting,
            start_period_done: false,
            pending: None,
        }
    }
}

/// A running (or already exited) container owned by this process.
pub struct Running {
    id: String,
    config: ContainerConfig,
    init_pid: Option<i32>,
    store: ContainerStore,
    handle: RunningHandle,
    cgroup: Cgroup,
    state: ContainerState,
    network: Option<Allocation>,
    rootless_net: Option<rootless_net::Session>,
    proxies: Vec<Proxy>,
    finished: bool,
    /// Tick-driven health check state. Running it from the shim's existing
    /// supervision loop keeps `vessel-shim` single-threaded; no background
    /// thread is created.
    health: Option<HealthRuntime>,
}

enum RunningHandle {
    Native(ChildHandle),
    External(Arc<dyn RuntimeHandler>),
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

    /// Namespace descriptors captured at startup, for `exec` in rootless mode
    /// where the container's `/proc/<pid>/ns` is not readable by the shim.
    pub fn namespace_fds(&self) -> Option<vessel_runtime::exec::NamespaceFds> {
        match &self.handle {
            RunningHandle::Native(handle) => handle.namespaces().map(|namespaces| namespaces.fds()),
            RunningHandle::External(_) => None,
        }
    }

    pub fn external_handler(&self) -> Option<Arc<dyn RuntimeHandler>> {
        match &self.handle {
            RunningHandle::External(handler) => Some(Arc::clone(handler)),
            RunningHandle::Native(_) => None,
        }
    }

    /// Non-blocking check used by the shim's supervision loop.
    pub fn try_wait(&mut self) -> Result<Option<i32>, VesselError> {
        if self.finished {
            return Ok(None);
        }
        self.tick_health();
        match &mut self.handle {
            RunningHandle::Native(handle) => match handle.try_wait()? {
                None => Ok(None),
                Some(exit) => self.finish(Ok(exit)).map(Some),
            },
            RunningHandle::External(handler) => {
                let state = handler.state(&self.id)?;
                match state.status.as_str() {
                    "running" | "created" => Ok(None),
                    "stopped" | "exited" => match state.exit_code {
                        Some(code) => self
                            .finish(Ok(Exit {
                                code,
                                signal: state.signal,
                            }))
                            .map(Some),
                        None => self
                            .finish(Err(VesselError::RuntimeSetup(
                                "external OCI runtime state omitted the container exit code".into(),
                            )))
                            .map(Some),
                    },
                    status => Err(VesselError::RuntimeSetup(format!(
                        "external OCI runtime returned unknown container status {status:?}"
                    ))),
                }
            }
        }
    }

    /// Blocks until the container exits and records the final state.
    pub fn wait(mut self) -> Result<i32, VesselError> {
        loop {
            self.tick_health();
            match &mut self.handle {
                RunningHandle::Native(handle) => match handle.try_wait() {
                    Ok(Some(exit)) => return self.finish(Ok(exit)),
                    Ok(None) => sleep(Duration::from_millis(50)),
                    Err(error) => return self.finish(Err(error)),
                },
                RunningHandle::External(handler) => match handler.state(&self.id) {
                    Ok(state) if matches!(state.status.as_str(), "running" | "created") => {
                        sleep(Duration::from_millis(50))
                    }
                    Ok(state) => {
                        return match state.exit_code {
                            Some(code) => self.finish(Ok(Exit {
                                code,
                                signal: state.signal,
                            })),
                            None => self.finish(Err(VesselError::RuntimeSetup(
                                "external OCI runtime state omitted the container exit code".into(),
                            ))),
                        }
                    }
                    Err(error) => return self.finish(Err(error)),
                },
            }
        }
    }

    /// Runs one due health check from the existing supervision loop.
    fn tick_health(&mut self) {
        let id = self.id.clone();
        let store = self.store.clone();
        let name = self.config.name.clone();
        let init_pid = self.init_pid;
        let now = Instant::now();
        let health = match self.health.as_mut() {
            Some(health) => health,
            None => return,
        };

        let result = if let Some(pending) = health.pending.as_mut() {
            match pending.poll() {
                Some(result) => {
                    health.pending = None;
                    result.map_err(VesselError::RuntimeSetup)
                }
                None => return,
            }
        } else {
            if now < health.next_check {
                return;
            }
            if !health.start_period_done && health.started.elapsed() >= health.config.start_period {
                health.start_period_done = true;
            }
            match spawn_health_check(
                init_pid,
                &health.config,
                &health.security,
                &health.cwd,
                &health.env,
            ) {
                Ok(pending) => {
                    health.pending = Some(pending);
                    return;
                }
                Err(error) => Err(error),
            }
        };
        health.checks = health.checks.saturating_add(1);
        let (success, exit_code, output) = match result {
            Ok(result) => (result.success, result.exit_code, result.output),
            Err(error) => {
                tracing::warn!(id = %id, %error, "health check failed");
                (false, -1, error.to_string())
            }
        };

        let previous = health.status;
        apply_health_result(health, success);
        let status = health.status;
        let checks = health.checks;
        let failures = health.failures;
        let status_changed = status != previous;
        health.next_check = Instant::now() + health.config.interval;
        let output = truncate_health_output(&output);
        let _ = store.update_health(
            &id,
            status,
            Some(checks),
            Some(failures),
            Some(exit_code),
            output.clone(),
        );
        self.state.health = Some(status);
        self.state.health_check_count = checks;
        self.state.health_consecutive_failures = failures;
        self.state.health_last_check = Some(now_unix());
        self.state.health_last_exit_code = Some(exit_code);
        self.state.health_last_output = output.clone();
        if status_changed {
            let mut attributes = BTreeMap::new();
            attributes.insert("status".into(), format!("{status:?}").to_lowercase());
            attributes.insert("checks".into(), checks.to_string());
            attributes.insert("failures".into(), failures.to_string());
            if let Some(output) = output {
                attributes.insert("output".into(), output);
            }
            let _ = EventLog::open_for(self.config.rootless.unwrap_or(false)).append(
                "health",
                Some(&id),
                Some(&name),
                attributes,
            );
        }
    }

    fn finish(&mut self, result: Result<Exit, VesselError>) -> Result<i32, VesselError> {
        if self.finished {
            return Err(VesselError::Internal(
                "container was already finalized".into(),
            ));
        }
        self.finished = true;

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
        if let RunningHandle::External(handler) = &self.handle {
            if let Err(error) = handler.delete(&self.id) {
                tracing::warn!(id = %self.id, %error, "cannot delete external runtime container");
            }
            let bundle =
                paths::container_runtime_dir_for(&self.id, self.config.rootless.unwrap_or(false))
                    .join("oci-bundle");
            if let Err(error) = fs::remove_dir_all(&bundle) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(id = %self.id, %error, "cannot remove OCI bundle");
                }
            }
        }
        self.proxies.clear();
        if let Some(mut session) = self.rootless_net.take() {
            session.stop();
        }
        if self.network.is_some() {
            if let Err(error) = network::detach(
                &self.id,
                self.config.network_name.as_deref(),
                self.config.rootless.unwrap_or(false),
            ) {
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

/// A compact overview of the system, returned by `vessel overview`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Overview {
    pub daemon: DaemonOverview,
    pub counts: ContainerCounts,
    pub resources: ResourceTotals,
    pub attention: Vec<Attention>,
    /// One entry per container at depth >= 1.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonOverview {
    pub version: String,
    pub rootless: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerCounts {
    pub total: usize,
    pub running: usize,
    pub exited: usize,
    pub dead: usize,
    pub checkpointed: usize,
    pub created: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResourceTotals {
    pub memory_limit_bytes: u64,
    pub memory_usage_bytes: u64,
    pub pids_current: u64,
    pub pids_limit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attention {
    pub severity: Severity,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Error,
}

/// Options for restoring a container from a checkpoint bundle.
#[derive(Debug, Clone)]
pub struct RestoreOptions {
    /// Override the restored container's name.
    pub name: Option<String>,
}

impl Engine {
    pub fn new(store: ContainerStore) -> Self {
        Engine { store }
    }

    pub fn open_default() -> Self {
        Engine::new(ContainerStore::open_default())
    }

    /// Opens the engine against the rootless (per-user) container store.
    pub fn open_rootless() -> Self {
        Engine::new(ContainerStore::open_rootless())
    }

    /// Opens the engine against the store for the given mode.
    pub fn open_for(rootless: bool) -> Self {
        if rootless {
            Engine::open_rootless()
        } else {
            Engine::open_default()
        }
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
        // Refuse creates when the data root filesystem is critically low.
        vessel_core::disk::ensure_free_for(options.rootless.unwrap_or(false))?;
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

        let registry_config = RegistryConfig::load().unwrap_or_default();
        let policy_config = PolicyConfig::load().unwrap_or_default();
        if (policy_config.require_digest_pinned
            || registry_config.require_digest_pinned.unwrap_or(false))
            && !options.image.contains('@')
        {
            return Err(VesselError::PolicyDenied(format!(
                "image {:?} is not digest-pinned; use image@sha256:...",
                options.image
            )));
        }

        // Use rootless store if requested
        let store = if options.rootless.unwrap_or(false) {
            ContainerStore::open_rootless()
        } else {
            self.store.clone()
        };

        // Rootless starts use the per-user image store under $XDG_DATA_HOME/vessel.
        let image_store = if options.rootless.unwrap_or(false) {
            match ImageStore::open_rootless() {
                Ok(store) => Some(Ok::<ImageStore, VesselError>(store)),
                Err(error) => {
                    tracing::debug!(%error, "rootless image store unavailable; trying rootfs lookup");
                    None
                }
            }
        } else {
            match ImageStore::open_default() {
                Ok(store) => Some(Ok::<ImageStore, VesselError>(store)),
                Err(error) => {
                    tracing::debug!(%error, "image store is not available; trying rootfs lookup");
                    None
                }
            }
        };
        let stored_image = match image_store.as_ref() {
            Some(Ok(store)) => match store.resolve(&options.image) {
                Ok(image) => {
                    // 14.4 Image trust: verify the detached ed25519 signature
                    // or the configured external verifier when the policy
                    // requires signed images.
                    let require_signed = registry_config.require_signed_images.unwrap_or(false)
                        || policy_config.require_signed_images;
                    if require_signed {
                        if let Some(verifier) = &registry_config.signature_verifier {
                            vessel_image::trust::verify_external(
                                verifier,
                                &options.image,
                                &image.manifest_digest,
                            )?;
                        } else {
                            let trusted_keys: Vec<String> = registry_config
                                .trusted_keys
                                .values()
                                .flatten()
                                .cloned()
                                .collect();
                            if let Err(error) = verify_signature(
                                store.root(),
                                &image.manifest_digest,
                                &trusted_keys,
                            ) {
                                return Err(VesselError::RegistryAuth(format!(
                                    "image {}: {error}",
                                    options.image
                                )));
                            }
                        }
                    }
                    Some(image)
                }
                Err(VesselError::ImageNotFound(_)) => None,
                Err(error) => return Err(error),
            },
            Some(Err(error)) => {
                tracing::debug!(%error, "image store is not available; trying rootfs lookup");
                None
            }
            None => None,
        };

        let short = id[..12].to_string();
        let name = options.name.clone().unwrap_or_else(|| short.clone());
        let hostname = options.hostname.clone().unwrap_or(short);

        let (rootfs, user_root, overlay_lowerdir, image_digest, command, env, cwd, user) =
            if let Some(ref image) = stored_image {
                let rootless = options.rootless.unwrap_or(false);
                let layer = image.layer_path_for(rootless)?;
                if !layer.is_dir() {
                    // Lazily-pulled image: download and unpack layers on demand.
                    let image_store = image_store.as_ref().and_then(|s| s.as_ref().ok());
                    let Some(image_store) = image_store else {
                        return Err(VesselError::ImagePullFailed(format!(
                            "image {} has no unpacked layers and image store is unavailable",
                            image.reference
                        )));
                    };
                    let config = RegistryConfig::load().unwrap_or_default();
                    let _layers =
                        ensure_layers(image_store, &options.image, &config, &image.layers, &None)?;
                }
                let merged = paths::overlay_merged_for(&id, rootless);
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
                let rootfs =
                    paths::resolve_rootfs_for(&options.image, options.rootless.unwrap_or(false))?;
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
        validate_network_mode(
            &options.network,
            options.network_name.as_deref(),
            &options.ports,
            options.rootless.unwrap_or(false),
        )?;
        if let Some(health) = &options.health {
            health.validate()?;
        }
        if let Some(size) = &options.shm_size {
            parse_size(size)?;
        }
        validate_secret_refs(&options.secrets)?;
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
            network: options.network.clone(),
            network_name: options.network_name.clone(),
            mounts: options.mounts.clone(),
            secrets: options.secrets.clone(),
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
            log_driver: options.log_driver.clone(),
            stop_signal: options.stop_signal.clone(),
            stop_timeout: options.stop_timeout,
            overlay_lowerdir,
            runtime_handler_binary: options.runtime_handler_binary.clone(),
            runtime_handler_root: options.runtime_handler_root.clone(),
            creator_uid: options.principal.as_ref().map(|p| p.uid),
            creator_gid: options.principal.as_ref().map(|p| p.gid),
            rootless: options.rootless,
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

        let netns_target = if let NetworkMode::Container(target_selector) = &config.network {
            let target = store.find(target_selector)?;
            let target_uses_host_network = self.network_uses_host(&target);
            if let Some(principal) = options.principal.as_ref() {
                let decision = policy_engine.check_network_join(
                    principal,
                    target.config.creator_uid,
                    target_uses_host_network,
                );
                policy_engine.audit(
                    principal,
                    "network_join".to_string(),
                    serde_json::json!({"target": &target.id}),
                    &decision,
                );
                if let PolicyDecision::Deny { rule } = decision {
                    return Err(VesselError::PolicyDenied(format!(
                        "network join denied: {rule}"
                    )));
                }
            } else if target_uses_host_network
                && std::env::var("VESSEL_ALLOW_HOST_NETWORK").as_deref() != Ok("1")
            {
                return Err(VesselError::PolicyDenied(
                    "joining this container would share the host network, which is disabled by policy"
                        .into(),
                ));
            }
            Some(self.open_netns_target(&target)?)
        } else {
            None
        };

        if let Err(error) = store.create(&config, &ContainerState::created()) {
            let _ = fs::remove_dir_all(paths::overlay_dir_for(
                &id,
                config.rootless.unwrap_or(false),
            ));
            return Err(error);
        }
        if config.overlay_lowerdir.is_some() {
            let Some(Ok(image_store)) = &image_store else {
                let error = VesselError::Internal(
                    "overlay image selected without an accessible image store".into(),
                );
                self.finish_failed(&store, &config, &error);
                return Err(error);
            };
            if let Err(error) = image_store.prepare_overlay(&id) {
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
        }

        let cgroup_result = match (
            config.runtime_handler_binary.as_ref(),
            config.runtime_handler_root.as_ref(),
        ) {
            (None, None) => Cgroup::create(&id, &config.limits, config.rootless.unwrap_or(false)),
            (Some(_), Some(_)) => Ok(Cgroup::unmanaged()),
            _ => Err(VesselError::RuntimeSetup(
                "external runtime handler requires both binary and state-root paths".into(),
            )),
        };
        let cgroup = match cgroup_result {
            Ok(cgroup) => cgroup,
            Err(error) => {
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
        };

        let rootless = config.rootless.unwrap_or(false);
        let hosts_file = if config.network == NetworkMode::Bridge && !rootless {
            match network::prepare_hosts(config.network_name.as_deref()) {
                Ok(hosts) => hosts,
                Err(error) => {
                    self.finish_failed(&store, &config, &error);
                    return Err(error);
                }
            }
        } else {
            None
        };

        let netns_target_path = netns_target.as_ref().map(|target| target.path.clone());
        let netns_target_fd = netns_target.as_ref().map(|target| target.file.as_raw_fd());

        let spec = match build_spec(
            &config,
            cgroup.runtime_path(),
            options.detach,
            hosts_file.as_deref(),
            netns_target_path,
            netns_target_fd,
            config.rootless.unwrap_or(false),
        ) {
            Ok(spec) => spec,
            Err(error) => {
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
        };

        Ok(Prepared {
            config,
            spec,
            cgroup,
            store,
            _netns_target: netns_target,
        })
    }

    /// Prepares a restart of an existing container in place, reusing its
    /// configuration and writable overlay. The caller may redirect stdio again
    /// before [`Engine::start`].
    pub fn prepare_restart(&self, selector: &str) -> Result<Prepared, VesselError> {
        let container = self.store.find(selector)?;
        if !matches!(
            container.state.status,
            ContainerStatus::Exited | ContainerStatus::Dead | ContainerStatus::Checkpointed
        ) {
            return Err(VesselError::InvalidArgument(format!(
                "container {} is not stopped (status: {})",
                container.name, container.state.status
            )));
        }
        validate_network_mode(
            &container.config.network,
            container.config.network_name.as_deref(),
            &container.config.ports,
            container.config.rootless.unwrap_or(false),
        )?;
        let netns_target = if let NetworkMode::Container(target_id) = &container.config.network {
            let target = self.store.find(target_id)?;
            Some(self.open_netns_target(&target)?)
        } else {
            None
        };
        let cgroup = Cgroup::create(
            &container.id,
            &container.config.limits,
            container.config.rootless.unwrap_or(false),
        )?;
        let rootless = container.config.rootless.unwrap_or(false);
        let hosts_file = if container.config.network == NetworkMode::Bridge && !rootless {
            network::prepare_hosts(container.config.network_name.as_deref())?
        } else {
            None
        };

        let netns_target_path = netns_target.as_ref().map(|target| target.path.clone());
        let netns_target_fd = netns_target.as_ref().map(|target| target.file.as_raw_fd());

        let spec = match build_spec(
            &container.config,
            cgroup.runtime_path(),
            true,
            hosts_file.as_deref(),
            netns_target_path,
            netns_target_fd,
            container.config.rootless.unwrap_or(false),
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
            store: self.store.clone(),
            _netns_target: netns_target,
        })
    }

    /// Forks the prepared container and records `running`.
    pub fn start(&self, prepared: Prepared) -> Result<Running, VesselError> {
        let Prepared {
            config,
            mut spec,
            cgroup,
            store,
            _netns_target,
        } = prepared;
        // Capture the policy the health checker must inherit before `spec` is
        // consumed by spawn. This keeps health commands under the same user,
        // capabilities, seccomp and Landlock profile as the payload.
        let health = health_runtime_for(&config, &spec);
        let mut handle = match spawn(&spec) {
            Ok(handle) => handle,
            Err(error) => {
                let _ = cgroup.remove();
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
        };

        let Some(start_time) = handle.start_time() else {
            let _ = kill(Pid::from_raw(handle.pid()), Signal::SIGKILL);
            let _ = handle.wait();
            let _ = cgroup.remove();
            let error =
                VesselError::RuntimeSetup("cannot read the container process start time".into());
            self.finish_failed(&store, &config, &error);
            return Err(error);
        };

        let restart_count = store
            .find(&config.id)
            .map(|container| container.state.restart_count)
            .unwrap_or(0);

        // When the engine owns networking, the setup child pauses after
        // creating the network namespace. Rootful runs attach a veth; rootless
        // runs start slirp4netns/pasta in the host namespace and point it at
        // the child. Only then is the payload allowed to continue.
        let (network, rootless_network) = if spec.netns_gate {
            if let Err(error) = handle.wait_netns() {
                let _ = kill(Pid::from_raw(handle.pid()), Signal::SIGKILL);
                let _ = handle.wait();
                let _ = cgroup.remove();
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
            let netns_pid = handle.pid();
            let rootless = config.rootless.unwrap_or(false);
            let setup = if rootless {
                rootless_net::Session::start(
                    netns_pid,
                    &config.ports,
                    &paths::container_runtime_dir_for(&config.id, true),
                )
                .map(|session| (None, Some(session)))
            } else {
                self.attach_network(&config, netns_pid)
                    .map(|allocation| (allocation, None))
            };
            match setup {
                Ok((network, rootless_network)) => {
                    if let Err(error) = handle.allow_network() {
                        let _ = kill(Pid::from_raw(netns_pid), Signal::SIGKILL);
                        let _ = handle.wait();
                        let _ = cgroup.remove();
                        let _ =
                            network::detach(&config.id, config.network_name.as_deref(), rootless);
                        self.finish_failed(&store, &config, &error);
                        return Err(error);
                    }
                    (network, rootless_network)
                }
                Err(error) => {
                    let _ = kill(Pid::from_raw(netns_pid), Signal::SIGKILL);
                    let _ = handle.wait();
                    let _ = cgroup.remove();
                    self.finish_failed(&store, &config, &error);
                    return Err(error);
                }
            }
        } else {
            (None, None)
        };

        // Wait for PID 1 to finish mounts, path restrictions and the root
        // switch before reporting the container as running. `exec` and bind
        // mounts otherwise race the setup child and see an incomplete rootfs.
        let init_pid = match handle.wait_pid() {
            Ok(pid) => {
                if let Err(error) = handle.wait_payload_ready() {
                    let _ = cgroup.remove();
                    if network.is_some() {
                        let _ = network::detach(
                            &config.id,
                            config.network_name.as_deref(),
                            config.rootless.unwrap_or(false),
                        );
                    }
                    self.finish_failed(&store, &config, &error);
                    return Err(error);
                }
                pid
            }
            Err(error) => {
                let _ = cgroup.remove();
                if network.is_some() {
                    let _ = network::detach(
                        &config.id,
                        config.network_name.as_deref(),
                        config.rootless.unwrap_or(false),
                    );
                }
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
        };
        spec.bind_source_handles.clear();
        spec.secret_handles.clear();

        let proxies = match start_proxies(&config, network.as_ref()) {
            Ok(proxies) => proxies,
            Err(error) => {
                let _ = kill(Pid::from_raw(init_pid), Signal::SIGKILL);
                let _ = handle.wait();
                let _ = cgroup.remove();
                if network.is_some() {
                    let _ = network::detach(
                        &config.id,
                        config.network_name.as_deref(),
                        config.rootless.unwrap_or(false),
                    );
                }
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
        };

        let payload_start_time = process::start_time(init_pid).or(Some(start_time));
        let mut running = ContainerState::running(init_pid, payload_start_time, now_unix());
        running.restart_count = restart_count;
        if let Err(error) = store.update_state(&config.id, &running) {
            let _ = kill(Pid::from_raw(init_pid), Signal::SIGKILL);
            let _ = handle.wait();
            let _ = cgroup.remove();
            if network.is_some() {
                let _ = network::detach(
                    &config.id,
                    config.network_name.as_deref(),
                    config.rootless.unwrap_or(false),
                );
            }
            return Err(VesselError::Filesystem(format!(
                "cannot record running state for {}: {error}",
                config.id
            )));
        }

        Ok({
            Running {
                id: config.id.clone(),
                config,
                init_pid: Some(init_pid),
                store: store.clone(),
                handle: RunningHandle::Native(handle),
                cgroup,
                state: running,
                network,
                rootless_net: rootless_network,
                proxies,
                finished: false,
                health,
            }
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

    /// Starts a prepared container through an explicitly selected external
    /// OCI runtime handler. The native spawn path is never used or implied.
    pub fn start_with_handler(
        &self,
        prepared: Prepared,
        handler: Arc<dyn RuntimeHandler>,
    ) -> Result<Running, VesselError> {
        let Prepared {
            config,
            spec: _,
            cgroup,
            store,
            _netns_target,
        } = prepared;

        let runtime_dir =
            paths::container_runtime_dir_for(&config.id, config.rootless.unwrap_or(false));
        fs::create_dir_all(&runtime_dir).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create external runtime directory {}: {error}",
                runtime_dir.display()
            ))
        })?;
        let bundle = runtime_dir.join("oci-bundle");
        if bundle.exists() {
            fs::remove_dir_all(&bundle).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot remove previous OCI bundle {}: {error}",
                    bundle.display()
                ))
            })?;
        }
        if let Err(error) = write_oci_bundle(&config, &bundle) {
            let _ = cgroup.remove();
            self.finish_failed(&store, &config, &error);
            return Err(error);
        }

        if let Err(error) = handler.create(&config.id, &bundle) {
            let _ = cgroup.remove();
            if bundle.exists() {
                let _ = fs::remove_dir_all(&bundle);
            }
            self.finish_failed(&store, &config, &error);
            return Err(error);
        }
        if let Err(error) = handler.start(&config.id) {
            let _ = handler.delete(&config.id);
            let _ = cgroup.remove();
            if bundle.exists() {
                let _ = fs::remove_dir_all(&bundle);
            }
            self.finish_failed(&store, &config, &error);
            return Err(error);
        }
        let handler_state = match handler.state(&config.id) {
            Ok(state) => state,
            Err(error) => {
                let _ = handler.delete(&config.id);
                let _ = cgroup.remove();
                if bundle.exists() {
                    let _ = fs::remove_dir_all(&bundle);
                }
                self.finish_failed(&store, &config, &error);
                return Err(error);
            }
        };
        if !matches!(handler_state.status.as_str(), "running" | "created") {
            let error = VesselError::RuntimeSetup(format!(
                "external OCI runtime returned unexpected start status {:?}",
                handler_state.status
            ));
            let _ = handler.delete(&config.id);
            let _ = cgroup.remove();
            if bundle.exists() {
                let _ = fs::remove_dir_all(&bundle);
            }
            self.finish_failed(&store, &config, &error);
            return Err(error);
        }

        let pid = handler_state.pid.unwrap_or(-1);
        let restart_count = store
            .find(&config.id)
            .map(|container| container.state.restart_count)
            .unwrap_or(0);
        let mut running = ContainerState::running(pid, None, now_unix());
        running.restart_count = restart_count;
        if let Err(error) = store.update_state(&config.id, &running) {
            let _ = handler.kill(&config.id, "KILL");
            let _ = handler.delete(&config.id);
            let _ = cgroup.remove();
            if bundle.exists() {
                let _ = fs::remove_dir_all(&bundle);
            }
            return Err(VesselError::Filesystem(format!(
                "cannot record running state for {}: {error}",
                config.id
            )));
        }
        if let Err(error) = cgroup.remove() {
            tracing::warn!(id = %config.id, %error, "cannot remove unused native cgroup for external runtime");
        }

        Ok(Running {
            id: config.id.clone(),
            config,
            init_pid: Some(pid),
            store: store.clone(),
            handle: RunningHandle::External(handler),
            cgroup,
            state: running,
            network: None,
            rootless_net: None,
            proxies: Vec::new(),
            finished: false,
            health: None,
        })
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

    /// Returns a compact overview of the system: daemon status, container
    /// counts, resource totals, and an `attention` list with severities.
    /// Used by `vessel overview` (phase 15.7).
    pub fn overview(&self, include_containers: bool) -> Result<Overview, VesselError> {
        let containers = self.list(true)?;
        let mut running = 0;
        let mut exited = 0;
        let mut dead = 0;
        let mut checkpointed = 0;
        let mut created = 0;
        let mut oom_killed = 0;
        let mut restart_loops = 0;

        for container in &containers {
            match container.state.status {
                ContainerStatus::Running => running += 1,
                ContainerStatus::Exited => exited += 1,
                ContainerStatus::Dead => dead += 1,
                ContainerStatus::Checkpointed => checkpointed += 1,
                ContainerStatus::Created => created += 1,
            }
            if container.state.oom_killed {
                oom_killed += 1;
            }
            if container.state.restart_count > 5 {
                restart_loops += 1;
            }
        }

        let mut attention = Vec::new();
        if oom_killed > 0 {
            attention.push(Attention {
                severity: Severity::Warn,
                kind: "oom_killed".into(),
                message: format!("{oom_killed} container(s) were OOM-killed"),
            });
        }
        if restart_loops > 0 {
            attention.push(Attention {
                severity: Severity::Warn,
                kind: "restart_loop".into(),
                message: format!("{restart_loops} container(s) are in a restart loop"),
            });
        }

        let mut memory_limit_bytes = 0_u64;
        let mut memory_usage_bytes = 0_u64;
        let mut pids_current = 0_u64;
        let mut pids_limit = 0_u64;
        let cgroup_root = paths::cgroup_root_for(self.store.rootless());
        for container in &containers {
            if let Some(limit) = container.config.limits.memory_max {
                memory_limit_bytes = memory_limit_bytes.saturating_add(limit);
            }
            if let Some(limit) = container.config.limits.pids_max {
                pids_limit = pids_limit.saturating_add(limit);
            }
            if container.state.status != ContainerStatus::Running {
                continue;
            }
            let cgroup = cgroup_root.join(&container.id);
            if let Ok(value) = fs::read_to_string(cgroup.join("memory.current")) {
                memory_usage_bytes =
                    memory_usage_bytes.saturating_add(value.trim().parse::<u64>().unwrap_or(0));
            }
            if let Ok(value) = fs::read_to_string(cgroup.join("pids.current")) {
                pids_current =
                    pids_current.saturating_add(value.trim().parse::<u64>().unwrap_or(0));
            }
        }

        Ok(Overview {
            daemon: DaemonOverview {
                version: env!("CARGO_PKG_VERSION").into(),
                rootless: self.store.rootless(),
            },
            counts: ContainerCounts {
                total: containers.len(),
                running,
                exited,
                dead,
                checkpointed,
                created,
            },
            resources: ResourceTotals {
                memory_limit_bytes,
                memory_usage_bytes,
                pids_current,
                pids_limit,
            },
            attention,
            containers: if include_containers {
                containers
            } else {
                Vec::new()
            },
        })
    }

    /// Sends a signal to a running container after checking PID identity.
    pub fn signal(&self, selector: &str, signal: Signal) -> Result<(), VesselError> {
        let container = self.store.find(selector)?;
        if container.state.status != ContainerStatus::Running {
            return Err(VesselError::ContainerNotRunning(container.name));
        }
        if let (Some(binary), Some(root)) = (
            container.config.runtime_handler_binary.as_ref(),
            container.config.runtime_handler_root.as_ref(),
        ) {
            let handler = OciRuntimeHandler::new(binary.clone(), root.clone())?;
            let signal_name = format!("{signal:?}");
            let signal_name = signal_name.strip_prefix("SIG").unwrap_or(&signal_name);
            return handler.kill(&container.id, signal_name);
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

    /// Pauses a running container by sending SIGSTOP. `vessel pause` is a
    /// no-op on containers whose process is already stopped.
    pub fn pause(&self, selector: &str) -> Result<(), VesselError> {
        self.signal(selector, Signal::SIGSTOP)
    }

    /// Resumes a paused container by sending SIGCONT.
    pub fn unpause(&self, selector: &str) -> Result<(), VesselError> {
        self.signal(selector, Signal::SIGCONT)
    }

    /// Recursively copies `src` onto `dst`, creating `dst` if needed.
    fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), VesselError> {
        fs::create_dir_all(dst).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create checkpoint target {}: {error}",
                dst.display()
            ))
        })?;
        for entry in fs::read_dir(src).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read checkpoint source {}: {error}",
                src.display()
            ))
        })? {
            let entry = entry.map_err(|error| {
                VesselError::Filesystem(format!("cannot read checkpoint source entry: {error}"))
            })?;
            let file_type = entry.file_type().map_err(|error| {
                VesselError::Filesystem(format!("cannot stat checkpoint source entry: {error}"))
            })?;
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if file_type.is_dir() {
                Self::copy_dir_all(&src_path, &dst_path)?;
            } else {
                fs::copy(&src_path, &dst_path).map_err(|error| {
                    VesselError::Filesystem(format!(
                        "cannot copy {} to {}: {error}",
                        src_path.display(),
                        dst_path.display()
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// Checkpoint a running container: snapshot its writable overlay layer and
    /// configuration into `<dest>`. The bundle contains `config.json`,
    /// `state.json` (status set to `Checkpointed`) and a `rootfs/` copy of the
    /// overlay upper directory. The source container is left running.
    pub fn checkpoint(&self, selector: &str, dest: &Path) -> Result<(), VesselError> {
        let container = self.store.find(selector)?;
        if container.state.status != ContainerStatus::Running {
            return Err(VesselError::InvalidArgument(format!(
                "cannot checkpoint container {selector} in {} state",
                container.state.status.as_str()
            )));
        }
        let rootless = container.config.rootless.unwrap_or(false);
        let upperdir = paths::overlay_upper_for(&container.id, rootless);
        if !upperdir.is_dir() {
            return Err(VesselError::Filesystem(format!(
                "container {selector} has no overlay upperdir at {}",
                upperdir.display()
            )));
        }
        fs::create_dir_all(dest).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create checkpoint bundle {}: {error}",
                dest.display()
            ))
        })?;
        let bundle_rootfs = dest.join("rootfs");
        Self::copy_dir_all(&upperdir, &bundle_rootfs)?;
        let config_bytes = serde_json::to_vec_pretty(&container.config).map_err(|error| {
            VesselError::Filesystem(format!("cannot serialize container config: {error}"))
        })?;
        let config_path = dest.join("config.json");
        fs::write(&config_path, config_bytes).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot write checkpoint config {}: {error}",
                config_path.display()
            ))
        })?;
        let mut state = container.state.clone();
        state.status = ContainerStatus::Checkpointed;
        state.pid = None;
        state.pid_start_time = None;
        let state_bytes = serde_json::to_vec_pretty(&state).map_err(|error| {
            VesselError::Filesystem(format!("cannot serialize container state: {error}"))
        })?;
        let state_path = dest.join("state.json");
        fs::write(&state_path, state_bytes).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot write checkpoint state {}: {error}",
                state_path.display()
            ))
        })?;
        Ok(())
    }

    /// Restore a container from a checkpoint bundle created by
    /// [`Engine::checkpoint`]. A fresh container id is allocated, the saved
    /// overlay layer is copied into the new container's upperdir, and the
    /// record is stored with status `Checkpointed`. Use `vessel restart <id>`
    /// to run it again.
    pub fn restore(&self, src: &Path, options: RestoreOptions) -> Result<Container, VesselError> {
        let config_path = src.join("config.json");
        let state_path = src.join("state.json");
        let bundle_rootfs = src.join("rootfs");
        if !bundle_rootfs.is_dir() {
            return Err(VesselError::Filesystem(format!(
                "checkpoint bundle {} is missing rootfs/",
                src.display()
            )));
        }
        let mut config: ContainerConfig =
            serde_json::from_slice(&fs::read(&config_path).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot read checkpoint config {}: {error}",
                    config_path.display()
                ))
            })?)
            .map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot parse checkpoint config {}: {error}",
                    config_path.display()
                ))
            })?;
        let mut state: ContainerState =
            serde_json::from_slice(&fs::read(&state_path).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot read checkpoint state {}: {error}",
                    state_path.display()
                ))
            })?)
            .map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot parse checkpoint state {}: {error}",
                    state_path.display()
                ))
            })?;
        let new_id = id::full_id()?;
        let rootless = config.rootless.unwrap_or(false);
        let new_name = options.name.unwrap_or_else(|| config.name.clone());
        validate_container_name(&new_name)?;
        config.id = new_id.clone();
        config.name = new_name;
        state.status = ContainerStatus::Checkpointed;
        state.pid = None;
        state.pid_start_time = None;
        state.exit_code = None;
        state.signal = None;
        state.started_at = None;
        state.finished_at = None;
        let upperdir = paths::overlay_upper_for(&new_id, rootless);
        let workdir = paths::overlay_work_for(&new_id, rootless);
        self.store.create(&config, &state)?;
        fs::create_dir_all(&upperdir).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create overlay upperdir {}: {error}",
                upperdir.display()
            ))
        })?;
        fs::create_dir_all(&workdir).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create overlay workdir {}: {error}",
                workdir.display()
            ))
        })?;
        Self::copy_dir_all(&bundle_rootfs, &upperdir)?;
        self.store.find(&new_id)
    }

    /// Removes a stopped container, or kills a running one when `force` is set.
    pub fn remove(&self, selector: &str, force: bool) -> Result<(), VesselError> {
        let container = self.store.find(selector)?;
        if container.state.status == ContainerStatus::Running && force {
            // Tell a supervising shim not to restart this container after the
            // kill. The marker disappears with the container directory below.
            let marker =
                paths::container_dir_for(&container.id, container.config.rootless.unwrap_or(false))
                    .join(".removed");
            let _ = fs::write(&marker, b"");
        }
        if container.state.status == ContainerStatus::Running {
            if !force {
                return Err(VesselError::InvalidArgument(format!(
                    "container {} is running; stop it or use --force",
                    container.name
                )));
            }
            if let (Some(binary), Some(root)) = (
                container.config.runtime_handler_binary.as_ref(),
                container.config.runtime_handler_root.as_ref(),
            ) {
                let handler = OciRuntimeHandler::new(binary.clone(), root.clone())?;
                handler.kill(&container.id, "KILL")?;
                let deadline = Instant::now() + STOP_TIMEOUT;
                loop {
                    if self.store.find(&container.id)?.state.status != ContainerStatus::Running {
                        break;
                    }
                    if Instant::now() >= deadline {
                        return Err(VesselError::RuntimeSetup(format!(
                            "timed out waiting for external runtime container {} to stop",
                            container.name
                        )));
                    }
                    sleep(STOP_POLL);
                }
            } else {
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
        }

        if let Err(error) = cgroup::remove_by_id(&container.id) {
            tracing::warn!(id = %container.id, %error, "cannot remove container cgroup");
        }
        let rootless = container.config.rootless.unwrap_or(false);
        if let Err(error) = network::detach(
            &container.id,
            container.config.network_name.as_deref(),
            rootless,
        ) {
            tracing::warn!(id = %container.id, %error, "cannot release container network");
        }
        let _ = fs::remove_dir_all(paths::container_runtime_dir_for(&container.id, rootless));
        self.store.remove(&container.id)
    }

    /// Blocks until `selector` leaves the running state and returns its exit
    /// status. Used by the API's `/wait` endpoint; the caller is responsible
    /// for enforcing a timeout. The shim owns the authoritative exit
    /// transition, so this polls the durable store rather than taking a
    /// `Running` handle (which belongs to the supervising shim).
    pub fn wait_container(&self, selector: &str) -> Result<ContainerState, VesselError> {
        loop {
            let container = self.store.find(selector)?;
            match container.state.status {
                ContainerStatus::Running | ContainerStatus::Created => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                _ => return Ok(container.state),
            }
        }
    }

    /// Marks containers whose process disappeared as dead and cleans up their
    /// cgroups. This is the daemon's startup reconciliation.
    pub fn reconcile(&self) -> Result<(), VesselError> {
        for mut container in self.store.list()? {
            if container.state.status == ContainerStatus::Running
                && (container.config.runtime_handler_binary.is_some()
                    || container.config.runtime_handler_root.is_some())
            {
                let handler_state = match (
                    container.config.runtime_handler_binary.as_ref(),
                    container.config.runtime_handler_root.as_ref(),
                ) {
                    (Some(binary), Some(root)) => {
                        OciRuntimeHandler::new(binary.clone(), root.clone())
                            .and_then(|handler| handler.state(&container.id))
                    }
                    _ => Err(VesselError::RuntimeSetup(
                        "persisted external runtime handler configuration is incomplete".into(),
                    )),
                };
                let reason = match handler_state {
                    Ok(state) if matches!(state.status.as_str(), "running" | "created") => {
                        continue;
                    }
                    Ok(state)
                        if matches!(state.status.as_str(), "stopped" | "exited")
                            && state.exit_code.is_some() =>
                    {
                        container.state.status = ContainerStatus::Exited;
                        container.state.exit_code = state.exit_code;
                        container.state.signal = state.signal;
                        container.state.reason = Some(
                            if state.signal.is_some() {
                                "signaled"
                            } else {
                                "exited"
                            }
                            .into(),
                        );
                        container.state.reason_detail = None;
                        container.state.finished_at = Some(now_unix());
                        let _ = self.store.update_state(&container.id, &container.state);
                        continue;
                    }
                    Ok(state) => format!(
                        "external runtime state {:?} has no trustworthy exit status",
                        state.status
                    ),
                    Err(error) => format!("cannot reconcile external runtime: {error}"),
                };
                container.state.status = ContainerStatus::Dead;
                container.state.reason = Some("runtime_error".into());
                container.state.reason_detail = Some(format!(
                    "external runtime state reconciliation failed: {reason}"
                ));
                container.state.finished_at = Some(now_unix());
                if let Err(error) = self.store.update_state(&container.id, &container.state) {
                    tracing::warn!(id = %container.id, %error, "cannot record external runtime reconciliation");
                }
                continue;
            }
            let lost = match container.state.status {
                ContainerStatus::Running => !container
                    .state
                    .pid
                    .map(|pid| process::is_same_process(pid, container.state.pid_start_time))
                    .unwrap_or(false),
                ContainerStatus::Created => {
                    now_unix().saturating_sub(container.config.created_at) > CREATED_GRACE_SECONDS
                }
                ContainerStatus::Exited | ContainerStatus::Dead | ContainerStatus::Checkpointed => {
                    false
                }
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
            if let Err(error) = network::detach(
                &container.id,
                container.config.network_name.as_deref(),
                container.config.rootless.unwrap_or(false),
            ) {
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

    /// Opens and pins the network namespace of a live container before a child
    /// is forked. The descriptor avoids resolving a reused PID in the child.
    fn open_netns_target(&self, target: &Container) -> Result<NetnsTarget, VesselError> {
        if target.state.status != ContainerStatus::Running {
            return Err(VesselError::ContainerNotRunning(target.name.clone()));
        }
        let pid = target
            .state
            .pid
            .ok_or_else(|| VesselError::ContainerNotRunning(target.name.clone()))?;
        if !process::is_same_process(pid, target.state.pid_start_time) {
            return Err(VesselError::ContainerNotRunning(target.name.clone()));
        }
        let path = PathBuf::from(format!("/proc/{}/ns/net", pid));
        let file = File::open(&path).map_err(|error| {
            VesselError::Network(format!(
                "cannot open network namespace for {} at {}: {error}",
                target.name,
                path.display()
            ))
        })?;
        let file = if file.as_raw_fd() <= libc::STDERR_FILENO {
            // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor owned by the
            // returned File, or -1 without transferring ownership.
            let fd = unsafe {
                libc::fcntl(
                    file.as_raw_fd(),
                    libc::F_DUPFD_CLOEXEC,
                    libc::STDERR_FILENO + 1,
                )
            };
            if fd < 0 {
                return Err(VesselError::Network(format!(
                    "cannot duplicate network namespace descriptor: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: `fd` is a fresh descriptor returned by fcntl.
            let duplicated = unsafe { File::from_raw_fd(fd) };
            drop(file);
            duplicated
        } else {
            file
        };
        if !process::is_same_process(pid, target.state.pid_start_time) {
            return Err(VesselError::ContainerNotRunning(target.name.clone()));
        }
        Ok(NetnsTarget { path, file })
    }

    fn network_uses_host(&self, container: &Container) -> bool {
        self.network_uses_host_inner(container, &mut BTreeSet::new())
    }

    fn network_uses_host_inner(
        &self,
        container: &Container,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if !visited.insert(container.id.clone()) {
            return true;
        }
        match &container.config.network {
            NetworkMode::Host => true,
            NetworkMode::Container(target_id) => self
                .store
                .find(target_id)
                .map(|target| self.network_uses_host_inner(&target, visited))
                .unwrap_or(true),
            NetworkMode::Bridge | NetworkMode::None => false,
        }
    }

    fn finish_failed(&self, store: &ContainerStore, config: &ContainerConfig, error: &VesselError) {
        let state = ContainerState {
            status: ContainerStatus::Dead,
            exit_code: Some(error.exit_code()),
            reason: Some("runtime_error".into()),
            reason_detail: Some(error.to_string()),
            finished_at: Some(now_unix()),
            error_code: Some(error.code().to_string()),
            ..ContainerState::created()
        };
        if let Err(update) = store.update_state(&config.id, &state) {
            tracing::warn!(id = %config.id, %update, "cannot record setup failure");
        }
        if let Err(remove) = cgroup::remove_by_id(&config.id) {
            tracing::warn!(id = %config.id, %remove, "cannot remove failed container cgroup");
        }
        if config.remove_on_exit {
            if let Err(remove) = store.remove(&config.id) {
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
            let line = line.strip_prefix("export ").unwrap_or(line).trim();
            let Some((key, value)) = line.split_once('=') else {
                return Err(VesselError::InvalidArgument(format!(
                    "env file {} contains a line without KEY=VALUE: {:?}",
                    env_file.display(),
                    line
                )));
            };
            if !is_env_key(key) {
                return Err(VesselError::InvalidArgument(format!(
                    "env file {} contains an invalid variable name {:?}",
                    env_file.display(),
                    key
                )));
            }
            if line.contains('\0') {
                return Err(VesselError::InvalidArgument(format!(
                    "env file {} contains a NUL byte",
                    env_file.display()
                )));
            }
            config.env.push(format!("{key}={value}"));
        }
    }
    merged_env(&config, overrides)
}

fn is_env_key(key: &str) -> bool {
    let mut characters = key.chars();
    match characters.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// Builds the runtime spec from a stored configuration. Shared by first start
/// and in-place restart.
/// Builds a ContainerSpec for a new container or a restart.
/// `netns_target` is the path to the target container's network namespace
/// (e.g., /proc/<pid>/ns/net) for `container:<id>` network mode.
/// `rootless` indicates whether to run in rootless mode with user namespace.
fn build_spec(
    config: &ContainerConfig,
    cgroup_path: Option<&Path>,
    detach: bool,
    hosts_file: Option<&Path>,
    netns_target: Option<PathBuf>,
    netns_target_fd: Option<RawFd>,
    rootless: bool,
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
    // Add user namespace for rootless mode
    if rootless {
        namespace_flags |= libc::CLONE_NEWUSER;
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
                    crate::volume::ensure(source, config.rootless.unwrap_or(false))?
                } else {
                    PathBuf::from(source)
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
    // User-defined networks update their shared hosts file as containers join
    // or leave. Mount it directly unless --add-host requires a private copy.
    let hosts_source = if config.add_hosts.is_empty() {
        hosts_file.map(Path::to_path_buf)
    } else {
        let mut content = String::new();
        if let Some(hosts) = hosts_file {
            content.push_str(&fs::read_to_string(hosts).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot read generated hosts file {}: {error}",
                    hosts.display()
                ))
            })?);
        } else {
            content.push_str("# Generated by Vessel; do not edit.\n");
            content.push_str("127.0.0.1\tlocalhost\n");
            content.push_str("::1\tlocalhost\n");
        }
        for (hostname, ip) in &config.add_hosts {
            content.push_str(&format!("{ip}\t{hostname}\n"));
        }
        let hosts_path =
            paths::container_dir_for(&config.id, config.rootless.unwrap_or(false)).join("hosts");
        fs::write(&hosts_path, &content).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot write /etc/hosts for {}: {error}",
                config.id
            ))
        })?;
        Some(hosts_path)
    };
    if let Some(hosts_path) = hosts_source {
        extra_mounts.push(parse_mount(
            Path::new("/etc/hosts"),
            Some(hosts_path.as_path()),
            Some("bind"),
            &["bind".to_string(), "ro".to_string()],
        )?);
    }
    let mut bind_source_handles = Vec::new();
    for mount in &mut extra_mounts {
        if !mount.bind {
            continue;
        }
        let source = mount.source.as_deref().ok_or_else(|| {
            VesselError::InvalidArgument(format!(
                "bind mount {} has no source",
                mount.destination.display()
            ))
        })?;
        let (pinned_source, source_handle) = vessel_runtime::mounts::pin_bind_source(source)?;
        mount.source = Some(pinned_source);
        mount.bind_source_fd = Some(source_handle.as_raw_fd());
        bind_source_handles.push(source_handle);
    }

    let overlay = config.overlay_lowerdir.as_ref().map(|lower| OverlayMount {
        data_root: paths::data_root_for(config.rootless.unwrap_or(false)),
        lowerdirs: vec![lower.clone()],
        upperdir: paths::overlay_upper_for(&config.id, config.rootless.unwrap_or(false)),
        workdir: paths::overlay_work_for(&config.id, config.rootless.unwrap_or(false)),
        merged: config.rootfs.clone(),
    });

    let (secret_mounts, secret_handles) =
        build_secret_mounts(&config.secrets, config.rootless.unwrap_or(false))?;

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
        cgroup_prejoined: cgroup_path.is_some(),
        namespace_flags,
        // All bridge runs gate the payload until the supervisor has configured
        // the interface: rootful attaches a veth, rootless starts the usermode
        // network helper in the host namespace.
        netns_gate: config.network == NetworkMode::Bridge,
        netns_target,
        netns_target_fd,
        rootfs_propagation: None,
        overlay,
        mounts: MountPlan::Vessel,
        extra_mounts,
        secret_mounts,
        secret_handles,
        bind_source_handles,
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
        rootless,
        uid_map: rootless.then(|| rootless_id_map("uid", nix::unistd::Uid::current().as_raw())),
        gid_map: rootless.then(|| rootless_id_map("gid", nix::unistd::Gid::current().as_raw())),
        namespace_fd_pipe: None,
    })
}

/// Build a rootless map with container root mapped to the caller and, when
/// subordinate-ID configuration plus the setuid helper are available, map
/// container IDs 1..N to the caller's subordinate range.
fn rootless_id_map(kind: &str, host_id: u32) -> String {
    let (helper, subid_file) = match kind {
        "uid" => ("newuidmap", "/etc/subuid"),
        _ => ("newgidmap", "/etc/subgid"),
    };
    let Some(user) = passwd_name(host_id) else {
        return format!("0 {host_id} 1");
    };
    if !program_in_path(helper) {
        return format!("0 {host_id} 1");
    }
    let Ok(entries) = std::fs::read_to_string(subid_file) else {
        return format!("0 {host_id} 1");
    };
    for line in entries.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(start), Some(count)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if name != user {
            continue;
        }
        let (Ok(start), Ok(count)) = (start.parse::<u32>(), count.parse::<u32>()) else {
            continue;
        };
        if count == 0 || start.checked_add(count).is_none() {
            continue;
        }
        return format!("0 {host_id} 1\n1 {start} {count}");
    }
    format!("0 {host_id} 1")
}

fn passwd_name(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _password = fields.next()?;
        let user_id = fields.next()?;
        let _group_id = fields.next()?;
        (user_id.parse::<u32>().ok() == Some(uid)).then(|| name.to_string())
    })
}

fn program_in_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .map(|directory| directory.join(program))
        .any(|path| {
            std::fs::metadata(path)
                .map(|metadata| metadata.is_file())
                .unwrap_or(false)
        })
}

fn build_secret_mounts(
    secrets: &[SecretRef],
    rootless: bool,
) -> Result<(Vec<SecretMountSpec>, Vec<Arc<File>>), VesselError> {
    let mut mounts = Vec::new();
    let mut handles = Vec::new();
    for secret in secrets {
        let value = crate::secret::read(&secret.name, rootless)?;
        let name = CString::new(secret.name.as_bytes()).map_err(|_| {
            VesselError::InvalidArgument(format!(
                "secret name {:?} contains a NUL byte",
                secret.name
            ))
        })?;
        // A memfd keeps the value out of the filesystem and out of argv/env.
        // The descriptor is inherited by the setup child and closed on exec.
        // SAFETY: name is NUL-terminated; memfd_create only reads it.
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(VesselError::Filesystem(format!(
                "cannot create memory file for secret {}: {}",
                secret.name,
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: memfd_create returned a new descriptor on success.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(&value).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot store secret {} in memory: {error}",
                secret.name
            ))
        })?;
        file.seek(SeekFrom::Start(0)).map_err(|error| {
            VesselError::Filesystem(format!("cannot rewind secret {}: {error}", secret.name))
        })?;
        mounts.push(SecretMountSpec {
            target: secret.target.clone(),
            fd: file.as_raw_fd(),
        });
        handles.push(Arc::new(file));
    }
    Ok((mounts, handles))
}

fn validate_secret_refs(secrets: &[SecretRef]) -> Result<(), VesselError> {
    let mut targets = BTreeSet::new();
    for secret in secrets {
        validate_secret_name(&secret.name)?;
        if !secret.target.is_absolute() {
            return Err(VesselError::InvalidArgument(format!(
                "secret target {} must be an absolute path",
                secret.target.display()
            )));
        }
        let components: Vec<_> = secret.target.components().collect();
        if components.iter().any(|component| {
            !matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        }) {
            return Err(VesselError::InvalidArgument(format!(
                "secret target {} must not contain . or .. components",
                secret.target.display()
            )));
        }
        // The runtime mounts a tmpfs on the target's parent. Requiring at least
        // two parent components prevents that tmpfs from hiding a top-level
        // directory such as /run or /etc.
        if components.len() < 4 {
            return Err(VesselError::InvalidArgument(format!(
                "secret target {} must be below a directory, for example /run/secrets/{}",
                secret.target.display(),
                secret.name
            )));
        }
        for forbidden in ["/proc", "/sys", "/dev"] {
            if secret.target.starts_with(forbidden) {
                return Err(VesselError::InvalidArgument(format!(
                    "secret target {} is not allowed under {forbidden}",
                    secret.target.display()
                )));
            }
        }
        if !targets.insert(secret.target.clone()) {
            return Err(VesselError::InvalidArgument(format!(
                "two secrets use the same target {}",
                secret.target.display()
            )));
        }
        if !paths::secret_path(&secret.name).is_file() {
            return Err(VesselError::InvalidArgument(format!(
                "secret {} does not exist",
                secret.name
            )));
        }
    }
    Ok(())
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

fn validate_network_mode(
    network: &NetworkMode,
    network_name: Option<&str>,
    ports: &[PortMapping],
    rootless: bool,
) -> Result<(), VesselError> {
    if rootless && matches!(network, NetworkMode::Bridge) && network_name.is_some() {
        return Err(VesselError::Network(
            "rootless mode supports only the default bridge network; \
             user-defined networks are not available"
                .into(),
        ));
    }
    if matches!(
        network,
        NetworkMode::Host | NetworkMode::None | NetworkMode::Container(_)
    ) && !ports.is_empty()
    {
        return Err(VesselError::InvalidArgument(
            "published ports require bridge networking".into(),
        ));
    }
    if let NetworkMode::Container(target) = network {
        if target.is_empty() {
            return Err(VesselError::InvalidArgument(
                "container network mode requires a target container".into(),
            ));
        }
        if rootless {
            return Err(VesselError::Network(
                "container network mode is not available in rootless mode".into(),
            ));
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
    // Rootless port publishing is handled by the slirp4netns/pasta helper;
    // there is no host bridge address to proxy to.
    if config.rootless.unwrap_or(false) {
        return Ok(Vec::new());
    }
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

/// Builds the health runtime for a freshly started container.
fn health_runtime_for(config: &ContainerConfig, spec: &ContainerSpec) -> Option<HealthRuntime> {
    let health = config
        .health
        .as_ref()
        .filter(|health| !health.cmd.is_empty())?;
    let mut env = spec.env.clone();
    if !env.iter().any(|entry| entry.starts_with("PATH=")) {
        env.push(format!("PATH={DEFAULT_HEALTH_PATH}"));
    }
    Some(HealthRuntime::new(
        health.clone(),
        spec.exec_security(),
        spec.cwd.clone(),
        env,
    ))
}

fn apply_health_result(health: &mut HealthRuntime, success: bool) {
    if success {
        health.failures = 0;
        health.status = HealthStatus::Healthy;
    } else if health.started.elapsed() < health.config.start_period {
        health.status = HealthStatus::Starting;
    } else {
        health.failures = health.failures.saturating_add(1);
        if health.failures >= health.config.retries {
            health.status = HealthStatus::Unhealthy;
        } else if health.status != HealthStatus::Healthy {
            health.status = HealthStatus::Starting;
        }
    }
}

/// Runs a single health check in the container's namespaces.
fn spawn_health_check(
    init_pid: Option<i32>,
    health: &HealthConfig,
    exec_security: &security::ExecSecurity,
    cwd: &Path,
    env: &[String],
) -> Result<PendingHealth, VesselError> {
    let pid =
        init_pid.ok_or_else(|| VesselError::RuntimeSetup("container has no init PID".into()))?;

    let command = CString::new(health.cmd.join(" "))
        .map_err(|_| VesselError::InvalidArgument("health command contains a NUL byte".into()))?;
    let shell = CString::new("/bin/sh")
        .map_err(|_| VesselError::Internal("invalid health shell path".into()))?;
    let flag = CString::new("-c")
        .map_err(|_| VesselError::Internal("invalid health shell flag".into()))?;
    let argv = [
        shell.as_ptr(),
        flag.as_ptr(),
        command.as_ptr(),
        std::ptr::null(),
    ];

    let mut env_strings = env.to_vec();
    if !env_strings.iter().any(|entry| entry.starts_with("PATH=")) {
        env_strings.push(format!("PATH={DEFAULT_HEALTH_PATH}"));
    }
    let env_cstrings: Vec<CString> = env_strings
        .iter()
        .filter_map(|entry| CString::new(entry.as_str()).ok())
        .collect();
    let mut envp: Vec<*const libc::c_char> =
        env_cstrings.iter().map(|entry| entry.as_ptr()).collect();
    envp.push(std::ptr::null());

    let deadline = Instant::now() + health.timeout;
    let (read_fd, write_fd) = nix::unistd::pipe()?;
    // SAFETY: fork is safe here because the shim and foreground CLI are
    // single-threaded; both branches are handled immediately and the child
    // never returns to Rust code after the final exec/_exit.
    let fork_result = unsafe { nix::unistd::fork() }
        .map_err(|error| VesselError::RuntimeSetup(format!("cannot fork health check: {error}")))?;
    let child = match fork_result {
        ForkResult::Parent { child } => child,
        ForkResult::Child => {
            // Own process group so a timeout can kill the command and any
            // children it spawned, not just the intermediate waiter.
            // SAFETY: setpgid only takes integer arguments.
            unsafe { libc::setpgid(0, 0) };
            // SAFETY: all descriptors are live in this child.
            unsafe {
                libc::close(read_fd.as_raw_fd());
                libc::dup2(write_fd.as_raw_fd(), 1);
                libc::dup2(write_fd.as_raw_fd(), 2);
                libc::close(write_fd.as_raw_fd());
            }

            if let Err(error) = join_namespaces(pid) {
                child_report(125, &format!("health check: {error}"));
            }

            // setns(CLONE_NEWPID) only changes the PID namespace for future
            // children. Fork once more so the executed command is actually a
            // member of the container PID namespace; this intermediate child
            // only reaps and forwards the status.
            // SAFETY: this child is single-threaded and immediately handles
            // both branches.
            match unsafe { nix::unistd::fork() } {
                Ok(ForkResult::Parent { child: grandchild }) => {
                    let code = loop {
                        match waitpid(grandchild, None) {
                            Ok(WaitStatus::Exited(_, code)) => break code,
                            Ok(WaitStatus::Signaled(_, signal, _)) => break 128 + signal as i32,
                            Ok(_) => continue,
                            Err(Errno::EINTR) => continue,
                            Err(_) => break 125,
                        }
                    };
                    // SAFETY: _exit terminates a post-fork child without
                    // running destructors that could touch shared state.
                    unsafe { libc::_exit(code) };
                }
                Ok(ForkResult::Child) => {
                    if let Err(error) = std::env::set_current_dir(cwd) {
                        child_report(
                            125,
                            &format!("health check: cannot change to {}: {error}", cwd.display()),
                        );
                    }
                    if let Err(error) = security::apply_exec(exec_security) {
                        child_report(126, &format!("health check: {error}"));
                    }
                    // Mark inherited descriptors close-on-exec so the health
                    // command cannot use the shim control socket or secret
                    // memfds. Old kernels without close_range simply keep the
                    // descriptors; every one Vessel opens is already CLOEXEC.
                    // SAFETY: close_range only takes integer arguments.
                    unsafe {
                        libc::syscall(
                            libc::SYS_close_range,
                            3_u32,
                            libc::c_uint::MAX,
                            4_u32, // CLOSE_RANGE_CLOEXEC
                        );
                    }
                    // SAFETY: every pointer is NUL-terminated and remains live
                    // for this call; execve does not retain them on success.
                    unsafe {
                        libc::execve(shell.as_ptr(), argv.as_ptr(), envp.as_ptr());
                    }
                    child_report(
                        127,
                        &format!(
                            "health check: cannot execute /bin/sh: {}",
                            std::io::Error::last_os_error()
                        ),
                    );
                }
                Err(error) => {
                    child_report(
                        125,
                        &format!("health check: cannot enter the container PID namespace: {error}"),
                    );
                }
            }
        }
    };

    drop(write_fd);
    // Poll reads without blocking the shim loop.
    // SAFETY: fcntl operates on the owned pipe descriptor.
    let flags = unsafe { libc::fcntl(read_fd.as_raw_fd(), libc::F_GETFL) };
    // SAFETY: fcntl changes flags on this valid owned descriptor.
    let set_flags = if flags >= 0 {
        // SAFETY: read_fd remains owned and valid for this call.
        unsafe { libc::fcntl(read_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
    } else {
        -1
    };
    if set_flags < 0 {
        // SAFETY: the child established its own process group.
        unsafe {
            libc::kill(-child.as_raw(), libc::SIGKILL);
        }
        // SAFETY: child is the health worker pid created just above.
        unsafe {
            libc::kill(child.as_raw(), libc::SIGKILL);
        }
        let _ = waitpid(child, None);
        return Err(VesselError::RuntimeSetup(format!(
            "cannot make health output nonblocking: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(PendingHealth {
        pid: child,
        output_fd: read_fd,
        deadline,
        output: Vec::new(),
    })
}

/// Reports a health-check setup error from a post-fork child and exits.
fn child_report(code: i32, message: &str) -> ! {
    // SAFETY: fd 2 is the captured health-check pipe in the child and write
    // does not retain the buffer after returning.
    unsafe {
        libc::write(2, message.as_ptr().cast(), message.len());
    }
    // SAFETY: _exit is async-signal-safe and terminates only this child.
    unsafe { libc::_exit(code) }
}

/// Trims and bounds health-check output before it enters state or the event
/// log. Container output is untrusted data and can be arbitrarily large.
fn truncate_health_output(output: &str) -> Option<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_HEALTH_OUTPUT {
        return Some(trimmed.to_string());
    }
    let mut end = MAX_HEALTH_OUTPUT;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}\n[output truncated]", &trimmed[..end]))
}

/// Result of a health check execution.
struct HealthCheckResult {
    success: bool,
    exit_code: i32,
    output: String,
}

/// Joins the container's namespaces for health check execution.
fn join_namespaces(pid: i32) -> Result<(), VesselError> {
    for (namespace, flag) in [
        ("net", libc::CLONE_NEWNET),
        ("uts", libc::CLONE_NEWUTS),
        ("ipc", libc::CLONE_NEWIPC),
        ("pid", libc::CLONE_NEWPID),
        ("mnt", libc::CLONE_NEWNS),
    ] {
        let path = match CString::new(format!("/proc/{pid}/ns/{namespace}")) {
            Ok(path) => path,
            Err(_) => {
                return Err(VesselError::RuntimeSetup(
                    "namespace path contains a NUL byte".into(),
                ))
            }
        };
        // SAFETY: path is NUL-terminated and open does not retain the pointer.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(VesselError::RuntimeSetup(format!(
                "cannot open {namespace} namespace: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: fd is a live descriptor owned by this call and setns does not
        // take ownership.
        let result = unsafe { libc::setns(fd, flag) };
        let error = std::io::Error::last_os_error();
        // SAFETY: close the descriptor we just opened.
        unsafe { libc::close(fd) };
        if result != 0 {
            return Err(VesselError::RuntimeSetup(format!(
                "cannot join {namespace} namespace: {error}"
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
            secrets: Vec::new(),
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
            log_driver: None,
            stop_signal: None,
            stop_timeout: None,
            creator_uid: None,
            creator_gid: None,
            rootless: None,
            overlay_lowerdir: None,
            runtime_handler_binary: None,
            runtime_handler_root: None,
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
    fn container_network_rejects_unsupported_combinations() {
        let port = PortMapping {
            host_ip: None,
            host_port: 8080,
            container_port: 80,
            protocol: Default::default(),
        };
        assert!(matches!(
            validate_network_mode(
                &NetworkMode::Container("target".into()),
                None,
                std::slice::from_ref(&port),
                false
            ),
            Err(VesselError::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_network_mode(&NetworkMode::Container("target".into()), None, &[], true),
            Err(VesselError::Network(_))
        ));
        assert!(matches!(
            validate_network_mode(&NetworkMode::Container(String::new()), None, &[], false),
            Err(VesselError::InvalidArgument(_))
        ));
        assert!(
            validate_network_mode(&NetworkMode::Container("target".into()), None, &[], false)
                .is_ok()
        );
        assert!(validate_network_mode(
            &NetworkMode::Bridge,
            None,
            std::slice::from_ref(&port),
            true
        )
        .is_ok());
        assert!(matches!(
            validate_network_mode(&NetworkMode::Bridge, Some("mynet"), &[], true),
            Err(VesselError::Network(_))
        ));
    }

    #[test]
    fn nested_container_network_detects_host_namespace_sharing() {
        let (engine, root) = engine();
        let host_id = "1".repeat(64);
        let joined_id = "2".repeat(64);
        let mut host = config(&host_id, "host-network");
        host.network = NetworkMode::Host;
        engine
            .store()
            .create(&host, &ContainerState::created())
            .unwrap();
        let mut joined = config(&joined_id, "joined-network");
        joined.network = NetworkMode::Container(host_id);
        engine
            .store()
            .create(&joined, &ContainerState::created())
            .unwrap();
        let joined = engine.store().find(&joined_id).unwrap();

        assert!(engine.network_uses_host(&joined));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn network_join_rejects_a_non_running_target() {
        let (engine, root) = engine();
        let id = "3".repeat(64);
        engine
            .store()
            .create(&config(&id, "stopped"), &ContainerState::created())
            .unwrap();
        let target = engine.store().find(&id).unwrap();

        let error = engine.open_netns_target(&target).err().unwrap();
        assert_eq!(error.code(), "E_CONTAINER_NOT_RUNNING");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shim_run_request_preserves_the_daemon_validated_principal() {
        let principal =
            Principal::from_peercred(1000, 1000, "developer".to_string(), None, None).unwrap();
        let options: RunOptions = serde_json::from_value(serde_json::json!({
            "image": "alpine",
            "principal": principal,
        }))
        .unwrap();
        let persisted = serde_json::to_value(&options).unwrap();
        let decoded: RunOptions = serde_json::from_value(persisted).unwrap();

        assert_eq!(decoded.principal.unwrap().uid, 1000);
    }

    #[test]
    fn user_specs_round_trip() {
        let user = parse_user_spec(Some("1000:1000")).unwrap().unwrap();
        assert_eq!(user.uid, 1000);
        assert_eq!(user.gid, 1000);
        assert!(parse_user_spec(Some("1000")).is_err());
        assert!(parse_user_spec(None).unwrap().is_none());
    }

    #[test]
    fn checkpoint_and_restore_round_trip() {
        let (engine, root) = engine();
        std::env::set_var("VESSEL_ROOT", &root);
        let id = "c".repeat(64);
        let mut cfg = config(&id, "checkpointed");
        cfg.rootless = Some(false);
        engine
            .store()
            .create(&cfg, &ContainerState::running(1, Some(0), now_unix()))
            .unwrap();
        let rootless = cfg.rootless.unwrap_or(false);
        let upperdir = paths::overlay_upper_for(&id, rootless);
        std::fs::create_dir_all(&upperdir).unwrap();
        std::fs::write(upperdir.join("hello.txt"), "world").unwrap();

        let bundle = root.join("bundle");
        engine.checkpoint(&id, &bundle).unwrap();
        assert!(bundle.join("config.json").is_file());
        assert!(bundle.join("state.json").is_file());
        assert!(bundle.join("rootfs/hello.txt").is_file());
        let state: ContainerState =
            serde_json::from_slice(&std::fs::read(bundle.join("state.json")).unwrap()).unwrap();
        assert_eq!(state.status, ContainerStatus::Checkpointed);

        let restored = engine
            .restore(
                &bundle,
                RestoreOptions {
                    name: Some("restored".into()),
                },
            )
            .unwrap();
        assert_eq!(restored.name, "restored");
        assert_ne!(restored.id, id);
        assert_eq!(restored.state.status, ContainerStatus::Checkpointed);
        let new_upper = paths::overlay_upper_for(&restored.id, rootless);
        assert!(new_upper.join("hello.txt").is_file());
        let contents = std::fs::read_to_string(new_upper.join("hello.txt")).unwrap();
        assert_eq!(contents, "world");

        std::env::remove_var("VESSEL_ROOT");
        std::fs::remove_dir_all(root).unwrap();
    }
}
