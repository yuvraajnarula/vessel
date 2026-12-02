//! Serializable container records written to `config.json` and `state.json`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::VesselError;

/// Lifecycle states from the roadmap. `dead` means the runtime lost track of a
/// process it had recorded as running; `exited` means the runtime observed the
/// exit and recorded a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerStatus {
    Created,
    Running,
    Exited,
    Dead,
    Checkpointed,
}

impl ContainerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerStatus::Created => "created",
            ContainerStatus::Running => "running",
            ContainerStatus::Exited => "exited",
            ContainerStatus::Dead => "dead",
            ContainerStatus::Checkpointed => "checkpointed",
        }
    }
}

impl fmt::Display for ContainerStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Limits resolved from CLI flags and stored with the container so state can be
/// inspected without re-parsing user input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max: Option<u64>,
    /// Swap-only limit (`memory.swap.max`). `None` means unlimited; a memory
    /// limit defaults this to zero so OOM behaviour is deterministic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_swap_max: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota: Option<u64>,
    #[serde(default = "default_cpu_period")]
    pub cpu_period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,
}

fn default_cpu_period() -> u64 {
    100_000
}

impl Default for CgroupLimits {
    fn default() -> Self {
        CgroupLimits {
            memory_max: None,
            memory_swap_max: None,
            cpu_quota: None,
            cpu_period: default_cpu_period(),
            pids_max: None,
        }
    }
}

impl CgroupLimits {
    /// Validates already-parsed flag values. `memory_swap` follows Docker's
    /// meaning: it includes memory, so the kernel's swap-only limit is the
    /// difference. The outer `Option` records whether the flag was given; the
    /// inner `None` is `--memory-swap -1` (unlimited).
    ///
    /// When `--memory` is set without `--memory-swap`, swap is disabled
    /// (`memory.swap.max=0`). See ADR 0006: a memory limit must reliably OOM
    /// instead of silently spilling into host swap.
    pub fn from_values(
        memory: Option<u64>,
        memory_swap: Option<Option<u64>>,
        cpus: Option<(u64, u64)>,
        pids: Option<u64>,
    ) -> Result<Self, crate::error::VesselError> {
        if memory_swap.is_some() && memory.is_none() {
            return Err(crate::error::VesselError::InvalidArgument(
                "--memory-swap requires --memory".into(),
            ));
        }
        let memory_swap_max = match (memory, memory_swap) {
            (Some(memory), Some(Some(swap))) if swap < memory => {
                return Err(crate::error::VesselError::InvalidArgument(format!(
                    "--memory-swap ({swap}) must be greater than or equal to --memory ({memory})"
                )))
            }
            (Some(memory), Some(Some(swap))) => Some(swap - memory),
            (Some(_), Some(None)) => None,
            (Some(_), None) => Some(0),
            (None, _) => None,
        };
        let (cpu_quota, cpu_period) = match cpus {
            Some((quota, period)) => (Some(quota), period),
            None => (None, default_cpu_period()),
        };
        Ok(CgroupLimits {
            memory_max: memory,
            memory_swap_max,
            cpu_quota,
            cpu_period,
            pids_max: pids,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_is_the_difference_from_memory() {
        let limits = CgroupLimits::from_values(Some(64), Some(Some(128)), None, None).unwrap();
        assert_eq!(limits.memory_swap_max, Some(64));
        assert!(CgroupLimits::from_values(None, Some(Some(64)), None, None).is_err());
        assert!(CgroupLimits::from_values(Some(128), Some(Some(64)), None, None).is_err());
    }

    #[test]
    fn memory_limit_disables_swap_by_default() {
        let limits = CgroupLimits::from_values(Some(32), None, None, None).unwrap();
        assert_eq!(limits.memory_max, Some(32));
        assert_eq!(limits.memory_swap_max, Some(0));

        let unlimited = CgroupLimits::from_values(Some(32), Some(None), None, None).unwrap();
        assert_eq!(unlimited.memory_swap_max, None);
    }

    #[test]
    fn restart_policy_grammar_and_decisions() {
        let always = RestartPolicy::parse("always").unwrap();
        assert_eq!(always.mode, RestartMode::Always);
        assert!(always.should_restart(Some(0), false, 3));
        assert!(!always.should_restart(Some(0), true, 0));

        let on_failure = RestartPolicy::parse("on-failure:2").unwrap();
        assert!(on_failure.should_restart(Some(1), false, 1));
        assert!(!on_failure.should_restart(Some(0), false, 1));
        assert!(!on_failure.should_restart(Some(1), false, 2));

        let no = RestartPolicy::default();
        assert_eq!(no.mode, RestartMode::No);
        assert!(!no.should_restart(Some(1), false, 0));
        assert!(RestartPolicy::parse("sometimes").is_err());
        assert!(RestartPolicy::parse("always:2").is_err());
    }

    #[test]
    fn cpus_become_quota() {
        let limits = CgroupLimits::from_values(None, None, Some((50_000, 100_000)), None).unwrap();
        assert_eq!(limits.cpu_quota, Some(50_000));
        assert_eq!(limits.cpu_period, 100_000);
    }
}

/// Where the seccomp filter comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum SeccompPolicy {
    /// Vessel's vendored copy of Docker's default profile.
    #[default]
    Default,
    /// No seccomp filter at all.
    Unconfined,
    /// A Docker/OCI seccomp JSON profile on the host.
    Profile { path: PathBuf },
}

/// Security settings resolved from CLI flags and stored with the container so
/// `inspect` reflects what actually ran. Defaults are deliberately restrictive:
/// no new privileges, Docker's 14 capabilities and the default seccomp profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerSecurity {
    /// Effective capability names (without the `CAP_` prefix).
    #[serde(default = "default_capabilities")]
    pub capabilities: Vec<String>,
    #[serde(default = "default_true")]
    pub no_new_privs: bool,
    #[serde(default)]
    pub seccomp: SeccompPolicy,
    #[serde(default)]
    pub read_only_rootfs: bool,
    #[serde(default)]
    pub landlock: bool,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub time_namespace: bool,
}

fn default_capabilities() -> Vec<String> {
    crate::caps::DEFAULT_CAPABILITIES
        .iter()
        .map(|name| (*name).to_string())
        .collect()
}

fn default_true() -> bool {
    true
}

impl Default for ContainerSecurity {
    fn default() -> Self {
        ContainerSecurity {
            capabilities: default_capabilities(),
            no_new_privs: true,
            seccomp: SeccompPolicy::Default,
            read_only_rootfs: false,
            landlock: false,
            privileged: false,
            time_namespace: false,
        }
    }
}

/// Restart behaviour after the container process exits (roadmap 5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RestartMode {
    #[default]
    No,
    OnFailure,
    Always,
    UnlessStopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RestartPolicy {
    #[serde(default)]
    pub mode: RestartMode,
    /// `on-failure:N`: give up after N restarts. `None` means unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<u32>,
}

impl RestartPolicy {
    /// Parses Docker's `--restart` grammar: `no`, `on-failure[:max]`,
    /// `always` and `unless-stopped`.
    pub fn parse(value: &str) -> Result<Self, crate::error::VesselError> {
        let (mode, maximum) = match value.split_once(':') {
            Some((mode, maximum)) => (mode, Some(maximum)),
            None => (value, None),
        };
        let mode = match mode {
            "no" => RestartMode::No,
            "always" => RestartMode::Always,
            "unless-stopped" => RestartMode::UnlessStopped,
            "on-failure" => RestartMode::OnFailure,
            other => {
                return Err(crate::error::VesselError::InvalidArgument(format!(
                    "unknown restart policy {other:?}; expected no, always, unless-stopped or on-failure[:max]"
                )))
            }
        };
        let maximum = match maximum {
            None => None,
            Some(raw) => {
                if mode != RestartMode::OnFailure {
                    return Err(crate::error::VesselError::InvalidArgument(
                        "a restart maximum is only valid for on-failure".into(),
                    ));
                }
                let parsed = raw.parse::<u32>().map_err(|_| {
                    crate::error::VesselError::InvalidArgument(format!(
                        "invalid restart maximum {raw:?}"
                    ))
                })?;
                Some(parsed)
            }
        };
        Ok(RestartPolicy { mode, maximum })
    }

    /// Decides whether a freshly exited container should be restarted.
    /// `attempts` is the number of consecutive restarts already made and
    /// `stopped_by_user` records an explicit stop/kill from the API.
    pub fn should_restart(
        &self,
        exit_code: Option<i32>,
        stopped_by_user: bool,
        attempts: u32,
    ) -> bool {
        if stopped_by_user {
            return false;
        }
        match self.mode {
            RestartMode::No => false,
            RestartMode::Always => true,
            RestartMode::UnlessStopped => true,
            RestartMode::OnFailure => {
                let failed = exit_code.map(|code| code != 0).unwrap_or(true);
                failed && self.maximum.map(|max| attempts < max).unwrap_or(true)
            }
        }
    }
}

/// Network setup for a container. `bridge` gets a veth and IPAM allocation;
/// `none` gets an isolated namespace with loopback only. `host` shares the host
/// namespace and is policy-gated. `container:<id>` joins a running container's
/// namespace; it is currently supported in rootful mode only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    #[default]
    Bridge,
    Host,
    None,
    Container(String),
}

/// Mount requested for a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Mount {
    /// Bind-mount a host path or a named volume.
    Bind {
        /// Host path for a bind mount, or the volume name for a named volume.
        source: String,
        destination: PathBuf,
        #[serde(default)]
        read_only: bool,
        /// Named volumes live under the data root and are not subject to host
        /// bind-mount policy checks.
        #[serde(default)]
        named: bool,
    },
    /// Mount a tmpfs at `destination`.
    Tmpfs {
        destination: PathBuf,
        /// Mount options such as `size=64m,mode=1777`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        options: Option<String>,
    },
}

impl Mount {
    pub fn bind(source: impl Into<String>, destination: PathBuf, read_only: bool) -> Self {
        Mount::Bind {
            source: source.into(),
            destination,
            read_only,
            named: false,
        }
    }

    pub fn named_volume(name: impl Into<String>, destination: PathBuf, read_only: bool) -> Self {
        Mount::Bind {
            source: name.into(),
            destination,
            read_only,
            named: true,
        }
    }

    pub fn tmpfs(destination: PathBuf, options: Option<String>) -> Self {
        Mount::Tmpfs {
            destination,
            options,
        }
    }

    pub fn destination(&self) -> &PathBuf {
        match self {
            Mount::Bind { destination, .. } | Mount::Tmpfs { destination, .. } => destination,
        }
    }
}

/// A secret mounted into the container. Only the name and target are stored;
/// the value is read from the root-only secret store at start time and written
/// into a read-only tmpfs inside the container. It never enters `config.json`,
/// `state.json`, the environment, inspect/context output or Vessel's logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    /// Secret name in the root-only store.
    pub name: String,
    /// Absolute path inside the container.
    pub target: PathBuf,
}

impl SecretRef {
    /// Returns the default target for a secret name.
    pub fn default_target(name: &str) -> PathBuf {
        PathBuf::from("/run/secrets").join(name)
    }
}

/// Backwards-compatible alias; prefer [`Mount`].
pub type BindMount = Mount;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PortProtocol {
    #[default]
    Tcp,
    Udp,
}

/// A published port: `[ip:]host:container[/proto]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    /// `None` binds every host address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    pub host_port: u16,
    pub container_port: u16,
    #[serde(default)]
    pub protocol: PortProtocol,
}

/// A process resource limit from `--ulimit`, for example `nofile=1024:2048`.
/// When only one value is given it applies to both the soft and hard limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UlimitSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard: Option<u64>,
}

/// Health check configuration. Mirrors Docker's `--health-*` flags so the
/// daemon can run periodic checks and report the result without the user
/// polling the container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthConfig {
    /// Command to run for the check. An empty vec means no health check.
    #[serde(default)]
    pub cmd: Vec<String>,
    /// Interval between checks.
    #[serde(default = "default_health_interval")]
    pub interval: Duration,
    /// Timeout for a single check run.
    #[serde(default = "default_health_timeout")]
    pub timeout: Duration,
    /// Consecutive failures before the container is marked unhealthy.
    #[serde(default = "default_health_retries")]
    pub retries: u32,
    /// Grace period after start before failures count toward `retries`.
    #[serde(default)]
    pub start_period: Duration,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            cmd: Vec::new(),
            interval: default_health_interval(),
            timeout: default_health_timeout(),
            retries: default_health_retries(),
            start_period: Duration::ZERO,
        }
    }
}

fn default_health_interval() -> Duration {
    Duration::from_secs(30)
}

fn default_health_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_health_retries() -> u32 {
    3
}

impl HealthConfig {
    /// Returns `true` when every field is empty/zero, i.e. no health check.
    pub fn is_empty(&self) -> bool {
        self.cmd.is_empty()
            && self.interval.is_zero()
            && self.timeout.is_zero()
            && self.retries == 0
            && self.start_period.is_zero()
    }

    /// Rejects configurations that would never make progress or could not be
    /// executed safely. Called before a container record is created so a bad
    /// flag does not leave a dead container behind.
    pub fn validate(&self) -> Result<(), VesselError> {
        if self.cmd.is_empty() {
            return Ok(());
        }
        if self.interval.is_zero() {
            return Err(VesselError::InvalidArgument(
                "health interval must be greater than zero".into(),
            ));
        }
        if self.timeout.is_zero() {
            return Err(VesselError::InvalidArgument(
                "health timeout must be greater than zero".into(),
            ));
        }
        if self.retries == 0 {
            return Err(VesselError::InvalidArgument(
                "health retries must be at least 1".into(),
            ));
        }
        if self.cmd.iter().any(|part| part.is_empty()) {
            return Err(VesselError::InvalidArgument(
                "health command contains an empty argument".into(),
            ));
        }
        if self.cmd.iter().any(|part| part.contains('\0')) {
            return Err(VesselError::InvalidArgument(
                "health command contains a NUL byte".into(),
            ));
        }
        let length: usize = self.cmd.iter().map(String::len).sum();
        if length > 64 * 1024 {
            return Err(VesselError::InvalidArgument(
                "health command is longer than 64 KiB".into(),
            ));
        }
        Ok(())
    }
}

/// Health status reported by the daemon and persisted in `state.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    /// The container just started and is inside its start-period grace.
    #[default]
    Starting,
    /// The last check passed (or failures are still within retries).
    Healthy,
    /// `retries` consecutive checks failed.
    Unhealthy,
}

impl HealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            HealthStatus::Starting => "starting",
            HealthStatus::Healthy => "healthy",
            HealthStatus::Unhealthy => "unhealthy",
        }
    }
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Immutable configuration written once when the container is created.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerConfig {
    pub id: String,
    pub name: String,
    pub image: String,
    pub rootfs: PathBuf,
    pub command: Vec<String>,
    /// Resolved manifest digest when the image came from the content store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Environment entries passed to the container, after merging image config
    /// with `-e` flags. The runtime still adds its safe default PATH entries.
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub hostname: String,
    pub no_init: bool,
    pub remove_on_exit: bool,
    /// Unix seconds.
    pub created_at: u64,
    #[serde(default)]
    pub limits: CgroupLimits,
    #[serde(default)]
    pub security: ContainerSecurity,
    #[serde(default)]
    pub restart: RestartPolicy,
    /// Allocate a PTY as the container console (required for `attach`).
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub network: NetworkMode,
    /// User-defined network name. `None` means the default bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// Secrets mounted into the container (names and targets only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretRef>,
    /// Ports published to the host.
    #[serde(default)]
    pub ports: Vec<PortMapping>,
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
    /// Container log driver. `None` means the default `json-file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_driver: Option<String>,
    /// Signal to send on stop (default SIGTERM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_signal: Option<String>,
    /// Seconds to wait after the stop signal before SIGKILL (default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_timeout: Option<u64>,
    /// Agent/user metadata, filterable in `ps`, `events` and `logs`.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// UID of the principal who created this container (for ownership scoping).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_uid: Option<u32>,
    /// GID of the principal who created this container (for ownership scoping).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_gid: Option<u32>,
    /// Rootless mode: run container in user namespace without root privileges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootless: Option<bool>,
    /// Read-only lower layer for a storage-backed image. `None` means the
    /// legacy hand-extracted rootfs is used directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_lowerdir: Option<PathBuf>,
    /// Opt-in external OCI runtime handler. Default None preserves the native
    /// Vessel runtime path. These fields are written with the immutable
    /// container record so a daemon restart can reconstruct the handler.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_handler_binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_handler_root: Option<PathBuf>,
}

/// Mutable lifecycle data. Every update replaces the file atomically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerState {
    /// Schema version for the state file. Older files are migrated by
    /// [`ContainerState::migrate`] before use.
    #[serde(default = "ContainerState::default_schema_version")]
    pub schema_version: u32,
    pub status: ContainerStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    /// `/proc/<pid>/stat` field 22, used to detect PID reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_start_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default)]
    pub oom_killed: bool,
    /// Coarse machine-readable reason: `exited`, `signaled`, `oom`,
    /// `runtime_error` or `stopped_by_user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Human-readable detail for a failure or reconciliation decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
    /// Number of automatic restarts since the container was created.
    #[serde(default)]
    pub restart_count: u32,
    /// Stable error code when setup failed (`E_*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Current health check status. `None` means no health check is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthStatus>,
    /// Number of health checks that have run.
    #[serde(default)]
    pub health_check_count: u64,
    /// Number of consecutive health check failures.
    #[serde(default)]
    pub health_consecutive_failures: u32,
    /// Unix seconds of the last completed health check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_last_check: Option<u64>,
    /// Exit code of the last health check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_last_exit_code: Option<i32>,
    /// Truncated output of the last health check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_last_output: Option<String>,
}

impl ContainerState {
    pub fn created() -> Self {
        ContainerState {
            schema_version: Self::SCHEMA_VERSION,
            status: ContainerStatus::Created,
            pid: None,
            pid_start_time: None,
            exit_code: None,
            signal: None,
            oom_killed: false,
            reason: None,
            reason_detail: None,
            started_at: None,
            finished_at: None,
            restart_count: 0,
            error_code: None,
            health: None,
            health_check_count: 0,
            health_consecutive_failures: 0,
            health_last_check: None,
            health_last_exit_code: None,
            health_last_output: None,
        }
    }

    pub fn running(pid: i32, pid_start_time: Option<u64>, started_at: u64) -> Self {
        ContainerState {
            schema_version: Self::SCHEMA_VERSION,
            status: ContainerStatus::Running,
            pid: Some(pid),
            pid_start_time,
            exit_code: None,
            signal: None,
            oom_killed: false,
            reason: None,
            reason_detail: None,
            started_at: Some(started_at),
            finished_at: None,
            restart_count: 0,
            error_code: None,
            health: None,
            health_check_count: 0,
            health_consecutive_failures: 0,
            health_last_check: None,
            health_last_exit_code: None,
            health_last_output: None,
        }
    }

    /// Current schema version. Files written with an older version are
    /// migrated by [`ContainerState::migrate`]; a newer version means a newer
    /// Vessel wrote them and the caller must refuse to operate.
    const SCHEMA_VERSION: u32 = 1;

    fn default_schema_version() -> u32 {
        Self::SCHEMA_VERSION
    }

    /// Migrates a deserialized state to the current schema version. Returns
    /// `Ok(state)` on success or `Err` if the file is from a future version.
    pub fn migrate(mut self) -> Result<Self, VesselError> {
        match self.schema_version {
            0 => {
                // Version 0 predates the schema_version field. Treat the
                // deserialized state as version 1 (all fields were optional
                // with `#[serde(default)]` so missing values are already
                // filled in).
                self.schema_version = Self::SCHEMA_VERSION;
                Ok(self)
            }
            v if v <= Self::SCHEMA_VERSION => {
                self.schema_version = Self::SCHEMA_VERSION;
                Ok(self)
            }
            other => Err(VesselError::InvalidArgument(format!(
                "container state schema version {other} is newer than supported ({})",
                Self::SCHEMA_VERSION
            ))),
        }
    }
}

/// A container as returned by `ps` and `inspect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub config: ContainerConfig,
    pub state: ContainerState,
}

impl Container {
    pub fn new(config: ContainerConfig, state: ContainerState) -> Self {
        Container {
            id: config.id.clone(),
            name: config.name.clone(),
            config,
            state,
        }
    }
}

#[cfg(test)]
mod phase8_config_tests {
    use super::*;

    #[test]
    fn health_config_validation_rejects_zero_values() {
        let mut health = HealthConfig {
            cmd: vec!["true".into()],
            ..HealthConfig::default()
        };
        assert!(health.validate().is_ok());
        health.interval = Duration::ZERO;
        assert!(health.validate().is_err());
        health.interval = Duration::from_secs(1);
        health.timeout = Duration::ZERO;
        assert!(health.validate().is_err());
        health.timeout = Duration::from_secs(1);
        health.retries = 0;
        assert!(health.validate().is_err());
        health.retries = 1;
        health.cmd = vec!["".into()];
        assert!(health.validate().is_err());
        health.cmd = vec!["true".into()];
        assert!(health.validate().is_ok());
    }

    #[test]
    fn secret_target_defaults_under_run_secrets() {
        assert_eq!(
            SecretRef::default_target("token"),
            PathBuf::from("/run/secrets/token")
        );
    }
}
