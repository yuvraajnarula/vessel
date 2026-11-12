//! Serializable container records written to `config.json` and `state.json`.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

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
}

impl ContainerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerStatus::Created => "created",
            ContainerStatus::Running => "running",
            ContainerStatus::Exited => "exited",
            ContainerStatus::Dead => "dead",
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
}

/// Mutable lifecycle data. Every update replaces the file atomically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerState {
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
}

impl ContainerState {
    pub fn created() -> Self {
        ContainerState {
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
        }
    }

    pub fn running(pid: i32, pid_start_time: Option<u64>, started_at: u64) -> Self {
        ContainerState {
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
