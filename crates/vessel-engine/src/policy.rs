//! Policy enforcement at the engine boundary.

use std::fs;
use std::sync::{Arc, Mutex, OnceLock};

use vessel_core::config::{ContainerSecurity, Mount, NetworkMode};
use vessel_core::error::VesselError;
use vessel_core::paths;
use vessel_core::policy::{PolicyConfig, Principal, Profile};
use vessel_core::time;

/// Policy evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny { rule: String },
}

/// In-memory policy cache with audit log.
pub struct PolicyEngine {
    config: PolicyConfig,
    audit_seq: Mutex<u64>,
    audit_log: Arc<Mutex<Vec<vessel_core::policy::AuditEntry>>>,
}

impl PolicyEngine {
    /// Creates a new policy engine, loading from /etc/vessel/policy.toml.
    pub fn new() -> Result<Self, VesselError> {
        let config = PolicyConfig::load()?;
        Ok(PolicyEngine {
            config,
            audit_seq: Mutex::new(0),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Returns the global policy engine instance (singleton).
    pub fn global() -> &'static PolicyEngine {
        static INSTANCE: OnceLock<PolicyEngine> = OnceLock::new();
        INSTANCE.get_or_init(|| PolicyEngine::new().expect("failed to load policy"))
    }

    /// Resolves the profile for a principal.
    pub fn resolve_profile(&self, principal: &Principal) -> Profile {
        self.config.get_profile(&principal.profile)
    }

    /// Resolves the profile name for a given UID/GID.
    pub fn resolve_profile_name(&self, uid: u32, gid: u32) -> &str {
        self.config.resolve_profile(uid, gid)
    }

    /// Checks if a container create request is allowed.
    pub fn check_create(
        &self,
        principal: &Principal,
        security: &ContainerSecurity,
        network: &NetworkMode,
        mounts: &[Mount],
        limits: &vessel_core::config::CgroupLimits,
        image: &str,
    ) -> PolicyDecision {
        let profile = self.resolve_profile(principal);

        // Check privileged
        if security.privileged && !profile.allow_privileged {
            return PolicyDecision::Deny {
                rule: "allow_privileged".to_string(),
            };
        }

        // Check host network
        if matches!(network, NetworkMode::Host) && !profile.allow_host_network {
            return PolicyDecision::Deny {
                rule: "allow_host_network".to_string(),
            };
        }

        // Check bind mounts
        for mount in mounts {
            if let Mount::Bind { source, named, .. } = mount {
                if !named && !self.is_bind_allowed(&profile, source) {
                    return PolicyDecision::Deny {
                        rule: format!("allowed_bind_mounts:{}", source),
                    };
                }
            }
        }

        // Check image against allowed patterns
        if !self.is_image_allowed(&profile, image) {
            return PolicyDecision::Deny {
                rule: format!("allowed_images:{}", image),
            };
        }

        // Check resource ceilings
        if let Some(max_memory) = profile.max_memory {
            if limits.memory_max.map(|m| m > max_memory).unwrap_or(false) {
                return PolicyDecision::Deny {
                    rule: "max_memory".to_string(),
                };
            }
        }
        if let Some(max_cpus) = profile.max_cpus.as_ref() {
            let max_cpus_val = max_cpus.parse::<f64>().unwrap_or(f64::MAX);
            let cpu_limit = limits
                .cpu_quota
                .map(|q| q as f64 / limits.cpu_period as f64);
            if cpu_limit.map(|c| c > max_cpus_val).unwrap_or(false) {
                return PolicyDecision::Deny {
                    rule: "max_cpus".to_string(),
                };
            }
        }
        if let Some(max_pids) = profile.max_pids {
            if limits.pids_max.map(|p| p > max_pids).unwrap_or(false) {
                return PolicyDecision::Deny {
                    rule: "max_pids".to_string(),
                };
            }
        }

        // Check capabilities
        if !security.capabilities.is_empty() {
            for cap in &security.capabilities {
                if !self.is_cap_allowed(&profile, cap) {
                    return PolicyDecision::Deny {
                        rule: format!("cap_add_allowlist:{}", cap),
                    };
                }
            }
        }

        // Check read-only rootfs requirement
        if profile.require_read_only_rootfs && !security.read_only_rootfs {
            return PolicyDecision::Deny {
                rule: "require_read_only_rootfs".to_string(),
            };
        }

        // Check no-new-privs requirement
        if profile.require_no_new_privs && !security.no_new_privs {
            return PolicyDecision::Deny {
                rule: "require_no_new_privs".to_string(),
            };
        }

        PolicyDecision::Allow
    }

    /// Checks if an exec request is allowed.
    pub fn check_exec(
        &self,
        principal: &Principal,
        container_creator_uid: Option<u32>,
    ) -> PolicyDecision {
        let profile = self.resolve_profile(principal);

        // Admin can exec into any container
        if profile.name == "admin" {
            return PolicyDecision::Allow;
        }

        // Non-admin can only exec into their own containers
        if container_creator_uid != Some(principal.uid) {
            return PolicyDecision::Deny {
                rule: "ownership_scoping".to_string(),
            };
        }

        PolicyDecision::Allow
    }

    /// Checks if a container list/inspect is allowed (ownership scoping).
    pub fn check_visibility(
        &self,
        principal: &Principal,
        container_creator_uid: Option<u32>,
    ) -> bool {
        let profile = self.resolve_profile(principal);

        // Admin sees everything
        if profile.name == "admin" {
            return true;
        }

        // Non-admin only sees their own containers
        container_creator_uid == Some(principal.uid)
    }

    /// Checks if a network operation is allowed.
    pub fn check_network(&self, principal: &Principal, network: &NetworkMode) -> PolicyDecision {
        let profile = self.resolve_profile(principal);

        if matches!(network, NetworkMode::Host) && !profile.allow_host_network {
            return PolicyDecision::Deny {
                rule: "allow_host_network".to_string(),
            };
        }

        // Joining a target container's namespace is checked after the target
        // record has been resolved by Engine::prepare.

        PolicyDecision::Allow
    }

    /// Checks access to the namespace of an existing container.
    pub fn check_network_join(
        &self,
        principal: &Principal,
        target_creator_uid: Option<u32>,
        target_uses_host_network: bool,
    ) -> PolicyDecision {
        if !self.check_visibility(principal, target_creator_uid) {
            return PolicyDecision::Deny {
                rule: "ownership_scoping".to_string(),
            };
        }
        if target_uses_host_network {
            return self.check_network(principal, &NetworkMode::Host);
        }
        PolicyDecision::Allow
    }

    /// Checks if a volume operation is allowed.
    pub fn check_volume(&self, principal: &Principal, _operation: &str) -> PolicyDecision {
        let profile = self.resolve_profile(principal);

        // Readonly profile cannot create volumes
        if profile.name == "readonly" {
            return PolicyDecision::Deny {
                rule: "readonly_profile".to_string(),
            };
        }

        PolicyDecision::Allow
    }

    /// Checks if a cp operation is allowed.
    pub fn check_cp(
        &self,
        principal: &Principal,
        container_creator_uid: Option<u32>,
    ) -> PolicyDecision {
        let profile = self.resolve_profile(principal);

        if profile.name == "admin" {
            return PolicyDecision::Allow;
        }

        if container_creator_uid != Some(principal.uid) {
            return PolicyDecision::Deny {
                rule: "ownership_scoping".to_string(),
            };
        }

        PolicyDecision::Allow
    }

    /// Checks if a commit operation is allowed.
    pub fn check_commit(
        &self,
        principal: &Principal,
        container_creator_uid: Option<u32>,
    ) -> PolicyDecision {
        let profile = self.resolve_profile(principal);

        if profile.name == "admin" {
            return PolicyDecision::Allow;
        }

        if container_creator_uid != Some(principal.uid) {
            return PolicyDecision::Deny {
                rule: "ownership_scoping".to_string(),
            };
        }

        PolicyDecision::Allow
    }

    /// Checks if a diff operation is allowed.
    pub fn check_diff(
        &self,
        principal: &Principal,
        container_creator_uid: Option<u32>,
    ) -> PolicyDecision {
        let profile = self.resolve_profile(principal);

        if profile.name == "admin" {
            return PolicyDecision::Allow;
        }

        if container_creator_uid != Some(principal.uid) {
            return PolicyDecision::Deny {
                rule: "ownership_scoping".to_string(),
            };
        }

        PolicyDecision::Allow
    }

    fn is_bind_allowed(&self, profile: &Profile, source: &str) -> bool {
        for allowed in &profile.allowed_bind_mounts {
            if source.starts_with(allowed) {
                return true;
            }
        }
        false
    }

    fn is_image_allowed(&self, profile: &Profile, image: &str) -> bool {
        for pattern in &profile.allowed_images {
            if Self::match_pattern(pattern, image) {
                return true;
            }
        }
        false
    }

    fn is_cap_allowed(&self, profile: &Profile, cap: &str) -> bool {
        for allowed in &profile.cap_add_allowlist {
            if allowed == "*" || allowed == cap {
                return true;
            }
        }
        false
    }

    fn match_pattern(pattern: &str, text: &str) -> bool {
        if pattern == "*" {
            return true;
        }
        if let Some(prefix) = pattern.strip_suffix('*') {
            return text.starts_with(prefix);
        }
        pattern == text
    }

    /// Records an audit entry.
    pub fn audit(
        &self,
        principal: &Principal,
        operation: String,
        args: serde_json::Value,
        decision: &PolicyDecision,
    ) {
        let seq = {
            let mut seq = self.audit_seq.lock().unwrap();
            *seq += 1;
            *seq
        };

        let (decision_str, rule) = match decision {
            PolicyDecision::Allow => ("allow".to_string(), "default".to_string()),
            PolicyDecision::Deny { rule } => ("deny".to_string(), rule.clone()),
        };

        let entry = vessel_core::policy::AuditEntry::new(
            seq,
            principal.clone(),
            operation,
            args,
            decision_str,
            rule,
        );

        // Append to in-memory log
        self.audit_log.lock().unwrap().push(entry.clone());

        // Append to file
        let _ = Self::append_audit_file(&entry);
    }

    fn append_audit_file(entry: &vessel_core::policy::AuditEntry) -> Result<(), VesselError> {
        let audit_dir = paths::data_root().join("audit");
        fs::create_dir_all(&audit_dir)
            .map_err(|e| VesselError::Filesystem(format!("cannot create audit dir: {e}")))?;

        let audit_file = audit_dir.join("audit.log");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_file)
            .map_err(|e| VesselError::Filesystem(format!("cannot open audit log: {e}")))?;

        let line = serde_json::to_string(entry)
            .map_err(|e| VesselError::Internal(format!("cannot serialize audit entry: {e}")))?;

        use std::io::Write;
        writeln!(file, "{}", line)
            .map_err(|e| VesselError::Filesystem(format!("cannot write audit log: {e}")))
    }

    /// Returns recent audit entries, optionally filtered by decision,
    /// time window and principal profile.
    pub fn audit_entries_filtered(
        &self,
        limit: usize,
        denials_only: bool,
        since_seconds: Option<u64>,
        profile: Option<&str>,
    ) -> Vec<vessel_core::policy::AuditEntry> {
        let now = time::now_unix();
        let cutoff = since_seconds.map(|s| now.saturating_sub(s));
        let log = self.audit_log.lock().unwrap();
        log.iter()
            .rev()
            .filter(|entry| {
                if denials_only && entry.decision != "deny" {
                    return false;
                }
                if let Some(cutoff) = cutoff {
                    if entry.timestamp < cutoff {
                        return false;
                    }
                }
                if let Some(profile) = profile {
                    if entry.principal.profile != profile {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    /// Returns recent audit entries.
    pub fn audit_entries(&self, limit: usize) -> Vec<vessel_core::policy::AuditEntry> {
        self.audit_entries_filtered(limit, false, None, None)
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new().expect("failed to create default policy engine")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vessel_core::config::{CgroupLimits, ContainerSecurity, NetworkMode};
    use vessel_core::policy::Principal;

    fn test_engine() -> PolicyEngine {
        PolicyEngine {
            config: PolicyConfig::default(),
            audit_seq: Mutex::new(0),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[test]
    fn test_admin_allows_privileged() {
        let engine = test_engine();
        let principal = Principal::from_peercred(0, 0, "admin".to_string(), None, None).unwrap();
        let security = ContainerSecurity {
            privileged: true,
            ..Default::default()
        };
        let decision = engine.check_create(
            &principal,
            &security,
            &NetworkMode::Bridge,
            &[],
            &CgroupLimits::default(),
            "alpine",
        );
        assert_eq!(decision, PolicyDecision::Allow);
    }

    #[test]
    fn test_agent_denies_privileged() {
        let engine = test_engine();
        let principal =
            Principal::from_peercred(1000, 1000, "agent".to_string(), None, None).unwrap();
        let security = ContainerSecurity {
            privileged: true,
            ..Default::default()
        };
        let decision = engine.check_create(
            &principal,
            &security,
            &NetworkMode::Bridge,
            &[],
            &CgroupLimits::default(),
            "alpine",
        );
        assert!(matches!(decision, PolicyDecision::Deny { .. }));
    }

    #[test]
    fn test_ownership_scoping() {
        let engine = test_engine();
        let principal =
            Principal::from_peercred(1000, 1000, "developer".to_string(), None, None).unwrap();

        // Can exec into own container
        let decision = engine.check_exec(&principal, Some(1000));
        assert_eq!(decision, PolicyDecision::Allow);

        // Cannot exec into other's container
        let decision = engine.check_exec(&principal, Some(2000));
        assert!(matches!(decision, PolicyDecision::Deny { .. }));
    }

    #[test]
    fn network_join_requires_visibility_and_host_network_permission() {
        let engine = test_engine();
        let developer =
            Principal::from_peercred(1000, 1000, "developer".to_string(), None, None).unwrap();
        let agent = Principal::from_peercred(1001, 1001, "agent".to_string(), None, None).unwrap();
        let admin = Principal::from_peercred(0, 0, "admin".to_string(), None, None).unwrap();

        assert_eq!(
            engine.check_network_join(&developer, Some(1000), false),
            PolicyDecision::Allow
        );
        assert_eq!(
            engine.check_network_join(&developer, Some(1001), false),
            PolicyDecision::Deny {
                rule: "ownership_scoping".to_string()
            }
        );
        assert_eq!(
            engine.check_network_join(&agent, Some(1001), true),
            PolicyDecision::Deny {
                rule: "allow_host_network".to_string()
            }
        );
        assert_eq!(
            engine.check_network_join(&admin, Some(1001), true),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn test_agent_profile_restrictions() {
        let engine = test_engine();
        let principal =
            Principal::from_peercred(1000, 1000, "agent".to_string(), None, None).unwrap();

        // Agent requires read-only rootfs
        let security = ContainerSecurity {
            capabilities: Vec::new(),
            read_only_rootfs: false,
            ..Default::default()
        };
        let decision = engine.check_create(
            &principal,
            &security,
            &NetworkMode::Bridge,
            &[],
            &CgroupLimits::default(),
            "alpine",
        );
        assert!(
            matches!(decision, PolicyDecision::Deny { rule } if rule == "require_read_only_rootfs")
        );

        // Agent requires no_new_privs
        let security = ContainerSecurity {
            capabilities: Vec::new(),
            read_only_rootfs: true,
            no_new_privs: false,
            ..Default::default()
        };
        let decision = engine.check_create(
            &principal,
            &security,
            &NetworkMode::Bridge,
            &[],
            &CgroupLimits::default(),
            "alpine",
        );
        assert!(
            matches!(decision, PolicyDecision::Deny { rule } if rule == "require_no_new_privs")
        );
    }

    #[test]
    fn test_resource_ceilings() {
        let engine = test_engine();
        let principal =
            Principal::from_peercred(1000, 1000, "agent".to_string(), None, None).unwrap();

        // Memory ceiling
        let limits = CgroupLimits {
            memory_max: Some(8 * 1024 * 1024 * 1024), // 8GiB > 4GiB ceiling
            ..Default::default()
        };
        let decision = engine.check_create(
            &principal,
            &ContainerSecurity::default(),
            &NetworkMode::Bridge,
            &[],
            &limits,
            "alpine",
        );
        assert!(matches!(decision, PolicyDecision::Deny { rule } if rule == "max_memory"));

        // CPU ceiling
        let limits = CgroupLimits {
            cpu_quota: Some(300_000),
            cpu_period: 100_000,
            ..Default::default()
        };
        let decision = engine.check_create(
            &principal,
            &ContainerSecurity::default(),
            &NetworkMode::Bridge,
            &[],
            &limits,
            "alpine",
        );
        assert!(matches!(decision, PolicyDecision::Deny { rule } if rule == "max_cpus"));
    }
}
