//! Security policy types and Principal identity.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Identity of the caller making an engine request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Real UID of the caller (from SO_PEERCRED).
    pub uid: u32,
    /// Real GID of the caller (from SO_PEERCRED).
    pub gid: u32,
    /// Policy profile name (admin, developer, agent, readonly).
    pub profile: String,
    /// Optional on-behalf-of UID, accepted only when connecting UID
    /// equals the configured gateway UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<u32>,
}

impl Principal {
    /// Creates a principal from SO_PEERCRED, with an optional on-behalf-of UID
    /// that is only accepted when the gateway UID matches.
    pub fn from_peercred(
        uid: u32,
        gid: u32,
        profile: String,
        on_behalf_of: Option<u32>,
        gateway_uid: Option<u32>,
    ) -> Result<Self, crate::error::VesselError> {
        let effective_uid = if let Some(obo) = on_behalf_of {
            if gateway_uid.map(|gu| gu != uid).unwrap_or(true) {
                return Err(crate::error::VesselError::PolicyDenied(
                    "on-behalf-of only allowed from gateway UID".into(),
                ));
            }
            obo
        } else {
            uid
        };
        Ok(Principal {
            uid: effective_uid,
            gid,
            profile,
            on_behalf_of,
        })
    }
}

/// Policy profile defining what a principal is allowed to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Profile {
    /// Profile name (e.g., "admin", "developer", "agent", "readonly").
    #[serde(skip)]
    pub name: String,
    /// Allow --privileged flag.
    #[serde(default)]
    pub allow_privileged: bool,
    /// Allow --network host.
    #[serde(default)]
    pub allow_host_network: bool,
    /// Allowed bind mount sources (path prefixes).
    #[serde(default)]
    pub allowed_bind_mounts: Vec<String>,
    /// Allowed registries for image pulls (patterns).
    #[serde(default)]
    pub allowed_registries: Vec<String>,
    /// Allowed image name patterns (glob-like).
    #[serde(default)]
    pub allowed_images: Vec<String>,
    /// Capability add allowlist (names without CAP_ prefix).
    #[serde(default)]
    pub cap_add_allowlist: Vec<String>,
    /// Require read-only rootfs.
    #[serde(default)]
    pub require_read_only_rootfs: bool,
    /// Require no-new-privs.
    #[serde(default)]
    pub require_no_new_privs: bool,
    /// Per-profile resource ceilings.
    #[serde(default)]
    pub max_memory: Option<u64>,
    /// CPU ceiling as a ratio (e.g., 2.0 = 2 CPUs). Stored as a string to avoid
    /// floating-point equality issues in `Eq` derive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpus: Option<String>,
    #[serde(default)]
    pub max_pids: Option<u64>,
    #[serde(default)]
    pub max_containers: Option<u64>,
    /// Allowed device paths.
    #[serde(default)]
    pub allowed_devices: Vec<String>,
    /// Allowed remote repository patterns for `--github` (for example
    /// `github.com/me/*`). Empty means public repositories only; private
    /// repositories require an explicit matching entry.
    #[serde(default)]
    pub allowed_repos: Vec<String>,
    /// Egress hosts allowed for remote runs. Empty applies the default
    /// registry/git allowlist; `*` allows everything (admin only).
    #[serde(default)]
    pub allowed_egress: Vec<String>,
}

impl Profile {
    /// Returns the built-in admin profile (allows everything).
    pub fn admin() -> Self {
        Profile {
            name: "admin".to_string(),
            allow_privileged: true,
            allow_host_network: true,
            allowed_bind_mounts: vec!["/".to_string()],
            allowed_registries: vec!["*".to_string()],
            allowed_images: vec!["*".to_string()],
            cap_add_allowlist: vec!["*".to_string()],
            require_read_only_rootfs: false,
            require_no_new_privs: false,
            max_memory: None,
            max_cpus: None,
            max_pids: None,
            max_containers: None,
            allowed_devices: vec!["*".to_string()],
            allowed_repos: vec!["*".to_string()],
            allowed_egress: vec!["*".to_string()],
        }
    }

    /// Returns the built-in developer profile (mostly permissive).
    pub fn developer() -> Self {
        Profile {
            name: "developer".to_string(),
            allow_privileged: false,
            allow_host_network: false,
            allowed_bind_mounts: vec![
                "/home/".to_string(),
                "/tmp/".to_string(),
                "/var/tmp/".to_string(),
            ],
            allowed_registries: vec!["*".to_string()],
            allowed_images: vec!["*".to_string()],
            cap_add_allowlist: vec![
                "CHOWN".to_string(),
                "DAC_OVERRIDE".to_string(),
                "FSETID".to_string(),
                "FOWNER".to_string(),
                "MKNOD".to_string(),
                "NET_RAW".to_string(),
                "SETGID".to_string(),
                "SETUID".to_string(),
                "SETFCAP".to_string(),
                "SETPCAP".to_string(),
                "NET_BIND_SERVICE".to_string(),
                "SYS_CHROOT".to_string(),
                "KILL".to_string(),
                "AUDIT_WRITE".to_string(),
                "SYS_ADMIN".to_string(),
                "SYS_RESOURCE".to_string(),
            ],
            require_read_only_rootfs: false,
            require_no_new_privs: true,
            max_memory: None,
            max_cpus: None,
            max_pids: None,
            max_containers: None,
            allowed_devices: vec![],
            allowed_repos: vec![],
            allowed_egress: vec![
                "docker.io".to_string(),
                "ghcr.io".to_string(),
                "github.com".to_string(),
            ],
        }
    }

    /// Returns the built-in agent profile (strict).
    pub fn agent() -> Self {
        Profile {
            name: "agent".to_string(),
            allow_privileged: false,
            allow_host_network: false,
            allowed_bind_mounts: vec![],
            allowed_registries: vec!["docker.io/library/".to_string(), "ghcr.io/".to_string()],
            allowed_images: vec!["alpine*".to_string(), "busybox*".to_string()],
            cap_add_allowlist: vec![],
            require_read_only_rootfs: true,
            require_no_new_privs: true,
            max_memory: Some(4 * 1024 * 1024 * 1024), // 4GiB
            max_cpus: Some("2.0".to_string()),
            max_pids: Some(100),
            max_containers: Some(10),
            allowed_devices: vec![],
            allowed_repos: vec![],
            allowed_egress: vec![
                "docker.io".to_string(),
                "ghcr.io".to_string(),
                "github.com".to_string(),
            ],
        }
    }

    /// Returns the built-in readonly profile (inspection only).
    pub fn readonly() -> Self {
        Profile {
            name: "readonly".to_string(),
            allow_privileged: false,
            allow_host_network: false,
            allowed_bind_mounts: vec![],
            allowed_registries: vec![],
            allowed_images: vec![],
            cap_add_allowlist: vec![],
            require_read_only_rootfs: true,
            require_no_new_privs: true,
            max_memory: Some(64 * 1024 * 1024), // 64MiB
            max_cpus: Some("0.1".to_string()),
            max_pids: Some(10),
            max_containers: Some(1),
            allowed_devices: vec![],
            allowed_repos: vec![],
            allowed_egress: vec![],
        }
    }
}

/// Complete policy configuration loaded from /etc/vessel/policy.toml.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyConfig {
    /// UID of the Docker gateway for on-behalf-of forwarding.
    #[serde(default)]
    pub gateway_uid: Option<u32>,
    /// Mapping from UID/GID to profile names.
    #[serde(default)]
    pub uid_map: BTreeMap<u32, String>,
    #[serde(default)]
    pub gid_map: BTreeMap<u32, String>,
    /// Profile definitions.
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
    /// Require valid image signatures before starting containers.
    #[serde(default)]
    pub require_signed_images: bool,
    /// Require digest-pinned image references (`image@sha256:...`).
    #[serde(default)]
    pub require_digest_pinned: bool,
}

impl PolicyConfig {
    /// Resolves the profile name for a given UID/GID.
    pub fn resolve_profile(&self, uid: u32, gid: u32) -> &str {
        if let Some(profile) = self.uid_map.get(&uid) {
            return profile;
        }
        if let Some(profile) = self.gid_map.get(&gid) {
            return profile;
        }
        "developer" // default
    }

    /// Gets the profile by name, falling back to built-in defaults.
    pub fn get_profile(&self, name: &str) -> Profile {
        if let Some(profile) = self.profiles.get(name) {
            return profile.clone();
        }
        match name {
            "admin" => Profile::admin(),
            "developer" => Profile::developer(),
            "agent" => Profile::agent(),
            "readonly" => Profile::readonly(),
            _ => Profile::developer(),
        }
    }

    /// Loads policy from the default location (/etc/vessel/policy.toml).
    pub fn load() -> Result<Self, crate::error::VesselError> {
        let path = std::path::Path::new("/etc/vessel/policy.toml");
        if !path.exists() {
            // Return default config with built-in profiles
            let mut config = PolicyConfig::default();
            config
                .profiles
                .insert("admin".to_string(), Profile::admin());
            config
                .profiles
                .insert("developer".to_string(), Profile::developer());
            config
                .profiles
                .insert("agent".to_string(), Profile::agent());
            config
                .profiles
                .insert("readonly".to_string(), Profile::readonly());
            return Ok(config);
        }
        let content = std::fs::read_to_string(path).map_err(|e| {
            crate::error::VesselError::Filesystem(format!("cannot read policy file: {e}"))
        })?;
        let mut config: PolicyConfig = toml::from_str(&content).map_err(|e| {
            crate::error::VesselError::InvalidArgument(format!("invalid policy.toml: {e}"))
        })?;
        // Ensure built-in profiles exist
        config
            .profiles
            .entry("admin".to_string())
            .or_insert_with(Profile::admin);
        config
            .profiles
            .entry("developer".to_string())
            .or_insert_with(Profile::developer);
        config
            .profiles
            .entry("agent".to_string())
            .or_insert_with(Profile::agent);
        config
            .profiles
            .entry("readonly".to_string())
            .or_insert_with(Profile::readonly);
        Ok(config)
    }
}

/// Audit log entry written to the audit log (NDJSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic sequence number.
    pub seq: u64,
    /// Unix timestamp.
    pub timestamp: u64,
    /// Principal making the request.
    pub principal: Principal,
    /// Operation attempted (e.g., "create", "exec", "cp", "network", "volume").
    pub operation: String,
    /// Arguments/parameters for the operation (redacted for secrets).
    pub args: serde_json::Value,
    /// Decision: "allow" or "deny".
    pub decision: String,
    /// Rule that fired (for denials) or "default" (for allows).
    pub rule: String,
}

impl AuditEntry {
    /// Creates a new audit entry.
    pub fn new(
        seq: u64,
        principal: Principal,
        operation: String,
        args: serde_json::Value,
        decision: String,
        rule: String,
    ) -> Self {
        AuditEntry {
            seq,
            timestamp: crate::time::now_unix(),
            principal,
            operation,
            args,
            decision,
            rule,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_principal_from_peercred() {
        let p = Principal::from_peercred(1000, 1000, "developer".to_string(), None, None).unwrap();
        assert_eq!(p.uid, 1000);
        assert_eq!(p.profile, "developer");
    }

    #[test]
    fn test_principal_on_behalf_of_requires_gateway() {
        let err = Principal::from_peercred(1000, 1000, "developer".to_string(), Some(2000), None)
            .unwrap_err();
        assert!(err.to_string().contains("gateway"));
    }

    #[test]
    fn test_principal_on_behalf_of_allowed_from_gateway() {
        let p = Principal::from_peercred(999, 999, "developer".to_string(), Some(2000), Some(999))
            .unwrap();
        assert_eq!(p.uid, 2000);
        assert_eq!(p.on_behalf_of, Some(2000));
    }

    #[test]
    fn test_policy_config_load_default() {
        let config = PolicyConfig::load().unwrap();
        assert!(config.get_profile("admin").allow_privileged);
        assert!(!config.get_profile("agent").allow_privileged);
        assert!(config.get_profile("agent").require_read_only_rootfs);
    }
}
