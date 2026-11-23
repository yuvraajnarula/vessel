//! Optional registry mirror and credential configuration.
//!
//! The default file is `$VESSEL_CONFIG`, or
//! `$HOME/.config/vessel/config.json`:
//!
//! ```json
//! {
//!   "mirrors": { "docker.io": ["https://mirror.example"] },
//!   "auths": {
//!     "registry.example": { "username": "me", "password": "secret" }
//!   }
//! }
//! ```
//!
//! Docker's `config.json` `auths` map is also accepted as a fallback for
//! credentials. Secrets are never written to logs or JSON output.

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use vessel_core::error::VesselError;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryConfig {
    #[serde(default)]
    pub mirrors: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub auths: BTreeMap<String, AuthEntry>,
    /// Trusted ed25519 public keys per registry, PEM-encoded.
    /// Used to verify image signatures at pull/run time.
    #[serde(default)]
    pub trusted_keys: BTreeMap<String, Vec<String>>,
    /// When true, `vessel pull` and `vessel run` refuse images that are not
    /// digest-pinned and signed with a trusted key.
    #[serde(default)]
    pub require_signed_images: Option<bool>,
    /// When true, images must be referenced by digest (`image@sha256:...`).
    /// This can also be set in the policy file; either switch enables it.
    #[serde(default)]
    pub require_digest_pinned: Option<bool>,
    /// Optional external signature verifier, for example cosign:
    /// `cosign verify --key /etc/vessel/cosign.pub {image}`.
    /// Placeholders: `{image}`, `{digest}`. Exit code 0 means trusted.
    #[serde(default)]
    pub signature_verifier: Option<String>,
    /// Optional external vulnerability scanner run after a successful pull.
    #[serde(default)]
    pub scanner: Option<ScannerConfig>,
}

/// External scanner hook. Vessel does not implement scanning; it runs the
/// configured command and maps a non-zero exit to a policy denial.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig {
    /// Command template. Placeholders: `{image}`, `{digest}`, `{severity}`.
    /// Example: `trivy image --severity {severity} --exit-code 1 {image}`.
    pub command: String,
    /// Severity passed to the scanner through `{severity}`.
    #[serde(default = "default_severity")]
    pub block_severity: String,
    /// Seconds before the scanner is killed. Default: 300.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    /// When true (the default), a missing scanner or a non-zero exit blocks
    /// the image. Set false for advisory scanning.
    #[serde(default = "default_true")]
    pub enforce: bool,
}

fn default_severity() -> String {
    "HIGH,CRITICAL".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Docker-style base64 of `username:password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
}

impl RegistryConfig {
    pub fn load() -> Result<Self, VesselError> {
        let path = config_path();
        let mut config = if path.is_file() {
            let bytes = std::fs::read(&path).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot read registry config {}: {error}",
                    path.display()
                ))
            })?;
            serde_json::from_slice(&bytes).map_err(|error| {
                VesselError::InvalidArgument(format!(
                    "invalid registry config {}: {error}",
                    path.display()
                ))
            })?
        } else {
            RegistryConfig::default()
        };

        // Docker-compatible credential fallback. This keeps existing logins
        // usable without copying secrets into a second file.
        let docker_path = docker_config_path();
        if config.auths.is_empty() && docker_path.is_file() {
            if let Ok(bytes) = std::fs::read(&docker_path) {
                if let Ok(docker) = serde_json::from_slice::<DockerConfig>(&bytes) {
                    config.auths = docker.auths;
                }
            }
        }
        Ok(config)
    }

    pub fn mirror(&self, registry: &str) -> Option<String> {
        for key in registry_keys(registry) {
            if let Some(mirrors) = self.mirrors.get(key) {
                if let Some(mirror) = mirrors.first() {
                    return Some(mirror.trim_end_matches('/').to_string());
                }
            }
        }
        None
    }

    pub fn credentials(&self, registry: &str) -> Option<(String, String)> {
        for key in registry_keys(registry) {
            let Some(entry) = self.auths.get(key) else {
                continue;
            };
            if let Some(credentials) = entry.credentials() {
                return Some(credentials);
            }
        }
        None
    }

    /// Store credentials for a registry, overwriting any existing entry.
    /// Credentials are written to the vessel config file
    /// (`$VESSEL_CONFIG` or `$HOME/.config/vessel/config.json`) in Docker's
    /// `auths` format so they are reusable by other tools.
    pub fn set_credentials(
        &mut self,
        registry: &str,
        username: &str,
        password: &str,
    ) -> Result<(), VesselError> {
        let key = registry_keys(registry)[0].to_string();
        self.auths.insert(
            key,
            AuthEntry {
                username: Some(username.to_string()),
                password: Some(password.to_string()),
                auth: None,
            },
        );
        self.save()
    }

    /// Persist the config to the vessel config file.
    pub fn save(&self) -> Result<(), VesselError> {
        let path = config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create config directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|error| {
            VesselError::Filesystem(format!("cannot encode registry config: {error}"))
        })?;
        crate::store::write_atomic(&path, &bytes).map_err(|error| {
            VesselError::Filesystem(format!("cannot write config {}: {error}", path.display()))
        })
    }

    /// Returns the trusted ed25519 public keys (PEM-encoded) for a registry.
    pub fn trusted_keys(&self, registry: &str) -> Vec<String> {
        for key in registry_keys(registry) {
            if let Some(keys) = self.trusted_keys.get(key) {
                return keys.clone();
            }
        }
        Vec::new()
    }

    /// Trust an ed25519 public key for a registry. Persists to the config file.
    pub fn trust_key(&mut self, registry: &str, pem: &str) -> Result<(), VesselError> {
        let key = registry_keys(registry)[0].to_string();
        self.trusted_keys
            .entry(key)
            .or_default()
            .push(pem.to_string());
        self.save()
    }
}

impl AuthEntry {
    fn credentials(&self) -> Option<(String, String)> {
        if let (Some(username), Some(password)) = (&self.username, &self.password) {
            return Some((username.clone(), password.clone()));
        }
        let encoded = self.auth.as_ref()?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .ok()?;
        let text = String::from_utf8(decoded).ok()?;
        let (username, password) = text.split_once(':')?;
        Some((username.to_string(), password.to_string()))
    }
}

#[derive(Debug, Deserialize)]
struct DockerConfig {
    #[serde(default)]
    auths: BTreeMap<String, AuthEntry>,
}

fn config_path() -> PathBuf {
    if let Some(path) = std::env::var_os("VESSEL_CONFIG") {
        return PathBuf::from(path);
    }
    home_dir()
        .map(|home| home.join(".config/vessel/config.json"))
        .unwrap_or_else(|| PathBuf::from(".config/vessel/config.json"))
}

fn docker_config_path() -> PathBuf {
    if let Some(path) = std::env::var_os("DOCKER_CONFIG") {
        return PathBuf::from(path).join("config.json");
    }
    home_dir()
        .map(|home| home.join(".docker/config.json"))
        .unwrap_or_else(|| PathBuf::from(".docker/config.json"))
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn registry_keys(registry: &str) -> Vec<&str> {
    // Both names are used by different Docker tooling for the same Hub
    // registry. Custom registries are looked up by their exact name.
    match registry {
        "docker.io" => vec!["docker.io", "index.docker.io", "registry-1.docker.io"],
        "index.docker.io" => vec!["index.docker.io", "docker.io", "registry-1.docker.io"],
        "registry-1.docker.io" => vec!["registry-1.docker.io", "docker.io", "index.docker.io"],
        _ => vec![registry],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_docker_auth() {
        let mut config = RegistryConfig::default();
        config.auths.insert(
            "registry.example".into(),
            AuthEntry {
                auth: Some(base64::engine::general_purpose::STANDARD.encode("user:pass")),
                ..Default::default()
            },
        );
        let (user, password) = config.credentials("registry.example").unwrap();
        assert_eq!(user, "user");
        assert_eq!(password, "pass");
    }

    #[test]
    fn picks_first_mirror() {
        let mut config = RegistryConfig::default();
        config.mirrors.insert(
            "docker.io".into(),
            vec!["https://mirror.example/".into(), "https://backup".into()],
        );
        assert_eq!(
            config.mirror("docker.io").as_deref(),
            Some("https://mirror.example")
        );
    }
}
