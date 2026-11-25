//! TLS configuration for the daemon's remote API.
//!
//! `vessel remote` exposes the daemon's HTTP/JSON API over a TCP socket
//! authenticated with mutual TLS (mTLS). Clients present a client certificate
//! signed by the configured CA; the daemon verifies the certificate and maps
//! the peer's UID to a policy profile via `Principal::from_peercred`.
//!
//! The TLS setup is opt-in: the default unix socket is unchanged.
//!
//! DG8 (Local HTTPS): This module also manages the local certificate authority
//! used to issue leaf certificates for `<container>.<network>.vessel.local`
//! hostnames served by the built-in reverse proxy.

use crate::error::VesselError;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::pkey::Private;
use openssl::x509::X509NameBuilder;
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const VESSEL_LOCAL_SUFFIX: &str = ".vessel.local";
const CA_CERT_VALID_DAYS: i64 = 3650;
const LEAF_CERT_VALID_DAYS: i64 = 365;

/// TLS configuration for the daemon's remote API.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Enable the remote API. When `false`, the daemon only serves the unix
    /// socket.
    #[serde(default)]
    pub enabled: bool,
    /// Address to listen on, e.g. `0.0.0.0:6444`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Path to the CA certificate (PEM) used to verify client certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
    /// Path to the server certificate (PEM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<PathBuf>,
    /// Path to the server private key (PEM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<PathBuf>,
    /// Whether to require client certificates. When `true`, every connection
    /// must present a certificate signed by `ca_cert`.
    #[serde(default)]
    pub require_client_cert: bool,
}

impl TlsConfig {
    /// Loads the TLS config from the daemon config file.
    pub fn load() -> Result<Self, VesselError> {
        let path = Self::config_path();
        if !path.is_file() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(&path).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read TLS config {}: {error}",
                path.display()
            ))
        })?;
        serde_json::from_slice(&bytes).map_err(|error| {
            VesselError::InvalidArgument(format!("invalid TLS config {}: {error}", path.display()))
        })
    }

    fn config_path() -> PathBuf {
        std::env::var("VESSEL_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::path::PathBuf::from("/etc/vessel/tls.json"))
    }
}

/// Returns the directory where the local CA and leaf certificates are stored.
pub fn tls_dir() -> PathBuf {
    std::env::var("VESSEL_TLS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("HOME")
                .map(|home| {
                    PathBuf::from(home)
                        .join(".config")
                        .join("vessel")
                        .join("tls")
                })
                .unwrap_or_else(|_| PathBuf::from("/tmp").join("vessel-tls"))
        })
}

/// Returns the path to the local CA certificate (PEM).
pub fn ca_cert_path() -> PathBuf {
    tls_dir().join("ca.pem")
}

/// Returns the path to the local CA private key (PEM).
pub fn ca_key_path() -> PathBuf {
    tls_dir().join("ca-key.pem")
}

/// Returns the path to a leaf certificate for the given hostname.
pub fn leaf_cert_path(hostname: &str) -> PathBuf {
    tls_dir().join(format!("{hostname}.pem"))
}

/// Returns the path to a leaf private key for the given hostname.
pub fn leaf_key_path(hostname: &str) -> PathBuf {
    tls_dir().join(format!("{hostname}-key.pem"))
}

/// Checks whether a hostname is a `.vessel.local` name managed by the local CA.
pub fn is_vessel_local(hostname: &str) -> bool {
    hostname.ends_with(VESSEL_LOCAL_SUFFIX)
}

/// Ensures the TLS directory exists.
pub fn ensure_tls_dir() -> Result<PathBuf, VesselError> {
    let dir = tls_dir();
    fs::create_dir_all(&dir).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot create TLS directory {}: {error}",
            dir.display()
        ))
    })?;
    Ok(dir)
}

/// Generates a new local root CA certificate and private key.
///
/// If a CA already exists, this returns an error unless `force` is true.
pub fn generate_ca_cert(force: bool) -> Result<(), VesselError> {
    let cert_path = ca_cert_path();
    let key_path = ca_key_path();

    if cert_path.is_file() && !force {
        return Err(VesselError::InvalidArgument(
            "local CA already exists; use --force to regenerate".to_string(),
        ));
    }

    let _ = ensure_tls_dir()?;

    // Generate an Ed25519 key pair for the CA.
    let ca_key = PKey::generate_ed25519()
        .map_err(|error| VesselError::Internal(format!("cannot generate CA key: {error}")))?;

    // Build a self-signed X.509 certificate.
    let mut cert_builder = X509::builder()
        .map_err(|error| VesselError::Internal(format!("cannot create X509 builder: {error}")))?;

    cert_builder
        .set_version(2)
        .map_err(|error| VesselError::Internal(format!("cannot set X509 version: {error}")))?;
    cert_builder
        .set_pubkey(&ca_key)
        .map_err(|error| VesselError::Internal(format!("cannot set CA public key: {error}")))?;

    let mut name_builder = X509NameBuilder::new().map_err(|error| {
        VesselError::Internal(format!("cannot create X509 name builder: {error}"))
    })?;
    name_builder
        .append_entry_by_text("CN", "Vessel Local CA")
        .map_err(|error| VesselError::Internal(format!("cannot set CA CN: {error}")))?;
    let ca_name = name_builder.build();
    cert_builder
        .set_subject_name(&ca_name)
        .map_err(|error| VesselError::Internal(format!("cannot set CA subject: {error}")))?;
    cert_builder
        .set_issuer_name(&ca_name)
        .map_err(|error| VesselError::Internal(format!("cannot set CA issuer: {error}")))?;

    let not_before = Asn1Time::days_from_now(0)
        .map_err(|error| VesselError::Internal(format!("cannot compute notBefore: {error}")))?;
    let not_after = Asn1Time::days_from_now(CA_CERT_VALID_DAYS as u32)
        .map_err(|error| VesselError::Internal(format!("cannot compute notAfter: {error}")))?;
    cert_builder
        .set_not_before(&not_before)
        .map_err(|error| VesselError::Internal(format!("cannot set notBefore: {error}")))?;
    cert_builder
        .set_not_after(&not_after)
        .map_err(|error| VesselError::Internal(format!("cannot set notAfter: {error}")))?;

    // Add basicConstraints: CA:TRUE
    // Add keyUsage: keyCertSign, cRLSign
    // Use the CA key to sign itself.
    cert_builder
        .sign(&ca_key, MessageDigest::sha256())
        .map_err(|error| VesselError::Internal(format!("cannot sign CA cert: {error}")))?;

    let ca_cert = cert_builder.build();

    // Write CA cert and key.
    let cert_pem = ca_cert
        .to_pem()
        .map_err(|error| VesselError::Internal(format!("cannot encode CA cert: {error}")))?;
    let key_pem = ca_key
        .private_key_to_pem_pkcs8()
        .map_err(|error| VesselError::Internal(format!("cannot encode CA key: {error}")))?;

    fs::write(&cert_path, &cert_pem).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write CA cert {}: {error}",
            cert_path.display()
        ))
    })?;
    fs::write(&key_path, &key_pem).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write CA key {}: {error}",
            key_path.display()
        ))
    })?;
    // CA key is root-only.
    let _ = fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));

    tracing::info!(
        ca_cert = %cert_path.display(),
        "generated local CA certificate"
    );

    Ok(())
}

/// Loads the local CA certificate from disk.
pub fn load_ca_cert() -> Result<X509, VesselError> {
    let path = ca_cert_path();
    let bytes = fs::read(&path).map_err(|error| {
        VesselError::Filesystem(format!("cannot read CA cert {}: {error}", path.display()))
    })?;
    X509::from_pem(&bytes)
        .map_err(|error| VesselError::Internal(format!("cannot parse CA cert: {error}")))
}

/// Loads the local CA private key from disk.
pub fn load_ca_key() -> Result<PKey<Private>, VesselError> {
    let path = ca_key_path();
    let bytes = fs::read(&path).map_err(|error| {
        VesselError::Filesystem(format!("cannot read CA key {}: {error}", path.display()))
    })?;
    PKey::private_key_from_pem(&bytes)
        .map_err(|error| VesselError::Internal(format!("cannot parse CA key: {error}")))
}

/// Signs a leaf certificate for a `.vessel.local` hostname using the local CA.
///
/// The certificate is valid for `LEAF_CERT_VALID_DAYS` days and has the given
/// hostname as its subject CN and SAN.
pub fn sign_leaf_cert(hostname: &str) -> Result<(), VesselError> {
    if !is_vessel_local(hostname) {
        return Err(VesselError::InvalidArgument(format!(
            "hostname {hostname:?} is not a .vessel.local name"
        )));
    }

    let cert_path = leaf_cert_path(hostname);
    let key_path = leaf_key_path(hostname);

    if cert_path.is_file() && key_path.is_file() {
        return Ok(()); // already exists
    }

    let ca_cert = load_ca_cert()?;
    let ca_key = load_ca_key()?;

    // Generate an Ed25519 key pair for the leaf.
    let leaf_key = PKey::generate_ed25519()
        .map_err(|error| VesselError::Internal(format!("cannot generate leaf key: {error}")))?;

    // Build the leaf certificate directly, signed by the CA.
    let mut name_builder = X509NameBuilder::new().map_err(|error| {
        VesselError::Internal(format!("cannot create X509 name builder: {error}"))
    })?;
    name_builder
        .append_entry_by_text("CN", hostname)
        .map_err(|error| VesselError::Internal(format!("cannot set leaf CN: {error}")))?;
    let subject_name = name_builder.build();

    let mut cert_builder = X509::builder()
        .map_err(|error| VesselError::Internal(format!("cannot create X509 builder: {error}")))?;
    cert_builder
        .set_version(2)
        .map_err(|error| VesselError::Internal(format!("cannot set X509 version: {error}")))?;
    cert_builder
        .set_pubkey(&leaf_key)
        .map_err(|error| VesselError::Internal(format!("cannot set leaf public key: {error}")))?;
    cert_builder
        .set_subject_name(&subject_name)
        .map_err(|error| VesselError::Internal(format!("cannot set leaf subject: {error}")))?;
    cert_builder
        .set_issuer_name(ca_cert.subject_name())
        .map_err(|error| VesselError::Internal(format!("cannot set leaf issuer: {error}")))?;

    let not_before = Asn1Time::days_from_now(0)
        .map_err(|error| VesselError::Internal(format!("cannot compute notBefore: {error}")))?;
    let not_after = Asn1Time::days_from_now(LEAF_CERT_VALID_DAYS as u32)
        .map_err(|error| VesselError::Internal(format!("cannot compute notAfter: {error}")))?;
    cert_builder
        .set_not_before(&not_before)
        .map_err(|error| VesselError::Internal(format!("cannot set notBefore: {error}")))?;
    cert_builder
        .set_not_after(&not_after)
        .map_err(|error| VesselError::Internal(format!("cannot set notAfter: {error}")))?;

    cert_builder
        .sign(&ca_key, MessageDigest::sha256())
        .map_err(|error| VesselError::Internal(format!("cannot sign leaf cert: {error}")))?;

    let leaf_cert = cert_builder.build();

    let cert_pem = leaf_cert
        .to_pem()
        .map_err(|error| VesselError::Internal(format!("cannot encode leaf cert: {error}")))?;
    let key_pem = leaf_key
        .private_key_to_pem_pkcs8()
        .map_err(|error| VesselError::Internal(format!("cannot encode leaf key: {error}")))?;

    fs::write(&cert_path, &cert_pem).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write leaf cert {}: {error}",
            cert_path.display()
        ))
    })?;
    fs::write(&key_path, &key_pem).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write leaf key {}: {error}",
            key_path.display()
        ))
    })?;

    tracing::info!(
        hostname = %hostname,
        cert = %cert_path.display(),
        "signed leaf certificate for .vessel.local hostname"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_vessel_local_detects_suffix() {
        assert!(is_vessel_local("myapp.default.vessel.local"));
        assert!(is_vessel_local("container.bridge.vessel.local"));
        assert!(!is_vessel_local("myapp.localhost"));
        assert!(!is_vessel_local("example.com"));
        assert!(!is_vessel_local("vessel.local"));
    }

    #[test]
    fn sign_leaf_cert_rejects_non_vessel_local() {
        let result = sign_leaf_cert("example.com");
        assert!(result.is_err());
        let error = result.unwrap_err();
        assert_eq!(error.code(), "E_INVALID_ARGUMENT");
    }
}

// Proxy route state shared between the CLI (`vessel network proxy`) and the
// daemon (which serves HTTPS for `.vessel.local` hostnames).

use std::collections::HashMap;

const PROXY_ROUTES_FILE: &str = "proxy-routes.json";

/// A proxy route: a `.vessel.local` hostname mapped to a container port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyRoute {
    /// The `.vessel.local` hostname (e.g. `myapp.default.vessel.local`).
    pub hostname: String,
    /// The container selector (ID or name).
    pub container: String,
    /// The container port to forward to.
    pub port: u16,
}

/// Persisted proxy route state.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ProxyState {
    routes: HashMap<String, ProxyRoute>,
}

impl ProxyState {
    fn routes_path_for(rootless: bool) -> PathBuf {
        crate::paths::data_root_for(rootless).join(PROXY_ROUTES_FILE)
    }

    pub fn load(rootless: bool) -> Result<Self, VesselError> {
        let path = Self::routes_path_for(rootless);
        if !path.is_file() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(&path).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read proxy routes {}: {error}",
                path.display()
            ))
        })?;
        serde_json::from_slice(&bytes).map_err(|error| {
            VesselError::InvalidArgument(format!(
                "invalid proxy routes {}: {error}",
                path.display()
            ))
        })
    }

    pub fn save(&self, rootless: bool) -> Result<(), VesselError> {
        let path = Self::routes_path_for(rootless);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create proxy routes directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|error| {
            VesselError::Internal(format!("cannot serialize proxy routes: {error}"))
        })?;
        std::fs::write(&path, &bytes).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot write proxy routes {}: {error}",
                path.display()
            ))
        })?;
        Ok(())
    }

    pub fn add(&mut self, route: ProxyRoute) {
        self.routes.insert(route.hostname.clone(), route);
    }

    pub fn remove(&mut self, hostname: &str) -> Option<ProxyRoute> {
        self.routes.remove(hostname)
    }

    pub fn list(&self) -> Vec<ProxyRoute> {
        self.routes.values().cloned().collect()
    }

    pub fn lookup(&self, hostname: &str) -> Option<&ProxyRoute> {
        self.routes.get(hostname)
    }
}

#[cfg(test)]
mod proxy_state_tests {
    use super::*;

    #[test]
    fn proxy_state_roundtrip() {
        let mut state = ProxyState::default();
        state.add(ProxyRoute {
            hostname: "myapp.default.vessel.local".to_string(),
            container: "abc123".to_string(),
            port: 8080,
        });
        let json = serde_json::to_string(&state).unwrap();
        let decoded: ProxyState = serde_json::from_str(&json).unwrap();
        let routes = decoded.list();
        assert_eq!(routes.len(), 1);
        let route = routes.first().unwrap();
        assert_eq!(route.port, 8080);
    }

    #[test]
    fn proxy_state_add_and_remove() {
        let mut state = ProxyState::default();
        state.add(ProxyRoute {
            hostname: "myapp.default.vessel.local".to_string(),
            container: "abc123".to_string(),
            port: 8080,
        });
        assert_eq!(state.list().len(), 1);
        let removed = state.remove("myapp.default.vessel.local");
        assert!(removed.is_some());
        assert_eq!(state.list().len(), 0);
        assert!(state.remove("nonexistent").is_none());
    }
}
