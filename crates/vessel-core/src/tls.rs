//! TLS configuration for the daemon's remote API.
//!
//! `vessel remote` exposes the daemon's HTTP/JSON API over a TCP socket
//! authenticated with mutual TLS (mTLS). Clients present a client certificate
//! signed by the configured CA; the daemon verifies the certificate and maps
//! the peer's UID to a policy profile via `Principal::from_peercred`.
//!
//! The TLS setup is opt-in: the default unix socket is unchanged.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use crate::error::VesselError;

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
            VesselError::InvalidArgument(format!(
                "invalid TLS config {}: {error}",
                path.display()
            ))
        })
    }

    fn config_path() -> PathBuf {
        std::env::var("VESSEL_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                std::path::PathBuf::from("/etc/vessel/tls.json")
            })
    }
}