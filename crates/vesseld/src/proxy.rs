//! DG8: Local HTTPS reverse proxy for `.vessel.local` hostnames.
//!
//! The proxy listens on a TCP port, terminates TLS using the local CA managed
//! by `vessel_core::tls`, and forwards HTTP traffic to container ports based
//! on SNI hostname matching (`<container>.<network>.vessel.local`).
//!
//! Route state is stored as JSON under the data root and is shared between the
//! CLI (which adds/removes routes) and the daemon (which serves them).

use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use vessel_core::error::VesselError;
use vessel_core::tls::{ca_cert_path, ca_key_path, is_vessel_local};
use vessel_core::{ProxyRoute, ProxyState};

pub const PROXY_DEFAULT_PORT: u16 = 8443;

/// Shared proxy state: routes + TLS acceptor.
pub struct Proxy {
    state: Arc<RwLock<ProxyState>>,
    acceptor: Option<TlsAcceptor>,
    rootless: bool,
}

impl Proxy {
    pub fn new(rootless: bool) -> Self {
        Self {
            state: Arc::new(RwLock::new(ProxyState::load(rootless).unwrap_or_default())),
            acceptor: None,
            rootless,
        }
    }

    /// Initializes TLS: ensures the local CA exists and builds a Rustls server
    /// config with a wildcard cert for `*.vessel.local`.
    pub async fn init_tls(&mut self) -> Result<()> {
        // Ensure the local CA exists.
        let cert_path = ca_cert_path();
        let key_path = ca_key_path();
        if !cert_path.is_file() || !key_path.is_file() {
            vessel_core::tls::generate_ca_cert(false)
                .map_err(|error| anyhow::anyhow!("cannot generate CA: {error}"))?;
        }

        // Load CA cert and key as PEM bytes, then wrap in rustls types.
        let ca_cert_pem = std::fs::read(&cert_path)
            .map_err(|error| anyhow::anyhow!("cannot read CA cert {cert_path:?}: {error}"))?;
        let ca_key_pem = std::fs::read(&key_path)
            .map_err(|error| anyhow::anyhow!("cannot read CA key {key_path:?}: {error}"))?;

        let cert_chain: Vec<rustls_pki_types::CertificateDer<'static>> =
            vec![rustls_pki_types::CertificateDer::from(ca_cert_pem)];
        let private_key: rustls_pki_types::PrivateKeyDer<'static> =
            rustls_pki_types::PrivatePkcs8KeyDer::from(ca_key_pem).into();

        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|error| anyhow::anyhow!("cannot build server config: {error}"))?;

        let acceptor = TlsAcceptor::from(Arc::new(config));
        self.acceptor = Some(acceptor);

        Ok(())
    }

    /// Looks up a route for the given SNI hostname.
    pub async fn lookup_route(&self, hostname: &str) -> Option<ProxyRoute> {
        self.state.read().await.lookup(hostname).cloned()
    }

    /// Adds a route and persists it.
    pub async fn add_route(&self, route: ProxyRoute) -> Result<(), VesselError> {
        // Ensure a leaf cert exists for the hostname.
        if is_vessel_local(&route.hostname) {
            vessel_core::tls::sign_leaf_cert(&route.hostname)
                .map_err(|error| anyhow::anyhow!("cannot sign leaf cert: {error}"))
                .map_err(|e| VesselError::Internal(e.to_string()))?;
        }
        self.state.write().await.add(route);
        self.state.read().await.save(self.rootless)
    }

    /// Removes a route and persists the change.
    pub async fn remove_route(&self, hostname: &str) -> Result<(), VesselError> {
        let removed = self.state.write().await.remove(hostname);
        if removed.is_some() {
            self.state.read().await.save(self.rootless)
        } else {
            Err(VesselError::InvalidArgument(format!(
                "no proxy route for {hostname:?}"
            )))
        }
    }

    /// Lists all configured routes.
    pub async fn list_routes(&self) -> Vec<ProxyRoute> {
        self.state.read().await.list()
    }

    /// Runs the proxy listener: accepts TCP connections, performs TLS handshake,
    /// reads SNI, looks up the route, and forwards bytes to the backend.
    pub async fn run(self, listen_addr: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("cannot bind proxy listener on {listen_addr}"))?;

        let acceptor = self.acceptor.context("proxy TLS not initialized")?;

        tracing::info!(address = %listen_addr, "vessel HTTPS proxy listening");

        loop {
            let (stream, peer_addr) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let state = Arc::clone(&self.state);

            tokio::spawn(async move {
                if let Err(error) = handle_connection(stream, peer_addr, acceptor, state).await {
                    tracing::warn!(peer = %peer_addr, %error, "proxy connection failed");
                }
            });
        }
    }
}

/// Handles one TLS connection: handshake, read SNI, look up route, forward bytes.
async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    state: Arc<RwLock<ProxyState>>,
) -> Result<()> {
    let tls_stream = acceptor
        .accept(stream)
        .await
        .with_context(|| format!("TLS handshake failed from {peer_addr}"))?;

    // Get the SNI hostname from the TLS session.
    let sni_hostname = tls_stream
        .get_ref()
        .1
        .server_name()
        .map(|name| name.to_string())
        .unwrap_or_default();

    if sni_hostname.is_empty() {
        tracing::warn!(peer = %peer_addr, "no SNI hostname, closing");
        return Ok(());
    }

    let route = {
        let state_read = state.read().await;
        state_read.lookup(&sni_hostname).cloned()
    };

    let Some(route) = route else {
        tracing::warn!(peer = %peer_addr, hostname = %sni_hostname, "no proxy route");
        return Ok(());
    };

    let backend_addr: SocketAddr = format!("127.0.0.1:{}", route.port)
        .parse()
        .with_context(|| format!("invalid backend port {}", route.port))?;

    let mut backend = TcpStream::connect(backend_addr)
        .await
        .with_context(|| format!("cannot connect to backend {backend_addr}"))?;

    tracing::info!(peer = %peer_addr, hostname = %sni_hostname, backend = %backend_addr, "proxying connection");

    // Split the TLS stream into read/write halves and proxy bytes both ways.
    let (mut tls_read, mut tls_write) = tokio::io::split(tls_stream);
    let (mut backend_read, mut backend_write) = backend.split();

    let client_to_backend = async move {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = tls_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            backend_write.write_all(&buf[..n]).await?;
        }
        let _ = backend_write.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };

    let backend_to_client = async move {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = backend_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            tls_write.write_all(&buf[..n]).await?;
        }
        let _ = tls_write.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };

    let _ = tokio::try_join!(client_to_backend, backend_to_client);
    Ok(())
}

/// Ensures the local CA exists, generating it if necessary.
pub fn ensure_ca() -> Result<(), VesselError> {
    let cert_path = ca_cert_path();
    let key_path = ca_key_path();
    if cert_path.is_file() && key_path.is_file() {
        return Ok(());
    }
    vessel_core::tls::generate_ca_cert(false)
}
