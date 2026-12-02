//! The Vessel daemon: HTTP/JSON over a unix socket.
//!
//! The daemon never creates containers itself. It writes a run request and
//! spawns one `vessel-shim` per container with `std::process::Command`, then
//! serves the API from the durable state store. Containers survive a daemon
//! crash because their shim is independent; startup reconciliation only marks
//! records whose process actually disappeared (roadmap 5.2).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use std::os::fd::FromRawFd;
use std::os::unix::net::UnixListener as StdUnixListener;

use anyhow::{Context, Result};
use nix::sys::signal::Signal;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::sleep;

use vessel_core::config::{Container, ContainerStatus, RestartMode};
use vessel_core::error::{code_from_wire, VesselError};
use vessel_core::{events::EventLog, id, paths};
use vessel_engine::{Engine, PolicyDecision, PolicyEngine, RunOptions};

pub mod http;
pub mod proxy;

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);
static ROOTLESS: AtomicBool = AtomicBool::new(false);
static GATEWAY_UID: AtomicU64 = AtomicU64::new(u64::MAX);

/// Returns an engine bound to the correct store for this daemon's mode.
/// Set once at startup from the daemon config.
fn daemon_engine() -> Engine {
    Engine::open_for(ROOTLESS.load(Ordering::Relaxed))
}

const CREATE_TIMEOUT: Duration = Duration::from_secs(30);
const STATUS_POLL: Duration = Duration::from_millis(50);
const IDLE_TICK: Duration = Duration::from_secs(5);

pub struct Config {
    pub socket: PathBuf,
    pub idle_timeout: Option<Duration>,
    /// Run in rootless mode: use the per-user data root, socket and engine.
    pub rootless: bool,
    /// UID of the compatibility gateway for on-behalf-of identity forwarding.
    /// When set, a principal connecting as this UID may carry an
    /// `on_behalf_of` UID that policy evaluates instead of its own.
    pub gateway_uid: Option<u32>,
}

impl Config {
    pub fn from_env() -> Self {
        // Rootless is auto-detected from the effective uid unless overridden.
        let rootless = match std::env::var("VESSEL_ROOTLESS") {
            Ok(value) => matches!(value.as_str(), "1" | "true" | "yes"),
            Err(_) => !nix::unistd::Uid::effective().is_root(),
        };
        let socket = std::env::var_os("VESSEL_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::daemon_socket_for(rootless));
        let idle_timeout = match std::env::var("VESSEL_IDLE_TIMEOUT") {
            Ok(value) => match value.parse::<u64>() {
                Ok(0) => None,
                Ok(seconds) => Some(Duration::from_secs(seconds)),
                Err(_) => Some(Duration::from_secs(300)),
            },
            Err(_) => {
                if std::env::var_os("VESSEL_NO_IDLE").is_some() {
                    None
                } else {
                    Some(Duration::from_secs(300))
                }
            }
        };
        let gateway_uid = std::env::var("VESSEL_GATEWAY_UID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok());
        Config {
            socket,
            idle_timeout,
            rootless,
            gateway_uid,
        }
    }
}

struct DaemonState {
    idle_timeout: Option<Duration>,
    last_activity: AtomicU64,
    connections: AtomicUsize,
    shutdown: AtomicBool,
    started: Instant,
    shims: Mutex<Vec<std::process::Child>>,
    notify: tokio::sync::Notify,
}

impl DaemonState {
    fn new(idle_timeout: Option<Duration>) -> Self {
        DaemonState {
            idle_timeout,
            last_activity: AtomicU64::new(now_secs()),
            connections: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            started: Instant::now(),
            shims: Mutex::new(Vec::new()),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn touch(&self) {
        self.last_activity.store(now_secs(), Ordering::Relaxed);
    }

    /// Removes sandbox containers whose `vessel.sandbox.expires_at` label has
    /// passed. This is best-effort: a failure is logged and retried on the
    /// next tick so a broken container cannot stop cleanup of the others.
    fn reap_sandboxes(&self) {
        let engine = daemon_engine();
        let now = now_secs();
        let containers = match engine.store().list() {
            Ok(containers) => containers,
            Err(error) => {
                tracing::warn!(%error, "cannot list containers for sandbox cleanup");
                return;
            }
        };
        for container in containers {
            if !sandbox_reapable(
                container.state.status,
                container.config.created_at,
                &container.config.labels,
                now,
            ) {
                continue;
            }
            if let Err(error) = engine.remove(&container.id, true) {
                tracing::warn!(
                    id = %container.id,
                    %error,
                    "cannot remove expired sandbox container"
                );
            } else {
                tracing::info!(id = %container.id, "removed expired sandbox container");
            }
        }
    }

    /// Removes shim processes that already exited so the daemon does not keep
    /// zombies around.
    fn reap_shims(&self) {
        let mut shims = self.shims.lock().unwrap_or_else(|error| error.into_inner());
        let mut index = 0;
        while index < shims.len() {
            match shims[index].try_wait() {
                Ok(Some(_)) | Err(_) => {
                    // `wait` returns the cached status after `try_wait`, so this
                    // does not block and makes the reaping explicit.
                    let _ = shims.remove(index).wait();
                }
                Ok(None) => index += 1,
            }
        }
    }
}

/// A sandbox is reapable when its TTL label has passed. A sandbox still in the
/// `created` state gets a short grace period so the create/start handler cannot
/// race the reaper; after that, reap it even if it never started so a broken
/// create cannot leak a container.
fn sandbox_reapable(
    status: ContainerStatus,
    created_at: u64,
    labels: &BTreeMap<String, String>,
    now: u64,
) -> bool {
    const START_GRACE_SECS: u64 = 30;
    if labels.get("vessel.sandbox").map(String::as_str) != Some("true") {
        return false;
    }
    let Some(expires_at) = labels
        .get("vessel.sandbox.expires_at")
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return false;
    };
    if expires_at > now {
        return false;
    }
    if status == ContainerStatus::Created && now < created_at.saturating_add(START_GRACE_SECS) {
        return false;
    }
    true
}

pub async fn run(config: Config) -> Result<()> {
    // Detach from the launching terminal. The CLI auto-starts the daemon when
    // the socket is absent; without this it inherits that terminal's session
    // and keeps a controlling TTY. Under systemd the call fails harmlessly
    // because the service process is already a session leader.
    let _ = nix::unistd::setsid();
    if config.rootless {
        paths::ensure_rootless_data_root()?;
    } else {
        paths::ensure_data_root()?;
    }
    paths::ensure_runtime_dir_for(config.rootless)?;
    if let Some(parent) = config.socket.parent() {
        fs::create_dir_all(parent)?;
    }
    // Socket activation is checked first: systemd already owns the listening
    // socket, and connecting to it from here would look like a second daemon.
    let inherited = inherited_listener();
    let socket_activated = inherited.is_some();
    if !socket_activated && config.socket.exists() {
        // Only stale sockets are removed: if the daemon is alive, binding
        // fails so a second daemon cannot take over the API.
        match UnixStream::connect(&config.socket).await {
            Ok(_) => anyhow::bail!(
                "another vesseld is already listening on {}",
                config.socket.display()
            ),
            Err(_) => {
                let _ = fs::remove_file(&config.socket);
            }
        }
    }
    let listener = match inherited {
        Some(listener) => UnixListener::from_std(listener)?,
        None => {
            let listener = UnixListener::bind(&config.socket)
                .with_context(|| format!("cannot bind {}", config.socket.display()))?;
            set_socket_permissions(&config.socket)?;
            listener
        }
    };
    write_pid_file(config.rootless)?;

    let state = Arc::new(DaemonState::new(config.idle_timeout));
    ROOTLESS.store(config.rootless, Ordering::Relaxed);
    GATEWAY_UID.store(
        config.gateway_uid.map(|uid| uid as u64).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    let engine = Engine::open_for(config.rootless);
    if let Err(error) = engine.reconcile() {
        tracing::warn!(%error, "startup reconciliation failed");
    }
    if let Err(error) = engine.reconcile_networks() {
        tracing::warn!(%error, "network reconciliation failed");
    }

    // Start the DG8 HTTPS reverse proxy as a background task.
    let proxy_listen_port: u16 = std::env::var("VESSEL_PROXY_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(proxy::PROXY_DEFAULT_PORT);
    let proxy_addr = format!("0.0.0.0:{proxy_listen_port}")
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let mut proxy = proxy::Proxy::new(config.rootless);
    if let Err(error) = proxy.init_tls().await {
        tracing::warn!(%error, "proxy TLS initialization failed; proxy will not serve HTTPS");
    } else {
        let proxy_listener = proxy.run(proxy_addr);
        tokio::spawn(async move {
            if let Err(error) = proxy_listener.await {
                tracing::warn!(%error, "proxy listener exited");
            }
        });
    }

    tracing::info!(socket = %config.socket.display(), "vesseld listening");

    let mut signals = signal_stream()?;
    let tick = sleep(IDLE_TICK);
    tokio::pin!(tick);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let state = Arc::clone(&state);
                        tokio::spawn(async move { serve(stream, state).await; });
                    }
                    Err(error) => tracing::warn!(%error, "accept failed"),
                }
            }            _ = &mut tick => {
                tick.as_mut()
                    .reset(tokio::time::Instant::now() + IDLE_TICK);
                state.reap_shims();
                state.reap_sandboxes();
                if state.shutdown.load(Ordering::Relaxed) || should_exit(&state) {
                    break;
                }
            }
            _ = state.notify.notified() => {
                if state.shutdown.load(Ordering::Relaxed) {
                    break;
                }
            }
            signal = signals.recv() => {
                tracing::info!(?signal, "shutdown signal");
                break;
            }
        }
        if state.shutdown.load(Ordering::Relaxed) {
            break;
        }
    }

    if !socket_activated {
        // Under systemd socket activation the unit owns the socket.
        let _ = fs::remove_file(&config.socket);
    }
    let _ = fs::remove_file(paths::daemon_pid_path());
    tracing::info!("vesseld stopped");
    Ok(())
}

fn should_exit(state: &DaemonState) -> bool {
    let Some(timeout) = state.idle_timeout else {
        return false;
    };
    if state.connections.load(Ordering::Relaxed) != 0 {
        return false;
    }
    let idle = now_secs().saturating_sub(state.last_activity.load(Ordering::Relaxed));
    if Duration::from_secs(idle) < timeout {
        return false;
    }
    let engine = daemon_engine();
    match engine.store().list() {
        Ok(containers) => !containers.iter().any(|container| {
            container.state.status == ContainerStatus::Running
                || container.config.restart.mode != RestartMode::No
        }),
        Err(error) => {
            tracing::warn!(%error, "cannot inspect containers for idle exit");
            false
        }
    }
}

/// Uses the socket passed by systemd when `LISTEN_FDS` is set, so
/// `vesseld.socket` can start the daemon on the first connection.
fn inherited_listener() -> Option<StdUnixListener> {
    let listen_fds = std::env::var("LISTEN_FDS").ok()?.parse::<i32>().ok()?;
    let listen_pid = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()?;
    if listen_fds < 1 || listen_pid != std::process::id() {
        return None;
    }
    // SAFETY: systemd's contract for LISTEN_FDS is that fd 3 is an open
    // listening socket; the daemon takes ownership of it exactly once.
    let listener = unsafe { StdUnixListener::from_raw_fd(3) };
    // systemd passes a blocking descriptor, but Tokio refuses to register one.
    // SAFETY: fcntl only reads and writes descriptor flags.
    unsafe {
        let flags = libc::fcntl(3, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(3, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    Some(listener)
}

fn signal_stream() -> Result<tokio::sync::mpsc::UnboundedReceiver<&'static str>> {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = sigterm.recv() => { let _ = sender.send("SIGTERM"); }
            _ = sigint.recv() => { let _ = sender.send("SIGINT"); }
        }
    });
    Ok(receiver)
}

async fn serve(mut stream: UnixStream, state: Arc<DaemonState>) {
    state.connections.fetch_add(1, Ordering::Relaxed);
    state.touch();
    let peer_cred = stream.peer_cred().ok();
    let peer = peer_cred
        .as_ref()
        .map(|cred| {
            format!(
                "uid={} gid={} pid={}",
                cred.uid(),
                cred.gid(),
                cred.pid().unwrap_or(0)
            )
        })
        .unwrap_or_else(|| "uid=?".into());

    let request = match http::read_request(&mut stream).await {
        Ok(Some(request)) => request,
        Ok(None) => {
            state.connections.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        Err(error) => {
            tracing::warn!(%error, "malformed request");
            state.connections.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    };
    state.touch();
    let request_id = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    tracing::debug!(
        request_id,
        peer,
        method = %request.method,
        path = %request.path,
        "request"
    );

    // Build principal from SO_PEERCRED, honoring an optional on-behalf-of UID
    // passed in the request query. The hop is only accepted when the connecting
    // UID equals the configured gateway UID (VESSEL_GATEWAY_UID).
    let gateway_uid = if GATEWAY_UID.load(Ordering::Relaxed) == u64::MAX {
        None
    } else {
        Some(GATEWAY_UID.load(Ordering::Relaxed) as u32)
    };
    let on_behalf_of = request
        .query
        .get("on_behalf_of")
        .and_then(|value| value.parse::<u32>().ok());
    let principal = match peer_cred {
        Some(cred) => match vessel_core::policy::Principal::from_peercred(
            cred.uid(),
            cred.gid(),
            vessel_engine::PolicyEngine::global()
                .resolve_profile_name(cred.uid(), cred.gid())
                .to_string(),
            on_behalf_of,
            gateway_uid,
        ) {
            Ok(principal) => Some(principal),
            Err(error) => {
                let _ = http::send_error(&mut stream, &error).await;
                state.connections.fetch_sub(1, Ordering::Relaxed);
                return;
            }
        },
        None => None,
    };

    if let Err(error) = route(&mut stream, &request, &state, principal).await {
        let _ = http::send_error(&mut stream, &error).await;
    }
    let _ = stream.shutdown().await;
    state.connections.fetch_sub(1, Ordering::Relaxed);
}

async fn route(
    stream: &mut UnixStream,
    request: &http::Request,
    state: &Arc<DaemonState>,
    principal: Option<vessel_core::policy::Principal>,
) -> Result<(), VesselError> {
    let segments: Vec<&str> = request
        .path
        .trim_start_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let method = request.method.as_str();
    match (method, segments.as_slice()) {
        ("GET", ["v1", "ping"]) => http::send_json(
            stream,
            200,
            &json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}),
        )
        .await
        .map_err(VesselError::Io),
        ("GET", ["v1", "version"]) => http::send_json(
            stream,
            200,
            &json!({"version": env!("CARGO_PKG_VERSION"), "api": "v1"}),
        )
        .await
        .map_err(VesselError::Io),
        ("GET", ["v1", "info"]) => {
            let containers = daemon_engine().list(true)?;
            let running = containers
                .iter()
                .filter(|container| container.state.status == ContainerStatus::Running)
                .count();
            http::send_json(
                stream,
                200,
                &json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "containers": containers.len(),
                    "running": running,
                    "uptime_seconds": state.started.elapsed().as_secs(),
                    "idle_timeout": state.idle_timeout.map(|timeout| timeout.as_secs()),
                }),
            )
            .await
            .map_err(VesselError::Io)
        }
        ("POST", ["v1", "shutdown"]) => {
            state.shutdown.store(true, Ordering::Relaxed);
            state.notify.notify_waiters();
            http::send_json(stream, 200, &json!({"ok": true}))
                .await
                .map_err(VesselError::Io)
        }
        ("GET", ["v1", "containers"]) => {
            let label_filter = request
                .query
                .get("label")
                .map(|value| percent_decode(value));
            let containers = daemon_engine()
                .list(request.query_bool("all"))?
                .into_iter()
                .filter(|container| {
                    label_filter
                        .as_deref()
                        .map(|filter| {
                            vessel_core::labels::matches(&container.config.labels, filter)
                        })
                        .unwrap_or(true)
                })
                .map(redacted_container)
                .collect::<Vec<_>>();
            http::send_json(stream, 200, &containers)
                .await
                .map_err(VesselError::Io)
        }
        ("POST", ["v1", "containers"]) => {
            let mut options: RunOptions =
                serde_json::from_slice(&request.body).map_err(|error| {
                    VesselError::InvalidArgument(format!("invalid create request: {error}"))
                })?;
            // Set principal from peer credentials
            options.principal = principal;
            check_policy(&options)?;
            let container = redacted_container(create_container(state, options).await?);
            http::send_json(stream, 201, &container)
                .await
                .map_err(VesselError::Io)
        }
        ("GET", ["v1", "containers", selector]) => {
            let container = redacted_container(daemon_engine().inspect(selector)?);
            http::send_json(stream, 200, &container)
                .await
                .map_err(VesselError::Io)
        }
        ("GET", ["v1", "containers", selector, "stats"]) => {
            let container = daemon_engine().inspect(selector)?;
            let stats = collect_stats(&container);
            http::send_json(stream, 200, &stats)
                .await
                .map_err(VesselError::Io)
        }
        ("GET", ["v1", "containers", selector, "context"]) => {
            container_context(stream, request, selector).await
        }
        ("GET", ["v1", "overview"]) => {
            let depth = request.query_u64("depth").unwrap_or(0).min(2) as u8;
            let overview = daemon_engine().overview(depth >= 1)?;
            http::send_json(stream, 200, &overview)
                .await
                .map_err(VesselError::Io)
        }
        ("DELETE", ["v1", "containers", selector]) => {
            let force = request.query_bool("force");
            daemon_engine().remove(selector, force)?;
            http::send_json(stream, 200, &json!({"ok": true}))
                .await
                .map_err(VesselError::Io)
        }
        ("POST", ["v1", "containers", selector, action]) => {
            handle_action(stream, request, selector, action, principal).await
        }
        ("GET", ["v1", "containers", selector, "logs"]) => {
            stream_logs(stream, request, selector).await
        }
        ("GET", ["v1", "containers", selector, "wait"]) => wait_container(stream, selector).await,
        ("GET", ["v1", "containers", selector, "top"]) => top(stream, selector).await,
        ("GET", ["v1", "containers", selector, "exec", token]) => {
            let container = daemon_engine().inspect(selector)?;
            match vessel_shim::read_exec_status(
                &container.id,
                token,
                ROOTLESS.load(Ordering::Relaxed),
            ) {
                Some(value) => http::send_json(stream, 200, &value)
                    .await
                    .map_err(VesselError::Io),
                None => {
                    let message = format!("exec session {token} has not finished");
                    http::send_json(
                        stream,
                        404,
                        &json!({"error": {"code": "E_INVALID_ARGUMENT", "message": message, "details": {}}}),
                    )
                    .await
                    .map_err(VesselError::Io)
                }
            }
        }
        ("GET", ["v1", "events"]) => stream_events(stream, request).await,
        ("GET", ["healthz"]) => {
            // Liveness: the daemon is up and answering.
            http::send_json(stream, 200, &json!({"ok": true}))
                .await
                .map_err(VesselError::Io)
        }
        ("GET", ["readyz"]) => {
            // Readiness: the daemon can reach its store and the shim binary.
            let ready = daemon_engine().list(true).is_ok() && shim_binary().exists();
            if ready {
                http::send_json(stream, 200, &json!({"ok": true}))
                    .await
                    .map_err(VesselError::Io)
            } else {
                http::send_json(stream, 503, &json!({"error": {"code": "E_INTERNAL", "message": "not ready", "details": {}}}))
                    .await
                    .map_err(VesselError::Io)
            }
        }
        ("GET", ["metrics"]) => {
            // Prometheus text format. No external dependency: the format is
            // small enough to emit by hand.
            let containers = daemon_engine().list(true).unwrap_or_default();
            let running = containers
                .iter()
                .filter(|container| container.state.status == ContainerStatus::Running)
                .count();
            let total = containers.len();
            let mut body = String::new();
            body.push_str("# HELP vessel_daemon_up 1 if the daemon is running\n");
            body.push_str("# TYPE vessel_daemon_up gauge\n");
            body.push_str("vessel_daemon_up 1\n");
            body.push_str("# HELP vessel_containers_total Total number of known containers\n");
            body.push_str("# TYPE vessel_containers_total gauge\n");
            body.push_str(&format!("vessel_containers_total {}\n", total));
            body.push_str("# HELP vessel_containers_running Number of running containers\n");
            body.push_str("# TYPE vessel_containers_running gauge\n");
            body.push_str(&format!("vessel_containers_running {}\n", running));
            body.push_str("# HELP vessel_daemon_uptime_seconds Daemon uptime in seconds\n");
            body.push_str("# TYPE vessel_daemon_uptime_seconds gauge\n");
            body.push_str(&format!(
                "vessel_daemon_uptime_seconds {}\n",
                state.started.elapsed().as_secs()
            ));
            http::send_text(stream, 200, "text/plain; version=0.0.4", body.as_bytes())
                .await
                .map_err(VesselError::Io)
        }
        _ => {
            let message = format!("{} {} is not supported", request.method, request.path);
            http::send_json(
                stream,
                404,
                &json!({"error": {"code": "E_INVALID_ARGUMENT", "message": message, "details": {}}}),
            )
            .await
            .map_err(VesselError::Io)
        }
    }
}

async fn handle_action(
    stream: &mut UnixStream,
    request: &http::Request,
    selector: &str,
    action: &str,
    principal: Option<vessel_core::policy::Principal>,
) -> Result<(), VesselError> {
    let engine = daemon_engine();
    match action {
        "stop" => {
            let timeout = request.query_u64("timeout").unwrap_or(10);
            let container = engine.inspect(selector)?;
            // A restarting container may be momentarily `exited` (backoff).
            // It still needs the stop command so the shim does not restart it.
            let stopping = container.state.status == ContainerStatus::Running
                || container.config.restart.mode != RestartMode::No;
            if stopping {
                if !shim_command(&container.id, json!({"cmd": "stop", "timeout": timeout})).await
                    && container.state.status == ContainerStatus::Running
                {
                    engine.signal(&container.id, Signal::SIGTERM)?;
                }
                wait_stopped(&container.id, Duration::from_secs(timeout + 5)).await?;
                let mut current = engine.inspect(&container.id)?;
                if !matches!(
                    current.state.status,
                    ContainerStatus::Running | ContainerStatus::Created
                ) {
                    current.state.reason = Some("stopped_by_user".into());
                    engine.store().update_state(&current.id, &current.state)?;
                }
            }
            http::send_json(stream, 200, &json!({"ok": true}))
                .await
                .map_err(VesselError::Io)
        }
        "kill" => {
            let signal = request
                .query
                .get("signal")
                .cloned()
                .unwrap_or_else(|| "KILL".into());
            let container = engine.inspect(selector)?;
            if container.state.status != ContainerStatus::Running {
                return Err(VesselError::ContainerNotRunning(container.name));
            }
            if !shim_command(&container.id, json!({"cmd": "kill", "signal": signal})).await {
                let signal = parse_signal(&signal)?;
                engine.signal(&container.id, signal)?;
            }
            http::send_json(stream, 200, &json!({"ok": true}))
                .await
                .map_err(VesselError::Io)
        }
        "exec" | "attach" | "resize" => {
            let container = engine.inspect(selector)?;

            // Policy check for exec/attach
            if let Some(ref principal) = principal {
                let policy_engine = PolicyEngine::global();
                let decision = policy_engine.check_exec(principal, container.config.creator_uid);
                policy_engine.audit(
                    principal,
                    action.to_string(),
                    serde_json::json!({
                        "container": selector,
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

            if container.state.status != ContainerStatus::Running {
                return Err(VesselError::ContainerNotRunning(container.name));
            }
            let mut command: Value =
                serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            if !command.is_object() {
                return Err(VesselError::InvalidArgument(
                    "request body must be a JSON object".into(),
                ));
            }
            command["cmd"] = json!(action);
            let mut response = shim_request(&container.id, command).await.ok_or_else(|| {
                VesselError::RuntimeSetup(format!("container {} has no live shim", container.name))
            })?;
            if response.get("ok").and_then(Value::as_bool) != Some(true) {
                let code = response
                    .get("error")
                    .and_then(|error| error.get("code"))
                    .and_then(Value::as_str)
                    .unwrap_or("E_RUNTIME_SETUP");
                let message = response
                    .get("error")
                    .and_then(|error| error.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("shim refused the request")
                    .to_string();
                return Err(VesselError::ChildFailure {
                    code: code_from_wire(code),
                    exit_code: 125,
                    message,
                });
            }
            response["id"] = json!(container.id);
            http::send_json(stream, 200, &response)
                .await
                .map_err(VesselError::Io)
        }
        "restart" => {
            let container = engine.inspect(selector)?;
            let previous = container.state.started_at;
            if !shim_command(&container.id, json!({"cmd": "restart"})).await {
                return Err(VesselError::RuntimeSetup(format!(
                    "container {} has no live shim; cannot restart it",
                    container.name
                )));
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let current = engine.inspect(&container.id)?;
                if current.state.status == ContainerStatus::Running
                    && current.state.started_at != previous
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(VesselError::RuntimeSetup(format!(
                        "container {} did not restart in time",
                        container.name
                    )));
                }
                sleep(STATUS_POLL).await;
            }
            http::send_json(stream, 200, &json!({"ok": true}))
                .await
                .map_err(VesselError::Io)
        }
        _ => Err(VesselError::InvalidArgument(format!(
            "unknown container action {action:?}"
        ))),
    }
}

async fn wait_container(stream: &mut UnixStream, selector: &str) -> Result<(), VesselError> {
    let engine = daemon_engine();
    loop {
        let container = engine.inspect(selector)?;
        match container.state.status {
            ContainerStatus::Running => {}
            ContainerStatus::Exited => {
                return http::send_json(
                    stream,
                    200,
                    &json!({
                        "id": container.id,
                        "exit_code": container.state.exit_code,
                        "signal": container.state.signal,
                        "oom_killed": container.state.oom_killed,
                    }),
                )
                .await
                .map_err(VesselError::Io)
            }
            ContainerStatus::Dead => {
                return Err(VesselError::RuntimeSetup(
                    container
                        .state
                        .reason_detail
                        .clone()
                        .unwrap_or_else(|| format!("container {} is dead", container.name)),
                ))
            }
            ContainerStatus::Created | ContainerStatus::Checkpointed => {}
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn top(stream: &mut UnixStream, selector: &str) -> Result<(), VesselError> {
    let container = daemon_engine().inspect(selector)?;
    if container.state.status != ContainerStatus::Running {
        return Err(VesselError::ContainerNotRunning(container.name));
    }
    let procs_path = vessel_core::paths::cgroup_root_for(ROOTLESS.load(Ordering::Relaxed))
        .join(&container.id)
        .join("cgroup.procs");
    let contents = fs::read_to_string(&procs_path).map_err(|error| {
        VesselError::Filesystem(format!("cannot read {}: {error}", procs_path.display()))
    })?;
    let mut processes = Vec::new();
    for pid in contents
        .lines()
        .filter_map(|line| line.trim().parse::<i32>().ok())
    {
        let command = fs::read(format!("/proc/{pid}/cmdline"))
            .map(|bytes| {
                bytes
                    .split(|byte| *byte == 0)
                    .filter(|part| !part.is_empty())
                    .map(|part| String::from_utf8_lossy(part).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        processes.push(json!({"pid": pid, "command": command}));
    }
    http::send_json(
        stream,
        200,
        &json!({"titles": ["PID", "COMMAND"], "processes": processes}),
    )
    .await
    .map_err(VesselError::Io)
}

#[derive(Debug, Clone)]
struct LogEntry {
    end: u64,
    time: u64,
    stream: String,
    text: String,
}

#[derive(Debug, Clone)]
struct LogViewOptions {
    tail: Option<usize>,
    since: Option<u64>,
    until: Option<u64>,
    grep: Option<String>,
    errors_only: bool,
    max_bytes: usize,
    since_cursor: Option<u64>,
    collapse: bool,
}

impl LogViewOptions {
    fn from_request(request: &http::Request) -> Self {
        LogViewOptions {
            tail: request.query_u64("tail").map(|value| value as usize),
            since: request.query_u64("since"),
            until: request.query_u64("until"),
            grep: request.query.get("grep").map(|value| percent_decode(value)),
            errors_only: request.query_bool("errors_only") || request.query_bool("errors-only"),
            max_bytes: request.query_u64("max_bytes").unwrap_or(64 * 1024) as usize,
            since_cursor: request.query_u64("since_cursor"),
            collapse: !request.query_bool("no_collapse"),
        }
    }

    fn matches(&self, entry: &LogEntry) -> bool {
        if let Some(cursor) = self.since_cursor {
            if entry.end <= cursor {
                return false;
            }
        }
        if let Some(since) = self.since {
            if entry.time < since {
                return false;
            }
        }
        if let Some(until) = self.until {
            if entry.time > until {
                return false;
            }
        }
        if let Some(grep) = &self.grep {
            if !entry.text.contains(grep) {
                return false;
            }
        }
        !(self.errors_only && !looks_like_error(entry))
    }
}

fn looks_like_error(entry: &LogEntry) -> bool {
    if entry.stream == "stderr" {
        return true;
    }
    let lower = entry.text.to_ascii_lowercase();
    ["error", "fatal", "panic", "warn", "fail"]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    decoded.push(byte);
                    index += 3;
                } else {
                    decoded.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn read_log_entries(path: &Path) -> Vec<LogEntry> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    let mut offset = 0_u64;
    for raw in bytes.split_inclusive(|byte| *byte == b'\n') {
        offset += raw.len() as u64;
        let text = String::from_utf8_lossy(raw);
        let line = text.trim_end_matches(['\n', '\r']);
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        entries.push(LogEntry {
            end: offset,
            time: value.get("time").and_then(Value::as_u64).unwrap_or(0),
            stream: value
                .get("stream")
                .and_then(Value::as_str)
                .unwrap_or("stdout")
                .to_string(),
            text: value
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    entries
}

/// Applies filters, a byte budget and repeat collapsing. The returned cursor is
/// the byte offset of the last included line, so `since_cursor` can resume.
fn log_view(entries: &[LogEntry], options: &LogViewOptions) -> Value {
    let mut selected: Vec<&LogEntry> = entries
        .iter()
        .filter(|entry| options.matches(entry))
        .collect();
    if let Some(tail) = options.tail {
        if selected.len() > tail {
            selected = selected.split_off(selected.len() - tail);
        }
    }

    let mut total = 0_usize;
    let mut start = selected.len();
    for (index, entry) in selected.iter().enumerate().rev() {
        total += entry.text.len() + 32;
        if total > options.max_bytes {
            start = index + 1;
            break;
        }
        start = index;
    }
    let dropped = start;
    // Advance the cursor to the last filtered line even when the byte budget
    // dropped it, so the next call resumes after what this call examined.
    let cursor = selected
        .last()
        .map(|entry| entry.end)
        .or(options.since_cursor)
        .unwrap_or(0);
    let selected = &selected[start..];

    let mut lines: Vec<Value> = Vec::new();
    let mut previous: Option<(String, String)> = None;
    for entry in selected {
        let key = (entry.stream.clone(), entry.text.clone());
        if options.collapse && previous.as_ref() == Some(&key) {
            if let Some(last) = lines.last_mut() {
                let count = last.get("count").and_then(Value::as_u64).unwrap_or(1);
                last["count"] = json!(count + 1);
            }
            continue;
        }
        lines.push(json!({
            "time": entry.time,
            "stream": entry.stream,
            "text": entry.text,
            "count": 1,
        }));
        previous = Some(key);
    }

    json!({
        "lines": lines,
        "count": lines.len(),
        "dropped": dropped,
        "truncated": dropped > 0,
        "cursor": cursor,
    })
}

async fn stream_logs(
    stream: &mut UnixStream,
    request: &http::Request,
    selector: &str,
) -> Result<(), VesselError> {
    let container = daemon_engine().inspect(selector)?;
    if let Some(filter) = request.query.get("label") {
        let filter = percent_decode(filter);
        if !vessel_core::labels::matches(&container.config.labels, &filter) {
            return Err(VesselError::InvalidArgument(format!(
                "container {} does not match label filter {filter:?}",
                container.name
            )));
        }
    }
    let path = paths::container_log_path_for(&container.id, ROOTLESS.load(Ordering::Relaxed));
    let follow = request.query_bool("follow");
    let options = LogViewOptions::from_request(request);

    if !follow {
        let view = log_view(&read_log_entries(&path), &options);
        if request.query_bool("json") {
            return http::send_json(stream, 200, &view)
                .await
                .map_err(VesselError::Io);
        }
        http::begin_stream(stream, 200, "application/x-ndjson")
            .await
            .map_err(VesselError::Io)?;
        for line in view["lines"].as_array().cloned().unwrap_or_default() {
            let encoded = serde_json::to_string(&line).map_err(|error| {
                VesselError::Internal(format!("cannot encode log line: {error}"))
            })?;
            if stream.write_all(encoded.as_bytes()).await.is_err()
                || stream.write_all(b"\n").await.is_err()
            {
                return Ok(());
            }
        }
        let _ = stream.flush().await;
        return Ok(());
    }

    http::begin_stream(stream, 200, "application/x-ndjson")
        .await
        .map_err(VesselError::Io)?;
    let entries = read_log_entries(&path);
    let mut cursor = options.since_cursor.unwrap_or(0);
    let mut pending: Vec<LogEntry> = entries
        .iter()
        .filter(|entry| entry.end > cursor && options.matches(entry))
        .cloned()
        .collect();
    if let Some(tail) = options.tail {
        if pending.len() > tail {
            pending = pending.split_off(pending.len() - tail);
        }
    }
    for entry in &pending {
        cursor = entry.end;
        let line = json!({
            "time": entry.time,
            "stream": entry.stream,
            "text": entry.text,
            "count": 1,
        });
        let encoded = serde_json::to_string(&line)
            .map_err(|error| VesselError::Internal(format!("cannot encode log line: {error}")))?;
        if stream.write_all(encoded.as_bytes()).await.is_err()
            || stream.write_all(b"\n").await.is_err()
        {
            return Ok(());
        }
    }
    let _ = stream.flush().await;

    loop {
        sleep(Duration::from_millis(150)).await;
        for entry in read_log_entries(&path) {
            if entry.end <= cursor || !options.matches(&entry) {
                continue;
            }
            cursor = entry.end;
            let line = json!({
                "time": entry.time,
                "stream": entry.stream,
                "text": entry.text,
                "count": 1,
            });
            let encoded = serde_json::to_string(&line).map_err(|error| {
                VesselError::Internal(format!("cannot encode log line: {error}"))
            })?;
            if stream.write_all(encoded.as_bytes()).await.is_err()
                || stream.write_all(b"\n").await.is_err()
            {
                return Ok(());
            }
        }
        let _ = stream.flush().await;
        if let Ok(current) = daemon_engine().inspect(&container.id) {
            if current.state.status != ContainerStatus::Running
                && fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0) <= cursor
            {
                return Ok(());
            }
        }
    }
}

async fn container_context(
    stream: &mut UnixStream,
    request: &http::Request,
    selector: &str,
) -> Result<(), VesselError> {
    let container = daemon_engine().inspect(selector)?;
    let entries = read_log_entries(&paths::container_log_path_for(
        &container.id,
        ROOTLESS.load(Ordering::Relaxed),
    ));
    let mut options = LogViewOptions::from_request(request);
    if options.tail.is_none() {
        options.tail = Some(50);
    }
    let logs = log_view(&entries, &options);
    let stats = collect_stats(&container);
    let env: Vec<Value> = vessel_core::redact::redact_env(&container.config.env)
        .iter()
        .map(|entry| {
            let (key, value) = vessel_core::redact::env_pair(entry);
            json!({"key": key, "value": value})
        })
        .collect();
    let uptime = container
        .state
        .started_at
        .filter(|_| container.state.status == ContainerStatus::Running)
        .map(|started| now_secs().saturating_sub(started));
    let document = json!({
        "id": container.id,
        "name": container.name,
        "status": container.state.status,
        "uptime_seconds": uptime,
        "exit": {
            "code": container.state.exit_code,
            "signal": container.state.signal,
            "oom_killed": container.state.oom_killed,
            "reason": container.state.reason,
            "detail": container.state.reason_detail,
            "error_code": container.state.error_code,
            "started_at": container.state.started_at,
            "finished_at": container.state.finished_at,
            "restart_count": container.state.restart_count,
        },
        "image": {
            "reference": container.config.image,
            "digest": container.config.image_digest,
        },
        "network": serde_json::to_value(container.config.network).unwrap_or(Value::Null),
        "ports": Vec::<Value>::new(),
        "mounts": container.config.mounts,
        "labels": container.config.labels,
        "env": env,
        "resources": stats,
        "logs": logs,
    });
    http::send_json(stream, 200, &document)
        .await
        .map_err(VesselError::Io)
}

fn redacted_container(mut container: Container) -> Container {
    container.config.env = vessel_core::redact::redact_env(&container.config.env);
    container
}

/// Reads one cgroup v2 file as an unsigned number. `max` and missing files map
/// to `None` so the JSON says "unlimited/unknown" instead of pretending 0.
fn cgroup_number(dir: &Path, name: &str) -> Option<u64> {
    fs::read_to_string(dir.join(name)).ok()?.trim().parse().ok()
}

fn cgroup_keyed(dir: &Path, name: &str, key: &str) -> Option<u64> {
    let contents = fs::read_to_string(dir.join(name)).ok()?;
    contents.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        (parts.next()? == key)
            .then(|| parts.next()?.parse().ok())
            .flatten()
    })
}

fn collect_stats(container: &Container) -> Value {
    let dir =
        vessel_core::paths::cgroup_root_for(ROOTLESS.load(Ordering::Relaxed)).join(&container.id);
    let memory_usage = cgroup_number(&dir, "memory.current");
    let memory_limit = cgroup_number(&dir, "memory.max");
    let memory_cache = cgroup_keyed(&dir, "memory.stat", "file");
    let usage_usec = cgroup_keyed(&dir, "cpu.stat", "usage_usec");
    let throttled_usec = cgroup_keyed(&dir, "cpu.stat", "throttled_usec");
    let nr_throttled = cgroup_keyed(&dir, "cpu.stat", "nr_throttled");
    let pids_current = cgroup_number(&dir, "pids.current");
    let pids_limit = cgroup_number(&dir, "pids.max");
    let (read_bytes, write_bytes) = io_totals(&dir);
    let (rx_bytes, tx_bytes) = network_totals(container.state.pid);

    json!({
        "id": container.id,
        "name": container.name,
        "memory": {
            "usage": memory_usage,
            "limit": memory_limit,
            "cache": memory_cache,
        },
        "cpu": {
            "usage_usec": usage_usec,
            "throttled_usec": throttled_usec,
            "nr_throttled": nr_throttled,
        },
        "pids": {
            "current": pids_current,
            "limit": pids_limit,
        },
        "io": {
            "read_bytes": read_bytes,
            "write_bytes": write_bytes,
        },
        "network": {
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
        },
    })
}

fn io_totals(dir: &Path) -> (u64, u64) {
    let Ok(contents) = fs::read_to_string(dir.join("io.stat")) else {
        return (0, 0);
    };
    let mut read = 0_u64;
    let mut written = 0_u64;
    for line in contents.lines() {
        for field in line.split_whitespace() {
            if let Some(value) = field.strip_prefix("rbytes=") {
                read += value.parse::<u64>().unwrap_or(0);
            } else if let Some(value) = field.strip_prefix("wbytes=") {
                written += value.parse::<u64>().unwrap_or(0);
            }
        }
    }
    (read, written)
}

fn network_totals(pid: Option<i32>) -> (u64, u64) {
    let Some(pid) = pid else {
        return (0, 0);
    };
    let Ok(contents) = fs::read_to_string(format!("/proc/{pid}/net/dev")) else {
        return (0, 0);
    };
    let mut received = 0_u64;
    let mut sent = 0_u64;
    for line in contents.lines().skip(2) {
        let Some((_, values)) = line.split_once(':') else {
            continue;
        };
        let fields: Vec<&str> = values.split_whitespace().collect();
        if fields.len() >= 9 {
            received += fields[0].parse::<u64>().unwrap_or(0);
            sent += fields[8].parse::<u64>().unwrap_or(0);
        }
    }
    (received, sent)
}

async fn stream_events(
    stream: &mut UnixStream,
    request: &http::Request,
) -> Result<(), VesselError> {
    let mut since = request.query_u64("since").unwrap_or(0);
    let follow = request.query_bool("follow");
    let label_filter = request
        .query
        .get("label")
        .map(|value| percent_decode(value));
    // Events do not carry a label snapshot, so resolve the filter against the
    // current container records. Events of already-removed containers are
    // excluded when a label filter is active.
    let matching: Option<BTreeSet<String>> = label_filter.map(|filter| {
        daemon_engine()
            .list(true)
            .unwrap_or_default()
            .into_iter()
            .filter(|container| vessel_core::labels::matches(&container.config.labels, &filter))
            .map(|container| container.id)
            .collect()
    });
    let log = EventLog::open_for(ROOTLESS.load(Ordering::Relaxed));
    http::begin_stream(stream, 200, "application/x-ndjson")
        .await
        .map_err(VesselError::Io)?;

    loop {
        let events = log.since(since)?;
        for event in events {
            since = event.seq;
            if let Some(matching) = &matching {
                let keep = event
                    .container
                    .as_ref()
                    .map(|id| matching.contains(id))
                    .unwrap_or(false);
                if !keep {
                    continue;
                }
            }
            let line = serde_json::to_string(&event).map_err(|error| {
                VesselError::Internal(format!("cannot serialize event: {error}"))
            })?;
            if stream.write_all(line.as_bytes()).await.is_err()
                || stream.write_all(b"\n").await.is_err()
            {
                return Ok(());
            }
        }
        let _ = stream.flush().await;
        if !follow {
            return Ok(());
        }
        sleep(Duration::from_millis(200)).await;
    }
}

async fn create_container(
    state: &Arc<DaemonState>,
    mut options: RunOptions,
) -> Result<Container, VesselError> {
    let id = id::full_id()?;
    let rootless = ROOTLESS.load(Ordering::Relaxed);
    // The daemon owns the store mode. Never let a client select the rootful
    // store from a rootless daemon (or vice versa), which would mix records
    // and paths across privilege boundaries.
    options.rootless = Some(rootless);
    if options.runtime_handler_binary.is_none() {
        options.runtime_handler_binary =
            std::env::var_os("VESSEL_RUNTIME_HANDLER_BIN").map(std::path::PathBuf::from);
    }
    if options.runtime_handler_root.is_none() {
        options.runtime_handler_root =
            std::env::var_os("VESSEL_RUNTIME_HANDLER_ROOT").map(std::path::PathBuf::from);
    }
    paths::ensure_data_root_for(rootless)?;
    let request_path = paths::shim_request_path_for(&id, rootless);
    if let Some(parent) = request_path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            VesselError::Filesystem(format!("cannot create shim request directory: {error}"))
        })?;
    }
    let encoded = serde_json::to_vec(&options)
        .map_err(|error| VesselError::Internal(format!("cannot encode run request: {error}")))?;
    fs::write(&request_path, encoded)
        .map_err(|error| VesselError::Filesystem(format!("cannot write shim request: {error}")))?;
    let _ = fs::remove_dir_all(paths::container_runtime_dir_for(&id, rootless));

    if let Err(error) = spawn_shim(state, &id) {
        let _ = fs::remove_file(&request_path);
        return Err(error);
    }

    let status = wait_for_shim(&id).await?;
    if status.phase == "failed" {
        let error = status.error.unwrap_or(vessel_shim::ShimError {
            code: "E_RUNTIME_SETUP".into(),
            message: "container setup failed".into(),
        });
        return Err(VesselError::ChildFailure {
            code: code_from_wire(&error.code),
            exit_code: 125,
            message: error.message,
        });
    }

    // The container record is written before the shim reports running. Retry
    // briefly so a very fast exit cannot race the response.
    let engine = daemon_engine();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match engine.store().find(&id) {
            Ok(container) => return Ok(container),
            Err(error) if Instant::now() < deadline => {
                tracing::debug!(%error, "container record not visible yet");
                sleep(STATUS_POLL).await;
            }
            Err(error) => return Err(error),
        }
    }
}

fn spawn_shim(state: &Arc<DaemonState>, id: &str) -> Result<(), VesselError> {
    let binary = shim_binary();
    let mut command = std::process::Command::new(&binary);
    command.arg("--id").arg(id);
    if ROOTLESS.load(Ordering::Relaxed) {
        command.arg("--rootless");
    }
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
    let child = command.spawn().map_err(|error| {
        VesselError::RuntimeSetup(format!("cannot start {}: {error}", binary.display()))
    })?;
    state
        .shims
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(child);
    Ok(())
}

fn shim_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("VESSEL_SHIM_BIN") {
        return PathBuf::from(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(directory) = exe.parent() {
            let candidate = directory.join("vessel-shim");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("vessel-shim")
}

async fn wait_for_shim(id: &str) -> Result<vessel_shim::ShimStatus, VesselError> {
    let deadline = Instant::now() + CREATE_TIMEOUT;
    loop {
        if let Some(status) = shim_status(id).await {
            if status.phase != "starting" {
                return Ok(status);
            }
        }
        if let Some(error) = vessel_shim::read_runtime_error(id, ROOTLESS.load(Ordering::Relaxed)) {
            return Ok(vessel_shim::ShimStatus {
                phase: "failed".into(),
                version: vessel_shim::SHIM_PROTOCOL_VERSION,
                pid: None,
                restart_count: 0,
                error: Some(error),
            });
        }
        if Instant::now() >= deadline {
            return Err(VesselError::RuntimeSetup(
                "timed out waiting for the container shim".into(),
            ));
        }
        sleep(STATUS_POLL).await;
    }
}

async fn shim_status(id: &str) -> Option<vessel_shim::ShimStatus> {
    let value = shim_request(id, json!({"cmd": "status"})).await?;
    serde_json::from_value(value).ok()
}

/// Sends one control command. Returns false when the shim is unreachable.
async fn shim_command(id: &str, command: Value) -> bool {
    shim_request(id, command).await.is_some()
}

async fn shim_request(id: &str, command: Value) -> Option<Value> {
    let socket = paths::shim_socket_for(id, ROOTLESS.load(Ordering::Relaxed));
    let mut stream = UnixStream::connect(&socket).await.ok()?;
    let mut payload = serde_json::to_vec(&command).ok()?;
    payload.push(b'\n');
    stream.write_all(&payload).await.ok()?;
    stream.flush().await.ok()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .ok()?
        .ok()?;
    let value: serde_json::Value = serde_json::from_str(&line).ok()?;
    // Negotiate the shim protocol version. A mismatch means a newer daemon
    // is talking to an older shim (or vice versa); refuse rather than
    // misinterpret the wire format.
    if let Some(version) = value.get("version").and_then(|v| v.as_u64()) {
        if version != vessel_shim::SHIM_PROTOCOL_VERSION as u64 {
            return None;
        }
    }
    Some(value)
}

async fn wait_stopped(id: &str, timeout: Duration) -> Result<(), VesselError> {
    let engine = daemon_engine();
    let deadline = Instant::now() + timeout;
    loop {
        let container = engine.inspect(id)?;
        if !matches!(
            container.state.status,
            ContainerStatus::Running | ContainerStatus::Created
        ) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = engine.signal(id, Signal::SIGKILL);
            let kill_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < kill_deadline {
                let container = engine.inspect(id)?;
                if container.state.status != ContainerStatus::Running {
                    return Ok(());
                }
                sleep(Duration::from_millis(50)).await;
            }
            return Err(VesselError::RuntimeSetup(format!(
                "container {id} did not stop"
            )));
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn parse_signal(value: &str) -> Result<Signal, VesselError> {
    match value
        .trim()
        .trim_start_matches("SIG")
        .to_ascii_uppercase()
        .as_str()
    {
        "TERM" | "15" => Ok(Signal::SIGTERM),
        "INT" | "2" => Ok(Signal::SIGINT),
        "KILL" | "9" => Ok(Signal::SIGKILL),
        "HUP" | "1" => Ok(Signal::SIGHUP),
        "QUIT" | "3" => Ok(Signal::SIGQUIT),
        "USR1" | "10" => Ok(Signal::SIGUSR1),
        "USR2" | "12" => Ok(Signal::SIGUSR2),
        other => Err(VesselError::InvalidArgument(format!(
            "unknown signal {other:?}"
        ))),
    }
}

/// Phase 5 admission policy: the socket's permissions are the authentication,
/// and widening options are denied by default (roadmap 5.8).
fn check_policy(options: &RunOptions) -> Result<(), VesselError> {
    let allow_privileged = std::env::var("VESSEL_ALLOW_PRIVILEGED").as_deref() == Ok("1");
    if options.security.privileged && !allow_privileged {
        return Err(VesselError::PolicyDenied(
            "--privileged is disabled by policy (set VESSEL_ALLOW_PRIVILEGED=1 to override)".into(),
        ));
    }

    // Host networking shares the host's namespace, so it bypasses the network
    // isolation the rest of the system assumes. It is opt-in for the daemon.
    if options.network == vessel_core::config::NetworkMode::Host
        && std::env::var("VESSEL_ALLOW_HOST_NETWORK").as_deref() != Ok("1")
    {
        return Err(VesselError::PolicyDenied(
            "--network host is disabled by policy (set VESSEL_ALLOW_HOST_NETWORK=1 to override)"
                .into(),
        ));
    }

    // Bind mounts can rewrite the host's own configuration. Refuse the paths
    // that would let a container escape its sandbox until an explicit grant.
    let allow_sensitive = std::env::var("VESSEL_ALLOW_SENSITIVE_MOUNTS").as_deref() == Ok("1");
    if !options.mounts.is_empty() && !allow_sensitive {
        let data_root = paths::data_root_for(ROOTLESS.load(Ordering::Relaxed))
            .canonicalize()
            .unwrap_or_else(|_| paths::data_root_for(ROOTLESS.load(Ordering::Relaxed)));
        for mount in &options.mounts {
            let (source, destination, named) = match mount {
                vessel_core::config::Mount::Bind {
                    source,
                    destination,
                    named,
                    ..
                } => (source.as_str(), destination, *named),
                vessel_core::config::Mount::Tmpfs { destination, .. } => {
                    if !destination.is_absolute() {
                        return Err(VesselError::InvalidArgument(format!(
                            "tmpfs destination {:?} must be an absolute path",
                            destination
                        )));
                    }
                    continue;
                }
            };
            if named {
                vessel_core::name::validate_volume_name(source)?;
                if !destination.is_absolute() {
                    return Err(VesselError::InvalidArgument(format!(
                        "mount destination {:?} must be an absolute path",
                        destination
                    )));
                }
                continue;
            }
            if !Path::new(source).is_absolute() {
                return Err(VesselError::InvalidArgument(format!(
                    "bind source {:?} must be an absolute path",
                    source
                )));
            }
            if !destination.is_absolute() {
                return Err(VesselError::InvalidArgument(format!(
                    "bind destination {:?} must be an absolute path",
                    destination
                )));
            }
            let resolved = Path::new(source).canonicalize().map_err(|error| {
                VesselError::InvalidArgument(format!(
                    "bind source {} cannot be resolved: {error}",
                    source
                ))
            })?;
            if is_sensitive_bind_source(&resolved, &data_root) {
                return Err(VesselError::PolicyDenied(format!(
                    "bind source {} is denied by policy (set VESSEL_ALLOW_SENSITIVE_MOUNTS=1 to override)",
                    resolved.display()
                )));
            }
        }
    }
    Ok(())
}

/// Host paths that expose the host's configuration, kernel interfaces or the
/// Vessel data root. Mounting any of them gives a container control over the
/// host or over other containers.
fn is_sensitive_bind_source(source: &Path, data_root: &Path) -> bool {
    if source == Path::new("/") {
        return true;
    }
    const DENIED: &[&str] = &[
        "/etc", "/proc", "/sys", "/dev", "/run", "/var/run", "/boot", "/root",
    ];
    if DENIED.iter().any(|path| source.starts_with(path)) {
        return true;
    }
    !data_root.as_os_str().is_empty() && source.starts_with(data_root)
}

fn set_socket_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("cannot set permissions on {}", path.display()))?;
    if let Ok(Some(group)) = nix::unistd::Group::from_name("vessel") {
        let _ = nix::unistd::chown(path, None, Some(group.gid));
    }
    Ok(())
}

fn write_pid_file(rootless: bool) -> Result<()> {
    let path = if rootless {
        paths::runtime_dir_for(true).join("vesseld.pid")
    } else {
        paths::daemon_pid_path()
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, format!("{}\n", std::process::id()))
        .with_context(|| format!("cannot write {}", path.display()))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_bind_sources_are_refused() {
        let data_root = Path::new("/var/lib/vessel");
        for denied in [
            "/",
            "/etc",
            "/etc/passwd",
            "/proc",
            "/sys/fs/cgroup",
            "/dev",
            "/run/docker.sock",
            "/var/run",
            "/boot",
            "/root",
            "/var/lib/vessel/images",
        ] {
            assert!(
                is_sensitive_bind_source(Path::new(denied), data_root),
                "{denied} must be denied"
            );
        }
        for allowed in ["/home/dev/project", "/srv/data", "/var/lib/vessel-test"] {
            assert!(
                !is_sensitive_bind_source(Path::new(allowed), data_root),
                "{allowed} must be allowed"
            );
        }
    }

    #[test]
    fn sandbox_reaper_skips_containers_still_starting() {
        let mut labels = BTreeMap::new();
        labels.insert("vessel.sandbox".to_string(), "true".to_string());
        labels.insert("vessel.sandbox.expires_at".to_string(), "100".to_string());

        assert!(!sandbox_reapable(
            ContainerStatus::Created,
            95,
            &labels,
            101
        ));
        assert!(sandbox_reapable(ContainerStatus::Created, 60, &labels, 101));
        assert!(sandbox_reapable(ContainerStatus::Running, 95, &labels, 101));
        assert!(!sandbox_reapable(ContainerStatus::Running, 95, &labels, 99));

        labels.remove("vessel.sandbox");
        assert!(!sandbox_reapable(
            ContainerStatus::Running,
            95,
            &labels,
            101
        ));
    }
}

#[cfg(test)]
mod log_view_tests {
    use super::*;

    fn entries() -> Vec<LogEntry> {
        vec![
            LogEntry {
                end: 10,
                time: 100,
                stream: "stdout".into(),
                text: "same".into(),
            },
            LogEntry {
                end: 20,
                time: 101,
                stream: "stdout".into(),
                text: "same".into(),
            },
            LogEntry {
                end: 30,
                time: 102,
                stream: "stdout".into(),
                text: "same".into(),
            },
            LogEntry {
                end: 40,
                time: 103,
                stream: "stderr".into(),
                text: "boom".into(),
            },
        ]
    }

    fn options() -> LogViewOptions {
        LogViewOptions {
            tail: None,
            since: None,
            until: None,
            grep: None,
            errors_only: false,
            max_bytes: 64 * 1024,
            since_cursor: None,
            collapse: true,
        }
    }

    #[test]
    fn collapses_consecutive_repeats_and_keeps_a_cursor() {
        let view = log_view(&entries(), &options());
        let lines = view["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["count"], 3);
        assert_eq!(lines[1]["text"], "boom");
        assert_eq!(view["cursor"], 40);
        assert_eq!(view["truncated"], false);
    }

    #[test]
    fn errors_only_keeps_stderr() {
        let mut options = options();
        options.errors_only = true;
        let view = log_view(&entries(), &options);
        let lines = view["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["text"], "boom");
    }

    #[test]
    fn byte_budget_drops_oldest_lines_and_resumes() {
        let mut options = options();
        options.max_bytes = 10;
        let view = log_view(&entries(), &options);
        assert_eq!(view["truncated"], true);
        assert_eq!(view["cursor"], 40);
        let cursor = view["cursor"].as_u64().unwrap();

        let mut resumed = options;
        resumed.since_cursor = Some(cursor);
        let view = log_view(&entries(), &resumed);
        assert_eq!(view["count"], 0);
        assert_eq!(view["cursor"], cursor);
    }

    #[test]
    fn grep_and_until_filter() {
        let mut options = options();
        options.grep = Some("boom".into());
        options.until = Some(103);
        let view = log_view(&entries(), &options);
        assert_eq!(view["count"], 1);
        assert_eq!(view["lines"][0]["text"], "boom");
    }
}
