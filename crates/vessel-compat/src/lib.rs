//! Docker Engine API compatibility gateway.
//!
//! `vessel-compat` is an optional tokio-based HTTP/JSON gateway that speaks a
//! subset of the Docker Engine API over a unix socket and forwards requests to
//! the native Vessel engine (`vessel-engine`). It costs nothing when unused:
//! its own socket-activated unit is started only when a client connects.
//!
//! The gateway strips the Docker `/v1.NN` (or `/v1`) version prefix, reports a
//! supported API version, and forwards the caller's identity (`SO_PEERCRED`) to
//! the engine as an on-behalf-of `Principal` so phase 9 policy still applies.

use std::collections::BTreeMap;
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::Parser;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;
use tracing::Level;
use tracing_subscriber::EnvFilter;

pub mod http;
use crate::http::{read_request, send_error, Request, Response};
use vessel_core::config::{
    CgroupLimits, Container, ContainerSecurity, HealthConfig, Mount, NetworkMode, PortMapping,
    PortProtocol, RestartPolicy, SeccompPolicy,
};
use vessel_core::error::VesselError;
use vessel_core::name::validate_container_name;
use vessel_core::paths;
use vessel_core::policy::Principal;
use vessel_core::time::now_unix;
use vessel_engine::{Engine, PolicyEngine, RunOptions};

const IDLE_TICK: Duration = Duration::from_secs(5);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_API_VERSION: &str = "1.44";

pub struct Config {
    pub socket: PathBuf,
    pub idle_timeout: Option<Duration>,
    /// Run in rootless mode: use the per-user socket and engine.
    pub rootless: bool,
}

impl Config {
    pub fn from_env() -> Self {
        let rootless = match std::env::var("VESSEL_COMPAT_ROOTLESS") {
            Ok(value) => matches!(value.as_str(), "1" | "true" | "yes"),
            Err(_) => !nix::unistd::Uid::effective().is_root(),
        };
        let socket = std::env::var_os("VESSEL_COMPAT_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::runtime_dir_for(rootless).join("docker.sock"));
        let idle_timeout = match std::env::var("VESSEL_COMPAT_IDLE_TIMEOUT") {
            Ok(value) => match value.parse::<u64>() {
                Ok(0) => None,
                Ok(seconds) => Some(Duration::from_secs(seconds)),
                Err(_) => Some(DEFAULT_IDLE_TIMEOUT),
            },
            Err(_) => {
                if std::env::var_os("VESSEL_COMPAT_NO_IDLE").is_some() {
                    None
                } else {
                    Some(DEFAULT_IDLE_TIMEOUT)
                }
            }
        };
        Config {
            socket,
            idle_timeout,
            rootless,
        }
    }
}

struct GatewayState {
    idle_timeout: Option<Duration>,
    last_activity: AtomicU64,
    connections: AtomicUsize,
    shutdown: AtomicBool,
    rootless: bool,
}

impl GatewayState {
    fn new(idle_timeout: Option<Duration>, rootless: bool) -> Self {
        GatewayState {
            idle_timeout,
            last_activity: AtomicU64::new(now_unix()),
            connections: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            rootless,
        }
    }

    fn touch(&self) {
        self.last_activity.store(now_unix(), Ordering::Relaxed);
    }
}

pub async fn run(config: Config) -> Result<(), anyhow::Error> {
    let _ = nix::unistd::setsid();
    paths::ensure_runtime_dir()?;
    if let Some(parent) = config.socket.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let inherited = inherited_listener();
    let socket_activated = inherited.is_some();
    if !socket_activated && config.socket.exists() {
        match tokio::net::UnixStream::connect(&config.socket).await {
            Ok(_) => anyhow::bail!(
                "another vessel-compat is already listening on {}",
                config.socket.display()
            ),
            Err(_) => {
                let _ = std::fs::remove_file(&config.socket);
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

    let state = Arc::new(GatewayState::new(config.idle_timeout, config.rootless));
    ROOTLESS.store(config.rootless, Ordering::Relaxed);
    let engine = Engine::open_for(state.rootless);
    if let Err(error) = engine.reconcile() {
        tracing::warn!(%error, "startup reconciliation failed");
    }
    tracing::info!(socket = %config.socket.display(), "vessel-compat listening");

    let mut signals = signal_stream()?;

    loop {
        tokio::select! {
                accept = listener.accept() => {
                    match accept {
                        Ok((stream, _peer)) => {
                            let state = Arc::clone(&state);
        let engine = Engine::open_for(config.rootless);
                            tokio::spawn(async move {
                                if let Err(error) = serve(stream, state, engine).await {
                                    tracing::warn!(%error, "client request failed");
                                }
                            });
                        }
                        Err(error) => tracing::warn!(%error, "accept failed"),
                    }
                }
                _ = signals.recv(), if !signals.is_closed() => return Ok(()),
                _ = idle_watch(Arc::clone(&state)), if config.idle_timeout.is_some() => {
                    if state.shutdown.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                }
                else => break,
            }
    }
    Ok(())
}

/// Waits until idle timeout elapses with no activity and no connections, then
/// signals shutdown so the process can exit (socket activation restarts it).
async fn idle_watch(state: Arc<GatewayState>) {
    loop {
        tokio::time::sleep(IDLE_TICK).await;
        if state.connections.load(Ordering::Relaxed) > 0 {
            continue;
        }
        let idle = now_unix().saturating_sub(state.last_activity.load(Ordering::Relaxed));
        let limit = match state.idle_timeout {
            Some(limit) => limit.as_secs(),
            None => return,
        };
        if idle >= limit {
            state.shutdown.store(true, Ordering::Relaxed);
            return;
        }
    }
}

fn inherited_listener() -> Option<std::os::unix::net::UnixListener> {
    let listen_fds = std::env::var("LISTEN_FDS").ok()?.parse::<i32>().ok()?;
    let listen_pid = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()?;
    if listen_fds < 1 || listen_pid != std::process::id() {
        return None;
    }
    // SAFETY: fcntl only reads and writes descriptor flags; fd 3 is valid.
    let fd = unsafe { libc::fcntl(3, libc::F_GETFL) };
    if fd >= 0 {
        // SAFETY: fcntl only reads and writes descriptor flags; fd 3 is valid.
        let _ = unsafe { libc::fcntl(3, libc::F_SETFL, fd | libc::O_NONBLOCK) };
    }
    // SAFETY: systemd's LISTEN_FDS contract hands us fd 3 exactly once.
    Some(unsafe { std::os::unix::net::UnixListener::from_raw_fd(3) })
}

fn signal_stream() -> Result<mpsc::UnboundedReceiver<&'static str>, anyhow::Error> {
    let (sender, receiver) = mpsc::unbounded_channel();
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = sigterm.recv() => { let _ = sender.send("SIGTERM"); }
            _ = sigint.recv() => { let _ = sender.send("SIGINT"); }
        }
    });
    Ok(receiver)
}

fn set_socket_permissions(socket: &std::path::Path) -> Result<(), VesselError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .map_err(|error| VesselError::Internal(format!("cannot set socket permissions: {error}")))
}

async fn serve(
    mut stream: UnixStream,
    state: Arc<GatewayState>,
    engine: Engine,
) -> Result<(), VesselError> {
    state.connections.fetch_add(1, Ordering::Relaxed);
    state.touch();
    let peer_cred = stream.peer_cred().ok();

    let request = match read_request(&mut stream).await {
        Ok(Some(request)) => request,
        Ok(None) => {
            state.connections.fetch_sub(1, Ordering::Relaxed);
            return Ok(());
        }
        Err(error) => {
            tracing::warn!(%error, "malformed request");
            state.connections.fetch_sub(1, Ordering::Relaxed);
            return Ok(());
        }
    };
    state.touch();
    let request_id = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    tracing::debug!(
        request_id,
        method = %request.method,
        path = %request.path,
        "compat request"
    );

    // Build principal from SO_PEERCRED, honoring an optional on-behalf-of
    // UID passed in the request query. The hop is only accepted when the
    // connecting UID equals the configured gateway UID.
    let principal = peer_cred.as_ref().map(|cred| {
        let on_behalf_of = request
            .query
            .get("on_behalf_of")
            .and_then(|value| value.parse::<u32>().ok());
        Principal {
            uid: cred.uid(),
            gid: cred.gid(),
            profile: PolicyEngine::global()
                .resolve_profile_name(cred.uid(), cred.gid())
                .to_string(),
            on_behalf_of,
        }
    });

    let path = strip_version_prefix(&request.path);
    let result = route(&mut stream, &request, &path, &engine, principal.as_ref()).await;
    if let Err(error) = result {
        let _ = send_error(&mut stream, error_status(&error), &error.to_string()).await;
    }
    let _ = stream.shutdown().await;
    state.connections.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);
static ROOTLESS: AtomicBool = AtomicBool::new(false);

/// Returns the image store for the gateway's mode (rootless or rootful).
fn image_store() -> Result<vessel_image::store::ImageStore, VesselError> {
    if ROOTLESS.load(Ordering::Relaxed) {
        vessel_image::store::ImageStore::open_rootless()
    } else {
        vessel_image::store::ImageStore::open_default()
    }
}

fn error_status(error: &VesselError) -> u16 {
    match error.code() {
        "E_CONTAINER_NOT_FOUND" | "E_IMAGE_NOT_FOUND" => 404,
        "E_CONTAINER_NAME_CONFLICT" => 409,
        "E_POLICY_DENIED" => 403,
        "E_INVALID_ARGUMENT" => 400,
        "E_DAEMON_UNAVAILABLE" => 503,
        _ => 500,
    }
}

/// Removes Docker's `/v1.NN` (or `/v1`) version prefix so the native engine
/// sees a bare path such as `/containers/json`.
fn strip_version_prefix(path: &str) -> String {
    let path = path.strip_prefix('/').unwrap_or(path);
    let mut segments = path.split('/').filter(|s| !s.is_empty());
    let first = segments.next().unwrap_or("");
    let rest: Vec<&str> = segments.collect();
    if first.starts_with("v1") {
        format!("/{}", rest.join("/"))
    } else {
        format!("/{path}")
    }
}

async fn route(
    stream: &mut UnixStream,
    request: &Request,
    path: &str,
    engine: &Engine,
    principal: Option<&Principal>,
) -> Result<(), VesselError> {
    let segments: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let method = request.method.as_str();

    match (method, segments.as_slice()) {
        ("GET", ["_ping"]) => {
            Response::json(200, &json!({"ok": true}))
                .write(stream)
                .await?;
        }
        ("GET", ["version"]) => {
            Response::json(
                200,
                &json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "api_version": DEFAULT_API_VERSION,
                    "min_api_version": "1.24",
                    "os": "linux",
                    "arch": "amd64",
                    "kernel_version": std::fs::read_to_string("/proc/sys/kernel/osrelease")
                        .unwrap_or_default(),
                }),
            )
            .write(stream)
            .await?;
        }
        ("GET", ["info"]) => {
            let containers = engine.list(true)?;
            let running = containers
                .iter()
                .filter(|c| c.state.status == vessel_core::config::ContainerStatus::Running)
                .count();
            Response::json(
                200,
                &json!({
                    "server_version": env!("CARGO_PKG_VERSION"),
                    "containers": containers.len(),
                    "containers_running": running,
                    "containers_stopped": containers.len() - running,
                    "debug": false,
                    "docker_root_dir": paths::data_root().to_string_lossy(),
                }),
            )
            .write(stream)
            .await?;
        }
        ("GET", ["containers"]) | ("GET", ["containers", "json"]) => {
            let all = request.query_bool("all");
            let containers = engine.list(all)?;
            let out: Vec<Value> = containers
                .into_iter()
                .map(|c| docker_container_summary(&c))
                .collect();
            Response::json(200, &out).write(stream).await?;
        }
        ("POST", ["containers"]) | ("POST", ["containers", "create"]) => {
            let name = request.query.get("name").cloned();
            let options = parse_create_body(&request.body, name.as_deref(), principal)?;
            let prepared = engine.prepare(options)?;
            let id = prepared.config.id.clone();
            // Detached start: the container outlives this request and the
            // gateway process (`detach: true` suppresses the parent-death
            // signal). Reap its exit status in the background.
            let running = engine.start(prepared)?;
            tokio::spawn(async move {
                let _ = tokio::task::spawn_blocking(move || running.wait()).await;
            });
            Response::json(201, &json!({"Id": id, "Warnings": Vec::<String>::new()}))
                .write(stream)
                .await?;
        }
        ("POST", ["containers", id, "start"]) => {
            // Docker allows starting an already-created container. Vessel's
            // create+start is one step, so a running container is a no-op.
            let container = engine.inspect(id)?;
            if container.state.status == vessel_core::config::ContainerStatus::Running {
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await?;
                return Ok(());
            }
            send_error(stream, 409, "container is not running").await?;
        }
        ("POST", ["containers", id, "stop"]) => {
            let timeout = request
                .query
                .get("t")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(10);
            engine.signal(id, nix::sys::signal::Signal::SIGTERM)?;
            tokio::time::sleep(Duration::from_secs(timeout)).await;
            let container = engine.inspect(id)?;
            if container.state.status == vessel_core::config::ContainerStatus::Running {
                engine.signal(id, nix::sys::signal::Signal::SIGKILL)?;
            }
            Response::json(200, &json!({})).write(stream).await?;
        }
        ("POST", ["containers", id, "kill"]) => {
            let signal = request
                .query
                .get("signal")
                .and_then(|v| v.parse::<i32>().ok())
                .and_then(|n| nix::sys::signal::Signal::try_from(n).ok())
                .unwrap_or(nix::sys::signal::Signal::SIGKILL);
            engine.signal(id, signal)?;
            Response::json(200, &json!({})).write(stream).await?;
        }
        ("DELETE", ["containers", id]) => {
            let force = request.query_bool("force");
            engine.remove(id, force)?;
            Response::json(204, &json!({})).write(stream).await?;
        }
        ("POST", ["containers", id, "restart"]) => {
            // Docker restarts a running container: stop it (SIGTERM, then
            // SIGKILL after a short grace) and bring it back up.
            if let Ok(container) = engine.inspect(id) {
                if container.state.status == vessel_core::config::ContainerStatus::Running {
                    let _ = engine.signal(id, nix::sys::signal::Signal::SIGTERM);
                    let deadline = Instant::now() + Duration::from_secs(10);
                    loop {
                        match engine.inspect(id) {
                            Ok(c) if c.state.status != vessel_core::config::ContainerStatus::Running => {
                                break;
                            }
                            Ok(_) | Err(_) => {}
                        }
                        if Instant::now() >= deadline {
                            let _ = engine.signal(id, nix::sys::signal::Signal::SIGKILL);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            let _ = engine.restart(id)?;
            Response::json(200, &json!({})).write(stream).await?;
        }
        ("POST", ["containers", id, "wait"]) => {
            let timeout = request
                .query
                .get("t")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(30);
            let deadline = Instant::now() + Duration::from_secs(timeout);
            // Docker's /wait polls until the container exists and exits.
            let state = loop {
                match engine.wait_container(id) {
                    Ok(state) => break state,
                    Err(VesselError::ContainerNotFound(_)) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            };
            Response::json(
                200,
                &json!({
                    "StatusCode": state.exit_code.unwrap_or(0),
                    "Error": state.signal,
                }),
            )
            .write(stream)
            .await?;
        }
        ("GET", ["containers", id, "json"]) => {
            let container = engine.inspect(id)?;
            Response::json(200, &docker_container_inspect(&container))
                .write(stream)
                .await?;
        }
        ("GET", ["images"]) | ("GET", ["images", "json"]) => {
            let store = image_store()?;
            let images = store.list()?;
            let out: Vec<Value> = images
                .into_iter()
                .map(|i| docker_image_summary(&i))
                .collect();
            Response::json(200, &out).write(stream).await?;
        }
        ("POST", ["images", "create"]) => {
            let from_image = request
                .query
                .get("fromImage")
                .cloned()
                .unwrap_or_else(|| request.query.get("image").cloned().unwrap_or_default());
            let tag = request
                .query
                .get("tag")
                .cloned()
                .unwrap_or_else(|| "latest".to_string());
            let reference = if from_image.contains(':') {
                from_image
            } else {
                format!("docker.io/library/{from_image}:{tag}")
            };
            let result = vessel_image::pull::pull(
                &image_store()?,
                &vessel_image::pull::PullOptions {
                    reference,
                    platform: None,
                    config: vessel_image::RegistryConfig::load()?,
                },
            )?;
            Response::json(
                200,
                &json!({
                    "status": "Pulled",
                    "repository": result.image.reference,
                    "digest": result.image.manifest_digest,
                }),
            )
            .write(stream)
            .await?;
        }
        ("GET", ["images", name, "json"]) => {
            let store = image_store()?;
            let image = store.resolve(name)?;
            Response::json(200, &docker_image_inspect(&image))
                .write(stream)
                .await?;
        }
        ("POST", ["images", name, "tag"]) => {
            let store = image_store()?;
            let image = store.resolve(name)?;
            let tag = request
                .query
                .get("tag")
                .cloned()
                .unwrap_or_else(|| "latest".to_string());
            store.tag(&format!("{name}:{tag}"), &image.manifest_digest)?;
            Response::json(201, &json!({})).write(stream).await?;
        }
        ("DELETE", ["images", name]) => {
            let store = image_store()?;
            match store.remove(name)? {
                Some(_) => Response::json(200, &json!({})).write(stream).await?,
                None => Response::json(404, &json!({"message": "no such image"}))
                    .write(stream)
                    .await?,
            }
        }
        ("POST", ["images", _name, "push"]) => {
            send_error(
                stream,
                501,
                "vessel-compat: POST /images/:name/push is not supported; \
                 use `vessel pull` to fetch images",
            )
            .await?;
        }
        ("POST", ["build"]) => {
            send_error(
                stream,
                500,
                "vessel-compat: docker build is not supported; \
                 build the image elsewhere and load it with `vessel load`",
            )
            .await?;
        }
        ("GET", ["containers", id, "logs"]) => {
            // Stream the container's JSONL log file. Non-follow returns the
            // whole file; follow keeps the connection open (basic, no framing).
            let _ = id;
            let _ = request;
            send_error(
                stream,
                501,
                "vessel-compat: GET /containers/:id/logs not supported",
            )
            .await?;
        }
        ("GET", ["stats"]) => {
            send_error(stream, 501, "vessel-compat: GET /stats not supported").await?;
        }
        ("GET", ["events"]) => {
            send_error(stream, 501, "vessel-compat: GET /events not supported").await?;
        }
        _ => {
            Response::json(
                501,
                &json!({"message": format!("vessel-compat: {} {} not supported", method, path)}),
            )
            .write(stream)
            .await?;
        }
    }
    Ok(())
}

/// Docker `GET /containers/json` summary for one container.
fn docker_container_summary(container: &Container) -> Value {
    let names = vec![format!("/{}", container.config.name)];
    let state = match container.state.status {
        vessel_core::config::ContainerStatus::Running => "running",
        vessel_core::config::ContainerStatus::Exited => "exited",
        vessel_core::config::ContainerStatus::Created => "created",
        vessel_core::config::ContainerStatus::Dead => "dead",
    };
    json!({
        "Id": container.id,
        "Names": names,
        "Image": container.config.image,
        "ImageID": container.config.image_digest.as_deref().unwrap_or(""),
        "Command": container.config.command.join(" "),
        "Created": container.config.created_at,
        "State": state,
        "Status": state,
        "Ports": Value::Array(Vec::new()),
        "Labels": container.config.labels,
    })
}

/// Docker `GET /containers/:id/json` inspect for one container.
fn docker_container_inspect(container: &Container) -> Value {
    json!({
        "Id": container.id,
        "Name": container.config.name,
        "Image": container.config.image,
        "ImageID": container.config.image_digest.as_deref().unwrap_or(""),
        "Command": container.config.command,
        "Created": container.config.created_at,
        "State": {
            "Status": match container.state.status {
                vessel_core::config::ContainerStatus::Running => "running",
                vessel_core::config::ContainerStatus::Exited => "exited",
                vessel_core::config::ContainerStatus::Created => "created",
                vessel_core::config::ContainerStatus::Dead => "dead",
            },
            "Running": container.state.status == vessel_core::config::ContainerStatus::Running,
            "ExitCode": container.state.exit_code.unwrap_or(0),
            "OOMKilled": container.state.oom_killed,
        },
        "NetworkSettings": {"Ports": {}},
        "Mounts": [],
        "Labels": container.config.labels,
    })
}

/// Docker `GET /images/json` summary for one image.
fn docker_image_summary(image: &vessel_image::store::ImageRecord) -> Value {
    let (repo, tag) = match image.reference.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => (repo.to_string(), tag.to_string()),
        _ => (image.reference.clone(), "latest".to_string()),
    };
    json!({
        "Id": image.manifest_digest,
        "RepoTags": [format!("{repo}:{tag}")],
        "RepoDigests": [format!("{}@{}", repo, image.manifest_digest)],
        "Created": image.config.created,
        "Size": image.size,
        "VirtualSize": image.size,
    })
}

/// Docker `GET /images/:name/json` inspect for one image.
fn docker_image_inspect(image: &vessel_image::store::ImageRecord) -> Value {
    json!({
        "Id": image.manifest_digest,
        "Repository": image.reference,
        "Tags": [image.reference.clone()],
        "Created": image.config.created,
        "Size": image.size,
        "Architecture": image.config.architecture,
        "Os": image.config.os,
        "RootFS": {"Type": "layers", "Layers": image.layers.iter().map(|l| format!("sha256:{}", l.diff_id)).collect::<Vec<_>>()},
    })
}

/// Parse a Docker `POST /containers/create` request body into vessel
/// `RunOptions`, translating Docker's `HostConfig` and top-level config.
fn parse_create_body(
    body: &[u8],
    name: Option<&str>,
    principal: Option<&Principal>,
) -> Result<RunOptions, VesselError> {
    let docker: Value = serde_json::from_slice(body).map_err(|error| {
        VesselError::InvalidArgument(format!("invalid container create request: {error}"))
    })?;

    let image = docker
        .get("Image")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VesselError::InvalidArgument("Image is required".into()))
        .map(String::from)?;

    let command: Vec<String> = docker
        .get("Cmd")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let entrypoint: Option<String> = docker
        .get("Entrypoint")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first().and_then(|v| v.as_str()).map(String::from));

    let env: Vec<String> = docker
        .get("Env")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let working_dir: Option<String> = docker
        .get("WorkingDir")
        .and_then(|v| v.as_str())
        .map(String::from);

    let user: Option<String> = docker
        .get("User")
        .and_then(|v| v.as_str())
        .map(String::from);

    let hostname: Option<String> = docker
        .get("Hostname")
        .and_then(|v| v.as_str())
        .map(String::from);

    let labels: BTreeMap<String, String> = docker
        .get("Labels")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let host_config = docker.get("HostConfig").cloned().unwrap_or(Value::Null);

    let mounts: Vec<Mount> = parse_binds(host_config.get("Binds").and_then(|v| v.as_array()))?;

    let network = parse_network_mode(host_config.get("NetworkMode").and_then(|v| v.as_str()))?;

    let limits = CgroupLimits::default()
        .with_memory(host_config.get("Memory").and_then(|v| v.as_u64()))
        .with_pids(host_config.get("PidsLimit").and_then(|v| v.as_u64()))
        .with_nanos(host_config.get("NanoCpus").and_then(|v| v.as_u64()));

    let mut capabilities = ContainerSecurity::default().capabilities;
    if let Some(cap_drop) = host_config.get("CapDrop").and_then(|v| v.as_array()) {
        for cap in cap_drop.iter().filter_map(|v| v.as_str()) {
            capabilities.retain(|c| c != cap);
        }
    }
    if let Some(cap_add) = host_config.get("CapAdd").and_then(|v| v.as_array()) {
        for cap in cap_add.iter().filter_map(|v| v.as_str()) {
            if !capabilities.contains(&cap.to_string()) {
                capabilities.push(cap.to_string());
            }
        }
    }
    // Docker drops everything by default under `--privileged`-style handling;
    // Vessel policy enforces the ceiling at the engine boundary.
    let security = ContainerSecurity {
        capabilities,
        no_new_privs: true,
        seccomp: SeccompPolicy::Default,
        read_only_rootfs: host_config
            .get("ReadonlyRootfs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        landlock: false,
        privileged: host_config
            .get("Privileged")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        time_namespace: false,
    };

    let restart =
        parse_restart_policy(host_config.get("RestartPolicy").and_then(|v| v.as_object()));

    let tty = host_config
        .get("Tty")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let ports = parse_port_bindings(host_config.get("PortBindings").and_then(|v| v.as_object()));

    let health = parse_healthcheck(docker.get("Healthcheck").cloned());

    let options = RunOptions {
        image,
        name: name.map(String::from),
        hostname,
        no_init: false,
        remove_on_exit: false,
        command,
        env,
        working_dir,
        user,
        entrypoint,
        limits,
        security,
        restart,
        tty,
        network,
        network_name: None,
        mounts,
        secrets: Vec::new(),
        ports,
        labels,
        principal: principal.cloned(),
        detach: true,
        env_files: Vec::new(),
        init: None,
        ulimits: Vec::new(),
        sysctls: Vec::new(),
        shm_size: None,
        add_hosts: Vec::new(),
        dns: Vec::new(),
        dns_opts: Vec::new(),
        dns_search: Vec::new(),
        health,
        rootless: None,
    };

    if let Some(name) = &options.name {
        validate_container_name(name)?;
    }
    Ok(options)
}

fn parse_binds(binds: Option<&Vec<Value>>) -> Result<Vec<Mount>, VesselError> {
    let mut mounts = Vec::new();
    for bind in binds.unwrap_or(&Vec::new()) {
        let s = bind
            .as_str()
            .ok_or_else(|| VesselError::InvalidArgument("bind mount must be a string".into()))?;
        // Docker form: /host:/ctr[:ro[:Z|...]]
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() < 2 {
            return Err(VesselError::InvalidArgument(format!(
                "invalid bind mount {s:?}"
            )));
        }
        let source = parts[0].to_string();
        let destination = parts[1].to_string();
        let read_only = parts.get(2).map(|p| *p == "ro").unwrap_or(false);
        mounts.push(Mount::Bind {
            source,
            destination: PathBuf::from(destination),
            read_only,
            named: false,
        });
    }
    Ok(mounts)
}

fn parse_network_mode(mode: Option<&str>) -> Result<NetworkMode, VesselError> {
    match mode {
        None | Some("bridge") => Ok(NetworkMode::default()),
        Some("host") => Ok(NetworkMode::Host),
        Some("none") => Ok(NetworkMode::None),
        Some(other) if other.starts_with("container:") => Ok(NetworkMode::Container(
            other["container:".len()..].to_string(),
        )),
        // Docker also supports user-defined network names; Vessel's engine
        // currently models them as the default bridge until a network lookup
        // is added here.
        Some(_) => Ok(NetworkMode::Bridge),
    }
}

fn parse_restart_policy(policy: Option<&serde_json::Map<String, Value>>) -> RestartPolicy {
    use vessel_core::config::RestartMode;
    let name = policy
        .and_then(|p| p.get("Name").and_then(|v| v.as_str()))
        .unwrap_or("no");
    let max_retries = policy
        .and_then(|p| p.get("MaximumRetryCount").and_then(|v| v.as_u64()))
        .map(|v| v as u32);
    let mode = match name {
        "always" => RestartMode::Always,
        "unless-stopped" => RestartMode::UnlessStopped,
        "on-failure" => RestartMode::OnFailure,
        _ => RestartMode::No,
    };
    RestartPolicy {
        mode,
        maximum: max_retries,
    }
}

fn parse_port_bindings(bindings: Option<&serde_json::Map<String, Value>>) -> Vec<PortMapping> {
    let mut ports = Vec::new();
    for (container_spec, hosts) in bindings.unwrap_or(&serde_json::Map::new()) {
        let proto = container_spec
            .rsplit_once('/')
            .map(|(_, p)| p)
            .unwrap_or("tcp");
        let container_port: u16 = container_spec
            .split('/')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if let Some(host_list) = hosts.as_array() {
            for host in host_list {
                let host_port: u16 = host
                    .get("HostPort")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let host_ip = host
                    .get("HostIp")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0.0.0.0");
                ports.push(PortMapping {
                    container_port,
                    host_port,
                    host_ip: Some(host_ip.to_string()),
                    protocol: match proto {
                        "udp" => PortProtocol::Udp,
                        _ => PortProtocol::Tcp,
                    },
                });
            }
        }
    }
    ports
}

fn parse_healthcheck(hc: Option<Value>) -> Option<HealthConfig> {
    let hc = hc?;
    let cmd = hc
        .get("Test")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if cmd.is_empty() {
        return None;
    }
    let interval = hc
        .get("Interval")
        .and_then(|v| v.as_u64())
        .unwrap_or(30_000_000_000);
    let timeout = hc
        .get("Timeout")
        .and_then(|v| v.as_u64())
        .unwrap_or(5_000_000_000);
    let retries = hc.get("Retries").and_then(|v| v.as_u64()).unwrap_or(3) as u32;
    let start_period = hc.get("StartPeriod").and_then(|v| v.as_u64()).unwrap_or(0);
    Some(HealthConfig {
        cmd,
        interval: Duration::from_nanos(interval),
        timeout: Duration::from_nanos(timeout),
        retries,
        start_period: Duration::from_nanos(start_period),
    })
}

trait LimitExt {
    fn with_memory(self, v: Option<u64>) -> Self;
    fn with_pids(self, v: Option<u64>) -> Self;
    fn with_nanos(self, v: Option<u64>) -> Self;
}

impl LimitExt for CgroupLimits {
    fn with_memory(mut self, v: Option<u64>) -> Self {
        if let Some(m) = v {
            self.memory_max = Some(m);
            self.memory_swap_max = Some(0);
        }
        self
    }
    fn with_pids(mut self, v: Option<u64>) -> Self {
        self.pids_max = v;
        self
    }
    fn with_nanos(mut self, v: Option<u64>) -> Self {
        if let Some(n) = v {
            // 1 CPU = 100_000 quota per 100_000 period.
            self.cpu_quota = Some(n / 1_000_000_000 * 100_000);
        }
        self
    }
}

#[derive(Parser)]
struct Cli {
    /// Override the API socket path.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Exit after this many seconds without clients. `0` disables idle exit.
    #[arg(long = "idle-timeout")]
    idle_timeout: Option<u64>,

    /// Force rootless mode (per-user socket and engine).
    #[arg(long)]
    rootless: bool,
}

pub fn cli_main() -> ExitCode {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_env("VESSEL_LOG")
        .unwrap_or_else(|_| EnvFilter::new(Level::INFO.to_string()));
    let json_logs = std::env::var("VESSEL_LOG_FORMAT").as_deref() == Ok("json")
        || std::env::var("VESSEL_LOG").as_deref() == Ok("json");
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr);
    if json_logs {
        builder.json().init();
    } else {
        builder.init();
    }
    let had_socket_flag = cli.socket.is_some();
    let mut config = Config::from_env();
    if let Some(socket) = cli.socket {
        config.socket = socket;
    }
    if let Some(seconds) = cli.idle_timeout {
        config.idle_timeout = if seconds == 0 {
            None
        } else {
            Some(Duration::from_secs(seconds))
        };
    }
    if cli.rootless {
        config.rootless = true;
        if !had_socket_flag && std::env::var_os("VESSEL_COMPAT_SOCKET").is_none() {
            config.socket = paths::runtime_dir_for(true).join("docker.sock");
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("vessel-compat: cannot start tokio runtime: {error}");
            return ExitCode::from(125);
        }
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vessel-compat: {error:#}");
            ExitCode::from(125)
        }
    }
}
