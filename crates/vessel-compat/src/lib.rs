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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::Parser;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;
use tracing::Level;
use tracing_subscriber::EnvFilter;

pub mod http;
use crate::http::{read_request, send_error, Request, Response};
use vessel_core::config::{
    CgroupLimits, Container, ContainerSecurity, ContainerState, HealthConfig, Mount, NetworkMode,
    PortMapping, PortProtocol, RestartPolicy, SeccompPolicy,
};
use vessel_core::error::VesselError;
use vessel_core::name::validate_container_name;
use vessel_core::paths;
use vessel_core::policy::Principal;
use vessel_core::time::now_unix;
use vessel_engine::{Engine, PolicyDecision, PolicyEngine, RunOptions};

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
    fs::create_dir_all(paths::runtime_dir_for(config.rootless))?;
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

    // Build the principal from SO_PEERCRED. The gateway is a trusted local
    // hop: it evaluates policy as the connecting client, and an on-behalf-of
    // query parameter from the client is not trusted.
    let principal = peer_cred.as_ref().map(|cred| Principal {
        uid: cred.uid(),
        gid: cred.gid(),
        profile: PolicyEngine::global()
            .resolve_profile_name(cred.uid(), cred.gid())
            .to_string(),
        on_behalf_of: None,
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
/// Count of requests answered with 501 so operators can see which endpoint to
/// implement next (roadmap 11.5).
static UNSUPPORTED: AtomicU64 = AtomicU64::new(0);
static EXEC_SEQ: AtomicU64 = AtomicU64::new(1);

/// One Docker exec instance created by this gateway. Docker assigns its own
/// id, while the shim session is addressed by `token`.
struct ExecRecord {
    container: String,
    token: String,
    tty: bool,
    stdin: bool,
    command: Vec<String>,
    started: bool,
}

static EXECS: Mutex<Option<HashMap<String, ExecRecord>>> = Mutex::new(None);

fn execs() -> std::sync::MutexGuard<'static, Option<HashMap<String, ExecRecord>>> {
    EXECS.lock().unwrap_or_else(|error| error.into_inner())
}

fn rootless() -> bool {
    ROOTLESS.load(Ordering::Relaxed)
}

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
            let images = image_store()
                .map(|store| store.list().unwrap_or_default().len())
                .unwrap_or(0);
            Response::json(
                200,
                &json!({
                    "ID": format!("VESSEL:{:x}", std::process::id()),
                    "Name": "vessel",
                    "server_version": env!("CARGO_PKG_VERSION"),
                    "server_os": "linux",
                    "server_arch": "amd64",
                    "version": env!("CARGO_PKG_VERSION"),
                    "api_version": DEFAULT_API_VERSION,
                    "containers": containers.len(),
                    "containers_running": running,
                    "containers_stopped": containers.len() - running,
                    "containers_paused": 0,
                    "images": images,
                    "debug": false,
                    "experimental_build": false,
                    "docker_root_dir": paths::data_root_for(rootless()).to_string_lossy(),
                    "driver": "overlay2",
                    "logging_driver": "json-file",
                    "cgroup_driver": "cgroupfs",
                    "cgroup_version": "2",
                    "operating_system": "Vessel",
                    "os_type": "linux",
                    "mem_total": host_memory_total(),
                    "ncpu": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
                    "vessel_compat_unsupported_requests": UNSUPPORTED.load(Ordering::Relaxed),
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
                .filter(|c| docker_filters_match(c, request))
                .map(|c| docker_container_summary(&c))
                .collect();
            Response::json(200, &out).write(stream).await?;
        }
        ("POST", ["containers"]) | ("POST", ["containers", "create"]) => {
            let name = request.query.get("name").cloned();
            let options = parse_create_body(&request.body, name.as_deref(), principal)?;
            let container = create_container(options).await?;
            Response::json(
                201,
                &json!({"Id": container.id, "Warnings": Vec::<String>::new()}),
            )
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
            let container = engine.inspect(id)?;
            if container.state.status == vessel_core::config::ContainerStatus::Running {
                engine.signal(id, nix::sys::signal::Signal::SIGTERM)?;
                if !wait_until_stopped(engine, id, Duration::from_secs(timeout)).await {
                    let _ = engine.signal(id, nix::sys::signal::Signal::SIGKILL);
                    let _ = wait_until_stopped(engine, id, Duration::from_secs(5)).await;
                }
            }
            Response::json(204, &json!({})).write(stream).await?;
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
            // SIGKILL after a short grace) and bring it back up. Wait for the
            // shim to publish the exit before asking the engine to restart.
            if let Ok(container) = engine.inspect(id) {
                if container.state.status == vessel_core::config::ContainerStatus::Running {
                    let _ = engine.signal(id, nix::sys::signal::Signal::SIGTERM);
                    if !wait_until_stopped(engine, id, Duration::from_secs(10)).await {
                        let _ = engine.signal(id, nix::sys::signal::Signal::SIGKILL);
                        let _ = wait_until_stopped(engine, id, Duration::from_secs(5)).await;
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
            // Docker's /wait polls until the container exists and exits. The
            // timeout returns the current state instead of blocking forever.
            let state = wait_for_exit(engine, id, Duration::from_secs(timeout)).await?;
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
            pull_image(stream, request).await?;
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
            let image = store.resolve_or_handextracted(name)?;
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
                Some(_) | None => Response::json(200, &json!({})).write(stream).await?,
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
        ("GET", ["containers", id, "logs"]) => stream_logs(stream, request, id).await?,
        ("GET", ["containers", id, "stats"]) => stream_stats(stream, request, Some(id)).await?,
        ("GET", ["stats"]) => stream_stats(stream, request, None).await?,
        ("GET", ["containers", id, "top"]) => docker_top(stream, request, id).await?,
        ("POST", ["containers", id, "exec"]) => create_exec(stream, request, id, principal).await?,
        ("POST", ["exec", id, "start"]) => start_exec(stream, request, id).await?,
        ("POST", ["exec", id, "resize"]) => resize_exec(stream, request, id).await?,
        ("GET", ["exec", id, "json"]) => inspect_exec(stream, id).await?,
        ("POST", ["containers", id, "attach"]) => {
            attach_container(stream, request, id, principal).await?
        }
        ("GET", ["events"]) => stream_events(stream, request).await?,
        ("GET", ["networks"]) => {
            let networks = vessel_runtime::network::list_networks()?;
            let mut out: Vec<Value> = vec![
                docker_builtin_network("bridge", "bridge"),
                docker_builtin_network("host", "host"),
                docker_builtin_network("none", "null"),
            ];
            out.extend(networks.iter().map(docker_network_info));
            Response::json(200, &out).write(stream).await?;
        }
        ("GET", ["networks", name]) => {
            if let Some(value) = docker_builtin_network_or_none(name) {
                Response::json(200, &value).write(stream).await?;
            } else {
                let state = vessel_runtime::network::inspect_network(name)?;
                Response::json(200, &docker_network_state(&state))
                    .write(stream)
                    .await?;
            }
        }
        ("POST", ["networks", "create"]) => {
            create_network(stream, &request.body).await?;
        }
        ("DELETE", ["networks", name]) => {
            vessel_runtime::network::remove_network(name)?;
            Response::json(204, &json!({})).write(stream).await?;
        }
        ("POST", ["networks", _name, "connect"]) => {
            send_error(
                stream,
                501,
                "vessel-compat: connecting a running container to another network is not \
                 supported; recreate the container with --network",
            )
            .await?;
        }
        ("POST", ["networks", _name, "disconnect"]) => {
            send_error(
                stream,
                501,
                "vessel-compat: disconnecting a running container from a network is not \
                 supported",
            )
            .await?;
        }
        ("GET", ["volumes"]) => {
            let volumes = vessel_engine::volume::list(rootless())?;
            let out: Vec<Value> = volumes.iter().map(docker_volume).collect();
            Response::json(
                200,
                &json!({"Volumes": out, "Warnings": Vec::<String>::new()}),
            )
            .write(stream)
            .await?;
        }
        ("POST", ["volumes", "create"]) => {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
            let name = body
                .get("Name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("vessel-{}", EXEC_SEQ.fetch_add(1, Ordering::Relaxed)));
            let info = vessel_engine::volume::create(&name, rootless())?;
            Response::json(201, &docker_volume(&info))
                .write(stream)
                .await?;
        }
        ("GET", ["volumes", name]) => {
            let info = vessel_engine::volume::inspect(name, rootless())?;
            Response::json(200, &docker_volume(&info))
                .write(stream)
                .await?;
        }
        ("DELETE", ["volumes", name]) => {
            vessel_engine::volume::remove(name, rootless())?;
            Response::json(204, &json!({})).write(stream).await?;
        }
        _ => {
            UNSUPPORTED.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                method,
                path,
                counter = UNSUPPORTED.load(Ordering::Relaxed),
                "unsupported compat endpoint"
            );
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

fn host_memory_total() -> u64 {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let value = line.strip_prefix("MemTotal:")?;
                let kb = value.split_whitespace().next()?.parse::<u64>().ok()?;
                Some(kb * 1024)
            })
        })
        .unwrap_or(0)
}

fn docker_status(container: &Container) -> &'static str {
    match container.state.status {
        vessel_core::config::ContainerStatus::Running => "running",
        vessel_core::config::ContainerStatus::Exited => "exited",
        vessel_core::config::ContainerStatus::Created => "created",
        vessel_core::config::ContainerStatus::Dead => "dead",
        vessel_core::config::ContainerStatus::Checkpointed => "exited",
    }
}

/// Applies the Docker `filters` query parameter. Docker encodes it as a JSON
/// object whose values are either maps (`{"label":{"a=b":true}}`) or arrays.
fn docker_filters_match(container: &Container, request: &Request) -> bool {
    let Some(raw) = request.query.get("filters") else {
        return true;
    };
    let decoded = http::percent_decode(raw);
    let Ok(filters) = serde_json::from_str::<Value>(&decoded) else {
        return true;
    };
    let Some(object) = filters.as_object() else {
        return true;
    };
    for (key, value) in object {
        let wanted = filter_values(value);
        if wanted.is_empty() {
            continue;
        }
        let matched = wanted.iter().any(|want| match key.as_str() {
            "status" => docker_status(container) == want,
            "id" => container.id.starts_with(want),
            "name" => {
                container.config.name.contains(want)
                    || container.id.starts_with(want)
                    || format!("/{}", container.config.name).contains(want)
            }
            "label" => vessel_core::labels::matches(&container.config.labels, want),
            "ancestor" | "image" => container.config.image.contains(want),
            _ => true,
        });
        if !matched {
            return false;
        }
    }
    true
}

fn filter_values(value: &Value) -> Vec<String> {
    match value {
        Value::Array(values) => values
            .iter()
            .filter_map(|value| match value {
                Value::String(text) => Some(text.clone()),
                Value::Object(map) => map.keys().next().cloned(),
                _ => None,
            })
            .collect(),
        Value::Object(map) => map.keys().cloned().collect(),
        Value::String(text) => vec![text.clone()],
        _ => Vec::new(),
    }
}

/// Docker `GET /containers/json` summary for one container.
fn docker_container_summary(container: &Container) -> Value {
    let names = vec![format!("/{}", container.config.name)];
    let state = docker_status(container);
    let ports: Vec<Value> = container
        .config
        .ports
        .iter()
        .map(|port| {
            json!({
                "IP": port.host_ip.clone().unwrap_or_else(|| "0.0.0.0".into()),
                "PrivatePort": port.container_port,
                "PublicPort": port.host_port,
                "Type": match port.protocol {
                    vessel_core::config::PortProtocol::Tcp => "tcp",
                    vessel_core::config::PortProtocol::Udp => "udp",
                },
            })
        })
        .collect();
    let status = match (state, container.state.exit_code) {
        ("exited", Some(code)) => format!("Exited ({code})"),
        _ => state.to_string(),
    };
    json!({
        "Id": container.id,
        "Names": names,
        "Image": container.config.image,
        "ImageID": container.config.image_digest.as_deref().unwrap_or(""),
        "Command": container.config.command.join(" "),
        "Created": container.config.created_at,
        "State": state,
        "Status": status,
        "Ports": ports,
        "Labels": container.config.labels,
        "NetworkSettings": container_networks(container),
        "Mounts": container_mounts(container),
    })
}

fn container_networks(container: &Container) -> Value {
    use vessel_core::config::NetworkMode;
    let mode = match &container.config.network {
        NetworkMode::Bridge => "bridge",
        NetworkMode::Host => "host",
        NetworkMode::None => "none",
        NetworkMode::Container(_) => "container",
    };
    let mut network_map = serde_json::Map::new();
    let mut ip_address = String::new();
    let mut gateway = String::new();
    if container.config.network == NetworkMode::Bridge {
        if let Ok(bridge) = vessel_runtime::network::BridgeNetwork::open_named(
            container.config.network_name.as_deref(),
        ) {
            if let Some(allocation) = bridge.state().allocations.get(&container.id) {
                ip_address = allocation.address.clone();
                gateway = bridge.state().gateway.clone();
                network_map.insert(
                    container
                        .config
                        .network_name
                        .clone()
                        .unwrap_or_else(|| "bridge".into()),
                    json!({
                        "IPAddress": allocation.address,
                        "Gateway": bridge.state().gateway,
                        "IPPrefixLen": bridge.state().prefix,
                        "MacAddress": "",
                    }),
                );
            }
        }
    }
    json!({
        "Networks": network_map,
        "IPAddress": ip_address,
        "Gateway": gateway,
        "Ports": {},
        "NetworkMode": mode,
    })
}

fn container_mounts(container: &Container) -> Vec<Value> {
    container
        .config
        .mounts
        .iter()
        .map(|mount| match mount {
            vessel_core::config::Mount::Bind {
                source,
                destination,
                read_only,
                named,
            } => json!({
                "Type": if *named { "volume" } else { "bind" },
                "Source": source,
                "Destination": destination.to_string_lossy(),
                "Mode": if *read_only { "ro" } else { "rw" },
                "RW": !*read_only,
                "Name": if *named { Some(source.clone()) } else { None },
            }),
            vessel_core::config::Mount::Tmpfs {
                destination,
                options,
            } => json!({
                "Type": "tmpfs",
                "Destination": destination.to_string_lossy(),
                "Mode": options.clone().unwrap_or_default(),
                "RW": true,
            }),
        })
        .collect()
}

/// Converts Unix seconds to the RFC3339 form Docker clients expect.
fn rfc3339(seconds: u64) -> String {
    // Civil-from-days, Howard Hinnant's algorithm. Avoids a date dependency.
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Docker `GET /containers/:id/json` inspect for one container.
fn docker_container_inspect(container: &Container) -> Value {
    let running = container.state.status == vessel_core::config::ContainerStatus::Running;
    let ports: serde_json::Map<String, Value> = container
        .config
        .ports
        .iter()
        .map(|port| {
            let key = format!(
                "{}/{}",
                port.container_port,
                match port.protocol {
                    vessel_core::config::PortProtocol::Tcp => "tcp",
                    vessel_core::config::PortProtocol::Udp => "udp",
                }
            );
            (
                key,
                json!([{
                    "HostIp": port.host_ip.clone().unwrap_or_else(|| "0.0.0.0".into()),
                    "HostPort": port.host_port.to_string(),
                }]),
            )
        })
        .collect();
    let mut network_settings = container_networks(container);
    network_settings["Ports"] = Value::Object(ports);
    json!({
        "Id": container.id,
        "Name": format!("/{}", container.config.name),
        "Image": container.config.image,
        "ImageID": container.config.image_digest.as_deref().unwrap_or(""),
        "Command": container.config.command,
        "Created": rfc3339(container.config.created_at),
        "Path": container.config.command.first().cloned().unwrap_or_default(),
        "Args": container.config.command.iter().skip(1).cloned().collect::<Vec<_>>(),
        "State": {
            "Status": docker_status(container),
            "Running": running,
            "Paused": false,
            "Restarting": false,
            "OOMKilled": container.state.oom_killed,
            "Dead": container.state.status == vessel_core::config::ContainerStatus::Dead,
            "Pid": container.state.pid.unwrap_or(0),
            "ExitCode": container.state.exit_code.unwrap_or(0),
            "Error": container.state.reason_detail.clone().unwrap_or_default(),
            "StartedAt": container.state.started_at.map(rfc3339).unwrap_or_else(|| "0001-01-01T00:00:00Z".into()),
            "FinishedAt": container.state.finished_at.map(rfc3339).unwrap_or_else(|| "0001-01-01T00:00:00Z".into()),
        },
        "Config": {
            "Hostname": container.config.hostname,
            "Image": container.config.image,
            "Cmd": container.config.command,
            "Entrypoint": Value::Null,
            "Env": vessel_core::redact::redact_env(&container.config.env),
            "WorkingDir": container.config.working_dir.clone().unwrap_or_else(|| "/".into()),
            "User": container.config.user.clone().unwrap_or_default(),
            "Tty": container.config.tty,
            "Labels": container.config.labels,
        },
        "HostConfig": {
            "NetworkMode": match &container.config.network {
                vessel_core::config::NetworkMode::Bridge => "bridge",
                vessel_core::config::NetworkMode::Host => "host",
                vessel_core::config::NetworkMode::None => "none",
                vessel_core::config::NetworkMode::Container(_) => "container",
            },
            "RestartPolicy": {
                "Name": match container.config.restart.mode {
                    vessel_core::config::RestartMode::No => "no",
                    vessel_core::config::RestartMode::Always => "always",
                    vessel_core::config::RestartMode::UnlessStopped => "unless-stopped",
                    vessel_core::config::RestartMode::OnFailure => "on-failure",
                },
                "MaximumRetryCount": container.config.restart.maximum.unwrap_or(0),
            },
            "Binds": container.config.mounts.iter().filter_map(|mount| match mount {
                vessel_core::config::Mount::Bind { source, destination, read_only, .. } => Some(format!(
                    "{}:{}{}", source, destination.display(), if *read_only { ":ro" } else { "" }
                )),
                _ => None,
            }).collect::<Vec<_>>(),
            "PortBindings": network_settings.get("Ports").cloned().unwrap_or(Value::Null),
            "Memory": container.config.limits.memory_max.unwrap_or(0),
            "PidsLimit": container.config.limits.pids_max.unwrap_or(0),
            "ReadonlyRootfs": container.config.security.read_only_rootfs,
            "Privileged": container.config.security.privileged,
            "CapAdd": Vec::<String>::new(),
            "CapDrop": Vec::<String>::new(),
        },
        "NetworkSettings": network_settings,
        "Mounts": container_mounts(container),
        "Labels": container.config.labels,
        "RestartCount": container.state.restart_count,
        "Platform": "linux",
        "Driver": "overlay2",
        "LogPath": paths::container_log_path_for(&container.id, rootless()).to_string_lossy(),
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

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct NativeLog {
    end: u64,
    time: u64,
    stream: String,
    text: String,
}

fn read_native_logs(path: &Path) -> Vec<NativeLog> {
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
        entries.push(NativeLog {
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

/// Docker sends non-TTY output as `[stream u8][0 0 0][len u32 BE][payload]`.
fn write_docker_frame(out: &mut Vec<u8>, stream: &str, payload: &[u8]) {
    let kind = if stream == "stderr" { 2_u8 } else { 1_u8 };
    out.push(kind);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

fn parse_log_time(text: &str) -> Option<u64> {
    if let Ok(value) = text.parse::<u64>() {
        return Some(value);
    }
    // RFC3339: YYYY-MM-DDTHH:MM:SS(.fraction)?Z or an offset.
    let date = &text.get(0..10)?;
    let time = text.get(11..19)?;
    let year: i64 = date.get(0..4)?.parse().ok()?;
    let month: i64 = date.get(5..7)?.parse().ok()?;
    let day: i64 = date.get(8..10)?.parse().ok()?;
    let hour: i64 = time.get(0..2)?.parse().ok()?;
    let minute: i64 = time.get(3..5)?.parse().ok()?;
    let second: i64 = time.get(6..8)?.parse().ok()?;
    // Days-from-civil.
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + hour * 3600 + minute * 60 + second).max(0) as u64)
}

async fn stream_logs(
    stream: &mut UnixStream,
    request: &Request,
    selector: &str,
) -> Result<(), VesselError> {
    let follow = if request.query.contains_key("follow") {
        request.query_bool("follow")
    } else {
        request.query_bool("stream")
    };
    stream_logs_inner(stream, request, selector, follow).await
}

async fn stream_logs_inner(
    stream: &mut UnixStream,
    request: &Request,
    selector: &str,
    follow: bool,
) -> Result<(), VesselError> {
    let container = daemon_engine()?.inspect(selector)?;
    let tty = container.config.tty;
    let path = paths::container_log_path_for(&container.id, rootless());
    let show_stdout = if request.query.contains_key("stdout") {
        request.query_bool("stdout")
    } else {
        true
    };
    let show_stderr = if request.query.contains_key("stderr") {
        request.query_bool("stderr")
    } else {
        true
    };
    let timestamps = request.query_bool("timestamps");
    let since = request.query.get("since").and_then(|v| parse_log_time(v));
    let until = request.query.get("until").and_then(|v| parse_log_time(v));
    let tail = request
        .query
        .get("tail")
        .and_then(|value| value.parse::<usize>().ok());

    let keep = |entry: &NativeLog| {
        (show_stdout && entry.stream != "stderr" || show_stderr && entry.stream == "stderr")
            && since.map(|since| entry.time >= since).unwrap_or(true)
            && until.map(|until| entry.time <= until).unwrap_or(true)
    };

    header_stream(stream, 200, "application/vnd.docker.raw-stream").await?;

    let mut entries: Vec<NativeLog> = read_native_logs(&path).into_iter().filter(keep).collect();
    if let Some(tail) = tail {
        if entries.len() > tail {
            entries = entries.split_off(entries.len() - tail);
        }
    }
    let mut cursor = entries.last().map(|entry| entry.end).unwrap_or(0);
    write_log_entries(stream, &entries, tty, timestamps).await?;
    if !follow {
        return Ok(());
    }

    loop {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let fresh: Vec<NativeLog> = read_native_logs(&path)
            .into_iter()
            .filter(|entry| entry.end > cursor && keep(entry))
            .collect();
        if !fresh.is_empty() {
            cursor = fresh.last().map(|entry| entry.end).unwrap_or(cursor);
            write_log_entries(stream, &fresh, tty, timestamps).await?;
        }
        if let Ok(current) = daemon_engine()?.inspect(&container.id) {
            if current.state.status != vessel_core::config::ContainerStatus::Running
                && fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0) <= cursor
            {
                return Ok(());
            }
        }
    }
}

async fn write_log_entries(
    stream: &mut UnixStream,
    entries: &[NativeLog],
    tty: bool,
    timestamps: bool,
) -> Result<(), VesselError> {
    let mut out = Vec::new();
    for entry in entries {
        let mut line = String::new();
        if timestamps {
            line.push_str(&rfc3339(entry.time));
            line.push(' ');
        }
        line.push_str(&entry.text);
        line.push('\n');
        if tty {
            out.extend_from_slice(line.as_bytes());
        } else {
            write_docker_frame(&mut out, &entry.stream, line.as_bytes());
        }
    }
    if !out.is_empty() && stream.write_all(&out).await.is_err() {
        return Err(VesselError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "log client disconnected",
        )));
    }
    let _ = stream.flush().await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

async fn stream_events(stream: &mut UnixStream, request: &Request) -> Result<(), VesselError> {
    let log = vessel_core::events::EventLog::at(paths::events_log_path_for(rootless()));
    let mut since = request
        .query
        .get("since")
        .and_then(|value| parse_log_time(value))
        .unwrap_or(0);
    let until = request
        .query
        .get("until")
        .and_then(|value| parse_log_time(value));
    let follow = if request.query.contains_key("follow") {
        request.query_bool("follow")
    } else {
        request.query_bool("stream")
    };
    let filters = request
        .query
        .get("filters")
        .map(|value| {
            serde_json::from_str::<Value>(&http::percent_decode(value)).unwrap_or(Value::Null)
        })
        .unwrap_or(Value::Null);
    let mut matching: Option<BTreeSet<String>> = None;
    if let Some(object) = filters.as_object() {
        if let Some(label) = object.get("label") {
            let wanted = filter_values(label);
            matching = Some(
                daemon_engine()?
                    .list(true)?
                    .into_iter()
                    .filter(|container| {
                        wanted.iter().all(|filter| {
                            vessel_core::labels::matches(&container.config.labels, filter)
                        })
                    })
                    .map(|container| container.id)
                    .collect(),
            );
        }
    }

    header_stream(stream, 200, "application/json").await?;
    loop {
        for event in log.since(since)? {
            since = event.seq;
            if until.map(|until| event.time > until).unwrap_or(false) {
                return Ok(());
            }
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
            let value = docker_event(&event);
            let mut encoded = serde_json::to_vec(&value)
                .map_err(|error| VesselError::Internal(format!("cannot encode event: {error}")))?;
            encoded.push(b'\n');
            if stream.write_all(&encoded).await.is_err() {
                return Ok(());
            }
        }
        let _ = stream.flush().await;
        if !follow {
            return Ok(());
        }
        if until.map(|until| now_unix() >= until).unwrap_or(false) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn docker_event(event: &vessel_core::events::Event) -> Value {
    let kind = event.kind.as_str();
    let (status, action) = match kind {
        "die" => ("die", "die"),
        "create" => ("create", "create"),
        "start" => ("start", "start"),
        "stop" => ("stop", "stop"),
        "kill" => ("kill", "kill"),
        "restart" => ("restart", "restart"),
        "destroy" => ("destroy", "destroy"),
        "oom" => ("oom", "oom"),
        "health" => ("health_status", "health_status"),
        "pull" => ("pull", "pull"),
        other => (other, other),
    };
    let mut attributes = serde_json::Map::new();
    if let Some(name) = &event.name {
        attributes.insert("name".into(), json!(name));
    }
    for (key, value) in &event.attributes {
        attributes.insert(key.clone(), json!(value));
    }
    json!({
        "status": status,
        "id": event.container,
        "from": attributes.get("image").and_then(Value::as_str).unwrap_or(""),
        "Type": "container",
        "Action": action,
        "Actor": {
            "ID": event.container,
            "Attributes": attributes,
        },
        "scope": "local",
        "time": event.time,
        "timeNano": event.time.saturating_mul(1_000_000_000),
    })
}

// ---------------------------------------------------------------------------
// Stats and top
// ---------------------------------------------------------------------------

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

fn docker_stats_value(container: &Container) -> Value {
    let dir = paths::cgroup_root_for(rootless()).join(&container.id);
    let memory_usage = cgroup_number(&dir, "memory.current").unwrap_or(0);
    let memory_limit = cgroup_number(&dir, "memory.max").unwrap_or(0);
    let memory_cache = cgroup_keyed(&dir, "memory.stat", "file").unwrap_or(0);
    let usage_usec = cgroup_keyed(&dir, "cpu.stat", "usage_usec").unwrap_or(0);
    let throttled_usec = cgroup_keyed(&dir, "cpu.stat", "throttled_usec").unwrap_or(0);
    let nr_throttled = cgroup_keyed(&dir, "cpu.stat", "nr_throttled").unwrap_or(0);
    let nr_periods = cgroup_keyed(&dir, "cpu.stat", "nr_periods").unwrap_or(0);
    let pids_current = cgroup_number(&dir, "pids.current").unwrap_or_else(|| {
        container_pids(container)
            .map(|pids| pids.len() as u64)
            .unwrap_or(0)
    });
    let pids_limit = cgroup_number(&dir, "pids.max").unwrap_or(0);
    let (read_bytes, write_bytes) = io_totals(&dir);
    let (rx_bytes, tx_bytes) = network_totals(container.state.pid);
    let online_cpus = std::thread::available_parallelism()
        .map(|value| value.get() as u64)
        .unwrap_or(1);
    let network = container_networks(container);
    let network_name = match &container.config.network {
        vessel_core::config::NetworkMode::Bridge => container
            .config
            .network_name
            .clone()
            .unwrap_or_else(|| "bridge".into()),
        vessel_core::config::NetworkMode::Host => "host".into(),
        vessel_core::config::NetworkMode::None => "none".into(),
        vessel_core::config::NetworkMode::Container(_) => "container".into(),
    };
    let mut networks = serde_json::Map::new();
    networks.insert(
        network_name,
        json!({
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "rx_packets": 0,
            "tx_packets": 0,
            "rx_errors": 0,
            "tx_errors": 0,
        }),
    );
    let _ = network;
    json!({
        "read": rfc3339(now_unix()),
        "preread": rfc3339(now_unix()),
        "id": container.id,
        "name": container.config.name,
        "pids_stats": {"current": pids_current, "limit": pids_limit},
        "blkio_stats": {
            "io_service_bytes_recursive": [
                {"major": 0, "minor": 0, "op": "read", "value": read_bytes},
                {"major": 0, "minor": 0, "op": "write", "value": write_bytes},
            ],
        },
        "cpu_stats": {
            "cpu_usage": {
                "total_usage": usage_usec.saturating_mul(1000),
                "usage_in_kernelmode": 0,
                "usage_in_usermode": usage_usec.saturating_mul(1000),
            },
            "system_cpu_usage": 0,
            "online_cpus": online_cpus,
            "throttling_data": {
                "periods": nr_periods,
                "throttled_periods": nr_throttled,
                "throttled_time": throttled_usec.saturating_mul(1000),
            },
        },
        "precpu_stats": {"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 0, "online_cpus": online_cpus},
        "memory_stats": {
            "usage": memory_usage,
            "max": memory_limit,
            "limit": memory_limit,
            "stats": {"cache": memory_cache, "inactive_file": memory_cache},
        },
        "networks": networks,
        "storage_stats": {},
    })
}

async fn stream_stats(
    stream: &mut UnixStream,
    request: &Request,
    selector: Option<&str>,
) -> Result<(), VesselError> {
    let engine = daemon_engine()?;
    let stream_mode = if request.query.contains_key("stream") {
        request.query_bool("stream")
    } else {
        true
    };
    if !stream_mode {
        let value = match selector {
            Some(selector) => docker_stats_value(&engine.inspect(selector)?),
            None => Value::Array(
                engine
                    .list(false)?
                    .iter()
                    .filter(|container| {
                        container.state.status == vessel_core::config::ContainerStatus::Running
                    })
                    .map(docker_stats_value)
                    .collect(),
            ),
        };
        return Response::json(200, &value)
            .write(stream)
            .await
            .map_err(VesselError::Io);
    }
    header_stream(stream, 200, "application/json").await?;
    loop {
        let value = match selector {
            Some(selector) => docker_stats_value(&engine.inspect(selector)?),
            None => Value::Array(
                engine
                    .list(false)?
                    .iter()
                    .filter(|container| {
                        container.state.status == vessel_core::config::ContainerStatus::Running
                    })
                    .map(docker_stats_value)
                    .collect(),
            ),
        };
        let mut encoded = serde_json::to_vec(&value)
            .map_err(|error| VesselError::Internal(format!("cannot encode stats: {error}")))?;
        encoded.push(b'\n');
        if stream.write_all(&encoded).await.is_err() {
            return Ok(());
        }
        let _ = stream.flush().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Returns every PID in a container: from the cgroup when limits created one,
/// otherwise by walking `/proc/<pid>/task/<tid>/children` from container PID 1.
/// Vessel's init stub is hidden: Docker presents the payload as PID 1, and the
/// stub's command line would show the supervisor binary.
fn container_pids(container: &Container) -> Result<Vec<i32>, VesselError> {
    let procs_path = paths::cgroup_root_for(rootless())
        .join(&container.id)
        .join("cgroup.procs");
    if let Ok(contents) = fs::read_to_string(&procs_path) {
        return Ok(contents
            .lines()
            .filter_map(|line| line.trim().parse::<i32>().ok())
            .filter(|pid| !is_container_init_stub(*pid))
            .collect());
    }
    let Some(root) = container.state.pid else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut seen = Vec::new();
    let mut queue = vec![root];
    while let Some(pid) = queue.pop() {
        if seen.contains(&pid) || seen.len() > 4096 {
            continue;
        }
        seen.push(pid);
        if !is_container_init_stub(pid) {
            out.push(pid);
        }
        let path = format!("/proc/{pid}/task/{pid}/children");
        if let Ok(contents) = fs::read_to_string(path) {
            queue.extend(
                contents
                    .split_whitespace()
                    .filter_map(|value| value.parse::<i32>().ok()),
            );
        }
    }
    Ok(out)
}

fn is_container_init_stub(pid: i32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|comm| comm.trim() == "vessel-init")
        .unwrap_or(false)
}

async fn docker_top(
    stream: &mut UnixStream,
    _request: &Request,
    selector: &str,
) -> Result<(), VesselError> {
    let container = daemon_engine()?.inspect(selector)?;
    if container.state.status != vessel_core::config::ContainerStatus::Running {
        return Err(VesselError::ContainerNotRunning(container.name));
    }
    let mut processes = Vec::new();
    for pid in container_pids(&container)? {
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
        processes.push(json!([pid.to_string(), command]));
    }
    Response::json(
        200,
        &json!({"Titles": ["PID", "CMD"], "Processes": processes}),
    )
    .write(stream)
    .await
    .map_err(VesselError::Io)
}

// ---------------------------------------------------------------------------
// Exec and attach
// ---------------------------------------------------------------------------

fn daemon_engine() -> Result<Engine, VesselError> {
    Ok(Engine::open_for(rootless()))
}

/// Waits until the shim publishes a non-running state. Returns `false` when the
/// timeout expires; callers decide whether to escalate or fail.
async fn wait_until_stopped(engine: &Engine, id: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match engine.inspect(id) {
            Ok(container)
                if container.state.status != vessel_core::config::ContainerStatus::Running =>
            {
                return true;
            }
            Ok(_) | Err(_) => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until the container leaves the running state. On timeout, returns the
/// last observed state so `/wait` can answer instead of hanging forever.
async fn wait_for_exit(
    engine: &Engine,
    id: &str,
    timeout: Duration,
) -> Result<ContainerState, VesselError> {
    let deadline = Instant::now() + timeout;
    loop {
        match engine.inspect(id) {
            Ok(container) => {
                if !matches!(
                    container.state.status,
                    vessel_core::config::ContainerStatus::Running
                        | vessel_core::config::ContainerStatus::Created
                ) {
                    return Ok(container.state);
                }
                if Instant::now() >= deadline {
                    return Ok(container.state);
                }
            }
            Err(VesselError::ContainerNotFound(_)) if Instant::now() < deadline => {}
            Err(error) => return Err(error),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Creates a daemon-backed container: writes a shim request and lets the
/// per-container supervisor perform setup, exactly like `vesseld` does. This
/// is required for logs, exec and attach, which live in the shim.
async fn create_container(options: RunOptions) -> Result<Container, VesselError> {
    let id = vessel_core::id::full_id()?;
    let rootless = rootless();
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

    let binary = shim_binary();
    let mut command = std::process::Command::new(&binary);
    command.arg("--id").arg(&id);
    if rootless {
        command.arg("--rootless");
    }
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
    let mut child = command.spawn().map_err(|error| {
        VesselError::RuntimeSetup(format!("cannot start {}: {error}", binary.display()))
    })?;
    // The shim is long-lived; reap it off the request path so the gateway does
    // not accumulate zombies for containers that exit.
    std::thread::spawn(move || {
        let _ = child.wait();
    });

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = shim_request(&id, json!({"cmd": "status"}))
            .and_then(|value| serde_json::from_value::<vessel_shim::ShimStatus>(value).ok())
        {
            if status.phase == "failed" {
                let error = status.error.unwrap_or(vessel_shim::ShimError {
                    code: "E_RUNTIME_SETUP".into(),
                    message: "container setup failed".into(),
                });
                return Err(VesselError::ChildFailure {
                    code: vessel_core::error::code_from_wire(&error.code),
                    exit_code: 125,
                    message: error.message,
                });
            }
            if status.phase != "starting" {
                break;
            }
        }
        if let Some(error) = vessel_shim::read_runtime_error(&id, rootless) {
            return Err(VesselError::ChildFailure {
                code: vessel_core::error::code_from_wire(&error.code),
                exit_code: 125,
                message: error.message,
            });
        }
        if Instant::now() >= deadline {
            return Err(VesselError::RuntimeSetup(
                "timed out waiting for the container shim".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let engine = daemon_engine()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match engine.store().find(&id) {
            Ok(container) => return Ok(container),
            Err(error) if Instant::now() < deadline => {
                tracing::debug!(%error, "container record not visible yet");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => return Err(error),
        }
    }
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

fn shim_request(id: &str, command: Value) -> Option<Value> {
    let socket = paths::shim_socket_for(id, rootless());
    let mut stream = StdUnixStream::connect(&socket).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .ok()?;
    let mut payload = serde_json::to_vec(&command).ok()?;
    payload.push(b'\n');
    stream.write_all(&payload).ok()?;
    stream.flush().ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok()
}

fn session_response(id: &str, command: Value) -> Result<Value, VesselError> {
    let response = shim_request(id, command)
        .ok_or_else(|| VesselError::RuntimeSetup(format!("container {id} has no live shim")))?;
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        let message = response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("shim refused the request")
            .to_string();
        return Err(VesselError::RuntimeSetup(message));
    }
    Ok(response)
}

async fn header_stream(
    stream: &mut UnixStream,
    status: u16,
    content_type: &str,
) -> Result<(), VesselError> {
    let header = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(header.as_bytes())
        .await
        .map_err(VesselError::Io)?;
    stream.flush().await.map_err(VesselError::Io)
}

async fn hijack_headers(stream: &mut UnixStream) -> Result<(), VesselError> {
    stream
        .write_all(
            b"HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\n\
              Connection: Upgrade\r\nUpgrade: tcp\r\n\r\n",
        )
        .await
        .map_err(VesselError::Io)?;
    stream.flush().await.map_err(VesselError::Io)
}

/// Sends a hijacked upgrade and pumps bytes between the Docker client and a
/// shim session socket. Non-TTY output is wrapped in Docker's multiplexed
/// stream header so `docker exec` and `docker attach` render it correctly.
async fn proxy_session(
    stream: &mut UnixStream,
    socket: &Path,
    tty: bool,
    stdin: bool,
) -> Result<(), VesselError> {
    let session = UnixStream::connect(socket).await.map_err(|error| {
        VesselError::RuntimeSetup(format!(
            "cannot connect to session socket {}: {error}",
            socket.display()
        ))
    })?;
    hijack_headers(stream).await?;
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let (mut session_read, mut session_write) = tokio::io::split(session);
    let forward_stdin = async {
        if stdin {
            let _ = tokio::io::copy(&mut client_read, &mut session_write).await;
        }
        let _ = session_write.shutdown().await;
    };
    let forward_output = async {
        let mut buffer = [0_u8; 8192];
        loop {
            match session_read.read(&mut buffer).await {
                Ok(0) => break,
                Ok(count) => {
                    let result = if tty {
                        client_write.write_all(&buffer[..count]).await
                    } else {
                        let mut frame = Vec::with_capacity(count + 8);
                        write_docker_frame(&mut frame, "stdout", &buffer[..count]);
                        client_write.write_all(&frame).await
                    };
                    if result.is_err() || client_write.flush().await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };
    let (_, _) = tokio::join!(forward_stdin, forward_output);
    Ok(())
}

fn exec_status(id: &str, token: &str) -> Option<Value> {
    let path = paths::exec_status_path_for(id, token, rootless());
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Mirrors `vesseld`'s policy check: non-admin profiles may only exec into or
/// attach to containers they created.
fn check_exec_policy(
    principal: Option<&Principal>,
    container: &Container,
    action: &str,
) -> Result<(), VesselError> {
    let Some(principal) = principal else {
        return Ok(());
    };
    let policy_engine = PolicyEngine::global();
    let decision = policy_engine.check_exec(principal, container.config.creator_uid);
    policy_engine.audit(
        principal,
        action.to_string(),
        json!({"container": container.id}),
        &decision,
    );
    if let PolicyDecision::Deny { rule } = decision {
        return Err(VesselError::PolicyDenied(format!("policy denied: {rule}")));
    }
    Ok(())
}

async fn create_exec(
    stream: &mut UnixStream,
    request: &Request,
    selector: &str,
    principal: Option<&Principal>,
) -> Result<(), VesselError> {
    let container = daemon_engine()?.inspect(selector)?;
    check_exec_policy(principal, &container, "exec")?;
    if container.state.status != vessel_core::config::ContainerStatus::Running {
        return Err(VesselError::ContainerNotRunning(container.name));
    }
    let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
    let command: Vec<String> = body
        .get("Cmd")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if command.is_empty() {
        return Err(VesselError::InvalidArgument(
            "exec needs a non-empty Cmd".into(),
        ));
    }
    let tty = body.get("Tty").and_then(Value::as_bool).unwrap_or(false);
    let env: Vec<String> = body
        .get("Env")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let response = session_response(
        &container.id,
        json!({
            "cmd": "exec",
            "argv": command,
            "tty": tty,
            "env": env,
            "user": body.get("User").and_then(Value::as_str),
            "cwd": body.get("WorkingDir").and_then(Value::as_str),
            "rows": body.get("rows").and_then(Value::as_u64),
            "cols": body.get("cols").and_then(Value::as_u64),
        }),
    )?;
    let token = response
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| VesselError::Internal("shim did not return an exec token".into()))?
        .to_string();
    let exec_id = format!("vessel-exec-{}", EXEC_SEQ.fetch_add(1, Ordering::Relaxed));
    execs().get_or_insert_with(HashMap::new).insert(
        exec_id.clone(),
        ExecRecord {
            container: container.id,
            token,
            tty,
            stdin: body
                .get("AttachStdin")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            command,
            started: false,
        },
    );
    Response::json(201, &json!({"Id": exec_id}))
        .write(stream)
        .await
        .map_err(VesselError::Io)
}

async fn start_exec(
    stream: &mut UnixStream,
    request: &Request,
    exec_id: &str,
) -> Result<(), VesselError> {
    let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
    let detach = body.get("Detach").and_then(Value::as_bool).unwrap_or(false);
    let (tty, stdin, socket) = {
        let mut registry = execs();
        let record = registry
            .get_or_insert_with(HashMap::new)
            .get_mut(exec_id)
            .ok_or_else(|| VesselError::InvalidArgument(format!("exec {exec_id} not found")))?;
        record.started = true;
        (
            record.tty,
            record.stdin,
            paths::exec_socket_path_for(&record.token, rootless()),
        )
    };
    if detach {
        // Opening the socket starts the process; closing only ends its stdin.
        let _ = tokio::net::UnixStream::connect(&socket).await;
        return Response::json(200, &json!({}))
            .write(stream)
            .await
            .map_err(VesselError::Io);
    }
    proxy_session(stream, &socket, tty, stdin).await
}

async fn resize_exec(
    stream: &mut UnixStream,
    request: &Request,
    exec_id: &str,
) -> Result<(), VesselError> {
    let (container, token) = {
        let registry = execs();
        let record = registry
            .as_ref()
            .and_then(|map| map.get(exec_id))
            .ok_or_else(|| VesselError::InvalidArgument(format!("exec {exec_id} not found")))?;
        (record.container.clone(), record.token.clone())
    };
    let rows = request
        .query
        .get("h")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(24);
    let cols = request
        .query
        .get("w")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(80);
    let _ = shim_request(
        &container,
        json!({"cmd": "resize", "token": token, "rows": rows, "cols": cols}),
    );
    Response::json(200, &json!({}))
        .write(stream)
        .await
        .map_err(VesselError::Io)
}

async fn inspect_exec(stream: &mut UnixStream, exec_id: &str) -> Result<(), VesselError> {
    let (container, token, tty, command, started) = {
        let registry = execs();
        let record = registry
            .as_ref()
            .and_then(|map| map.get(exec_id))
            .ok_or_else(|| VesselError::InvalidArgument(format!("exec {exec_id} not found")))?;
        (
            record.container.clone(),
            record.token.clone(),
            record.tty,
            record.command.clone(),
            record.started,
        )
    };
    let status = exec_status(&container, &token);
    let exit_code = status
        .as_ref()
        .and_then(|value| value.get("exit_code"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let running = started && status.is_none();
    Response::json(
        200,
        &json!({
            "ID": exec_id,
            "ContainerID": container,
            "Running": running,
            "ExitCode": exit_code,
            "Pid": 0,
            "ProcessConfig": {
                "tty": tty,
                "entrypoint": command.first().cloned().unwrap_or_default(),
                "arguments": command.iter().skip(1).cloned().collect::<Vec<_>>(),
            },
            "OpenStdin": true,
            "OpenStderr": true,
            "OpenStdout": true,
            "CanRemove": false,
            "DetachKeys": "",
        }),
    )
    .write(stream)
    .await
    .map_err(VesselError::Io)
}

async fn attach_container(
    stream: &mut UnixStream,
    request: &Request,
    selector: &str,
    principal: Option<&Principal>,
) -> Result<(), VesselError> {
    let container = daemon_engine()?.inspect(selector)?;
    check_exec_policy(principal, &container, "attach")?;
    if container.state.status != vessel_core::config::ContainerStatus::Running {
        return Err(VesselError::ContainerNotRunning(container.name));
    }
    let stream_mode = if request.query.contains_key("stream") {
        request.query_bool("stream")
    } else {
        true
    };
    if !stream_mode {
        return Response::json(200, &json!({}))
            .write(stream)
            .await
            .map_err(VesselError::Io);
    }
    if !container.config.tty {
        // Non-TTY containers have no console. Docker clients attach to their
        // log stream, so replay and follow it.
        let mut request = request.clone();
        request.query.insert("follow".into(), "1".into());
        return stream_logs_inner(stream, &request, selector, true).await;
    }
    let response = session_response(&container.id, json!({"cmd": "attach"}))?;
    let socket = response
        .get("socket")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let token = response
                .get("token")
                .and_then(Value::as_str)
                .unwrap_or_default();
            paths::exec_socket_path_for(token, rootless())
        });
    let stdin = request.query_bool("stdin");
    proxy_session(stream, &socket, true, stdin).await
}

// ---------------------------------------------------------------------------
// Images, networks and volumes
// ---------------------------------------------------------------------------

async fn pull_image(stream: &mut UnixStream, request: &Request) -> Result<(), VesselError> {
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
    let reference = if from_image.contains(':') || from_image.contains('@') {
        from_image
    } else {
        format!("docker.io/library/{from_image}:{tag}")
    };
    header_stream(stream, 200, "application/json").await?;
    let start = json!({"status": format!("Pulling from {reference}")});
    let _ = stream.write_all(format!("{start}\n").as_bytes()).await;
    let _ = stream.flush().await;
    let (sender, receiver) = std::sync::mpsc::channel();
    let handle = tokio::task::spawn_blocking(move || {
        let store = image_store()?;
        vessel_image::pull::pull(
            &store,
            &vessel_image::pull::PullOptions {
                reference,
                platform: None,
                config: vessel_image::RegistryConfig::load()?,
                progress: Some(sender),
                lazy: false,
            },
        )
    });
    // Drain the progress channel while the pull runs, so the client sees
    // Docker-style {"stream": ...} lines as layers download.
    while let Ok(progress) = receiver.recv() {
        let line = match (progress.current, progress.total) {
            (Some(current), Some(total)) => json!({
                "status": progress.status,
                "layer": progress.layer,
                "current": current,
                "total": total,
            }),
            _ => json!({"status": progress.status, "layer": progress.layer}),
        };
        if stream
            .write_all(format!("{line}\n").as_bytes())
            .await
            .is_err()
        {
            break;
        }
        let _ = stream.flush().await;
    }
    let result = handle
        .await
        .map_err(|error| VesselError::Internal(format!("pull task failed: {error}")))?;
    let line = match result {
        Ok(result) => json!({
            "status": format!("Status: Downloaded newer image for {}", result.image.reference),
            "id": result.image.manifest_digest,
        }),
        Err(error) => json!({
            "error": error.to_string(),
            "errorDetail": {"message": error.to_string()},
        }),
    };
    let _ = stream.write_all(format!("{line}\n").as_bytes()).await;
    let _ = stream.flush().await;
    Ok(())
}

fn docker_builtin_network(name: &str, driver: &str) -> Value {
    // Stable synthetic id; Docker only requires uniqueness within /networks.
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let id = format!("{hash:016x}{hash:016x}");
    let subnet = match name {
        "bridge" => "10.89.0.0/16",
        "host" => "",
        _ => "",
    };
    let gateway = match name {
        "bridge" => "10.89.0.1",
        _ => "",
    };
    json!({
        "Name": name,
        "Id": id,
        "Created": rfc3339(now_unix()),
        "Scope": "local",
        "Driver": driver,
        "EnableIPv6": false,
        "IPAM": {
            "Driver": "default",
            "Options": {},
            "Config": if subnet.is_empty() { Vec::<Value>::new() } else {
                vec![json!({"Subnet": subnet, "Gateway": gateway})]
            },
        },
        "Internal": false,
        "Attachable": false,
        "Ingress": false,
        "ConfigFrom": {"Network": ""},
        "ConfigOnly": false,
        "Containers": {},
        "Options": {},
        "Labels": {},
    })
}

fn docker_builtin_network_or_none(name: &str) -> Option<Value> {
    match name {
        "bridge" => Some(docker_builtin_network("bridge", "bridge")),
        "host" => Some(docker_builtin_network("host", "host")),
        "none" => Some(docker_builtin_network("none", "null")),
        _ => None,
    }
}

fn docker_network_info(info: &vessel_runtime::network::NetworkInfo) -> Value {
    let mut value = docker_builtin_network(&info.name, "bridge");
    value["Id"] = json!(info.bridge);
    value["IPAM"]["Config"] = json!([{
        "Subnet": info.subnet,
        "Gateway": info.gateway,
    }]);
    value
}

fn docker_network_state(state: &vessel_runtime::network::NetworkState) -> Value {
    let mut value = docker_builtin_network(&state.name, "bridge");
    value["IPAM"]["Config"] = json!([{
        "Subnet": state.subnet,
        "Gateway": state.gateway,
    }]);
    let mut containers = serde_json::Map::new();
    for (id, allocation) in &state.allocations {
        containers.insert(
            id.clone(),
            json!({
                "Name": allocation.name.clone().unwrap_or_else(|| allocation.hostname.clone()),
                "EndpointID": allocation.container_if,
                "MacAddress": "",
                "IPv4Address": format!("{}/{}", allocation.address, state.prefix),
                "IPv6Address": "",
            }),
        );
    }
    value["Containers"] = Value::Object(containers);
    value
}

async fn create_network(stream: &mut UnixStream, body: &[u8]) -> Result<(), VesselError> {
    let value: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
    let name = value
        .get("Name")
        .and_then(Value::as_str)
        .ok_or_else(|| VesselError::InvalidArgument("network Name is required".into()))?
        .to_string();
    let config = value
        .get("IPAM")
        .and_then(|ipam| ipam.get("Config"))
        .and_then(Value::as_array)
        .and_then(|configs| configs.first().cloned());
    let subnet = config
        .as_ref()
        .and_then(|config| config.get("Subnet"))
        .and_then(Value::as_str)
        .unwrap_or("10.89.0.0/16")
        .to_string();
    let gateway = config
        .as_ref()
        .and_then(|config| config.get("Gateway"))
        .and_then(Value::as_str)
        .map(String::from);
    let name_for_task = name.clone();
    tokio::task::spawn_blocking(move || {
        vessel_runtime::network::BridgeNetwork::create_named(
            &name_for_task,
            &subnet,
            gateway.as_deref(),
        )
        .map(|_| ())
    })
    .await
    .map_err(|error| VesselError::Internal(format!("network create task failed: {error}")))??;
    Response::json(201, &json!({"Id": name, "Warning": ""}))
        .write(stream)
        .await
        .map_err(VesselError::Io)
}

fn docker_volume(info: &vessel_engine::volume::VolumeInfo) -> Value {
    json!({
        "CreatedAt": rfc3339(now_unix()),
        "Driver": "local",
        "Labels": {},
        "Mountpoint": info.mountpoint,
        "Name": info.name,
        "Options": {},
        "Scope": "local",
    })
}

/// Parse a Docker `POST /containers/create` request body into vessel
/// `RunOptions`, translating Docker's `HostConfig` and top-level config.
/// Parses a Docker `POST /containers/create` body into engine options.
///
/// Public so the compat request parser can be fuzzed without starting a
/// gateway; it performs no I/O and only validates user input.
pub fn parse_create_body(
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

    let mut mounts = parse_binds(host_config.get("Binds").and_then(|v| v.as_array()))?;
    mounts.extend(parse_mounts(
        host_config.get("Mounts").and_then(|v| v.as_array()),
    )?);

    let network_mode = host_config.get("NetworkMode").and_then(|v| v.as_str());
    let (network, network_name) = parse_network_mode(network_mode)?;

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

    let tty = docker
        .get("Tty")
        .or_else(|| host_config.get("Tty"))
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
        network_name,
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
        rootless: Some(rootless()),
        log_driver: host_config
            .get("LogConfig")
            .and_then(|v| v.as_object())
            .and_then(|o| o.get("Type"))
            .and_then(|v| v.as_str())
            .map(String::from),
        stop_signal: host_config
            .get("StopSignal")
            .and_then(|v| v.as_str())
            .map(String::from),
        stop_timeout: host_config.get("StopTimeout").and_then(|v| v.as_u64()),
        runtime_handler_binary: None,
        runtime_handler_root: None,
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
        let read_only = parts.iter().skip(2).any(|part| *part == "ro");
        let named = vessel_engine::volume::is_named_volume_source(&source);
        mounts.push(Mount::Bind {
            source,
            destination: PathBuf::from(destination),
            read_only,
            named,
        });
    }
    Ok(mounts)
}

/// Parses Docker's structured `HostConfig.Mounts` array in addition to the
/// legacy `Binds` strings.
fn parse_mounts(mounts: Option<&Vec<Value>>) -> Result<Vec<Mount>, VesselError> {
    let mut out = Vec::new();
    for mount in mounts.unwrap_or(&Vec::new()) {
        let kind = mount.get("Type").and_then(Value::as_str).unwrap_or("bind");
        let destination = mount
            .get("Target")
            .or_else(|| mount.get("Destination"))
            .and_then(Value::as_str)
            .ok_or_else(|| VesselError::InvalidArgument("mount is missing Target".into()))?;
        let read_only = mount
            .get("ReadOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        match kind {
            "tmpfs" => {
                let options = mount
                    .get("TmpfsOptions")
                    .and_then(|options| options.get("SizeBytes"))
                    .and_then(Value::as_u64)
                    .map(|size| format!("size={size}"));
                out.push(Mount::Tmpfs {
                    destination: PathBuf::from(destination),
                    options,
                });
            }
            "volume" | "bind" => {
                let source = mount
                    .get("Source")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let named =
                    kind == "volume" || vessel_engine::volume::is_named_volume_source(&source);
                out.push(Mount::Bind {
                    source,
                    destination: PathBuf::from(destination),
                    read_only,
                    named,
                });
            }
            other => {
                return Err(VesselError::InvalidArgument(format!(
                    "mount type {other:?} is not supported"
                )))
            }
        }
    }
    Ok(out)
}

fn parse_network_mode(mode: Option<&str>) -> Result<(NetworkMode, Option<String>), VesselError> {
    match mode {
        None | Some("") | Some("default") | Some("bridge") => Ok((NetworkMode::Bridge, None)),
        Some("host") => Ok((NetworkMode::Host, None)),
        Some("none") => Ok((NetworkMode::None, None)),
        Some(other) if other.starts_with("container:") => Ok((
            NetworkMode::Container(other["container:".len()..].to_string()),
            None,
        )),
        // Any other value is a user-defined Vessel network name.
        Some(name) => Ok((NetworkMode::Bridge, Some(name.to_string()))),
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
