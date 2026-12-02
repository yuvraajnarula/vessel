//! The per-container Vessel shim.
//!
//! One shim supervises one container. It is spawned by `vesseld` with the
//! container ID, reads the run request from the data root, detaches into its
//! own session, becomes a child subreaper, creates the container through
//! `vessel-engine`, and then owns it for the rest of its life.
//!
//! Responsibilities (roadmap 5.1):
//! - capture stdout/stderr into a timestamped JSON-lines log with rotation,
//! - allocate a PTY console for `-t` containers and serve attach/resize,
//! - serve exec sessions over per-session unix sockets,
//! - serve `/run/vessel/<id>/shim.sock` for status, signal and restart,
//! - record the exit in `state.json` and append `start`/`die`/`restart` events,
//! - apply the restart policy with exponential backoff.
//!
//! The loop is single-threaded and uses `poll(2)`; no tokio, no threads.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Error as IoError, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::sys::signal::Signal;
use nix::unistd::setsid;
use serde::{Deserialize, Serialize};
use serde_json::json;

use vessel_core::config::{ContainerConfig, ContainerStatus};
use vessel_core::events::EventLog;
use vessel_core::paths;
use vessel_core::VesselError;
use vessel_engine::{Engine, Prepared, RunOptions, Running};
pub use vessel_engine::{
    HandlerExec, HandlerExecProcess, HandlerExecStdio, HandlerExecUser, HandlerState,
    OciRuntimeHandler, RuntimeHandler,
};

mod io;
mod session;

use io::{ContainerIo, LogSink};

/// Container log driver. `json-file` is the default and is a no-op here; the
/// other drivers forward the same buffered JSON-lines to an external sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogDriver {
    #[default]
    JsonFile,
    Journald,
    Syslog,
}

impl LogDriver {
    /// Flushes buffered container logs through the configured driver.
    fn flush(&self, id: &str, name: &str, sink: &LogSink) -> Result<(), VesselError> {
        let journal = std::env::var_os("VESSEL_JOURNALD_SOCKET")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/run/systemd/journal/socket"));
        let syslog = std::env::var_os("VESSEL_SYSLOG_SOCKET")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/dev/log"));
        self.flush_to(id, name, sink, &journal, &syslog)
    }

    /// Flush implementation with explicit socket paths, for tests.
    fn flush_to(
        &self,
        id: &str,
        name: &str,
        sink: &LogSink,
        journal_path: &std::path::Path,
        syslog_path: &std::path::Path,
    ) -> Result<(), VesselError> {
        if matches!(self, LogDriver::JsonFile) {
            return Ok(());
        }
        let lines = read_log_lines(sink.path())?;
        if lines.is_empty() {
            return Ok(());
        }
        match self {
            LogDriver::JsonFile => Ok(()),
            LogDriver::Journald => {
                // journald's native protocol: newline-separated `FIELD=value`
                // entries in a datagram on /run/systemd/journal/socket.
                let socket = UnixDatagram::unbound().map_err(|error| {
                    VesselError::Filesystem(format!("journald socket: {error}"))
                })?;
                socket.connect(journal_path).map_err(|error| {
                    VesselError::Filesystem(format!(
                        "cannot connect to journald at {}: {error}",
                        journal_path.display()
                    ))
                })?;
                for (stream, text) in lines {
                    let priority = if stream == "stderr" { "3" } else { "6" };
                    let message = text.replace('\n', " ");
                    let payload = format!(
                        "MESSAGE={message}\nPRIORITY={priority}\nSYSLOG_IDENTIFIER=vessel\nCONTAINER_ID={id}\nCONTAINER_NAME={name}\nVESSEL_STREAM={stream}\n"
                    );
                    socket.send(payload.as_bytes()).map_err(|error| {
                        VesselError::Filesystem(format!("journald send failed: {error}"))
                    })?;
                }
                Ok(())
            }
            LogDriver::Syslog => {
                // RFC 3164-style datagram on /dev/log. Facility user(1).
                let socket = UnixDatagram::unbound()
                    .map_err(|error| VesselError::Filesystem(format!("syslog socket: {error}")))?;
                socket.connect(syslog_path).map_err(|error| {
                    VesselError::Filesystem(format!(
                        "cannot connect to syslog at {}: {error}",
                        syslog_path.display()
                    ))
                })?;
                let short = &id[..id.len().min(12)];
                for (stream, text) in lines {
                    let priority = if stream == "stderr" { 11 } else { 14 };
                    let message = text.replace('\n', " ");
                    let payload = format!("<{priority}>vessel[{short}]: [{stream}] {message}\n");
                    socket.send(payload.as_bytes()).map_err(|error| {
                        VesselError::Filesystem(format!("syslog send failed: {error}"))
                    })?;
                }
                Ok(())
            }
        }
    }
}

/// Reads `(stream, text)` pairs from the shim's JSON-lines log file.
fn read_log_lines(path: &std::path::Path) -> Result<Vec<(String, String)>, VesselError> {
    let file = fs::File::open(path).map_err(|error| {
        VesselError::Filesystem(format!("cannot read logs {}: {error}", path.display()))
    })?;
    let mut lines = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let stream = value
            .get("stream")
            .and_then(|value| value.as_str())
            .unwrap_or("stdout")
            .to_string();
        let text = value
            .get("text")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        lines.push((stream, text));
    }
    Ok(lines)
}
use session::{ExecRequest, Sessions};

const POLL_INTERVAL: Duration = Duration::from_millis(200);
const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const BACKOFF_RESET: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimRequest {
    #[serde(default = "default_command")]
    pub cmd: String,
    #[serde(default)]
    pub signal: Option<String>,
    #[serde(default)]
    pub timeout: Option<u64>,
    /// Exec command line.
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub cols: Option<u16>,
    /// Session token for resize, or the attach/exec session to target.
    #[serde(default)]
    pub token: Option<String>,
}

fn default_command() -> String {
    "status".into()
}

/// Protocol version between the daemon and the shim. A newer daemon talking
/// to an older shim (or vice versa) refuses the mismatch rather than silently
/// misinterpreting the wire format.
pub const SHIM_PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimStatus {
    pub phase: String,
    /// Protocol version reported by the shim.
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    pub restart_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ShimError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimError {
    pub code: String,
    pub message: String,
}

/// State shared by every control request in one supervised run.
struct ControlContext<'a> {
    engine: &'a Engine,
    id: &'a str,
    status: &'a mut ShimStatus,
    user_stopped: &'a mut bool,
    stop_deadline: &'a mut Option<Instant>,
    control_restart: &'a mut bool,
    sessions: &'a mut Sessions,
    console: &'a mut ContainerIo,
}

/// Entry point used by the `vessel-shim` binary.
pub fn run(id: String, rootless: bool) -> Result<()> {
    if !vessel_core::id::is_full_id(&id) {
        anyhow::bail!("invalid container id");
    }
    let runtime_dir = paths::container_runtime_dir_for(&id, rootless);
    fs::create_dir_all(&runtime_dir)
        .with_context(|| format!("cannot create runtime directory {}", runtime_dir.display()))?;
    // The daemon may have left a socket from a previous, crashed shim.
    let socket_path = paths::shim_socket_for(&id, rootless);
    let _ = fs::remove_file(&socket_path);

    let _ = setsid();
    set_subreaper();
    redirect_stdin();

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("cannot bind shim socket {}", socket_path.display()))?;
    listener.set_nonblocking(true)?;
    set_socket_permissions(&socket_path)?;

    let request_path = paths::shim_request_path_for(&id, rootless);
    let options: RunOptions = match fs::read(&request_path)
        .map_err(anyhow::Error::from)
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(anyhow::Error::from))
    {
        Ok(options) => options,
        Err(error) => {
            let status = ShimStatus {
                phase: "failed".into(),
                version: SHIM_PROTOCOL_VERSION,
                pid: None,
                restart_count: 0,
                error: Some(ShimError {
                    code: "E_INVALID_ARGUMENT".into(),
                    message: format!(
                        "cannot read shim request {}: {error}",
                        request_path.display()
                    ),
                }),
            };
            write_error(&runtime_dir, &status);
            serve_failure(&listener, &status);
            return Ok(());
        }
    };
    let _ = fs::remove_file(&request_path);

    let engine = Engine::open_default();
    let events = EventLog::open_for(rootless);
    let mut status = ShimStatus {
        phase: "starting".into(),
        version: SHIM_PROTOCOL_VERSION,
        pid: None,
        restart_count: 0,
        error: None,
    };

    let name_hint = options.name.clone().unwrap_or_else(|| id[..12].to_string());
    let mut first = true;
    let mut attempts: u32 = 0;
    // Outlives one run so a stop during restart backoff is still honoured.
    let mut user_stopped = false;

    loop {
        if user_stopped || removed_marker(&id, rootless) {
            if user_stopped {
                mark_stopped(&engine, &events, &id, &name_hint);
            }
            break;
        }
        user_stopped = false;
        let mut stop_deadline: Option<Instant> = None;
        let mut control_restart = false;

        let prepared = if first {
            first = false;
            engine.prepare_with_id(id.clone(), options.clone())
        } else {
            engine.prepare_restart(&id)
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                record_failure(&engine, &events, &id, &mut status, &error);
                write_error(&runtime_dir, &status);
                serve_failure(&listener, &status);
                cleanup(&socket_path, &runtime_dir);
                return Ok(());
            }
        };

        let config = prepared.config.clone();
        let handler = match configured_handler(&config) {
            Ok(handler) => handler,
            Err(error) => {
                record_failure(&engine, &events, &id, &mut status, &error);
                write_error(&runtime_dir, &status);
                serve_failure(&listener, &status);
                cleanup(&socket_path, &runtime_dir);
                return Ok(());
            }
        };
        let name = config.name.clone();
        let policy = config.restart.clone();
        let remove_on_exit = config.remove_on_exit;
        let mut sink = match LogSink::open(&paths::container_log_path_for(&id, rootless)) {
            Ok(sink) => sink,
            Err(error) => {
                let error = VesselError::Filesystem(format!(
                    "cannot open container log {}: {error}",
                    paths::container_log_path_for(&id, rootless).display()
                ));
                record_failure(&engine, &events, &id, &mut status, &error);
                write_error(&runtime_dir, &status);
                serve_failure(&listener, &status);
                cleanup(&socket_path, &runtime_dir);
                return Ok(());
            }
        };
        let mut console = match ContainerIo::new(config.tty, 24, 80) {
            Ok(console) => console,
            Err(error) => {
                let error =
                    VesselError::RuntimeSetup(format!("cannot allocate container stdio: {error}"));
                record_failure(&engine, &events, &id, &mut status, &error);
                write_error(&runtime_dir, &status);
                serve_failure(&listener, &status);
                cleanup(&socket_path, &runtime_dir);
                return Ok(());
            }
        };
        let mut sessions = match Sessions::new(&id, rootless, handler.clone()) {
            Ok(sessions) => sessions,
            Err(error) => {
                let error =
                    VesselError::Filesystem(format!("cannot prepare exec directory: {error}"));
                record_failure(&engine, &events, &id, &mut status, &error);
                write_error(&runtime_dir, &status);
                serve_failure(&listener, &status);
                cleanup(&socket_path, &runtime_dir);
                return Ok(());
            }
        };
        emit(&events, "create", &id, &name, BTreeMap::new());

        let running = match start_capturing(&engine, prepared, &mut console, handler.clone()) {
            Ok(running) => running,
            Err(error) => {
                record_failure(&engine, &events, &id, &mut status, &error);
                write_error(&runtime_dir, &status);
                serve_failure(&listener, &status);
                cleanup(&socket_path, &runtime_dir);
                return Ok(());
            }
        };
        status.phase = "running".into();
        status.pid = Some(running.pid());
        let init_pid = running.init_pid();
        let mut start_attributes = BTreeMap::new();
        start_attributes.insert(
            "restart_count".to_string(),
            status.restart_count.to_string(),
        );
        emit(&events, "start", &id, &name, start_attributes);

        let run_started = Instant::now();
        let mut running = running;

        loop {
            if let Err(error) = wait_for_activity(&console, &sessions, &listener) {
                tracing::warn!(id = %id, %error, "poll failed");
            }
            let mut broadcast = Vec::new();
            if let Err(error) = console.drain(&mut sink, &mut broadcast) {
                tracing::warn!(id = %id, %error, "cannot write container log");
            }
            sessions.broadcast(&broadcast);
            sessions.pump(&id, &mut console, &mut sink);
            sessions.accept(
                &id,
                init_pid,
                &config,
                running.namespace_fds(),
                &mut console,
            );
            sessions.reap(&id);

            {
                let mut context = ControlContext {
                    engine: &engine,
                    id: &id,
                    status: &mut status,
                    user_stopped: &mut user_stopped,
                    stop_deadline: &mut stop_deadline,
                    control_restart: &mut control_restart,
                    sessions: &mut sessions,
                    console: &mut console,
                };
                accept_control(&listener, &mut context);
            }

            if let Some(deadline) = stop_deadline {
                if Instant::now() >= deadline {
                    let _ = engine.signal(&id, Signal::SIGKILL);
                    stop_deadline = None;
                }
            }
            match running.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(id = %id, %error, "container wait failed");
                    break;
                }
            }
        }
        // Drain whatever the payload wrote just before exiting.
        io::settle();
        let mut broadcast = Vec::new();
        let _ = console.drain(&mut sink, &mut broadcast);
        sessions.broadcast(&broadcast);
        let _ = console.flush(&mut sink);
        sessions.shutdown(&id);

        let mut final_state = running.state().clone();
        if user_stopped {
            final_state.reason = Some("stopped_by_user".into());
            let _ = engine.store().update_state(&id, &final_state);
        }
        // 14.6 Log drivers: flush the JSON-lines sink through the configured
        // driver. `json-file` is the default and is a no-op here; journald and
        // syslog forward the same buffered lines.
        let driver = match config.log_driver.as_deref() {
            Some("journald") => LogDriver::Journald,
            Some("syslog") => LogDriver::Syslog,
            _ => LogDriver::JsonFile,
        };
        if driver != LogDriver::JsonFile {
            if let Err(error) = driver.flush(&id, &name, &sink) {
                tracing::warn!(id = %id, %error, "log driver flush failed");
            }
        }
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "exit_code".to_string(),
            final_state
                .exit_code
                .map(|code| code.to_string())
                .unwrap_or_default(),
        );
        if let Some(signal) = final_state.signal {
            attributes.insert("signal".to_string(), signal.to_string());
        }
        attributes.insert("oom_killed".to_string(), final_state.oom_killed.to_string());
        emit(&events, "die", &id, &name, attributes);

        let ran_long_enough = run_started.elapsed() >= BACKOFF_RESET;
        if ran_long_enough {
            attempts = 0;
        }
        let should_restart = !removed_marker(&id, rootless)
            && (control_restart
                || (!remove_on_exit
                    && policy.should_restart(final_state.exit_code, user_stopped, attempts)));
        if !should_restart {
            break;
        }

        attempts = attempts.saturating_add(1);
        record_restart(&engine, &id, &name, &events, &mut status);
        let delay = backoff(attempts);
        tracing::info!(id = %id, attempt = attempts, ?delay, "restarting container");
        let deadline = Instant::now() + delay;
        while Instant::now() < deadline {
            {
                let mut context = ControlContext {
                    engine: &engine,
                    id: &id,
                    status: &mut status,
                    user_stopped: &mut user_stopped,
                    stop_deadline: &mut stop_deadline,
                    control_restart: &mut control_restart,
                    sessions: &mut sessions,
                    console: &mut console,
                };
                accept_control(&listener, &mut context);
            }
            if user_stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    cleanup(&socket_path, &runtime_dir);
    Ok(())
}

/// Wait for stdio, session or control traffic, but never longer than
/// `POLL_INTERVAL` so the container exit check stays responsive.
fn wait_for_activity(
    console: &ContainerIo,
    sessions: &Sessions,
    listener: &UnixListener,
) -> Result<()> {
    let mut fds = console.poll_fds();
    sessions.poll_fds(&mut fds);
    fds.push(listener.as_raw_fd());
    let mut descriptors: Vec<libc::pollfd> = fds
        .into_iter()
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let timeout = POLL_INTERVAL.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: the vector is valid for the duration of the call and poll does
    // not retain the pointer.
    let result = unsafe {
        libc::poll(
            descriptors.as_mut_ptr(),
            descriptors.len() as libc::nfds_t,
            timeout,
        )
    };
    if result < 0 {
        let error = IoError::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error.into());
        }
    }
    Ok(())
}

fn start_capturing(
    engine: &Engine,
    prepared: Prepared,
    console: &mut ContainerIo,
    handler: Option<Arc<dyn RuntimeHandler>>,
) -> std::result::Result<Running, VesselError> {
    console.redirect_to_container();
    let result = match handler {
        Some(handler) => engine.start_with_handler(prepared, handler),
        None => engine.start(prepared),
    };
    console.after_start();
    result
}

fn configured_handler(
    config: &ContainerConfig,
) -> std::result::Result<Option<Arc<dyn RuntimeHandler>>, VesselError> {
    match (
        config.runtime_handler_binary.as_deref(),
        config.runtime_handler_root.as_deref(),
    ) {
        (None, None) => Ok(None),
        (Some(binary), Some(root)) if !binary.as_os_str().is_empty() && !root.as_os_str().is_empty() => {
            let handler = OciRuntimeHandler::new(binary.to_path_buf(), root.to_path_buf())?;
            Ok(Some(Arc::new(handler)))
        }
        _ => Err(VesselError::InvalidArgument(
            "external runtime handler requires both VESSEL_RUNTIME_HANDLER_BIN and VESSEL_RUNTIME_HANDLER_ROOT"
                .into(),
        )),
    }
}

fn accept_control(listener: &UnixListener, context: &mut ControlContext<'_>) {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(error) = handle_control(stream, context) {
                    tracing::warn!(id = %context.id, %error, "shim control request failed");
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => {
                tracing::warn!(id = %context.id, %error, "cannot accept shim control connection");
                break;
            }
        }
    }
}

fn handle_control(mut stream: UnixStream, context: &mut ControlContext<'_>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut line = String::new();
    BufReader::new(stream.try_clone()?).read_line(&mut line)?;
    let request: ShimRequest = if line.trim().is_empty() {
        ShimRequest {
            cmd: "status".into(),
            signal: None,
            timeout: None,
            argv: Vec::new(),
            tty: false,
            env: Vec::new(),
            cwd: None,
            user: None,
            rows: None,
            cols: None,
            token: None,
        }
    } else {
        serde_json::from_str(&line).unwrap_or(ShimRequest {
            cmd: "status".into(),
            signal: None,
            timeout: None,
            argv: Vec::new(),
            tty: false,
            env: Vec::new(),
            cwd: None,
            user: None,
            rows: None,
            cols: None,
            token: None,
        })
    };

    let response = match request.cmd.as_str() {
        "ping" => json!({"ok": true}),
        "exec" => {
            let exec = ExecRequest {
                argv: request.argv.clone(),
                tty: request.tty,
                env: request.env.clone(),
                cwd: request.cwd.clone(),
                user: request.user.clone(),
                rows: request.rows,
                cols: request.cols,
            };
            match context.sessions.request_exec(exec) {
                Ok(value) => value,
                Err(error) => error_response(&error),
            }
        }
        "attach" => match context.sessions.request_attach(context.id, context.console) {
            Ok(value) => value,
            Err(error) => error_response(&error),
        },
        "resize" => {
            let rows = request.rows.unwrap_or(24);
            let cols = request.cols.unwrap_or(80);
            if context
                .sessions
                .resize(request.token.as_deref(), rows, cols, context.console)
            {
                json!({"ok": true})
            } else {
                json!({"ok": false, "error": "session not found or has no terminal"})
            }
        }
        "stop" => {
            *context.user_stopped = true;
            signal_container(
                context.engine,
                context.id,
                Signal::SIGTERM,
                context.stop_deadline,
                request.timeout,
            );
            json!({"ok": true})
        }
        "kill" => {
            *context.user_stopped = true;
            let signal = parse_signal(request.signal.as_deref()).unwrap_or(Signal::SIGKILL);
            match context.engine.signal(context.id, signal) {
                Ok(()) => json!({"ok": true}),
                Err(error) => error_response(&error),
            }
        }
        "restart" => {
            *context.user_stopped = false;
            *context.control_restart = true;
            signal_container(
                context.engine,
                context.id,
                Signal::SIGTERM,
                context.stop_deadline,
                request.timeout,
            );
            json!({"ok": true})
        }
        _ => serde_json::to_value(&*context.status)?,
    };
    stream.write_all(serde_json::to_string(&response)?.as_bytes())?;
    stream.write_all(b"\n")?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn error_response(error: &VesselError) -> serde_json::Value {
    json!({
        "ok": false,
        "error": {
            "code": error.code(),
            "message": error.to_string(),
        }
    })
}

fn signal_container(
    engine: &Engine,
    id: &str,
    signal: Signal,
    stop_deadline: &mut Option<Instant>,
    timeout_seconds: Option<u64>,
) {
    let _ = engine.signal(id, signal);
    let timeout = timeout_seconds
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_STOP_TIMEOUT);
    *stop_deadline = Some(Instant::now() + timeout);
}

fn parse_signal(value: Option<&str>) -> Option<Signal> {
    let value = value?.trim().trim_start_matches("SIG").to_ascii_uppercase();
    match value.as_str() {
        "TERM" | "15" => Some(Signal::SIGTERM),
        "INT" | "2" => Some(Signal::SIGINT),
        "KILL" | "9" => Some(Signal::SIGKILL),
        "HUP" | "1" => Some(Signal::SIGHUP),
        "QUIT" | "3" => Some(Signal::SIGQUIT),
        "USR1" | "10" => Some(Signal::SIGUSR1),
        "USR2" | "12" => Some(Signal::SIGUSR2),
        _ => None,
    }
}

/// `vessel rm -f` writes this marker before killing the container so the shim
/// knows the removal is intentional and must not restart it.
fn removed_marker(id: &str, rootless: bool) -> bool {
    paths::container_dir_for(id, rootless)
        .join(".removed")
        .exists()
}

fn backoff(attempts: u32) -> Duration {
    let shift = attempts.saturating_sub(1).min(20);
    let millis = 100u64.saturating_mul(1u64 << shift);
    Duration::from_millis(millis).min(MAX_BACKOFF)
}

/// Records an explicit stop that arrived while the container was between
/// restarts (the exit itself was already recorded by the previous run).
fn mark_stopped(engine: &Engine, events: &EventLog, id: &str, name: &str) {
    if let Ok(container) = engine.store().find(id) {
        if container.state.status != ContainerStatus::Running {
            let mut state = container.state.clone();
            state.reason = Some("stopped_by_user".into());
            if let Err(error) = engine.store().update_state(id, &state) {
                tracing::warn!(id, %error, "cannot record stopped_by_user");
            }
        }
    }
    emit(events, "stop", id, name, BTreeMap::new());
}

fn record_restart(
    engine: &Engine,
    id: &str,
    name: &str,
    events: &EventLog,
    status: &mut ShimStatus,
) {
    if let Ok(container) = engine.store().find(id) {
        let mut state = container.state.clone();
        state.restart_count = state.restart_count.saturating_add(1);
        status.restart_count = state.restart_count;
        if let Err(error) = engine.store().update_state(id, &state) {
            tracing::warn!(id = %id, %error, "cannot record restart count");
        }
    }
    let mut attributes = BTreeMap::new();
    attributes.insert(
        "restart_count".to_string(),
        status.restart_count.to_string(),
    );
    emit(events, "restart", id, name, attributes);
}

fn record_failure(
    engine: &Engine,
    events: &EventLog,
    id: &str,
    status: &mut ShimStatus,
    error: &VesselError,
) {
    status.phase = "failed".into();
    status.error = Some(ShimError {
        code: error.code().to_string(),
        message: error.to_string(),
    });
    let name = engine
        .store()
        .find(id)
        .map(|container| container.name)
        .unwrap_or_else(|_| id[..12].to_string());
    let mut attributes = BTreeMap::new();
    attributes.insert("error_code".to_string(), error.code().to_string());
    attributes.insert("message".to_string(), error.to_string());
    emit(events, "die", id, &name, attributes);
}

fn emit(events: &EventLog, kind: &str, id: &str, name: &str, attributes: BTreeMap<String, String>) {
    if let Err(error) = events.append(kind, Some(id), Some(name), attributes) {
        tracing::warn!(id, %error, "cannot append event");
    }
}

fn write_error(runtime_dir: &std::path::Path, status: &ShimStatus) {
    if let Some(error) = &status.error {
        let path = runtime_dir.join("error.json");
        let payload = serde_json::to_vec(error).unwrap_or_default();
        let temporary = runtime_dir.join("error.json.tmp");
        if fs::write(&temporary, payload).is_ok() {
            let _ = fs::rename(&temporary, &path);
        }
    }
}

/// After a setup failure the socket stays available briefly so the daemon can
/// read the typed error instead of racing the process exit.
fn serve_failure(listener: &UnixListener, status: &ShimStatus) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let response = serde_json::to_string(status).unwrap_or_default();
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(b"\n");
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

fn cleanup(socket_path: &std::path::Path, runtime_dir: &std::path::Path) {
    let _ = fs::remove_file(socket_path);
    let _ = fs::remove_file(runtime_dir.join("error.json"));
    let _ = fs::remove_dir_all(runtime_dir);
}

fn set_subreaper() {
    // SAFETY: prctl takes integer arguments only and does not retain pointers.
    unsafe {
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
}

fn redirect_stdin() {
    let Ok(null) = OpenOptions::new().read(true).open("/dev/null") else {
        return;
    };
    // SAFETY: both descriptors are valid for the call.
    unsafe {
        libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO);
    }
}

fn set_socket_permissions(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("cannot set permissions on {}", path.display()))
}

/// Helper used by the daemon to read a failed shim's recorded error.
pub fn read_runtime_error(id: &str, rootless: bool) -> Option<ShimError> {
    let path = paths::container_runtime_dir_for(id, rootless).join("error.json");
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Exposed for tests and the daemon: read the last recorded container state.
pub fn container_phase(id: &str) -> Option<ContainerStatus> {
    let engine = Engine::open_default();
    engine
        .store()
        .find(id)
        .ok()
        .map(|container| container.state.status)
}

/// Reads an exec session's exit status for the daemon's `wait exec` endpoint.
pub fn read_exec_status(id: &str, token: &str, rootless: bool) -> Option<serde_json::Value> {
    session::read_status(id, token, rootless)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff(1), Duration::from_millis(100));
        assert_eq!(backoff(2), Duration::from_millis(200));
        assert_eq!(backoff(10), Duration::from_millis(51_200));
        assert_eq!(backoff(11), MAX_BACKOFF);
        assert_eq!(backoff(100), MAX_BACKOFF);
    }

    #[test]
    fn signal_names_are_parsed() {
        assert_eq!(parse_signal(Some("SIGTERM")), Some(Signal::SIGTERM));
        assert_eq!(parse_signal(Some("9")), Some(Signal::SIGKILL));
        assert_eq!(parse_signal(Some("nope")), None);
    }

    #[test]
    fn journald_and_syslog_receive_forwarded_lines() {
        let dir = std::env::temp_dir().join(format!(
            "vessel-shim-log-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("container.jsonl");
        let mut sink = LogSink::open(&log).unwrap();
        sink.write_line("stdout", "hello").unwrap();
        sink.write_line("stderr", "boom").unwrap();

        let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let journal = dir.join("journal.sock");
        let journal_socket = UnixDatagram::bind(&journal).unwrap();
        LogDriver::Journald
            .flush_to(id, "demo", &sink, &journal, &dir.join("unused.sock"))
            .unwrap();
        let mut buffer = [0_u8; 4096];
        let size = journal_socket.recv(&mut buffer).unwrap();
        let message = String::from_utf8_lossy(&buffer[..size]);
        assert!(message.contains("MESSAGE=hello"), "{message}");
        assert!(message.contains("CONTAINER_NAME=demo"), "{message}");
        assert!(message.contains("PRIORITY=6"), "{message}");

        let syslog = dir.join("syslog.sock");
        let syslog_socket = UnixDatagram::bind(&syslog).unwrap();
        LogDriver::Syslog
            .flush_to(id, "demo", &sink, &dir.join("unused.sock"), &syslog)
            .unwrap();
        let size = syslog_socket.recv(&mut buffer).unwrap();
        let message = String::from_utf8_lossy(&buffer[..size]);
        assert!(message.contains("[stdout] hello"), "{message}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
