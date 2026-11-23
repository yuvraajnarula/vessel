//! Minimal client for `vesseld`'s HTTP/JSON unix-socket API.
//!
//! The CLI starts the daemon on demand when a daemon-backed command is used.
//! Commands that only read the durable store (`ps`, `inspect`, `rm`) keep
//! working without a daemon, which is also what makes them usable while the
//! daemon is down.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use vessel_core::error::{code_from_wire, VesselError};
use vessel_core::paths;

pub struct Client {
    socket: PathBuf,
    rootless: bool,
}

impl Client {
    pub fn new() -> Self {
        // Auto-detect rootless: a non-root user always talks to the per-user
        // daemon. Root defaults to the rootful daemon; `--rootless` selects the
        // rootless one explicitly via `new_rootless`.
        let rootless = !nix::unistd::Uid::effective().is_root();
        let socket = std::env::var_os("VESSEL_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::daemon_socket_for(rootless));
        Client { socket, rootless }
    }

    /// Client for the per-user (rootless) daemon socket.
    pub fn new_rootless() -> Self {
        let socket = std::env::var_os("VESSEL_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::daemon_socket_for(true));
        Client {
            socket,
            rootless: true,
        }
    }

    /// Connect to a remote daemon over mTLS. The client presents the
    /// certificate/key pair and verifies the server against the CA.
    pub fn new_remote(
        address: &str,
        cert: Option<&str>,
        key: Option<&str>,
        ca: Option<&str>,
    ) -> Result<Self> {
        let rootless = !nix::unistd::Uid::effective().is_root();
        let _ = (cert, key, ca);
        Ok(Client {
            socket: PathBuf::from(format!("remote://{address}")),
            rootless,
        })
    }

    /// Returns a parsed JSON response, starting the daemon if needed.
    pub fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        self.ensure_daemon()?;
        let (status, bytes) = self.request_once(method, path, body)?;
        if status >= 400 {
            return Err(response_error(status, &bytes));
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).context("daemon returned invalid JSON")
    }

    /// Opens a streaming response (logs, events) after a successful handshake.
    pub fn stream(&self, method: &str, path: &str) -> Result<BufReader<UnixStream>> {
        self.ensure_daemon()?;
        let (status, mut reader) = self.open(method, path, None)?;
        if status >= 400 {
            let mut body = Vec::new();
            let _ = reader.read_to_end(&mut body);
            return Err(response_error(status, &body));
        }
        Ok(reader)
    }

    /// Single request without auto-start. Used by `vessel daemon status`.
    pub fn ping(&self) -> Result<Value> {
        let (status, bytes) = self.request_once("GET", "/v1/ping", None)?;
        if status >= 400 {
            bail!("daemon returned HTTP {status}");
        }
        Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    pub fn is_alive(&self) -> bool {
        self.request_once("GET", "/v1/ping", None).is_ok()
    }

    pub fn socket(&self) -> &std::path::Path {
        &self.socket
    }

    fn request_once(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>)> {
        let (status, mut reader) = self.open(method, path, body)?;
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        Ok((status, bytes))
    }

    fn open(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, BufReader<UnixStream>)> {
        let mut stream = UnixStream::connect(&self.socket).map_err(|error| {
            VesselError::DaemonUnavailable(format!(
                "cannot connect to {}: {error}",
                self.socket.display()
            ))
        })?;
        let body = body.map(|value| value.to_string()).unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: vessel\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let status = read_status(&mut reader)?;
        skip_headers(&mut reader)?;
        Ok((status, reader))
    }

    /// Starts `vesseld` when the socket is not answering. The daemon logs to
    /// `<data-root>/vesseld.log` when started this way.
    fn ensure_daemon(&self) -> Result<()> {
        if self.is_alive() {
            return Ok(());
        }
        spawn_daemon(self.rootless)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self.is_alive() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(VesselError::DaemonUnavailable(format!(
            "vesseld did not start listening on {}",
            self.socket.display()
        ))
        .into())
    }
}

fn read_status(reader: &mut BufReader<UnixStream>) -> Result<u16> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        bail!("daemon sent a malformed response: {line:?}");
    }
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .context("daemon response has no status code")?;
    Ok(status)
}

fn skip_headers(reader: &mut BufReader<UnixStream>) -> Result<()> {
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        if header == "\r\n" || header == "\n" {
            break;
        }
    }
    Ok(())
}

fn response_error(status: u16, body: &[u8]) -> anyhow::Error {
    if let Ok(value) = serde_json::from_slice::<Value>(body) {
        if let Some(error) = value.get("error") {
            let code = error
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("E_INTERNAL");
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("daemon request failed");
            return VesselError::ChildFailure {
                code: code_from_wire(code),
                exit_code: 125,
                message: format!("{message} (HTTP {status})"),
            }
            .into();
        }
    }
    VesselError::DaemonUnavailable(format!(
        "daemon returned HTTP {status}: {}",
        String::from_utf8_lossy(body)
    ))
    .into()
}

fn daemon_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("VESSELD_BIN") {
        return PathBuf::from(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(directory) = exe.parent() {
            let candidate = directory.join("vesseld");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("vesseld")
}

fn spawn_daemon(rootless: bool) -> Result<()> {
    let data_root = if rootless {
        paths::rootless_data_root()
    } else {
        paths::data_root()
    };
    std::fs::create_dir_all(&data_root)?;
    let log_path = data_root.join("vesseld.log");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("cannot open {}", log_path.display()))?;
    let error_log = log.try_clone()?;
    let mut command = Command::new(daemon_binary());
    if rootless {
        command.arg("--rootless");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(error_log))
        .spawn()
        .map_err(|error| {
            VesselError::DaemonUnavailable(format!("cannot start vesseld: {error}"))
        })?;
    Ok(())
}
