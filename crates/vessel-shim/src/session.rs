//! Exec and attach sessions served over per-session unix sockets.
//!
//! A control request creates a listener and immediately returns its path; the
//! shim's `poll` loop accepts the data connection, starts the process (or wires
//! the console), and pumps bytes without blocking the container supervisor.
//! Client directories live under `/run/vessel/<id>/exec`.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;

use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use serde::Deserialize;
use serde_json::{json, Value};

use vessel_core::config::ContainerConfig;
use vessel_core::error::VesselError;
use vessel_core::paths;
use vessel_runtime::exec::{self, ExecSpec};
use vessel_runtime::spec::UserSpec;

use crate::io::{set_nonblocking_file, set_nonblocking_stream, ContainerIo, LogSink};
use crate::{HandlerExec, HandlerExecProcess, HandlerExecStdio, HandlerExecUser, RuntimeHandler};

#[derive(Debug, Clone, Deserialize)]
pub struct ExecRequest {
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
}

struct ExecSession {
    token: String,
    request: ExecRequest,
    listener: Option<UnixListener>,
    client: Option<UnixStream>,
    master: Option<File>,
    pid: Option<i32>,
    external_process: Option<Box<dyn HandlerExecProcess>>,
    /// Exit status recorded by `reap`, written once the PTY is drained.
    exit: Option<(i32, Option<i32>)>,
    pending: Vec<u8>,
}

struct AttachPending {
    token: String,
    listener: UnixListener,
}

struct AttachClient {
    token: String,
    stream: UnixStream,
}

/// All active sessions for one container run. Sessions do not survive a
/// container restart.
pub struct Sessions {
    execs: Vec<ExecSession>,
    attach_pending: Option<AttachPending>,
    attach_client: Option<AttachClient>,
    rootless: bool,
    external_handler: Option<Arc<dyn RuntimeHandler>>,
}

impl Sessions {
    pub fn new(
        id: &str,
        rootless: bool,
        external_handler: Option<Arc<dyn RuntimeHandler>>,
    ) -> io::Result<Self> {
        let dir = paths::exec_dir_for(id, rootless);
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        fs::create_dir_all(paths::exec_socket_dir_for(rootless))?;
        fs::set_permissions(
            paths::exec_socket_dir_for(rootless),
            fs::Permissions::from_mode(0o770),
        )?;
        if let Ok(Some(group)) = nix::unistd::Group::from_name("vessel") {
            let _ = nix::unistd::chown(
                paths::exec_socket_dir_for(rootless).as_path(),
                None,
                Some(group.gid),
            );
        }
        // Remove sockets and status files from a crashed shim.
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(Sessions {
            execs: Vec::new(),
            attach_pending: None,
            attach_client: None,
            rootless,
            external_handler,
        })
    }

    pub fn request_exec(&mut self, request: ExecRequest) -> Result<Value, VesselError> {
        if request.argv.is_empty() {
            return Err(VesselError::InvalidArgument("exec command is empty".into()));
        }
        let token = new_token()?;
        let socket = paths::exec_socket_path_for(&token, self.rootless);
        let listener = bind_socket(&socket)?;
        self.execs.push(ExecSession {
            token: token.clone(),
            request,
            listener: Some(listener),
            client: None,
            master: None,
            pid: None,
            external_process: None,
            exit: None,
            pending: Vec::new(),
        });
        Ok(json!({
            "ok": true,
            "token": token,
            "socket": socket,
        }))
    }

    /// Attach is only meaningful for a container started with a TTY.
    pub fn request_attach(
        &mut self,
        id: &str,
        console: &ContainerIo,
    ) -> Result<Value, VesselError> {
        if !console.is_tty() {
            return Err(VesselError::InvalidArgument(format!(
                "container {} was not started with a TTY; use `vessel logs -f` instead",
                id.get(..12).unwrap_or(id)
            )));
        }
        if self.attach_client.is_some() {
            return Err(VesselError::InvalidArgument(
                "another client is already attached".into(),
            ));
        }
        if let Some(pending) = &self.attach_pending {
            return Ok(json!({
                "ok": true,
                "token": pending.token,
                "socket": paths::exec_socket_path_for(&pending.token, self.rootless),
            }));
        }
        let token = new_token()?;
        let socket = paths::exec_socket_path_for(&token, self.rootless);
        let listener = bind_socket(&socket)?;
        self.attach_pending = Some(AttachPending {
            token: token.clone(),
            listener,
        });
        Ok(json!({
            "ok": true,
            "token": token,
            "socket": socket,
        }))
    }

    pub fn poll_fds(&self, out: &mut Vec<i32>) {
        for session in &self.execs {
            if let Some(listener) = &session.listener {
                out.push(listener.as_raw_fd());
            }
            if let Some(master) = &session.master {
                out.push(master.as_raw_fd());
            }
            if let Some(client) = &session.client {
                out.push(client.as_raw_fd());
            }
        }
        if let Some(pending) = &self.attach_pending {
            out.push(pending.listener.as_raw_fd());
        }
        if let Some(client) = &self.attach_client {
            out.push(client.stream.as_raw_fd());
        }
    }

    pub fn broadcast(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(client) = &mut self.attach_client {
            let _ = client.stream.write_all(bytes);
        }
    }

    /// Accepts pending data connections and starts their processes.
    pub fn accept(
        &mut self,
        id: &str,
        init_pid: Option<i32>,
        config: &ContainerConfig,
        namespaces: Option<exec::NamespaceFds>,
        _console: &mut ContainerIo,
    ) {
        let mut index = 0;
        while index < self.execs.len() {
            if self.execs[index].listener.is_none() {
                index += 1;
                continue;
            }
            let listener = match self.execs[index].listener.take() {
                Some(listener) => listener,
                None => continue,
            };
            match listener.accept() {
                Ok((stream, _)) => {
                    let result = self.start_exec(index, id, init_pid, config, namespaces, stream);
                    if let Err(error) = result {
                        tracing::warn!(id, %error, "cannot start exec session");
                    }
                    index += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.execs[index].listener = Some(listener);
                    break;
                }
                Err(error) => {
                    tracing::warn!(id, %error, "exec accept failed");
                    index += 1;
                }
            }
        }

        if let Some(pending) = self.attach_pending.take() {
            match pending.listener.accept() {
                Ok((stream, _)) => {
                    if set_nonblocking_stream(&stream).is_ok() {
                        self.attach_client = Some(AttachClient {
                            token: pending.token,
                            stream,
                        });
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.attach_pending = Some(pending);
                }
                Err(error) => tracing::warn!(id, %error, "attach accept failed"),
            }
        }
    }

    fn start_exec(
        &mut self,
        index: usize,
        id: &str,
        init_pid: Option<i32>,
        config: &ContainerConfig,
        namespaces: Option<exec::NamespaceFds>,
        stream: UnixStream,
    ) -> Result<(), VesselError> {
        if let Some(handler) = self.external_handler.clone() {
            if self.execs[index].request.tty {
                let _ = (&stream).write_all(
                    b"vessel: external OCI runtime exec PTY forwarding is not implemented yet\n",
                );
                write_status(id, &self.execs[index].token, 125, None, self.rootless);
                self.execs.remove(index);
                return Err(VesselError::RuntimeSetup(
                    "external OCI runtime exec PTY forwarding is not implemented yet".into(),
                ));
            }
            let argv = self.execs[index].request.argv.clone();
            let env = exec_environment(config, &self.execs[index].request.env);
            let cwd = self.execs[index]
                .request
                .cwd
                .clone()
                .or_else(|| config.working_dir.clone())
                .unwrap_or_else(|| "/".to_string());
            let user = exec_user(
                self.execs[index].request.user.as_deref(),
                config.user.as_deref(),
            )?;
            let user = user.map_or(
                HandlerExecUser {
                    uid: 0,
                    gid: 0,
                    additional_gids: Vec::new(),
                },
                |user| HandlerExecUser {
                    uid: user.uid,
                    gid: user.gid,
                    additional_gids: user.additional_gids,
                },
            );
            set_nonblocking_stream(&stream).map_err(VesselError::Io)?;
            let stdin = duplicate_owned_fd(stream.as_raw_fd())?;
            let stdout = duplicate_owned_fd(stream.as_raw_fd())?;
            let stderr = duplicate_owned_fd(stream.as_raw_fd())?;
            let process = handler.exec(
                id,
                HandlerExec {
                    argv,
                    env,
                    cwd: Some(Path::new(&cwd).to_path_buf()),
                    stdio: Some(HandlerExecStdio {
                        stdin: Some(stdin),
                        stdout,
                        stderr,
                    }),
                    terminal: false,
                    user,
                },
            )?;
            self.execs[index].external_process = Some(process);
            self.execs[index].listener = None;
            drop(stream);
            return Ok(());
        }
        let init_pid = init_pid.ok_or_else(|| {
            VesselError::RuntimeSetup("container has no recorded PID 1 for exec".into())
        })?;
        let argv = self.execs[index].request.argv.clone();
        let env = exec_environment(config, &self.execs[index].request.env);
        let cwd = self.execs[index]
            .request
            .cwd
            .clone()
            .or_else(|| config.working_dir.clone())
            .unwrap_or_else(|| "/".to_string());
        let user = exec_user(
            self.execs[index].request.user.as_deref(),
            config.user.as_deref(),
        )?;
        let tty = self.execs[index].request.tty;
        let token = self.execs[index].token.clone();

        if tty {
            let rows = self.execs[index].request.rows.unwrap_or(24);
            let cols = self.execs[index].request.cols.unwrap_or(80);
            let (master, slave) = exec::open_pty(rows, cols).map_err(|error| {
                VesselError::RuntimeSetup(format!("cannot allocate an exec PTY: {error}"))
            })?;
            set_nonblocking_file(&master).map_err(VesselError::Io)?;
            let spec = ExecSpec {
                init_pid,
                argv,
                env,
                cwd,
                user,
                tty: true,
                stdio: slave.as_raw_fd(),
                namespaces,
            };
            match exec::spawn_exec(&spec) {
                Ok(child) => {
                    let _ = exec::join_exec_cgroup(id, child.pid.as_raw(), self.rootless);
                    set_nonblocking_stream(&stream).map_err(VesselError::Io)?;
                    self.execs[index].master = Some(master);
                    self.execs[index].client = Some(stream);
                    self.execs[index].pid = Some(child.pid.as_raw());
                }
                Err(error) => {
                    let _ = (&stream).write_all(format!("vessel: {error}\n").as_bytes());
                    write_status(id, &token, 125, None, self.rootless);
                    self.execs.remove(index);
                    return Err(error);
                }
            }
        } else {
            let spec = ExecSpec {
                init_pid,
                argv,
                env,
                cwd,
                user,
                tty: false,
                stdio: stream.as_raw_fd(),
                namespaces,
            };
            match exec::spawn_exec(&spec) {
                Ok(child) => {
                    let _ = exec::join_exec_cgroup(id, child.pid.as_raw(), self.rootless);
                    self.execs[index].pid = Some(child.pid.as_raw());
                    // The child owns the socket now.
                    drop(stream);
                }
                Err(error) => {
                    let _ = (&stream).write_all(format!("vessel: {error}\n").as_bytes());
                    write_status(id, &token, 125, None, self.rootless);
                    self.execs.remove(index);
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Pumps bytes for TTY execs and the attached console client.
    pub fn pump(&mut self, id: &str, console: &mut ContainerIo, sink: &mut LogSink) {
        let mut buffer = [0_u8; 8192];
        let mut index = 0;
        while index < self.execs.len() {
            let mut master_eof = false;
            let session = &mut self.execs[index];
            if let (Some(master), Some(client)) = (&mut session.master, &mut session.client) {
                loop {
                    match master.read(&mut buffer) {
                        Ok(0) => {
                            master_eof = true;
                            break;
                        }
                        Ok(count) => {
                            let bytes = &buffer[..count];
                            let _ = client.write_all(bytes);
                            session.pending.extend_from_slice(bytes);
                            let _ = crate::io::drain_lines(&mut session.pending, "stdout", sink);
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        // A PTY master reports EIO once every slave copy is
                        // closed; that is the end of the session, not an error.
                        Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                            master_eof = true;
                            break;
                        }
                        Err(_) => {
                            master_eof = true;
                            break;
                        }
                    }
                }
                loop {
                    match client.read(&mut buffer) {
                        Ok(0) => {
                            // The client detached: keep the process running, but
                            // stop forwarding its console.
                            if let Some(pid) = session.pid {
                                let _ = nix::sys::signal::kill(
                                    nix::unistd::Pid::from_raw(pid),
                                    nix::sys::signal::Signal::SIGHUP,
                                );
                            }
                            session.client = None;
                            break;
                        }
                        Ok(count) => {
                            let _ = master.write_all(&buffer[..count]);
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }

            let finished = self.execs[index].exit.is_some()
                && (master_eof || self.execs[index].client.is_none());
            if !finished {
                index += 1;
                continue;
            }
            if !self.execs[index].pending.is_empty() {
                let text = String::from_utf8_lossy(&self.execs[index].pending)
                    .trim_end_matches(['\n', '\r'])
                    .to_string();
                let _ = sink.write_line("stdout", &text);
            }
            let session = self.execs.remove(index);
            if let Some((code, signal)) = session.exit {
                write_status(id, &session.token, code, signal, self.rootless);
            }
        }

        if let Some(client) = &mut self.attach_client {
            loop {
                match client.stream.read(&mut buffer) {
                    Ok(0) => {
                        self.attach_client = None;
                        break;
                    }
                    Ok(count) => console.write_input(&buffer[..count]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        self.attach_client = None;
                        break;
                    }
                }
            }
        }
    }

    /// Applies a window size to the console (attach token) or an exec PTY.
    pub fn resize(&self, token: Option<&str>, rows: u16, cols: u16, console: &ContainerIo) -> bool {
        let Some(token) = token else {
            return console.resize(rows, cols);
        };
        if self
            .attach_client
            .as_ref()
            .map(|client| client.token == token)
            .unwrap_or(false)
            || self
                .attach_pending
                .as_ref()
                .map(|pending| pending.token == token)
                .unwrap_or(false)
        {
            return console.resize(rows, cols);
        }
        for session in &self.execs {
            if session.token == token {
                return session
                    .master
                    .as_ref()
                    .map(|master| exec::resize_pty(master.as_raw_fd(), rows, cols).is_ok())
                    .unwrap_or(false);
            }
        }
        false
    }

    /// Reaps finished exec processes and writes their exit status.
    pub fn reap(&mut self, id: &str) {
        let mut index = 0;
        while index < self.execs.len() {
            if self.execs[index].external_process.is_some() {
                let Some(process) = self.execs[index].external_process.as_mut() else {
                    index += 1;
                    continue;
                };
                let exited = process.try_wait();
                match exited {
                    Ok(None) => {
                        index += 1;
                        continue;
                    }
                    Ok(Some(code)) => {
                        write_status(id, &self.execs[index].token, code, None, self.rootless);
                        self.execs.remove(index);
                    }
                    Err(error) => {
                        tracing::warn!(%error, "cannot reap external exec process");
                        write_status(id, &self.execs[index].token, 125, None, self.rootless);
                        self.execs.remove(index);
                    }
                }
                continue;
            }
            let Some(pid) = self.execs[index].pid else {
                index += 1;
                continue;
            };
            match waitpid(nix::unistd::Pid::from_raw(pid), Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => index += 1,
                Ok(WaitStatus::Exited(_, code)) => {
                    if self.execs[index].master.is_some() {
                        // Keep the PTY open until `pump` has forwarded the last
                        // bytes; removing it here would drop buffered output.
                        self.execs[index].exit = Some((code, None));
                        self.execs[index].pid = None;
                        index += 1;
                    } else {
                        write_status(id, &self.execs[index].token, code, None, self.rootless);
                        self.execs.remove(index);
                    }
                }
                Ok(WaitStatus::Signaled(_, signal, _)) => {
                    let code = 128 + signal as i32;
                    if self.execs[index].master.is_some() {
                        self.execs[index].exit = Some((code, Some(signal as i32)));
                        self.execs[index].pid = None;
                        index += 1;
                    } else {
                        write_status(
                            id,
                            &self.execs[index].token,
                            code,
                            Some(signal as i32),
                            self.rootless,
                        );
                        self.execs.remove(index);
                    }
                }
                Ok(_) => index += 1,
                Err(_) => index += 1,
            }
        }
    }

    /// Kills every exec process and closes attach clients before a restart or
    /// container exit.
    pub fn shutdown(&mut self, id: &str) {
        for session in self.execs.drain(..) {
            if session.external_process.is_some() {
                write_status(id, &session.token, 137, Some(9), self.rootless);
                let _ = fs::remove_file(paths::exec_socket_path_for(&session.token, self.rootless));
                continue;
            }
            if let Some(pid) = session.pid {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
                let _ = waitpid(nix::unistd::Pid::from_raw(pid), None);
                write_status(id, &session.token, 137, Some(9), self.rootless);
            } else if let Some((code, signal)) = session.exit {
                // The process finished but the console was not drained yet.
                write_status(id, &session.token, code, signal, self.rootless);
            }
            let _ = fs::remove_file(paths::exec_socket_path_for(&session.token, self.rootless));
        }
        self.attach_client = None;
        if let Some(pending) = self.attach_pending.take() {
            let _ = fs::remove_file(paths::exec_socket_path_for(&pending.token, self.rootless));
        }
    }
}

pub fn write_status(id: &str, token: &str, exit_code: i32, signal: Option<i32>, rootless: bool) {
    let path = paths::exec_status_path_for(id, token, rootless);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let payload = json!({
        "token": token,
        "exit_code": exit_code,
        "signal": signal,
        "done": true,
    });
    let temporary = path.with_extension("json.tmp");
    if fs::write(&temporary, payload.to_string()).is_ok() {
        let _ = fs::rename(&temporary, &path);
    }
}

pub fn read_status(id: &str, token: &str, rootless: bool) -> Option<Value> {
    let path = paths::exec_status_path_for(id, token, rootless);
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn duplicate_owned_fd(fd: i32) -> Result<OwnedFd, VesselError> {
    // SAFETY: fd is an open descriptor owned by the accepted exec stream.
    let duplicated = unsafe { libc::dup(fd) };
    if duplicated < 0 {
        let error = io::Error::last_os_error();
        return Err(VesselError::Io(error));
    }
    // SAFETY: dup returned one new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

fn new_token() -> Result<String, VesselError> {
    let id = vessel_core::id::full_id()?;
    Ok(id[..16].to_string())
}

fn bind_socket(path: &Path) -> Result<UnixListener, VesselError> {
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path).map_err(|error| {
        VesselError::RuntimeSetup(format!(
            "cannot bind session socket {}: {error}",
            path.display()
        ))
    })?;
    listener.set_nonblocking(true).map_err(VesselError::Io)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660)).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot set permissions on {}: {error}",
            path.display()
        ))
    })?;
    if let Ok(Some(group)) = nix::unistd::Group::from_name("vessel") {
        let _ = nix::unistd::chown(path, None, Some(group.gid));
    }
    Ok(listener)
}

fn exec_environment(config: &ContainerConfig, extra: &[String]) -> Vec<String> {
    let mut env = config.env.clone();
    for (key, value) in [
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ),
        ("HOME", "/root"),
        ("TERM", "xterm"),
    ] {
        if !env
            .iter()
            .any(|entry| entry.starts_with(&format!("{key}=")))
        {
            env.push(format!("{key}={value}"));
        }
    }
    for entry in extra {
        let Some((key, _)) = entry.split_once('=') else {
            continue;
        };
        env.retain(|existing| !existing.starts_with(&format!("{key}=")));
        env.push(entry.clone());
    }
    env
}

fn exec_user(
    request: Option<&str>,
    container: Option<&str>,
) -> Result<Option<UserSpec>, VesselError> {
    let spec = request.or(container);
    let Some(spec) = spec.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let (uid, gid) = match spec.split_once(':') {
        Some((uid, gid)) => (uid, gid),
        None => (spec, "0"),
    };
    let uid = uid.parse::<u32>().map_err(|_| {
        VesselError::InvalidArgument(format!(
            "exec user {spec:?} must be uid[:gid] (name lookup is not supported yet)"
        ))
    })?;
    let gid = gid
        .parse::<u32>()
        .map_err(|_| VesselError::InvalidArgument(format!("exec gid {gid:?} is invalid")))?;
    Ok(Some(UserSpec {
        uid,
        gid,
        additional_gids: Vec::new(),
    }))
}
