//! `vessel exec` and `vessel attach`.
//!
//! Both commands ask the shim for a session, then connect to a private unix
//! socket. A TTY session keeps the local terminal in raw mode and forwards
//! `SIGWINCH` as a resize control request; a non-TTY session is byte-transparent
//! and closes its write side when stdin ends.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use vessel_core::paths;

use crate::client::Client;

static WINCH: AtomicBool = AtomicBool::new(false);

extern "C" fn on_winch(_signal: libc::c_int) {
    WINCH.store(true, Ordering::SeqCst);
}

pub fn exec(
    container: &str,
    interactive: bool,
    tty: bool,
    env: &[String],
    user: Option<String>,
    workdir: Option<String>,
    command: &[String],
    json_output: bool,
) -> Result<i32> {
    if command.is_empty() {
        bail!("exec needs a command");
    }
    let mut body = json!({
        "argv": command,
        "tty": tty,
        "env": env,
        "user": user,
        "cwd": workdir,
    });
    if tty {
        if let Some((rows, cols)) = terminal_size() {
            body["rows"] = json!(rows);
            body["cols"] = json!(cols);
        }
    }
    let response = Client::new().request(
        "POST",
        &format!("/v1/containers/{container}/exec"),
        Some(&body),
    )?;
    let (id, token) = session_fields(&response)?;
    let socket = response
        .get("socket")
        .and_then(Value::as_str)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| paths::exec_socket_path(&token));
    run_session(&id, &token, &socket, interactive, tty, json_output, false)
}

pub fn attach(container: &str, no_stdin: bool, json_output: bool) -> Result<i32> {
    let response = Client::new().request(
        "POST",
        &format!("/v1/containers/{container}/attach"),
        Some(&json!({})),
    )?;
    let (id, token) = session_fields(&response)?;
    let socket = response
        .get("socket")
        .and_then(Value::as_str)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| paths::exec_socket_path(&token));
    run_session(&id, &token, &socket, !no_stdin, true, json_output, true)
}

fn session_fields(response: &Value) -> Result<(String, String)> {
    let id = response
        .get("id")
        .and_then(Value::as_str)
        .context("daemon response has no container id")?
        .to_string();
    let token = response
        .get("token")
        .and_then(Value::as_str)
        .context("daemon response has no session token")?
        .to_string();
    Ok((id, token))
}

/// Connects to the session socket and pumps bytes until the far end closes.
fn run_session(
    id: &str,
    token: &str,
    socket: &std::path::Path,
    interactive: bool,
    tty: bool,
    json_output: bool,
    attach: bool,
) -> Result<i32> {
    let stream = connect(socket)?;
    let _terminal = if tty {
        TerminalGuard::enter()?
    } else {
        TerminalGuard::none()
    };
    install_winch();
    let mut stream = stream;
    stream.set_nonblocking(true)?;
    if tty {
        if let Some((rows, cols)) = terminal_size() {
            let _ = resize(id, token, rows, cols);
        }
    }

    let mut stdin_open = interactive;
    if !interactive && !tty {
        // The payload still needs EOF on stdin even when we do not forward it.
        // A TTY session must keep its socket open: the shim treats a client EOF
        // as a detach and sends SIGHUP to the process.
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }

    let stdin_fd = libc::STDIN_FILENO;
    let socket_fd = stream.as_raw_fd();
    let mut buffer = [0_u8; 8192];
    let mut stdout = std::io::stdout();

    loop {
        let mut descriptors = [
            libc::pollfd {
                fd: stdin_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: socket_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: the array is valid for the call and poll retains nothing.
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 2, 200) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }

        if WINCH.swap(false, Ordering::SeqCst) {
            if let Some((rows, cols)) = terminal_size() {
                let _ = resize(id, token, rows, cols);
            }
        }

        if descriptors[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) => {
                        // Session finished (exec exit or container stop).
                        return finish(&stream, id, token, attach, json_output);
                    }
                    Ok(count) => {
                        if !json_output {
                            stdout.write_all(&buffer[..count])?;
                            stdout.flush()?;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }

        if stdin_open && descriptors[0].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            match read_stdin(&mut buffer) {
                Ok(0) => {
                    stdin_open = false;
                    if tty {
                        // Forward end-of-file as Ctrl-D so output keeps flowing.
                        let _ = stream.write_all(&[0x04]);
                    } else {
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                    }
                }
                Ok(count) => {
                    if stream.write_all(&buffer[..count]).is_err() {
                        return finish(&stream, id, token, attach, json_output);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

fn finish(
    _stream: &UnixStream,
    id: &str,
    token: &str,
    attach: bool,
    json_output: bool,
) -> Result<i32> {
    let code = if attach {
        wait_container_exit(id)?
    } else {
        wait_exec_exit(id, token)?
    };
    if json_output {
        println!("{}", json!({ "exit_code": code, "session": token }));
    }
    Ok(code)
}

fn wait_exec_exit(id: &str, token: &str) -> Result<i32> {
    let client = Client::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let value = client.request("GET", &format!("/v1/containers/{id}/exec/{token}"), None);
        match value {
            Ok(value) => {
                if let Some(code) = value.get("exit_code").and_then(Value::as_i64) {
                    return Ok(code.clamp(0, 255) as i32);
                }
            }
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    }
}

fn wait_container_exit(id: &str) -> Result<i32> {
    let client = Client::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let value = client.request("GET", &format!("/v1/containers/{id}"), None)?;
        let status = value
            .get("state")
            .and_then(|state| state.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if status != "running" && status != "created" {
            return Ok(value
                .get("state")
                .and_then(|state| state.get("exit_code"))
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .clamp(0, 255) as i32);
        }
        if Instant::now() >= deadline {
            bail!("container {id} did not exit");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn connect(path: &std::path::Path) -> Result<UnixStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(stream),
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot connect to session socket {}", path.display())
                });
            }
        }
    }
}

/// Sends one control command to the container's shim.
fn resize(id: &str, token: &str, rows: u16, cols: u16) -> Result<()> {
    let mut stream = UnixStream::connect(paths::shim_socket(id))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let payload = json!({
        "cmd": "resize",
        "token": token,
        "rows": rows,
        "cols": cols,
    });
    stream.write_all(payload.to_string().as_bytes())?;
    stream.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    Ok(())
}
fn read_stdin(buffer: &mut [u8]) -> std::io::Result<usize> {
    // SAFETY: the descriptor is fd 0 and the buffer is valid for its length.
    let result =
        unsafe { libc::read(libc::STDIN_FILENO, buffer.as_mut_ptr().cast(), buffer.len()) };
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(result as usize)
    }
}

fn terminal_size() -> Option<(u16, u16)> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes the winsize structure.
    let result = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, &mut size) };
    if result == 0 && size.ws_row > 0 && size.ws_col > 0 {
        Some((size.ws_row, size.ws_col))
    } else {
        None
    }
}

fn install_winch() {
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGWINCH, on_winch as *const () as usize);
    }
}

/// Puts the local terminal in raw mode for the session and restores it on drop.
struct TerminalGuard {
    original: Option<libc::termios>,
}

impl TerminalGuard {
    fn none() -> Self {
        TerminalGuard { original: None }
    }

    fn enter() -> Result<Self> {
        // SAFETY: termios is plain data; tcgetattr overwrites it before use.
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: tcgetattr fills the struct for fd 0.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut original) } != 0 {
            bail!("stdin is not a terminal");
        }
        let mut raw = original;
        // SAFETY: cfmakeraw only edits the passed termios value.
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        // SAFETY: tcsetattr reads the struct for fd 0.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSADRAIN, &raw) } != 0 {
            bail!("cannot configure the terminal");
        }
        Ok(TerminalGuard {
            original: Some(original),
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if let Some(original) = &self.original {
            // SAFETY: the descriptor is still fd 0 and the struct is valid.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSADRAIN, original);
            }
        }
    }
}
