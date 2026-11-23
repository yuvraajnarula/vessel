//! Container stdio: pipe capture or a PTY console, plus the JSONL log sink.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::fcntl::{fcntl, FcntlArg, OFlag};
use nix::unistd::pipe2;
use serde_json::json;

use vessel_core::time::now_unix;

const LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Appends `{"time":...,"stream":"stdout","text":"..."}` lines to a size-capped
/// file. Rotation keeps one previous file.
pub struct LogSink {
    file: File,
    path: PathBuf,
    bytes: u64,
    max_bytes: u64,
}

impl LogSink {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        let bytes = file.metadata().map(|meta| meta.len()).unwrap_or(0);
        let max_bytes = std::env::var("VESSEL_LOG_MAX_BYTES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(LOG_MAX_BYTES);
        Ok(LogSink {
            file,
            path: path.to_path_buf(),
            bytes,
            max_bytes,
        })
    }

    pub fn write_line(&mut self, stream: &str, text: &str) -> io::Result<()> {
        let line = json!({
            "time": now_unix(),
            "stream": stream,
            "text": text,
        });
        let encoded = serde_json::to_string(&line).unwrap_or_else(|_| "{}".into());
        self.file.write_all(encoded.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.bytes = self.bytes.saturating_add(encoded.len() as u64 + 1);
        if self.bytes >= self.max_bytes {
            self.rotate()?;
        }
        Ok(())
    }

    /// Path of the active JSON-lines log file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn rotate(&mut self) -> io::Result<()> {
        let previous = self.path.with_extension("jsonl.1");
        let _ = fs::remove_file(&previous);
        fs::rename(&self.path, &previous)?;
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        self.bytes = 0;
        Ok(())
    }
}

/// The shim's own stdio, saved before the container's descriptors are
/// redirected so diagnostics keep going to the daemon.
struct SavedStdio {
    stdin: RawFd,
    stdout: RawFd,
    stderr: RawFd,
}

impl SavedStdio {
    fn new() -> io::Result<Self> {
        Ok(SavedStdio {
            stdin: duplicate_cloexec(libc::STDIN_FILENO)?,
            stdout: duplicate_cloexec(libc::STDOUT_FILENO)?,
            stderr: duplicate_cloexec(libc::STDERR_FILENO)?,
        })
    }

    fn restore(&self) {
        // SAFETY: the saved descriptors are duplicates created in `new`.
        unsafe {
            libc::dup2(self.stdin, libc::STDIN_FILENO);
            libc::dup2(self.stdout, libc::STDOUT_FILENO);
            libc::dup2(self.stderr, libc::STDERR_FILENO);
        }
    }
}

impl Drop for SavedStdio {
    fn drop(&mut self) {
        // SAFETY: these descriptors are owned by this struct.
        unsafe {
            libc::close(self.stdin);
            libc::close(self.stdout);
            libc::close(self.stderr);
        }
    }
}

pub enum IoMode {
    Pipes {
        stdout_read: File,
        stderr_read: File,
        stdout_write: OwnedFd,
        stderr_write: OwnedFd,
        stdout_pending: Vec<u8>,
        stderr_pending: Vec<u8>,
    },
    /// The container console. `master` is `None` after the run ends.
    Pty {
        master: Option<File>,
        slave: Option<OwnedFd>,
        pending: Vec<u8>,
    },
}

/// Container stdio for one run.
pub struct ContainerIo {
    saved: SavedStdio,
    pub mode: IoMode,
}

impl ContainerIo {
    pub fn new(tty: bool, rows: u16, cols: u16) -> io::Result<Self> {
        let saved = SavedStdio::new()?;
        let mode = if tty {
            let (master, slave) = vessel_runtime::exec::open_pty(rows, cols)?;
            set_nonblocking_file(&master)?;
            IoMode::Pty {
                master: Some(master),
                slave: Some(slave),
                pending: Vec::new(),
            }
        } else {
            let (stdout_read, stdout_write) = pipe2(OFlag::O_CLOEXEC)?;
            let (stderr_read, stderr_write) = pipe2(OFlag::O_CLOEXEC)?;
            let stdout_read = File::from(stdout_read);
            let stderr_read = File::from(stderr_read);
            set_nonblocking_file(&stdout_read)?;
            set_nonblocking_file(&stderr_read)?;
            IoMode::Pipes {
                stdout_read,
                stderr_read,
                stdout_write,
                stderr_write,
                stdout_pending: Vec::new(),
                stderr_pending: Vec::new(),
            }
        };
        Ok(ContainerIo { saved, mode })
    }

    /// Points the child's descriptors at the capture pipes or the PTY slave.
    /// Call immediately before `Engine::start`.
    pub fn redirect_to_container(&self) {
        match &self.mode {
            IoMode::Pipes {
                stdout_write,
                stderr_write,
                ..
            } => {
                // SAFETY: both source descriptors are valid and owned here.
                unsafe {
                    libc::dup2(stdout_write.as_raw_fd(), libc::STDOUT_FILENO);
                    libc::dup2(stderr_write.as_raw_fd(), libc::STDERR_FILENO);
                }
            }
            IoMode::Pty { slave, .. } => {
                let Some(slave) = slave else {
                    return;
                };
                // SAFETY: the slave is open; dup2 only duplicates integers.
                unsafe {
                    for fd in 0..3 {
                        libc::dup2(slave.as_raw_fd(), fd);
                    }
                }
            }
        }
    }

    /// Restores the shim's own stdio after `spawn` and closes the PTY slave.
    pub fn after_start(&mut self) {
        self.saved.restore();
        if let IoMode::Pty { slave, .. } = &mut self.mode {
            *slave = None;
        }
    }

    pub fn poll_fds(&self) -> Vec<RawFd> {
        match &self.mode {
            IoMode::Pipes {
                stdout_read,
                stderr_read,
                ..
            } => vec![stdout_read.as_raw_fd(), stderr_read.as_raw_fd()],
            IoMode::Pty { master, .. } => master
                .as_ref()
                .map(|master| vec![master.as_raw_fd()])
                .unwrap_or_default(),
        }
    }

    pub fn master_fd(&self) -> Option<RawFd> {
        match &self.mode {
            IoMode::Pty { master, .. } => master.as_ref().map(AsRawFd::as_raw_fd),
            IoMode::Pipes { .. } => None,
        }
    }

    pub fn is_tty(&self) -> bool {
        matches!(self.mode, IoMode::Pty { .. })
    }

    /// Writes input to the console. Pipe-captured containers have no stdin.
    pub fn write_input(&mut self, bytes: &[u8]) {
        if let IoMode::Pty {
            master: Some(master),
            ..
        } = &mut self.mode
        {
            let _ = master.write_all(bytes);
        }
    }

    pub fn resize(&self, rows: u16, cols: u16) -> bool {
        match self.master_fd() {
            Some(fd) => vessel_runtime::exec::resize_pty(fd, rows, cols).is_ok(),
            None => false,
        }
    }

    /// Reads whatever is available, forwards TTY bytes to `attach` clients and
    /// writes complete lines to the log.
    pub fn drain(&mut self, sink: &mut LogSink, broadcast: &mut Vec<u8>) -> io::Result<()> {
        let mut buffer = [0_u8; 8192];
        match &mut self.mode {
            IoMode::Pipes {
                stdout_read,
                stderr_read,
                stdout_pending,
                stderr_pending,
                ..
            } => {
                read_available(stdout_read, &mut buffer, |bytes| {
                    stdout_pending.extend_from_slice(bytes);
                    drain_lines(stdout_pending, "stdout", sink)
                })?;
                read_available(stderr_read, &mut buffer, |bytes| {
                    stderr_pending.extend_from_slice(bytes);
                    drain_lines(stderr_pending, "stderr", sink)
                })?;
            }
            IoMode::Pty {
                master: Some(master),
                pending,
                ..
            } => {
                read_available(master, &mut buffer, |bytes| {
                    broadcast.extend_from_slice(bytes);
                    pending.extend_from_slice(bytes);
                    drain_lines(pending, "stdout", sink)
                })?;
            }
            IoMode::Pty { master: None, .. } => {}
        }
        Ok(())
    }

    /// Flushes a trailing partial line after the container exits.
    pub fn flush(&mut self, sink: &mut LogSink) -> io::Result<()> {
        let (pending, stream) = match &mut self.mode {
            IoMode::Pipes {
                stdout_pending,
                stderr_pending,
                ..
            } => {
                // stdout first; stderr is flushed in a second pass by the caller
                // if it matters. Both are newline-oriented in practice.
                if stderr_pending.is_empty() {
                    (stdout_pending, "stdout")
                } else {
                    (stderr_pending, "stderr")
                }
            }
            IoMode::Pty { pending, .. } => (pending, "stdout"),
        };
        if !pending.is_empty() {
            let text = String::from_utf8_lossy(pending).into_owned();
            sink.write_line(stream, text.trim_end_matches(['\n', '\r']))?;
            pending.clear();
        }
        Ok(())
    }
}

fn read_available(
    file: &mut File,
    buffer: &mut [u8],
    mut on_bytes: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    loop {
        match file.read(buffer) {
            Ok(0) => break,
            Ok(count) => on_bytes(&buffer[..count])?,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn drain_lines(
    pending: &mut Vec<u8>,
    stream: &str,
    sink: &mut LogSink,
) -> io::Result<()> {
    while let Some(index) = pending.iter().position(|byte| *byte == b'\n') {
        let line: Vec<u8> = pending.drain(..=index).collect();
        let text = String::from_utf8_lossy(&line);
        sink.write_line(stream, text.trim_end_matches(['\n', '\r']))?;
    }
    Ok(())
}

pub fn set_nonblocking_file(file: &File) -> io::Result<()> {
    let flags = fcntl(file.as_raw_fd(), FcntlArg::F_GETFL)
        .map_err(|error| io::Error::from_raw_os_error(error as i32))?;
    let flags = OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK;
    fcntl(file.as_raw_fd(), FcntlArg::F_SETFL(flags))
        .map_err(|error| io::Error::from_raw_os_error(error as i32))?;
    Ok(())
}

pub fn set_nonblocking_stream(stream: &UnixStream) -> io::Result<()> {
    stream.set_nonblocking(true)
}

fn duplicate_cloexec(fd: RawFd) -> io::Result<RawFd> {
    fcntl(fd, FcntlArg::F_DUPFD_CLOEXEC(3))
        .map_err(|error| io::Error::from_raw_os_error(error as i32))
}

/// Reads stdio for a short while after the container exits, so the last log
/// bytes are not lost.
pub fn settle() {
    std::thread::sleep(Duration::from_millis(10));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_lines_are_joined() {
        let directory = std::env::temp_dir().join(format!("vessel-io-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&directory);
        let path = directory.join("log.jsonl");
        let _ = fs::remove_file(&path);
        let mut sink = LogSink::open(&path).unwrap();
        let mut pending = b"hel".to_vec();
        drain_lines(&mut pending, "stdout", &mut sink).unwrap();
        pending.extend_from_slice(b"lo\nnext");
        drain_lines(&mut pending, "stdout", &mut sink).unwrap();
        let lines = fs::read_to_string(&path).unwrap();
        assert_eq!(lines.lines().count(), 1);
        assert!(lines.contains("\"text\":\"hello\""));
        assert_eq!(pending, b"next");
        let _ = fs::remove_dir_all(directory);
    }
}
