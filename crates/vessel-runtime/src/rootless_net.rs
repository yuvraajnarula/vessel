//! Rootless networking backend using slirp4netns or pasta (phase 10.6).
//!
//! Rootless containers cannot use the bridge/veth backend: the parent is a
//! normal user and cannot configure the child's network namespace (owned by
//! the child's user namespace). Instead the supervisor starts `slirp4netns`
//! (or `pasta`) in the host network namespace and points it at the child's
//! network namespace. The helper keeps host-side sockets in the host namespace,
//! so published ports are reachable from outside the container.
//!
//! The setup child pauses on the network gate until this helper has configured
//! the interface; only then is the payload allowed to exec.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use vessel_core::config::{PortMapping, PortProtocol};
use vessel_core::error::VesselError;

/// Name of the first-choice rootless network helper.
const SLIRP4NETNS: &str = "slirp4netns";
/// Fallback rootless network helper.
const PASTA: &str = "pasta";
/// How long to wait for the helper to configure the interface.
const READY_TIMEOUT_MS: i32 = 5_000;
/// Timeout for one API request to slirp4netns.
const API_TIMEOUT: Duration = Duration::from_secs(3);

/// A running rootless network helper owned by the container supervisor.
///
/// Dropping the value (or calling [`Session::stop`]) terminates the helper and
/// removes its API socket. A parent-death signal also kills it if the
/// supervisor crashes.
pub struct Session {
    child: Child,
    api_socket: Option<PathBuf>,
}

impl Session {
    /// Starts the preferred helper in the host network namespace and attaches
    /// it to the container netns owned by `netns_pid`.
    ///
    /// `socket_dir` must be writable by the caller and unique to the container;
    /// the slirp4netns API socket is created there.
    pub fn start(
        netns_pid: i32,
        ports: &[PortMapping],
        socket_dir: &Path,
    ) -> Result<Self, VesselError> {
        let helper = find_helper().ok_or_else(|| {
            VesselError::Network(
                "rootless networking requires slirp4netns or pasta; install one of them \
                 (e.g. `apt install slirp4netns` or `apt install passt`)"
                    .into(),
            )
        })?;
        std::fs::create_dir_all(socket_dir).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create rootless network directory {}: {error}",
                socket_dir.display()
            ))
        })?;

        let (mut child, api_socket) = match helper {
            SLIRP4NETNS => start_slirp(netns_pid, socket_dir)?,
            PASTA => (start_pasta(netns_pid, ports)?, None),
            _ => unreachable!(),
        };

        if let Some(socket) = &api_socket {
            for port in ports {
                if let Err(error) = add_hostfwd(socket, port) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(socket);
                    return Err(error);
                }
            }
        }

        Ok(Session { child, api_socket })
    }

    /// Terminates the helper and removes its API socket.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(socket) = self.api_socket.take() {
            let _ = std::fs::remove_file(socket);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Returns the path to the preferred available rootless network helper.
///
/// `slirp4netns` is preferred because its ready fd and JSON API let the
/// supervisor wait for configuration and publish ports deterministically.
/// `pasta` is the fallback.
pub fn find_helper() -> Option<&'static str> {
    if which(SLIRP4NETNS) {
        Some(SLIRP4NETNS)
    } else if which(PASTA) {
        Some(PASTA)
    } else {
        None
    }
}

/// Returns true if `program` is on the PATH and executable.
fn which(program: &str) -> bool {
    let path = match std::env::var_os("PATH") {
        Some(path) => path,
        None => return false,
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(program);
        candidate.is_file()
    })
}

fn start_slirp(netns_pid: i32, socket_dir: &Path) -> Result<(Child, Option<PathBuf>), VesselError> {
    let socket = socket_dir.join("slirp.sock");
    let _ = std::fs::remove_file(&socket);

    let mut command = Command::new(SLIRP4NETNS);
    command
        // --configure: bring up tap0 before the payload starts.
        // --ready-fd=1: stdout gets one byte when the interface is configured.
        // --mtu=65520: the slirp MTU (avoids fragmentation).
        // --disable-host-loopback: do not touch the host loopback.
        .arg("--configure")
        .arg("--mtu=65520")
        .arg("--disable-host-loopback")
        .arg("--ready-fd=1")
        .arg("--api-socket")
        .arg(&socket)
        .arg(netns_pid.to_string())
        .arg("tap0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    arm_parent_death(&mut command);

    let mut child = command
        .spawn()
        .map_err(|error| VesselError::Network(format!("cannot start {SLIRP4NETNS}: {error}")))?;

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VesselError::Network(
            "slirp4netns did not expose its ready pipe".into(),
        ));
    };
    if let Err(error) = wait_ready(&stdout) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&socket);
        return Err(error);
    }
    drop(stdout);

    Ok((child, Some(socket)))
}

/// Starts pasta as a foreground helper so it shares the container's lifetime.
/// Pasta configures the interface synchronously with `--config-net`.
fn start_pasta(netns_pid: i32, ports: &[PortMapping]) -> Result<Child, VesselError> {
    let mut command = Command::new(PASTA);
    command
        .arg("--foreground")
        .arg("--config-net")
        .arg("--mtu")
        .arg("65520");
    for port in ports {
        let host = match port.host_ip.as_deref().filter(|ip| !ip.is_empty()) {
            Some(ip) => format!("{ip}:{}", port.host_port),
            None => port.host_port.to_string(),
        };
        let argument = format!("{host}:{}", port.container_port);
        match port.protocol {
            PortProtocol::Tcp => command.arg("-t").arg(argument),
            PortProtocol::Udp => command.arg("-u").arg(argument),
        };
    }
    command
        .arg(netns_pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    arm_parent_death(&mut command);
    command
        .spawn()
        .map_err(|error| VesselError::Network(format!("cannot start {PASTA}: {error}")))
}

/// Best-effort cleanup: terminate the helper if its supervisor dies without
/// running the normal drop path.
fn arm_parent_death(command: &mut Command) {
    // SAFETY: prctl(2) only touches the calling thread's process attributes and
    // does not allocate, so it is safe between fork and exec.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
}

/// Waits for slirp4netns to write its readiness byte.
fn wait_ready(stdout: &std::process::ChildStdout) -> Result<(), VesselError> {
    let fd = stdout.as_raw_fd();
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `descriptor` is a valid pollfd array of length one.
    let result = unsafe { libc::poll(&mut descriptor, 1, READY_TIMEOUT_MS) };
    if result == 0 {
        return Err(VesselError::Network(
            "timed out waiting for slirp4netns to configure the interface".into(),
        ));
    }
    if result < 0 {
        return Err(VesselError::Network(format!(
            "cannot wait for slirp4netns readiness: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut byte = [0_u8; 1];
    // SAFETY: `fd` is open for the lifetime of `stdout` and `byte` is valid for
    // one byte.
    let read = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
    if read != 1 {
        return Err(VesselError::Network(
            "slirp4netns exited before configuring the interface".into(),
        ));
    }
    Ok(())
}

/// Publishes one host port through the slirp4netns JSON API.
///
/// slirp4netns 1.0.x (the version shipped by Ubuntu 22.04) has no `--port`
/// option; forwarding is added with `add_hostfwd` after the helper starts.
fn add_hostfwd(socket: &Path, port: &PortMapping) -> Result<(), VesselError> {
    let mut stream = UnixStream::connect(socket).map_err(|error| {
        VesselError::Network(format!(
            "cannot connect to slirp4netns API socket {}: {error}",
            socket.display()
        ))
    })?;
    stream
        .set_write_timeout(Some(API_TIMEOUT))
        .and_then(|()| stream.set_read_timeout(Some(API_TIMEOUT)))
        .map_err(|error| {
            VesselError::Network(format!("cannot configure slirp4netns API timeout: {error}"))
        })?;

    let proto = match port.protocol {
        PortProtocol::Tcp => "tcp",
        PortProtocol::Udp => "udp",
    };
    let host_addr = port
        .host_ip
        .as_deref()
        .filter(|ip| !ip.is_empty())
        .unwrap_or("0.0.0.0");
    let request = format!(
        "{{\"execute\":\"add_hostfwd\",\"arguments\":{{\"proto\":\"{proto}\",\
         \"host_addr\":\"{host_addr}\",\"host_port\":{},\"guest_port\":{}}}}}\n",
        port.host_port, port.container_port
    );
    stream.write_all(request.as_bytes()).map_err(|error| {
        VesselError::Network(format!(
            "cannot publish port {} through slirp4netns: {error}",
            port.host_port
        ))
    })?;

    let mut buffer = [0_u8; 512];
    let read = stream.read(&mut buffer).map_err(|error| {
        VesselError::Network(format!(
            "cannot read slirp4netns response for port {}: {error}",
            port.host_port
        ))
    })?;
    let response = String::from_utf8_lossy(&buffer[..read]);
    if response.contains("\"error\"") || !response.contains("\"return\"") {
        return Err(VesselError::Network(format!(
            "slirp4netns rejected published port {}:{}: {}",
            port.host_port,
            port.container_port,
            response.trim()
        )));
    }
    Ok(())
}
