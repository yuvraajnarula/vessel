//! Rootless networking backend using slirp4netns or pasta (phase 10.6).
//!
//! Rootless containers cannot use the bridge/veth backend: the parent is a
//! normal user and cannot configure the child's network namespace (owned by
//! the child's user namespace). Instead the child starts `slirp4netns` (or
//! `pasta`) from inside its own user+network namespace; the helper provides a
//! user-mode network stack and configures the container's interface.
//!
//! The child calls [`start`] after it has created the user+network namespaces
//! and brought up loopback, before it pivots into the container rootfs.

use std::process::{Command, Stdio};

use vessel_core::error::VesselError;

/// Name of the first-choice rootless network helper.
const SLIRP4NETNS: &str = "slirp4netns";
/// Fallback rootless network helper.
const PASTA: &str = "pasta";

/// Returns the path to the preferred available rootless network helper.
///
/// `slirp4netns` is preferred because it supports `--configure` (synchronous
/// interface setup) and a stable tap-device model. `pasta` is the fallback.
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

/// Starts the rootless network helper from inside the container's user+network
/// namespace. The helper daemonises and configures the container interface.
///
/// `ports` are `host:container` TCP forwards to publish (empty means no
/// published ports; rootless port publishing is a follow-up).
///
/// Returns once the helper has configured the interface (for `slirp4netns`
/// with `--configure`, the launcher exits after configuration).
pub fn start(ports: &[(u16, u16)]) -> Result<(), VesselError> {
    let helper = find_helper().ok_or_else(|| {
        VesselError::Network(
            "rootless networking requires slirp4netns or pasta; install one of them \
             (e.g. `apt install slirp4netns` or `apt install passt`)"
                .into(),
        )
    })?;

    let mut command = Command::new(helper);
    match helper {
        SLIRP4NETNS => {
            // --configure: bring up the interface before daemonising.
            // --mtu=65520: the slirp MTU (avoids fragmentation).
            // --disable-host-loopback: do not touch the host loopback.
            command
                .arg("--configure")
                .arg("--mtu=65520")
                .arg("--disable-host-loopback");
            // Publish ports via slirp4netns port forwarding.
            for (host, container) in ports {
                command.arg(format!("--port={host}:{container}"));
            }
            // Enter our own network namespace (we are already in it, so this
            // is a no-op that satisfies slirp4netns' pid argument).
            command.arg(std::process::id().to_string()).arg("tap0");
        }
        PASTA => {
            // pasta uses --config-net to bring up the interface.
            command.arg("--config-net").arg("--mtu").arg("65520");
            for (host, container) in ports {
                command.arg(format!("-t={host}:{container}"));
            }
        }
        _ => unreachable!(),
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // slirp4netns/pasta daemonise after configuration; waiting for the
    // launcher to exit means the interface is configured.
    let status = command
        .status()
        .map_err(|error| VesselError::Network(format!("cannot start {helper}: {error}")))?;
    if !status.success() {
        return Err(VesselError::Network(format!(
            "{helper} exited with {status}"
        )));
    }
    Ok(())
}
