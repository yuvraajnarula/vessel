//! `vessel sandbox`: run commands in an agent-safe sandbox.
//!
//! Sandbox commands apply the agent-oriented defaults in one place and return
//! a structured result. Container output is untrusted data and is always
//! capped and marked as such in JSON output.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::client::Client;
use crate::commands::daemon_cmds::strip_ansi;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use vessel_core::units::parse_duration;

const STDOUT_TAIL_BYTES: usize = 64 * 1024;
const STDERR_TAIL_BYTES: usize = 64 * 1024;

/// Executes a sandbox subcommand.
#[allow(clippy::too_many_arguments)]
pub fn execute(
    subcommand: &str,
    container: Option<&str>,
    project: Option<&str>,
    image: &str,
    mem: &str,
    net: &str,
    ttl: &str,
    cmd: &[String],
    json_output: bool,
) -> Result<i32> {
    match subcommand {
        "run" => sandbox_run(project, image, mem, net, cmd, json_output),
        "start" => sandbox_start(image, mem, net, ttl, cmd, json_output),
        "exec" => sandbox_exec(container, cmd, json_output),
        "stop" => sandbox_stop(container, json_output),
        other => {
            bail!("unknown sandbox subcommand {other:?}; use `run`, `start`, `exec` or `stop`")
        }
    }
}

fn vessel_binary() -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join("vessel")))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| std::path::PathBuf::from("vessel"))
}

fn validate_network(net: &str) -> Result<&'static str> {
    match net {
        "none" => Ok("none"),
        // Rootless egress uses the default slirp bridge. Rootful uses the
        // ordinary bridge. The agent profile still applies egress policy.
        "egress" => Ok("bridge"),
        other => bail!("sandbox network must be `none` or `egress`, got {other:?}"),
    }
}

fn sandbox_command(
    project: Option<&str>,
    image: &str,
    mem: &str,
    network: &str,
    cmd: &[String],
    limits: bool,
) -> Result<Command> {
    let binary = vessel_binary();
    let mut command = Command::new(binary);
    command
        .arg("run")
        .arg("--rm")
        .arg("--read-only")
        .arg("--cap-drop")
        .arg("ALL")
        .arg("--network")
        .arg(network)
        .arg("--log-driver")
        .arg("json-file");
    if limits {
        command
            .arg("--memory")
            .arg(mem)
            .arg("--cpus")
            .arg("1")
            .arg("--pids-limit")
            .arg("64");
    }

    // The CLI defaults to rootful mode for backwards compatibility; a sandbox
    // created by a non-root user must use the per-user store and daemon.
    if !nix::unistd::Uid::effective().is_root() {
        command.arg("--rootless");
    }

    if let Some(project) = project {
        command
            .arg("--mount")
            .arg(format!("type=bind,source={},target=/project", project));
    }

    command.arg(image);
    command.arg("--").args(cmd);
    Ok(command)
}

/// Runs one command in a sandbox with agent-safe defaults and returns a single
/// JSON result: exit code, duration, capped stdout/stderr tails (marked
/// untrusted), peak resource use and OOM flag.
fn sandbox_run(
    project: Option<&str>,
    image: &str,
    mem: &str,
    net: &str,
    cmd: &[String],
    json_output: bool,
) -> Result<i32> {
    if cmd.is_empty() {
        bail!("sandbox run requires a command (after --)");
    }
    let network = validate_network(net)?;

    let mut limits_enforced = true;
    let mut result = run_captured(sandbox_command(project, image, mem, network, cmd, true)?)?;
    // Rootless foreground runs need a delegated systemd cgroup to join. When
    // the invoking shell is outside that subtree (common on WSL2), degrade to
    // no resource cgroup rather than making the sandbox unusable. The other
    // agent-profile protections (read-only rootfs, no-new-privs, dropped
    // capabilities and network mode) still apply.
    if result.0 == 125 && String::from_utf8_lossy(&result.2).contains("E_CGROUP") {
        limits_enforced = false;
        result = run_captured(sandbox_command(project, image, mem, network, cmd, false)?)?;
    }
    let (exit_code, stdout, stderr, duration_ms) = result;

    let oom_killed = exit_code == 137;
    let stdout_tail = cap_tail(&stdout, STDOUT_TAIL_BYTES);
    let stderr_tail = cap_tail(&stderr, STDERR_TAIL_BYTES);
    // Terminal control sequences from container output are stripped by
    // default; agent-facing output is untrusted data either way.
    let stdout_text = strip_ansi(&String::from_utf8_lossy(&stdout_tail));
    let stderr_text = strip_ansi(&String::from_utf8_lossy(&stderr_tail));

    if json_output {
        let output = json!({
            "subcommand": "run",
            "image": image,
            "memory": mem,
            "network": net,
            "limits_enforced": limits_enforced,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "oom_killed": oom_killed,
            "stdout_tail": stdout_text,
            "stdout_truncated": stdout.len() > STDOUT_TAIL_BYTES,
            "stderr_tail": stderr_text,
            "stderr_truncated": stderr.len() > STDERR_TAIL_BYTES,
            "untrusted": true,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        if !stdout_text.is_empty() {
            print!("{stdout_text}");
        }
        if !stderr_text.is_empty() {
            eprint!("{stderr_text}");
        }
        if !limits_enforced {
            eprintln!(
                "sandbox: warning: cgroup delegation unavailable; memory/CPU/PID limits were not enforced"
            );
        }
        eprintln!(
            "sandbox: exit={} duration_ms={} oom_killed={}",
            exit_code, duration_ms, oom_killed
        );
    }

    Ok(exit_code)
}

/// Starts a detached sandbox container via the daemon and returns its id.
///
/// The container carries `vessel.sandbox=true` and an expiry label. The daemon
/// reaps expired sandbox containers on its tick so a crashed agent cannot leave
/// them running forever.
fn sandbox_start(
    image: &str,
    mem: &str,
    net: &str,
    ttl: &str,
    cmd: &[String],
    json_output: bool,
) -> Result<i32> {
    let network = validate_network(net)?;
    let ttl =
        parse_duration(ttl).map_err(|error| anyhow::anyhow!("invalid sandbox TTL: {error}"))?;
    if ttl.is_zero() {
        bail!("sandbox TTL must be greater than zero");
    }
    let expires_at = expiry_timestamp(ttl);

    let client = Client::new();
    let rootless = !nix::unistd::Uid::effective().is_root();
    let mut body = json!({
        "image": image,
        "detach": true,
        "memory": mem,
        "cpus": 1,
        "pids_limit": 64,
        "read_only_rootfs": true,
        "no_new_privs": true,
        "cap_drop": ["ALL"],
        "network": network,
        "log_driver": "json-file",
        "labels": {
            "vessel.sandbox": "true",
            "vessel.sandbox.expires_at": expires_at.to_string(),
        },
    });
    // A rootless daemon can only enforce limits when it lives in a delegated
    // systemd cgroup. Omit them for the portable case; the container still
    // gets the rest of the agent profile and the TTL.
    let limits_enforced = !rootless;
    if rootless {
        if let Some(object) = body.as_object_mut() {
            object.remove("memory");
            object.remove("cpus");
            object.remove("pids_limit");
        }
    }
    if !cmd.is_empty() {
        body["command"] = json!(cmd);
    }
    let value = client.request("POST", "/v1/containers", Some(&body))?;
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "subcommand": "start",
                "id": id,
                "expires_at": expires_at,
                "image": image,
                "memory": mem,
                "network": net,
                "limits_enforced": limits_enforced,
                "untrusted": true,
            }))?
        );
    } else {
        println!("{}", short_id(&id));
    }
    Ok(0)
}

/// Execs a command into a running sandbox container via the daemon and returns
/// the command's output and exit status.
fn sandbox_exec(container: Option<&str>, cmd: &[String], json_output: bool) -> Result<i32> {
    let container = container.ok_or_else(|| anyhow::anyhow!("exec requires --container <id>"))?;
    if cmd.is_empty() {
        bail!("exec requires a command (after --)");
    }
    let binary = vessel_binary();
    let mut command = Command::new(binary);
    command.arg("exec").arg(container).arg("--").args(cmd);
    let (exit_code, stdout, stderr, duration_ms) = run_captured(command)?;
    let stdout_tail = cap_tail(&stdout, STDOUT_TAIL_BYTES);
    let stderr_tail = cap_tail(&stderr, STDERR_TAIL_BYTES);
    let stdout_text = strip_ansi(&String::from_utf8_lossy(&stdout_tail));
    let stderr_text = strip_ansi(&String::from_utf8_lossy(&stderr_tail));

    if json_output {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "subcommand": "exec",
                "container": container,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "stdout_tail": stdout_text,
                "stdout_truncated": stdout.len() > STDOUT_TAIL_BYTES,
                "stderr_tail": stderr_text,
                "stderr_truncated": stderr.len() > STDERR_TAIL_BYTES,
                "untrusted": true,
            }))?
        );
    } else {
        print!("{stdout_text}");
        eprint!("{stderr_text}");
    }
    Ok(exit_code)
}

/// Stops a sandbox container via the daemon.
fn sandbox_stop(container: Option<&str>, json_output: bool) -> Result<i32> {
    let container = container.ok_or_else(|| anyhow::anyhow!("stop requires --container <id>"))?;
    let client = Client::new();
    let _response = client.request(
        "POST",
        &format!("/v1/containers/{container}/stop?timeout=10"),
        None,
    )?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true}))?);
    } else {
        println!("{container}");
    }
    Ok(0)
}

/// Runs a child process and captures both output streams without deadlocking.
fn run_captured(mut command: Command) -> Result<(i32, Vec<u8>, Vec<u8>, u128)> {
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|error| anyhow::anyhow!("cannot start sandbox command: {error}"))?;
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    });
    let status = child
        .wait()
        .map_err(|error| anyhow::anyhow!("cannot wait for sandbox command: {error}"))?;
    let duration_ms = start.elapsed().as_millis();
    let stdout = stdout
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default();
    let stderr = stderr
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default();
    Ok((status.code().unwrap_or(-1), stdout, stderr, duration_ms))
}

/// Returns the short form of a container id.
fn short_id(id: &str) -> &str {
    &id[..12.min(id.len())]
}

/// Returns the last `limit` bytes of `data`.
fn cap_tail(data: &[u8], limit: usize) -> Vec<u8> {
    if data.len() <= limit {
        data.to_vec()
    } else {
        data[data.len() - limit..].to_vec()
    }
}

/// The daemon's cleanup contract: `vessel.sandbox.expires_at` is a unix
/// timestamp in seconds.
fn expiry_timestamp(ttl: Duration) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(ttl.as_secs())
}
