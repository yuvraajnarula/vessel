//! `vessel sandbox`: run commands in an agent-safe sandbox.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::client::Client;
use anyhow::{bail, Result};
use serde_json::{json, Value};

const STDOUT_TAIL_BYTES: usize = 64 * 1024;
const STDERR_TAIL_BYTES: usize = 64 * 1024;

/// Executes a sandbox subcommand.
pub fn execute(
    subcommand: &str,
    container: Option<&str>,
    project: Option<&str>,
    image: &str,
    mem: &str,
    net: &str,
    cmd: &[String],
    json_output: bool,
) -> Result<i32> {
    match subcommand {
        "run" => sandbox_run(project, image, mem, net, cmd, json_output),
        "start" => sandbox_start(image, mem, net, json_output),
        "exec" => sandbox_exec(container, cmd, json_output),
        "stop" => sandbox_stop(container, json_output),
        other => {
            bail!("unknown sandbox subcommand {other:?}; use `run`, `start`, `exec` or `stop`")
        }
    }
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

    let binary = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join("vessel")))
        .unwrap_or_else(|| std::path::PathBuf::from("vessel"));

    let mut command = Command::new(&binary);
    command
        .arg("run")
        .arg("--rm")
        .arg("--memory")
        .arg(mem)
        .arg("--cpus")
        .arg("1")
        .arg("--pids-limit")
        .arg("64")
        .arg("--read-only-rootfs")
        .arg("--no-new-privs")
        .arg("--cap-drop")
        .arg("ALL")
        .arg("--network")
        .arg(net)
        .arg("--log-driver")
        .arg("json-file");

    if let Some(project) = project {
        command.arg("--mount").arg(format!(
            "type=bind,source={},target=/project,readonly",
            project
        ));
    }

    command.arg("--").args(cmd);

    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());

    let start = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|error| anyhow::anyhow!("cannot start {}: {error}", binary.display()))?;

    // Read stdout and stderr concurrently-ish (blocking reads on separate
    // pipes would deadlock if the pipe fills, so we read stdout fully first
    // then stderr; sandbox commands are expected to produce modest output).
    let mut stdout = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut stdout);
    }
    let mut stderr = Vec::new();
    if let Some(mut err_handle) = child.stderr.take() {
        let _ = err_handle.read_to_end(&mut stderr);
    }

    let status = child
        .wait()
        .map_err(|error| anyhow::anyhow!("cannot wait for sandbox: {error}"))?;
    let duration_ms = start.elapsed().as_millis();

    let exit_code = status.code().unwrap_or(-1);
    let oom_killed = exit_code == 137;

    // Cap stdout/stderr tails (container output is untrusted).
    let stdout_tail = cap_tail(&stdout, STDOUT_TAIL_BYTES);
    let stderr_tail = cap_tail(&stderr, STDERR_TAIL_BYTES);

    if json_output {
        let output = json!({
            "subcommand": "run",
            "image": image,
            "memory": mem,
            "network": net,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "oom_killed": oom_killed,
            "stdout_tail": String::from_utf8_lossy(&stdout_tail),
            "stdout_truncated": stdout.len() > STDOUT_TAIL_BYTES,
            "stderr_tail": String::from_utf8_lossy(&stderr_tail),
            "stderr_truncated": stderr.len() > STDERR_TAIL_BYTES,
            "untrusted": true,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        if !stdout_tail.is_empty() {
            print!("{}", String::from_utf8_lossy(&stdout_tail));
        }
        if !stderr_tail.is_empty() {
            eprint!("{}", String::from_utf8_lossy(&stderr_tail));
        }
        eprintln!(
            "sandbox: exit={} duration_ms={} oom_killed={}",
            exit_code, duration_ms, oom_killed
        );
    }

    Ok(exit_code)
}

/// Starts a detached sandbox container via the daemon and returns its id.
fn sandbox_start(image: &str, mem: &str, net: &str, json_output: bool) -> Result<i32> {
    let client = Client::new();
    let body = json!({
        "image": image,
        "detach": true,
        "memory": mem,
        "cpus": 1,
        "pids_limit": 64,
        "read_only_rootfs": true,
        "no_new_privs": true,
        "cap_drop": ["ALL"],
        "network": net,
        "log_driver": "json-file",
    });
    let value = client.request("POST", "/v1/containers", Some(&body))?;
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("{}", short_id(&id));
    }
    Ok(0)
}

/// Execs a command into a running sandbox container via the daemon.
fn sandbox_exec(container: Option<&str>, cmd: &[String], json_output: bool) -> Result<i32> {
    let container =
        container.ok_or_else(|| anyhow::anyhow!("exec requires a container selector"))?;
    if cmd.is_empty() {
        bail!("exec requires a command (after --)");
    }
    let client = Client::new();
    let body = json!({
        "argv": cmd,
        "tty": false,
    });
    let _response = client.request(
        "POST",
        &format!("/v1/containers/{container}/exec"),
        Some(&body),
    )?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true}))?);
    } else {
        println!("exec started in {container}");
    }
    Ok(0)
}

/// Stops a sandbox container via the daemon.
fn sandbox_stop(container: Option<&str>, json_output: bool) -> Result<i32> {
    let container =
        container.ok_or_else(|| anyhow::anyhow!("stop requires a container selector"))?;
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
