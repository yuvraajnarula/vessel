//! Daemon-backed container commands (phase 5).
//!
//! These are thin API clients: the daemon owns shims, events and lifecycle.
//! `ps`, `inspect` and `rm` still read the durable store directly so they keep
//! working while the daemon is down.

use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use vessel_engine::RunOptions;

use crate::client::Client;

pub fn run_detached(options: RunOptions, json_output: bool) -> Result<()> {
    let rootless = options.rootless.unwrap_or(false);
    let client = if rootless {
        Client::new_rootless()
    } else {
        Client::new()
    };
    let value = client.request(
        "POST",
        "/v1/containers",
        Some(&serde_json::to_value(&options)?),
    )?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        let id = value.get("id").and_then(Value::as_str).unwrap_or_default();
        println!("{}", short_id(id));
    }
    Ok(())
}

pub fn stop(selectors: &[String], timeout: u64, json_output: bool) -> Result<()> {
    let client = Client::new();
    for selector in selectors {
        client.request(
            "POST",
            &format!("/v1/containers/{selector}/stop?timeout={timeout}"),
            None,
        )?;
        if !json_output {
            println!("{selector}");
        }
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true}))?);
    }
    Ok(())
}

pub fn kill(selectors: &[String], signal: &str, json_output: bool) -> Result<()> {
    let client = Client::new();
    for selector in selectors {
        client.request(
            "POST",
            &format!("/v1/containers/{selector}/kill?signal={signal}"),
            None,
        )?;
        if !json_output {
            println!("{selector}");
        }
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true}))?);
    }
    Ok(())
}

pub fn restart(selectors: &[String], json_output: bool) -> Result<()> {
    let client = Client::new();
    for selector in selectors {
        client.request("POST", &format!("/v1/containers/{selector}/restart"), None)?;
        if !json_output {
            println!("{selector}");
        }
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true}))?);
    }
    Ok(())
}

pub fn wait(selectors: &[String], json_output: bool) -> Result<()> {
    let client = Client::new();
    let mut results = Vec::new();
    for selector in selectors {
        let value = client.request("GET", &format!("/v1/containers/{selector}/wait"), None)?;
        if json_output {
            results.push(value);
        } else {
            println!(
                "{}",
                value.get("exit_code").and_then(Value::as_i64).unwrap_or(-1)
            );
        }
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn logs(
    selector: &str,
    follow: bool,
    tail: Option<u64>,
    since: Option<u64>,
    until: Option<u64>,
    grep: Option<&str>,
    errors_only: bool,
    max_bytes: Option<u64>,
    since_cursor: Option<u64>,
    label_filter: Option<&str>,
    timestamps: bool,
    json_output: bool,
) -> Result<()> {
    let mut path = format!("/v1/containers/{selector}/logs");
    let mut query = Vec::new();
    if follow {
        query.push("follow=1".to_string());
    }
    if let Some(tail) = tail {
        query.push(format!("tail={tail}"));
    }
    if let Some(since) = since {
        query.push(format!("since={since}"));
    }
    if let Some(until) = until {
        query.push(format!("until={until}"));
    }
    if let Some(grep) = grep {
        query.push(format!("grep={}", percent_encode(grep)));
    }
    if errors_only {
        query.push("errors_only=1".to_string());
    }
    if let Some(max_bytes) = max_bytes {
        query.push(format!("max_bytes={max_bytes}"));
    }
    if let Some(cursor) = since_cursor {
        query.push(format!("since_cursor={cursor}"));
    }
    if let Some(label) = label_filter {
        query.push(format!("label={}", percent_encode(label)));
    }
    if json_output && !follow {
        query.push("json=1".to_string());
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }

    if json_output && !follow {
        let value = Client::new().request("GET", &path, None)?;
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    let reader = Client::new().stream("GET", &path)?;
    if json_output {
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        for line in reader.lines() {
            let line = line?;
            if !line.trim().is_empty() {
                writeln!(out, "{line}")?;
                out.flush()?;
            }
        }
        return Ok(());
    }
    crate::commands::observe::stream_log_text(reader, timestamps, follow)
}

/// Percent-encodes a query value; the daemon decodes `%XX` and `+`.
fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

pub fn events(
    since_seq: u64,
    follow: bool,
    label_filter: Option<&str>,
    json_output: bool,
) -> Result<()> {
    let mut query = vec![format!("since={since_seq}")];
    if follow {
        query.push("follow=1".to_string());
    }
    if let Some(label) = label_filter {
        query.push(format!("label={}", percent_encode(label)));
    }
    let path = format!("/v1/events?{}", query.join("&"));
    let reader = Client::new().stream("GET", &path)?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if json_output {
            writeln!(out, "{line}")?;
        } else {
            let value: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            let time = value.get("time").and_then(Value::as_u64).unwrap_or(0);
            let kind = value.get("kind").and_then(Value::as_str).unwrap_or("?");
            let name = value.get("name").and_then(Value::as_str).unwrap_or("-");
            let attributes = value
                .get("attributes")
                .and_then(Value::as_object)
                .map(|object| {
                    object
                        .iter()
                        .map(|(key, value)| format!("{key}={}", value.as_str().unwrap_or_default()))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            writeln!(out, "{time} {kind:<8} {name} {attributes}")?;
        }
        if follow {
            out.flush()?;
        }
    }
    Ok(())
}

pub fn top(selector: &str, json_output: bool) -> Result<()> {
    let value = Client::new().request("GET", &format!("/v1/containers/{selector}/top"), None)?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    println!("{:<10}  COMMAND", "PID");
    if let Some(processes) = value.get("processes").and_then(Value::as_array) {
        for process in processes {
            let pid = process.get("pid").and_then(Value::as_i64).unwrap_or(0);
            let command = process
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default();
            println!("{pid:<10}  {command}");
        }
    }
    Ok(())
}

pub fn daemon_start(json_output: bool) -> Result<i32> {
    let client = Client::new();
    let value = client.request("GET", "/v1/ping", None)?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("vesseld is running on {}", client.socket().display());
    }
    Ok(0)
}

pub fn daemon_status(json_output: bool) -> Result<i32> {
    let client = Client::new();
    match client.ping() {
        Ok(value) => {
            if json_output {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("vesseld is running on {}", client.socket().display());
            }
            Ok(0)
        }
        Err(_) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"running": false, "socket": client.socket()})
                    )?
                );
            } else {
                println!("vesseld is not running ({})", client.socket().display());
            }
            Ok(1)
        }
    }
}

pub fn daemon_stop(json_output: bool) -> Result<i32> {
    let client = Client::new();
    if !client.is_alive() {
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"running": false}))?
            );
        } else {
            println!("vesseld is not running");
        }
        return Ok(0);
    }
    client.request("POST", "/v1/shutdown", None)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !client.is_alive() {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"running": false}))?
                );
            } else {
                println!("vesseld stopped");
            }
            return Ok(0);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("vesseld did not stop within 5 seconds")
}

fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}
