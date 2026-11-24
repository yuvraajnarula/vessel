//! `vessel stats` and `vessel context`: bounded, agent-oriented snapshots.

use std::io::{BufRead, Write};
use std::time::Duration;

use anyhow::Result;
use serde_json::{json, Value};

use crate::client::Client;

pub fn stats(container: &str, no_stream: bool, json_output: bool) -> Result<()> {
    let client = Client::new();
    let path = format!("/v1/containers/{container}/stats");
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if !json_output {
        writeln!(
            out,
            "{:<14} {:>10} {:>10} {:>10} {:>8} {:>12} {:>12}",
            "NAME", "CPU", "MEM", "LIMIT", "PIDS", "NET I/O", "BLOCK I/O"
        )?;
    }
    loop {
        let value = client.request("GET", &path, None)?;
        if json_output {
            writeln!(out, "{}", serde_json::to_string(&value)?)?;
        } else {
            let memory = value.get("memory").cloned().unwrap_or(Value::Null);
            let cpu = value.get("cpu").cloned().unwrap_or(Value::Null);
            let pids = value.get("pids").cloned().unwrap_or(Value::Null);
            let network = value.get("network").cloned().unwrap_or(Value::Null);
            let io = value.get("io").cloned().unwrap_or(Value::Null);
            let name = value
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(container);
            writeln!(
                out,
                "{:<14} {:>10} {:>10} {:>10} {:>8} {:>12} {:>12}",
                name,
                format_seconds(cpu.get("usage_usec").and_then(Value::as_u64)),
                format_bytes(memory.get("usage").and_then(Value::as_u64)),
                format_limit(memory.get("limit").and_then(Value::as_u64)),
                pids.get("current")
                    .and_then(Value::as_u64)
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "-".into()),
                format!(
                    "{}/{}",
                    format_bytes(network.get("rx_bytes").and_then(Value::as_u64)),
                    format_bytes(network.get("tx_bytes").and_then(Value::as_u64))
                ),
                format!(
                    "{}/{}",
                    format_bytes(io.get("read_bytes").and_then(Value::as_u64)),
                    format_bytes(io.get("write_bytes").and_then(Value::as_u64))
                ),
            )?;
        }
        out.flush()?;
        if no_stream {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

pub fn context(
    container: &str,
    tail: u64,
    since_cursor: Option<u64>,
    errors_only: bool,
    max_bytes: u64,
    json_output: bool,
    raw: bool,
) -> Result<()> {
    let mut path = format!("/v1/containers/{container}/context?tail={tail}&max_bytes={max_bytes}");
    if let Some(cursor) = since_cursor {
        path.push_str(&format!("&since_cursor={cursor}"));
    }
    if errors_only {
        path.push_str("&errors_only=1");
    }
    let mut value = Client::new().request("GET", &path, None)?;
    if json_output {
        // Container output is untrusted: strip ANSI by default, mark lines.
        if let Some(logs) = value.get_mut("logs").and_then(|v| v.as_object_mut()) {
            if let Some(lines) = logs.get_mut("lines").and_then(|v| v.as_array_mut()) {
                for line in lines {
                    if let Some(text) = line.get("text").and_then(|v| v.as_str()) {
                        let stripped = if raw {
                            text.to_string()
                        } else {
                            crate::commands::daemon_cmds::strip_ansi(text)
                        };
                        line["text"] = json!(stripped);
                        line["untrusted"] = json!(true);
                    }
                }
            }
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(
        out,
        "{} ({})",
        value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(container),
        value.get("id").and_then(Value::as_str).unwrap_or_default()
    )?;
    writeln!(
        out,
        "  status:   {}",
        value
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    )?;
    if let Some(uptime) = value.get("uptime_seconds").and_then(Value::as_u64) {
        writeln!(out, "  uptime:   {uptime}s")?;
    }
    let exit = value.get("exit").cloned().unwrap_or(Value::Null);
    if let Some(reason) = exit.get("reason").and_then(Value::as_str) {
        writeln!(
            out,
            "  exit:     {} (code {})",
            reason,
            exit.get("code")
                .and_then(Value::as_i64)
                .map(|code| code.to_string())
                .unwrap_or_else(|| "-".into())
        )?;
    }
    let resources = value.get("resources").cloned().unwrap_or(Value::Null);
    writeln!(
        out,
        "  memory:   {} / {}",
        format_bytes(
            resources
                .get("memory")
                .and_then(|memory| memory.get("usage"))
                .and_then(Value::as_u64)
        ),
        format_limit(
            resources
                .get("memory")
                .and_then(|memory| memory.get("limit"))
                .and_then(Value::as_u64)
        )
    )?;
    writeln!(
        out,
        "  restarts: {}",
        exit.get("restart_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    )?;
    if let Some(env) = value.get("env").and_then(Value::as_array) {
        let rendered: Vec<String> = env
            .iter()
            .map(|entry| {
                format!(
                    "{}={}",
                    entry.get("key").and_then(Value::as_str).unwrap_or(""),
                    entry.get("value").and_then(Value::as_str).unwrap_or("")
                )
            })
            .collect();
        if !rendered.is_empty() {
            writeln!(out, "  env:      {}", rendered.join(", "))?;
        }
    }
    let logs = value.get("logs").cloned().unwrap_or(Value::Null);
    writeln!(
        out,
        "  logs:     {} line(s), cursor {}{}",
        logs.get("count").and_then(Value::as_u64).unwrap_or(0),
        logs.get("cursor").and_then(Value::as_u64).unwrap_or(0),
        if logs
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            " (truncated)"
        } else {
            ""
        }
    )?;
    for line in logs
        .get("lines")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let mut text = line
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !raw {
            text = crate::commands::daemon_cmds::strip_ansi(&text);
        }
        let count = line.get("count").and_then(Value::as_u64).unwrap_or(1);
        let stream = line
            .get("stream")
            .and_then(Value::as_str)
            .unwrap_or("stdout");
        if count > 1 {
            writeln!(out, "  [{stream}] {text} (x{count})")?;
        } else {
            writeln!(out, "  [{stream}] {text}")?;
        }
    }
    Ok(())
}

/// Reads a `logs` stream for text rendering; `follow` controls flushing.
pub fn stream_log_text(
    reader: impl BufRead,
    timestamps: bool,
    follow: bool,
    raw: bool,
) -> Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        let mut text = value
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or(&line)
            .to_string();
        if !raw {
            text = crate::commands::daemon_cmds::strip_ansi(&text);
        }
        let count = value.get("count").and_then(Value::as_u64).unwrap_or(1);
        let suffix = if count > 1 {
            format!(" (x{count})")
        } else {
            String::new()
        };
        if timestamps {
            let time = value.get("time").and_then(Value::as_u64).unwrap_or(0);
            writeln!(out, "[{time}] {text}{suffix}")?;
        } else {
            writeln!(out, "{text}{suffix}")?;
        }
        if follow {
            out.flush()?;
        }
    }
    Ok(())
}

fn format_bytes(value: Option<u64>) -> String {
    let Some(bytes) = value else {
        return "-".into();
    };
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{size:.1}{}", UNITS[unit])
    }
}

fn format_limit(value: Option<u64>) -> String {
    match value {
        Some(limit) => format_bytes(Some(limit)),
        None => "unlimited".into(),
    }
}

fn format_seconds(micros: Option<u64>) -> String {
    match micros {
        Some(micros) => format!("{:.1}s", micros as f64 / 1_000_000.0),
        None => "-".into(),
    }
}
