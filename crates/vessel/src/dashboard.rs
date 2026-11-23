//! A local web dashboard served on top of the native engine API.
//!
//! `vessel dashboard` starts a blocking HTTP server on localhost that serves
//! an HTML single-page app. The app polls JSON endpoints backed directly by
//! [`vessel_engine::Engine`]: container list/inspect/stats and the event log.
//! No tokio is used; one thread is spawned per connection.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use serde_json::json;
use vessel_core::events::EventLog;
use vessel_engine::Engine;

const BIND_ADDR: &str = "127.0.0.1";

/// HTML for the dashboard single-page app. Inlined so the binary is
/// self-contained.
const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vessel Dashboard</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         margin: 0; background: #f5f5f7; color: #111; }
  header { background: #0d6efd; color: #fff; padding: 12px 20px;
           font-size: 18px; font-weight: 600; }
  main { max-width: 1100px; margin: 20px auto; padding: 0 16px; }
  .toolbar { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
  button { cursor: pointer; border: 1px solid #ccc; background: #fff;
           color: #111; padding: 6px 12px; border-radius: 6px; font-size: 14px;
           transition: background 0.1s; }
  button:hover { background: #eef2ff; }
  button.primary { background: #0d6efd; color: #fff; border-color: #0d6efd; }
  button.primary:hover { background: #0b5ed7; }
  button.danger { color: #dc3545; border-color: #dc3545; }
  button.danger:hover { background: #f8d7da; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 1px 3px rgba(0,0,0,0.08);
          padding: 16px; margin-bottom: 16px; }
  .card h2 { margin: 0 0 12px 0; font-size: 16px; color: #444; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { padding: 8px 6px; text-align: left; border-bottom: 1px solid #eee; }
  th { font-weight: 600; color: #666; font-size: 12px; text-transform: uppercase; }
  tr:hover { background: #fafbff; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 10px;
           font-size: 11px; font-weight: 700; }
  .bg-running { background: #d1e7dd; color: #0f5132; }
  .bg-exited { background: #f8d7da; color: #842029; }
  .bg-created { background: #fff3cd; color: #664d00; }
  .bg-dead { background: #e2e3e5; color: #383d41; }
  .bg-checkpointed { background: #cfe2f3; color: #054a8e; }
  .stats { color: #555; font-size: 12px; }
  .stats b { color: #111; }
  .actions button { margin-right: 4px; font-size: 12px; padding: 4px 8px; }
  .muted { color: #666; font-size: 13px; }
  .row-actions { white-space: nowrap; }
  .event { padding: 6px 8px; border-bottom: 1px solid #eee; font-size: 13px;
           font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .event:nth-child(even) { background: #fafafa; }
  .event .ts { color: #666; margin-right: 8px; }
  .event .action { font-weight: 700; color: #0d6efd; margin-right: 6px; }
  .refresh { color: #666; font-size: 12px; margin-left: 8px; }
  .empty { color: #888; font-style: italic; padding: 20px 0; }
  .connecting { color: #dc3545; font-weight: 700; }
  .online { color: #0f5132; font-weight: 700; }
</style>
</head>
<body>
<header>Vessel Dashboard <span id="status" class="connecting">connecting&hellip;</span></header>
<main>
<div class="toolbar">
  <button class="primary" onclick="loadData()">Refresh</button>
  <span class="refresh" id="refresh">auto-refresh: 3s</span>
</div>

<div class="card">
  <h2>Containers</h2>
  <table id="containers">
    <thead>
      <tr>
        <th>ID</th><th>Name</th><th>Image</th><th>Status</th><th>Memory</th><th>CPU</th><th>PIDs</th><th>Network</th><th>Actions</th>
      </tr>
    </thead>
    <tbody id="tbody"></tbody>
  </table>
</div>

<div class="card">
  <h2>Events</h2>
  <div id="events" style="max-height:300px;overflow:auto;border:1px solid #eee;border-radius:6px;background:#fff;"></div>
</div>

<p class="muted" style="margin-top:8px;">Vessel native API &middot; <a href="/api/containers">/api/containers</a> &middot; <a href="/api/events">/api/events</a></p>

<script>
let statusEl = document.getElementById('status');
let tbody = document.getElementById('tbody');
let eventsEl = document.getElementById('events');
let since = 0;

async function json(path) {
  try {
    const res = await fetch(path);
    if (!res.ok) return null;
    return await res.json();
  } catch { return null; }
}

function badge(status) {
  const cls = 'bg-' + String(status).toLowerCase().replace(' ', '-');
  return '<span class="badge ' + cls + '">' + escapeHtml(status) + '</span>';
}

function escapeHtml(s) {
  if (s == null) return '';
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":"&#39;"}[c]));
}

function bytes(n) {
  if (n == null) return 'n/a';
  const u = ['B','KB','MB','GB','TB'];
  let v = Number(n), i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(i === 0 ? 0 : 1) + ' ' + u[i];
}

function fmtPct(n) {
  if (n == null) return 'n/a';
  return n.toFixed(1) + '%';
}

async function loadContainers() {
  const data = await json('/api/containers');
  tbody.innerHTML = '';
  if (!data || data.length === 0) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty">No containers.</td></tr>';
    return;
  }
  for (const c of data) {
    const id = c.id || '';
    const short = id.length > 12 ? id.slice(0, 12) : id;
    const mem = (c.stats && c.stats.memory) || {};
    const cpu = (c.stats && c.stats.cpu) || {};
    const pids = (c.stats && c.stats.pids) || {};
    const net = (c.stats && c.stats.network) || {};
    const memUse = bytes(mem.usage); const memLim = bytes(mem.limit);
    const cpuSec = (cpu.usage_usec != null) ? (cpu.usage_usec / 1000000).toFixed(2) + 's' : 'n/a';
    const pidsCur = pids.current != null ? pids.current : 'n/a';
    const pidsLim = pids.limit != null ? pids.limit : 'n/a';
    const rx = bytes(net.rx_bytes); const tx = bytes(net.tx_bytes);
    const status = c.state ? c.state.status : 'unknown';
    const running = status === 'running';
    let actions = '';
    if (running) {
      actions += '<button onclick="action(\'' + escapeHtml(id) + '\',\'stop\')">Stop</button>';
      actions += '<button class="danger" onclick="action(\'' + escapeHtml(id) + '\',\'kill\')">Kill</button>';
    } else {
      actions += '<button onclick="action(\'' + escapeHtml(id) + '\',\'start\')">Start</button>';
      actions += '<button class="danger" onclick="action(\'' + escapeHtml(id) + '\',\'remove\',true)">Remove</button>';
    }
    const row = '<tr><td>' + escapeHtml(short) + '</td>' +
      '<td>' + escapeHtml(c.name || '') + '</td>' +
      '<td>' + escapeHtml(c.image || '') + '</td>' +
      '<td>' + badge(status) + '</td>' +
      '<td class="stats"><b>' + escapeHtml(memUse) + '</b> / ' + escapeHtml(memLim) + '</td>' +
      '<td class="stats">' + escapeHtml(cpuSec) + '</td>' +
      '<td class="stats">' + escapeHtml(pidsCur) + ' / ' + escapeHtml(pidsLim) + '</td>' +
      '<td class="stats">' + escapeHtml(rx) + ' / ' + escapeHtml(tx) + '</td>' +
      '<td class="row-actions actions">' + actions + '</td></tr>';
    tbody.innerHTML += row;
  }
}

async function loadEvents() {
  const data = await json('/api/events?since=' + since);
  if (!data || data.length === 0) return;
  for (const e of data) {
    since = e.seq != null ? e.seq : since;
    const div = document.createElement('div');
    div.className = 'event';
    div.innerHTML = '<span class="ts">' + escapeHtml(e.time || '') + '</span>' +
      '<span class="action">' + escapeHtml(e.action || '') + '</span>' +
      '<span>' + escapeHtml(e.container || '') + '</span>' +
      (e.status ? ' <span class="badge">' + escapeHtml(e.status) + '</span>' : '');
    eventsEl.prepend(div);
  }
}

async function action(id, cmd, force) {
  const btns = document.querySelectorAll('button');
  btns.forEach(b => b.disabled = true);
  try {
    const url = '/api/containers/' + encodeURIComponent(id) + '/' + cmd + (force ? '?force=1' : '');
    await fetch(url, { method: 'POST' });
  } finally {
    btns.forEach(b => b.disabled = false);
    loadData();
  }
}

async function loadData() {
  await Promise.all([loadContainers(), loadEvents()]);
}

setInterval(loadData, 3000);
loadData();
</script>
</body>
</html>"#;

struct Request {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
}

fn parse_request(buf: &[u8]) -> Option<Request> {
    let head = String::from_utf8_lossy(buf);
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_string();
    let target = parts[1];
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (target.to_string(), BTreeMap::new()),
    };
    Some(Request {
        method,
        path,
        query,
    })
}

fn parse_query(qs: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            m.insert(url_decode(k), url_decode(v));
        } else if !pair.is_empty() {
            m.insert(url_decode(pair), String::new());
        }
    }
    m
}

fn url_decode(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4 | lo) as char);
                    i += 3;
                }
                _ => {
                    out.push(bytes[i] as char);
                    i += 1;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn read_all(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .ok();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    buf
}

fn send(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let _ = writeln!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        status_text(status),
        content_type,
        body.len()
    );
    let _ = stream.write_all(body);
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

fn json_response(_status: u16, value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn handle_api(engine: &Engine, rootless: bool, req: &Request) -> (u16, serde_json::Value) {
    let segments: Vec<&str> = req
        .path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["containers"]) => {
            let all = req
                .query
                .get("all")
                .map(|v| v == "1" || v == "true")
                .unwrap_or(false);
            let containers = match engine.list(all) {
                Ok(list) => list,
                Err(e) => {
                    return (
                        500,
                        json!({"error": {"code": "E_INTERNAL", "message": e.to_string(), "details": {}}}),
                    )
                }
            };
            let mut out = Vec::new();
            for c in containers {
                let stats = collect_stats(&c, rootless);
                out.push(json!({
                    "id": c.id,
                    "name": c.name,
                    "image": c.config.image,
                    "state": c.state,
                    "status": c.state.status.as_str(),
                    "created_at": c.config.created_at,
                    "stats": stats,
                }));
            }
            (200, json!(out))
        }
        ("GET", ["containers", id]) => match engine.inspect(id) {
            Ok(c) => {
                let stats = collect_stats(&c, rootless);
                (
                    200,
                    json!({
                        "id": c.id,
                        "name": c.name,
                        "image": c.config.image,
                        "state": c.state,
                        "status": c.state.status.as_str(),
                        "stats": stats,
                    }),
                )
            }
            Err(e) => (
                404,
                json!({"error": {"code": "E_CONTAINER_NOT_FOUND", "message": e.to_string(), "details": {}}}),
            ),
        },
        ("GET", ["containers", id, "stats"]) => match engine.inspect(id) {
            Ok(c) => (200, json!(collect_stats(&c, rootless))),
            Err(e) => (
                404,
                json!({"error": {"code": "E_CONTAINER_NOT_FOUND", "message": e.to_string(), "details": {}}}),
            ),
        },
        ("GET", ["events"]) => {
            let since: u64 = req
                .query
                .get("since")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let log = EventLog::open_for(rootless);
            match log.since(since) {
                Ok(events) => (200, json!(events)),
                Err(e) => (
                    500,
                    json!({"error": {"code": "E_INTERNAL", "message": e.to_string(), "details": {}}}),
                ),
            }
        }
        ("POST", ["containers", id, action]) => {
            let force = req
                .query
                .get("force")
                .map(|v| v == "1" || v == "true")
                .unwrap_or(false);
            let result = match *action {
                "start" => do_start(engine, id),
                "stop" => do_stop(engine, id),
                "kill" => do_kill(engine, id),
                "remove" => do_remove(engine, id, force),
                _ => {
                    return (
                        400,
                        json!({"error": {"code": "E_INVALID_ARGUMENT", "message": format!("unknown action {action}"), "details": {}}}),
                    )
                }
            };
            match result {
                Ok(()) => (200, json!({"ok": true})),
                Err(e) => (
                    500,
                    json!({"error": {"code": "E_INTERNAL", "message": e.to_string(), "details": {}}}),
                ),
            }
        }
        _ => (
            404,
            json!({"error": {"code": "E_NOT_FOUND", "message": "endpoint not found", "details": {}}}),
        ),
    }
}

fn do_start(engine: &Engine, id: &str) -> Result<(), vessel_core::VesselError> {
    let prepared = engine.prepare_restart(id)?;
    engine.start(prepared)?;
    Ok(())
}

fn do_stop(engine: &Engine, id: &str) -> Result<(), vessel_core::VesselError> {
    engine.signal(id, nix::sys::signal::Signal::SIGTERM)
}

fn do_kill(engine: &Engine, id: &str) -> Result<(), vessel_core::VesselError> {
    engine.signal(id, nix::sys::signal::Signal::SIGKILL)
}

fn do_remove(engine: &Engine, id: &str, force: bool) -> Result<(), vessel_core::VesselError> {
    engine.remove(id, force)
}

fn collect_stats(container: &vessel_core::config::Container, rootless: bool) -> serde_json::Value {
    let dir = match rootless {
        true => vessel_core::paths::rootless_cgroup_root().join(&container.id),
        false => PathBuf::from(vessel_core::paths::CGROUP_ROOT).join(&container.id),
    };
    let memory_usage = cgroup_number(dir.as_path(), "memory.current");
    let memory_limit = cgroup_number(dir.as_path(), "memory.max");
    let usage_usec = cgroup_keyed(dir.as_path(), "cpu.stat", "usage_usec");
    let pids_current = cgroup_number(dir.as_path(), "pids.current");
    let pids_limit = cgroup_number(dir.as_path(), "pids.max");
    json!({
        "id": container.id,
        "name": container.name,
        "memory": { "usage": memory_usage, "limit": memory_limit },
        "cpu": { "usage_usec": usage_usec },
        "pids": { "current": pids_current, "limit": pids_limit },
    })
}

fn cgroup_number(dir: &Path, name: &str) -> Option<u64> {
    fs::read_to_string(dir.join(name)).ok()?.trim().parse().ok()
}

fn cgroup_keyed(dir: &Path, name: &str, key: &str) -> Option<u64> {
    let contents = fs::read_to_string(dir.join(name)).ok()?;
    contents.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        (parts.next()? == key)
            .then(|| parts.next()?.parse().ok())
            .flatten()
    })
}

fn handle_connection(mut stream: TcpStream, engine: Arc<Engine>, rootless: bool) {
    let buf = read_all(&mut stream);
    let Some(req) = parse_request(&buf) else {
        let _ = writeln!(
            stream,
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return;
    };
    let path = req.path.clone();
    if path == "/" {
        send(&mut stream, 200, "text/html", DASHBOARD_HTML.as_bytes());
        return;
    }
    if path.starts_with("/api/") {
        let (status, value) = handle_api(&engine, rootless, &req);
        let body = json_response(status, &value);
        send(&mut stream, status, "application/json", &body);
        return;
    }
    send(&mut stream, 404, "text/plain", b"Not Found");
}

pub fn run(port: u16, rootless: bool) -> anyhow::Result<()> {
    let listener = TcpListener::bind((BIND_ADDR.parse::<std::net::Ipv4Addr>()?, port))?;
    println!("vessel dashboard listening on http://{BIND_ADDR}:{port}",);
    let engine = Arc::new(Engine::open_for(rootless));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let engine = engine.clone();
                thread::spawn(move || {
                    handle_connection(stream, engine, rootless);
                });
            }
            Err(e) => eprintln!("vessel dashboard: accept error: {e}"),
        }
    }
    Ok(())
}
