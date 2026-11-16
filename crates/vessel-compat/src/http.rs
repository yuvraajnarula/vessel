//! Minimal HTTP/1.1 server over a unix socket for the Docker-compatibility
//! gateway.
//!
//! Like `vesseld`, Vessel deliberately does not use hyper: the API surface is
//! small, the socket is local, and every request carries a single
//! `Content-Length` body. That keeps the parser auditable and avoids a
//! dependency the project does not otherwise need.

use std::collections::BTreeMap;
use std::io;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

impl Request {
    pub fn query_bool(&self, key: &str) -> bool {
        matches!(
            self.query.get(key).map(String::as_str),
            Some("1") | Some("true") | Some("yes")
        )
    }

    pub fn query_u64(&self, key: &str) -> Option<u64> {
        self.query.get(key)?.parse().ok()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, value: &impl Serialize) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Response {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }

    pub fn raw(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Response {
            status,
            headers: vec![("Content-Type".into(), content_type.into())],
            body,
        }
    }

    pub async fn write(&self, stream: &mut UnixStream) -> io::Result<()> {
        let mut out = Vec::new();
        out.extend_from_slice(format!("HTTP/1.1 {}\r\n", self.status).as_bytes());
        out.extend_from_slice(b"Connection: close\r\n");
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        stream.write_all(&out).await
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Reads one request. Returns `Ok(None)` on a clean EOF before any bytes.
pub async fn read_request(stream: &mut UnixStream) -> io::Result<Option<Request>> {
    let mut buffer = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(position) = find(&buffer, b"\r\n\r\n") {
            break position;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers are too large",
            ));
        }
        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "connection closed before end of headers",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let rest = buffer.split_off(header_end + 4); // after \r\n\r\n

    let mut lines = header_text.split('\n');
    let first = lines.next().unwrap_or("");
    let first = first.trim_end_matches('\r');
    let parts: Vec<&str> = first.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let method = parts[0].to_string();
    let raw_path = parts[1].to_string();

    let (path, query) = split_query(&raw_path);

    let mut headers = BTreeMap::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_string(), value.trim().to_string());
        }
    }

    let mut body = rest;
    if let Some(length) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        let mut remaining = length.saturating_sub(body.len());
        while remaining > 0 {
            let to_read = remaining.min(4096);
            let mut chunk = [0_u8; 4096];
            let read = stream.read(&mut chunk[..to_read]).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "connection closed before end of body",
                ));
            }
            body.extend_from_slice(&chunk[..read]);
            remaining -= read;
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body is too large",
            ));
        }
    }

    Ok(Some(Request {
        method,
        path,
        query: parse_query(&query),
        body,
        headers,
    }))
}

fn split_query(raw: &str) -> (String, String) {
    match raw.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (raw.to_string(), String::new()),
    }
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            map.insert(
                serde_urlencoded::from_str::<String>(key).unwrap_or_else(|_| key.to_string()),
                serde_urlencoded::from_str::<String>(value).unwrap_or_else(|_| value.to_string()),
            );
        } else if !pair.is_empty() {
            map.insert(pair.to_string(), String::new());
        }
    }
    map
}

/// Percent-decodes a query value (Docker percent-encodes label filters).
pub fn percent_decode(value: &str) -> String {
    serde_urlencoded::from_str::<String>(value).unwrap_or_else(|_| value.to_string())
}

/// Sends an error response with the Docker-compatible JSON message shape.
pub async fn send_error(stream: &mut UnixStream, status: u16, message: &str) -> io::Result<()> {
    let body = serde_json::to_vec(&serde_json::json!({"message": message}))
        .unwrap_or_else(|_| format!("{{\"message\":\"{message}\"}}").into_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(format!("HTTP/1.1 {status}\r\n").as_bytes());
    out.extend_from_slice(b"Content-Type: application/json\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body);
    stream.write_all(&out).await
}
