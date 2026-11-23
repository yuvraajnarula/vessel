//! Minimal HTTP/1.1 over a unix socket.
//!
//! Vessel deliberately does not use hyper: the API is small, the socket is
//! local, and every request has a single `Content-Length` body (no chunked
//! transfer encoding, no keep-alive). That keeps the parser small enough to
//! audit and avoids a dependency the project does not otherwise need.

use std::collections::BTreeMap;
use std::io;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use vessel_core::error::VesselError;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub body: Vec<u8>,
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
                "connection closed in the middle of a request",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing target"))?;
    if !request_line.ends_with("HTTP/1.1") && !request_line.ends_with("HTTP/1.0") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported HTTP version",
        ));
    }

    let mut content_length = 0_usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
            })?;
        }
    }
    if content_length > MAX_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body is too large",
        ));
    }

    let body_start = header_end + 4;
    let mut body = buffer[body_start..].to_vec();
    while body.len() < content_length {
        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);

    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), parse_query(query)),
        None => (target.to_string(), BTreeMap::new()),
    };

    Ok(Some(Request {
        method,
        path,
        query,
        body,
    }))
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        values.insert(percent_decode(key), percent_decode(value));
    }
    values
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &value[index + 1..index + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub async fn send_json<T: Serialize>(
    stream: &mut UnixStream,
    status: u16,
    value: &T,
) -> io::Result<()> {
    let body = serde_json::to_vec_pretty(value).unwrap_or_else(|_| b"{}".to_vec());
    send_bytes(stream, status, "application/json", &body).await
}

/// Sends a raw text body (used for Prometheus metrics).
pub async fn send_text(
    stream: &mut UnixStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    send_bytes(stream, status, content_type, body).await
}

pub async fn send_error(stream: &mut UnixStream, error: &VesselError) -> io::Result<()> {
    let payload = serde_json::json!({
        "error": {
            "code": error.code(),
            "message": error.to_string(),
            "details": {}
        }
    });
    send_json(stream, status_for(error), &payload).await
}

pub fn status_for(error: &VesselError) -> u16 {
    match error {
        VesselError::ContainerNotFound(_) | VesselError::ImageNotFound(_) => 404,
        VesselError::ContainerNameConflict(_) => 409,
        VesselError::InvalidArgument(_) => 400,
        VesselError::PolicyDenied(_) => 403,
        VesselError::ContainerNotRunning(_) => 409,
        _ => 500,
    }
}

pub async fn send_bytes(
    stream: &mut UnixStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    begin_stream(stream, status, content_type).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

pub async fn begin_stream(
    stream: &mut UnixStream,
    status: u16,
    content_type: &str,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        reason(status)
    );
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_are_decoded() {
        let query = parse_query("all=1&name=a%20b&empty");
        assert_eq!(query.get("all").map(String::as_str), Some("1"));
        assert_eq!(query.get("name").map(String::as_str), Some("a b"));
        assert_eq!(query.get("empty").map(String::as_str), Some(""));
    }

    #[test]
    fn finds_header_terminator() {
        assert_eq!(find(b"abc\r\n\r\nxyz", b"\r\n\r\n"), Some(3));
        assert_eq!(find(b"abc", b"\r\n\r\n"), None);
    }
}
