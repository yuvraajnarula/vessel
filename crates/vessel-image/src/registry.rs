//! Synchronous registry client for the OCI distribution API.
//!
//! Only the pull path is implemented: manifests and blobs for Docker Hub and
//! standards-compliant registries. Authentication uses anonymous bearer
//! tokens by default, with Docker-style basic credentials from the optional
//! config file.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use oci_spec::distribution::Reference;
use sha2::{Digest, Sha256};
use url::Url;
use vessel_core::error::VesselError;

use crate::config::RegistryConfig;
use crate::store::write_atomic;

const USER_AGENT: &str = concat!("vessel/", env!("CARGO_PKG_VERSION"));
const MAX_RETRIES: usize = 2;

pub(crate) struct RegistryClient {
    reference: Reference,
    base: String,
    repository: String,
    agent: ureq::Agent,
    config: RegistryConfig,
    authorization: Option<String>,
}

#[derive(Debug)]
pub(crate) struct FetchedManifest {
    pub bytes: Vec<u8>,
    pub digest: String,
}

impl RegistryClient {
    pub fn new(reference: Reference, config: RegistryConfig) -> Result<Self, VesselError> {
        let base = registry_base(reference.registry(), &config)?;
        let repository = reference.repository().to_string();
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(20))
            .timeout_read(Duration::from_secs(120))
            .redirect_auth_headers(ureq::RedirectAuthHeaders::Never)
            .user_agent(USER_AGENT)
            .build();
        Ok(RegistryClient {
            reference,
            base,
            repository,
            agent,
            config,
            authorization: None,
        })
    }

    pub fn manifest(
        &mut self,
        reference: &str,
        accept: &str,
    ) -> Result<FetchedManifest, VesselError> {
        let path = format!(
            "/v2/{}/manifests/{}",
            self.repository,
            percent_encode_path(reference)
        );
        let response = self.request(&path, Some(accept), None, true, true)?;
        let header_digest = response.header("Docker-Content-Digest").map(str::to_string);
        let mut bytes = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut bytes)
            .map_err(|error| {
                VesselError::ImagePullFailed(format!("cannot read manifest: {error}"))
            })?;
        let digest = sha256_digest(&bytes);
        if let Some(expected) = reference.strip_prefix("sha256:") {
            let expected = format!("sha256:{expected}");
            if expected != digest {
                return Err(VesselError::ImagePullFailed(format!(
                    "manifest digest mismatch: expected {expected}, got {digest}"
                )));
            }
        }
        if let Some(header) = header_digest {
            if header != digest {
                return Err(VesselError::ImagePullFailed(format!(
                    "registry reported manifest digest {header}, computed {digest}"
                )));
            }
        }
        Ok(FetchedManifest { bytes, digest })
    }

    /// Downloads a blob to `destination`, resuming a `.partial` file when the
    /// registry supports HTTP range requests. The compressed digest is verified
    /// while streaming.
    pub fn blob_to_file(
        &mut self,
        digest: &str,
        size: u64,
        destination: &Path,
    ) -> Result<(), VesselError> {
        if destination.is_file() {
            return Ok(());
        }
        let partial = partial_path(destination);
        for attempt in 0..=MAX_RETRIES {
            if let Err(error) = self.blob_attempt(digest, size, destination, &partial) {
                if attempt == MAX_RETRIES {
                    return Err(error);
                }
                tracing::warn!(digest, %error, "retrying blob download");
                let _ = fs::remove_file(&partial);
            } else {
                return Ok(());
            }
        }
        Err(VesselError::ImagePullFailed(format!(
            "cannot download blob {digest}"
        )))
    }

    pub fn blob_bytes(&mut self, digest: &str) -> Result<Vec<u8>, VesselError> {
        let path = format!(
            "/v2/{}/blobs/{}",
            self.repository,
            percent_encode_path(digest)
        );
        let response = self.request(&path, None, None, true, false)?;
        let mut bytes = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut bytes)
            .map_err(|error| {
                VesselError::ImagePullFailed(format!("cannot read blob {digest}: {error}"))
            })?;
        let actual = sha256_digest(&bytes);
        if actual != digest {
            return Err(VesselError::ImagePullFailed(format!(
                "blob digest mismatch: expected {digest}, got {actual}"
            )));
        }
        Ok(bytes)
    }

    fn blob_attempt(
        &mut self,
        digest: &str,
        size: u64,
        destination: &Path,
        partial: &Path,
    ) -> Result<(), VesselError> {
        let existing = fs::metadata(partial).map(|meta| meta.len()).unwrap_or(0);
        let mut offset = existing;
        let mut hasher = Sha256::new();
        if existing > 0 {
            let mut file = File::open(partial)?;
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
        }

        let path = format!(
            "/v2/{}/blobs/{}",
            self.repository,
            percent_encode_path(digest)
        );
        let range = (offset > 0).then(|| format!("bytes={offset}-"));
        let response = match self.request(&path, None, range.as_deref(), true, false) {
            Ok(response) => response,
            Err(VesselError::ImagePullFailed(message))
                if message.contains("HTTP 416") && offset > 0 =>
            {
                // The partial is not usable as a range; retry from scratch.
                let _ = fs::remove_file(partial);
                offset = 0;
                hasher = Sha256::new();
                self.request(&path, None, None, true, false)?
            }
            Err(error) => return Err(error),
        };

        let status = response.status();
        let append = status == 206 && offset > 0;
        let mut file = if append {
            OpenOptions::new().append(true).open(partial)?
        } else {
            let _ = fs::remove_file(partial);
            File::create(partial)?
        };
        let mut reader = response.into_reader();
        let mut buffer = [0_u8; 64 * 1024];
        let mut received = 0_u64;
        loop {
            let read = reader.read(&mut buffer).map_err(|error| {
                VesselError::ImagePullFailed(format!("blob read failed: {error}"))
            })?;
            if read == 0 {
                break;
            }
            file.write_all(&buffer[..read])?;
            hasher.update(&buffer[..read]);
            received += read as u64;
        }
        file.sync_all()?;
        drop(file);

        let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
        if actual != digest {
            let _ = fs::remove_file(partial);
            return Err(VesselError::ImagePullFailed(format!(
                "blob digest mismatch: expected {digest}, got {actual}"
            )));
        }
        if size > 0 && received + if append { offset } else { 0 } != size {
            let _ = fs::remove_file(partial);
            return Err(VesselError::ImagePullFailed(format!(
                "blob {digest} size mismatch: expected {size} bytes"
            )));
        }
        fs::rename(partial, destination)?;
        Ok(())
    }

    /// Uploads a blob to the registry using a single (monolithic) PUT.
    /// Returns the digest that the registry recorded for the blob.
    pub fn blob_put(&mut self, digest: &str, bytes: &[u8]) -> Result<String, VesselError> {
        let path = format!(
            "/v2/{}/blobs/{}",
            self.repository,
            percent_encode_path(digest)
        );
        let response = self.request_method(
            "PUT",
            &path,
            None,
            Some("application/octet-stream"),
            Some(bytes.to_vec()),
            true,
            false,
        )?;
        let status = response.status();
        if !(200..=299).contains(&status) {
            let body = response
                .into_string()
                .unwrap_or_else(|_| String::new())
                .trim()
                .to_string();
            return Err(VesselError::ImagePullFailed(format!(
                "registry {} rejected blob {}: HTTP {status}{}",
                self.reference.registry(),
                digest,
                if body.is_empty() {
                    String::new()
                } else {
                    format!(": {body}")
                }
            )));
        }
        Ok(digest.to_string())
    }

    /// Uploads a manifest to the registry. Returns the digest the registry
    /// recorded for the manifest (from the `Docker-Content-Digest` header,
    /// falling back to a locally computed digest).
    pub fn manifest_put(
        &mut self,
        reference: &str,
        bytes: &[u8],
        media_type: &str,
    ) -> Result<String, VesselError> {
        let path = format!(
            "/v2/{}/manifests/{}",
            self.repository,
            percent_encode_path(reference)
        );
        let response = self.request_method(
            "PUT",
            &path,
            None,
            Some(media_type),
            Some(bytes.to_vec()),
            true,
            false,
        )?;
        let status = response.status();
        if !(200..=299).contains(&status) {
            let body = response
                .into_string()
                .unwrap_or_else(|_| String::new())
                .trim()
                .to_string();
            return Err(VesselError::ImagePullFailed(format!(
                "registry {} rejected manifest {}: HTTP {status}{}",
                self.reference.registry(),
                reference,
                if body.is_empty() {
                    String::new()
                } else {
                    format!(": {body}")
                }
            )));
        }
        let header_digest = response.header("Docker-Content-Digest").map(str::to_string);
        if let Some(header) = &header_digest {
            return Ok(header.clone());
        }
        Ok(sha256_digest(bytes))
    }

    fn request_method(
        &mut self,
        method: &str,
        path: &str,
        accept: Option<&str>,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
        retry_auth: bool,
        not_found_on_401: bool,
    ) -> Result<ureq::Response, VesselError> {
        let url = format!("{}{}", self.base, path);
        let mut last_error = None;
        for attempt in 0..=MAX_RETRIES {
            let result = match method {
                "GET" => {
                    let mut request = self.agent.get(&url);
                    if let Some(accept) = accept {
                        request = request.set("Accept", accept);
                    }
                    if let Some(authorization) = &self.authorization {
                        request = request.set("Authorization", authorization);
                    }
                    request.call()
                }
                "PUT" | "POST" => {
                    let mut request = match method {
                        "PUT" => self.agent.put(&url),
                        _ => self.agent.post(&url),
                    };
                    if let Some(accept) = accept {
                        request = request.set("Accept", accept);
                    }
                    if let Some(content_type) = content_type {
                        request = request.set("Content-Type", content_type);
                    }
                    if let Some(authorization) = &self.authorization {
                        request = request.set("Authorization", authorization);
                    }
                    match body {
                        Some(ref bytes) => request.send_bytes(bytes.as_slice()),
                        None => request.call(),
                    }
                }
                "DELETE" => {
                    let mut request = self.agent.delete(&url);
                    if let Some(accept) = accept {
                        request = request.set("Accept", accept);
                    }
                    if let Some(authorization) = &self.authorization {
                        request = request.set("Authorization", authorization);
                    }
                    request.call()
                }
                other => {
                    return Err(VesselError::Internal(format!(
                        "unsupported HTTP method {other}"
                    )));
                }
            };
            match result {
                Ok(response) => return Ok(response),
                Err(ureq::Error::Status(status, response)) => {
                    if status == 401 && retry_auth {
                        let challenge = response
                            .header("WWW-Authenticate")
                            .unwrap_or_default()
                            .to_string();
                        self.authenticate(&challenge)?;
                        return self.request_method_no_retry(
                            method,
                            path,
                            accept,
                            content_type,
                            body,
                            not_found_on_401,
                        );
                    }
                    if status == 404 {
                        return Err(VesselError::ImageNotFound(format!(
                            "{} (registry returned 404)",
                            self.reference.whole()
                        )));
                    }
                    let body_text = response
                        .into_string()
                        .unwrap_or_else(|_| String::new())
                        .trim()
                        .to_string();
                    last_error = Some(VesselError::ImagePullFailed(format!(
                        "registry {} returned HTTP {status}{}",
                        self.reference.registry(),
                        if body_text.is_empty() {
                            String::new()
                        } else {
                            format!(": {body_text}")
                        }
                    )));
                }
                Err(ureq::Error::Transport(error)) => {
                    last_error = Some(VesselError::ImagePullFailed(format!(
                        "cannot reach registry {}: {error}",
                        self.reference.registry()
                    )));
                }
            }
            if attempt < MAX_RETRIES {
                std::thread::sleep(Duration::from_millis(200 * (attempt as u64 + 1)));
            }
        }
        Err(last_error.unwrap_or_else(|| {
            VesselError::ImagePullFailed(format!(
                "registry request to {} failed",
                self.reference.registry()
            ))
        }))
    }

    fn request_method_no_retry(
        &mut self,
        method: &str,
        path: &str,
        accept: Option<&str>,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
        not_found_on_401: bool,
    ) -> Result<ureq::Response, VesselError> {
        let url = format!("{}{}", self.base, path);
        let result = match method {
            "GET" => {
                let mut request = self.agent.get(&url);
                if let Some(accept) = accept {
                    request = request.set("Accept", accept);
                }
                if let Some(authorization) = &self.authorization {
                    request = request.set("Authorization", authorization);
                }
                request.call()
            }
            "PUT" | "POST" => {
                let mut request = match method {
                    "PUT" => self.agent.put(&url),
                    _ => self.agent.post(&url),
                };
                if let Some(accept) = accept {
                    request = request.set("Accept", accept);
                }
                if let Some(content_type) = content_type {
                    request = request.set("Content-Type", content_type);
                }
                if let Some(authorization) = &self.authorization {
                    request = request.set("Authorization", authorization);
                }
                match body {
                    Some(ref bytes) => request.send_bytes(bytes.as_slice()),
                    None => request.call(),
                }
            }
            "DELETE" => {
                let mut request = self.agent.delete(&url);
                if let Some(accept) = accept {
                    request = request.set("Accept", accept);
                }
                if let Some(authorization) = &self.authorization {
                    request = request.set("Authorization", authorization);
                }
                request.call()
            }
            other => {
                return Err(VesselError::Internal(format!(
                    "unsupported HTTP method {other}"
                )));
            }
        };
        match result {
            Ok(response) => Ok(response),
            Err(ureq::Error::Status(status, response)) => {
                let body_text = response
                    .into_string()
                    .unwrap_or_else(|_| String::new())
                    .trim()
                    .to_string();
                if status == 404 || (status == 401 && not_found_on_401) {
                    Err(VesselError::ImageNotFound(format!(
                        "{} (registry returned HTTP {status})",
                        self.reference.whole()
                    )))
                } else {
                    Err(VesselError::ImagePullFailed(format!(
                        "registry {} returned HTTP {status}{}",
                        self.reference.registry(),
                        if body_text.is_empty() {
                            String::new()
                        } else {
                            format!(": {body_text}")
                        }
                    )))
                }
            }
            Err(ureq::Error::Transport(error)) => Err(VesselError::ImagePullFailed(format!(
                "cannot reach registry {}: {error}",
                self.reference.registry()
            ))),
        }
    }

    fn request(
        &mut self,
        path: &str,
        accept: Option<&str>,
        range: Option<&str>,
        retry_auth: bool,
        not_found_on_401: bool,
    ) -> Result<ureq::Response, VesselError> {
        let url = format!("{}{}", self.base, path);
        let mut last_error = None;
        for attempt in 0..=MAX_RETRIES {
            let mut request = self.agent.get(&url);
            if let Some(accept) = accept {
                request = request.set("Accept", accept);
            }
            if let Some(range) = range {
                request = request.set("Range", range);
            }
            if let Some(authorization) = &self.authorization {
                request = request.set("Authorization", authorization);
            }
            match request.call() {
                Ok(response) => return Ok(response),
                Err(ureq::Error::Status(status, response)) => {
                    if status == 401 && retry_auth {
                        let challenge = response
                            .header("WWW-Authenticate")
                            .unwrap_or_default()
                            .to_string();
                        self.authenticate(&challenge)?;
                        return self.request_no_retry(path, accept, range, not_found_on_401);
                    }
                    if status == 404 {
                        return Err(VesselError::ImageNotFound(format!(
                            "{} (registry returned 404)",
                            self.reference.whole()
                        )));
                    }
                    let body = response
                        .into_string()
                        .unwrap_or_else(|_| String::new())
                        .trim()
                        .to_string();
                    last_error = Some(VesselError::ImagePullFailed(format!(
                        "registry {} returned HTTP {status}{}",
                        self.reference.registry(),
                        if body.is_empty() {
                            String::new()
                        } else {
                            format!(": {body}")
                        }
                    )));
                }
                Err(ureq::Error::Transport(error)) => {
                    last_error = Some(VesselError::ImagePullFailed(format!(
                        "cannot reach registry {}: {error}",
                        self.reference.registry()
                    )));
                }
            }
            if attempt < MAX_RETRIES {
                std::thread::sleep(Duration::from_millis(200 * (attempt as u64 + 1)));
            }
        }
        Err(last_error.unwrap_or_else(|| {
            VesselError::ImagePullFailed(format!(
                "registry request to {} failed",
                self.reference.registry()
            ))
        }))
    }

    fn request_no_retry(
        &mut self,
        path: &str,
        accept: Option<&str>,
        range: Option<&str>,
        not_found_on_401: bool,
    ) -> Result<ureq::Response, VesselError> {
        let url = format!("{}{}", self.base, path);
        let mut request = self.agent.get(&url);
        if let Some(accept) = accept {
            request = request.set("Accept", accept);
        }
        if let Some(range) = range {
            request = request.set("Range", range);
        }
        if let Some(authorization) = &self.authorization {
            request = request.set("Authorization", authorization);
        }
        match request.call() {
            Ok(response) => Ok(response),
            Err(ureq::Error::Status(status, response)) => {
                let body = response
                    .into_string()
                    .unwrap_or_else(|_| String::new())
                    .trim()
                    .to_string();
                if status == 404 || (status == 401 && not_found_on_401) {
                    Err(VesselError::ImageNotFound(format!(
                        "{} (registry returned HTTP {status})",
                        self.reference.whole()
                    )))
                } else {
                    Err(VesselError::ImagePullFailed(format!(
                        "registry {} returned HTTP {status}{}",
                        self.reference.registry(),
                        if body.is_empty() {
                            String::new()
                        } else {
                            format!(": {body}")
                        }
                    )))
                }
            }
            Err(ureq::Error::Transport(error)) => Err(VesselError::ImagePullFailed(format!(
                "cannot reach registry {}: {error}",
                self.reference.registry()
            ))),
        }
    }

    fn authenticate(&mut self, challenge: &str) -> Result<(), VesselError> {
        let (scheme, params) = parse_challenge(challenge);
        let credentials = self.config.credentials(self.reference.registry());
        match scheme.as_str() {
            "bearer" => {
                let realm = params.get("realm").ok_or_else(|| {
                    VesselError::RegistryAuth("bearer challenge has no realm".into())
                })?;
                let service = params.get("service").cloned();
                let scope = params
                    .get("scope")
                    .cloned()
                    .unwrap_or_else(|| format!("repository:{}:pull", self.repository));
                let mut url = Url::parse(realm).map_err(|error| {
                    VesselError::RegistryAuth(format!("invalid token realm {realm:?}: {error}"))
                })?;
                {
                    let mut query = url.query_pairs_mut();
                    if let Some(service) = service {
                        query.append_pair("service", &service);
                    }
                    query.append_pair("scope", &scope);
                }
                let mut request = self.agent.get(url.as_str());
                if let Some((username, password)) = credentials {
                    request = request.set("Authorization", &basic_header(&username, &password));
                }
                let response = request.call().map_err(|error| match error {
                    ureq::Error::Status(status, _) => {
                        VesselError::RegistryAuth(format!("token endpoint returned HTTP {status}"))
                    }
                    ureq::Error::Transport(error) => {
                        VesselError::RegistryAuth(format!("cannot reach token endpoint: {error}"))
                    }
                })?;
                let token: TokenResponse = response.into_json().map_err(|error| {
                    VesselError::RegistryAuth(format!("invalid token response: {error}"))
                })?;
                let token = token.token.or(token.access_token).ok_or_else(|| {
                    VesselError::RegistryAuth("token response has no token".into())
                })?;
                self.authorization = Some(format!("Bearer {token}"));
                Ok(())
            }
            "basic" => {
                let (username, password) = credentials.ok_or_else(|| {
                    VesselError::RegistryAuth(format!(
                        "registry {} requires authentication but has no configured credentials",
                        self.reference.registry()
                    ))
                })?;
                self.authorization = Some(basic_header(&username, &password));
                Ok(())
            }
            other => Err(VesselError::RegistryAuth(format!(
                "unsupported authentication scheme {other:?}"
            ))),
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

fn registry_base(registry: &str, config: &RegistryConfig) -> Result<String, VesselError> {
    if let Some(mirror) = config.mirror(registry) {
        if mirror.starts_with("http://") || mirror.starts_with("https://") {
            return Ok(mirror);
        }
        return Ok(format!("https://{mirror}"));
    }
    match registry {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => {
            Ok("https://registry-1.docker.io".to_string())
        }
        other if other.starts_with("http://") || other.starts_with("https://") => {
            Ok(other.trim_end_matches('/').to_string())
        }
        other
            if other == "localhost"
                || other.starts_with("localhost:")
                || other.starts_with("127.0.0.1:") =>
        {
            Ok(format!("http://{other}"))
        }
        other => Ok(format!("https://{other}")),
    }
}

fn basic_header(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
    )
}

fn parse_challenge(header: &str) -> (String, std::collections::BTreeMap<String, String>) {
    let mut parts = header.splitn(2, ' ');
    let scheme = parts.next().unwrap_or("").to_ascii_lowercase();
    let rest = parts.next().unwrap_or("");
    let mut params = std::collections::BTreeMap::new();
    let mut current = String::new();
    let mut quote = false;
    let mut fields = Vec::new();
    for character in rest.chars() {
        match character {
            '"' => {
                quote = !quote;
                current.push(character);
            }
            ',' if !quote => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(character),
        }
    }
    if !current.trim().is_empty() {
        fields.push(current);
    }
    for field in fields {
        if let Some((key, value)) = field.split_once('=') {
            params.insert(
                key.trim().to_ascii_lowercase(),
                value.trim().trim_matches('"').to_string(),
            );
        }
    }
    (scheme, params)
}

fn partial_path(destination: &Path) -> PathBuf {
    let name = destination
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("blob");
    destination.with_file_name(format!("{name}.partial"))
}

fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn percent_encode_path(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'-' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Used by archive import; kept here so tests can exercise digest helpers.
#[allow(dead_code)]
pub(crate) fn digest_of_file(path: &Path) -> Result<String, VesselError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Used by tests that need to write a blob without a registry.
#[allow(dead_code)]
pub(crate) fn write_blob(path: &Path, bytes: &[u8]) -> Result<(), VesselError> {
    write_atomic(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bearer_challenge_with_quoted_commas() {
        let (scheme, params) = parse_challenge(
            "Bearer realm=\"https://auth.example/token\",service=\"registry.example\",scope=\"repository:a/b:pull\"",
        );
        assert_eq!(scheme, "bearer");
        assert_eq!(params.get("realm").unwrap(), "https://auth.example/token");
        assert_eq!(params.get("service").unwrap(), "registry.example");
    }

    #[test]
    fn encodes_digest_path() {
        assert_eq!(percent_encode_path("sha256:abcdef"), "sha256:abcdef");
    }

    #[test]
    fn docker_hub_base() {
        let config = RegistryConfig::default();
        assert_eq!(
            registry_base("docker.io", &config).unwrap(),
            "https://registry-1.docker.io"
        );
    }
}
