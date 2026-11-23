//! Pull orchestration: manifest/index selection, parallel blob transfer,
//! diffID verification and cumulative layer unpacking.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use oci_spec::distribution::Reference;
use serde::Deserialize;
use vessel_core::error::VesselError;
use vessel_core::paths;

use crate::config::RegistryConfig;
use crate::reference::{normalize_reference, platform, reference_key};
use crate::registry::RegistryClient;
use crate::store::{chain_ids, ImageConfig, ImageRecord, ImageStore, LayerRecord};
use crate::unpack::unpack_diff;

/// One progress event during a pull. The gateway turns these into Docker-style
/// `{"stream": ...}` JSON lines; the CLI ignores them.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PullProgress {
    /// `pulling layer <digest>` / `downloaded` / `verifying checksum` / `done`.
    pub status: String,
    /// Layer digest the event refers to, if any.
    pub layer: Option<String>,
    /// Bytes downloaded so far for this layer, if known.
    pub current: Option<u64>,
    /// Total bytes for this layer, if known.
    pub total: Option<u64>,
}

const ACCEPT_MANIFESTS: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

#[derive(Debug, Clone)]
pub struct PullOptions {
    pub reference: String,
    pub platform: Option<String>,
    pub config: RegistryConfig,
    /// Optional sink for progress events. The gateway uses this to emit
    /// Docker-style `{"stream": ...}` JSON lines; the CLI passes `None`.
    pub progress: Option<std::sync::mpsc::Sender<PullProgress>>,
    /// When true, download manifest + config eagerly but defer layer blob
    /// downloads and unpacking until `vessel run` needs them. The image
    /// record is saved with layer metadata only; no blobs are transferred
    /// and no layers are unpacked during `vessel pull --lazy`.
    pub lazy: bool,
}

#[derive(Debug, Clone)]
pub struct PullResult {
    pub image: ImageRecord,
    pub downloaded_layers: usize,
    pub reused_layers: usize,
}

#[derive(Debug, Deserialize)]
struct ManifestDoc {
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Option<Vec<Descriptor>>,
    #[serde(default)]
    manifests: Option<Vec<Descriptor>>,
}

#[derive(Debug, Clone, Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Debug, Clone, Deserialize)]
struct Platform {
    architecture: String,
    os: String,
}

#[derive(Debug, Deserialize)]
struct ImageConfigFile {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    config: DockerImageConfig,
    rootfs: Rootfs,
}

#[derive(Debug, Default, Deserialize)]
struct DockerImageConfig {
    #[serde(default, rename = "Entrypoint")]
    entrypoint: Option<Vec<String>>,
    #[serde(default, rename = "Cmd")]
    cmd: Option<Vec<String>>,
    #[serde(default, rename = "Env")]
    env: Vec<String>,
    #[serde(default, rename = "WorkingDir")]
    working_dir: Option<String>,
    #[serde(default, rename = "User")]
    user: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Rootfs {
    #[serde(rename = "diff_ids")]
    diff_ids: Vec<String>,
}

pub fn pull(store: &ImageStore, options: &PullOptions) -> Result<PullResult, VesselError> {
    // Refuse pulls when the data root filesystem is critically low.
    vessel_core::disk::ensure_free_for(false)?;
    let reference = normalize_reference(&options.reference)?;
    let mut client = RegistryClient::new(reference.clone(), options.config.clone())?;
    let host_platform = options
        .platform
        .clone()
        .unwrap_or_else(|| format!("linux/{}", platform()));

    let initial_target = reference
        .digest()
        .map(str::to_string)
        .or_else(|| reference.tag().map(str::to_string))
        .ok_or_else(|| {
            VesselError::InvalidArgument(format!("reference {} has no tag or digest", reference))
        })?;

    let first = client.manifest(&initial_target, ACCEPT_MANIFESTS)?;
    let first_doc: ManifestDoc = serde_json::from_slice(&first.bytes).map_err(|error| {
        VesselError::ImagePullFailed(format!("invalid manifest from registry: {error}"))
    })?;
    store.store_blob(&first.digest, &first.bytes)?;

    let (manifest, manifest_digest) = if let Some(manifests) = &first_doc.manifests {
        let selected = select_manifest(manifests, &host_platform)?;
        let fetched = client.manifest(&selected.digest, ACCEPT_MANIFESTS)?;
        store.store_blob(&fetched.digest, &fetched.bytes)?;
        (fetched, selected.digest.clone())
    } else {
        let digest = first.digest.clone();
        (first, digest)
    };

    let manifest_doc: ManifestDoc = serde_json::from_slice(&manifest.bytes).map_err(|error| {
        VesselError::ImagePullFailed(format!("invalid image manifest: {error}"))
    })?;
    if manifest_doc.manifests.is_some() {
        return Err(VesselError::ImagePullFailed(
            "selected platform manifest is another index".into(),
        ));
    }
    let config_descriptor = manifest_doc.config.ok_or_else(|| {
        VesselError::ImagePullFailed("image manifest has no config descriptor".into())
    })?;
    let layer_descriptors = manifest_doc
        .layers
        .ok_or_else(|| VesselError::ImagePullFailed("image manifest has no layer list".into()))?;
    if layer_descriptors.is_empty() {
        return Err(VesselError::ImagePullFailed(
            "image manifest has an empty layer list".into(),
        ));
    }

    let config_bytes = client.blob_bytes(&config_descriptor.digest)?;
    let config_file: ImageConfigFile = serde_json::from_slice(&config_bytes)
        .map_err(|error| VesselError::ImagePullFailed(format!("invalid image config: {error}")))?;
    if !config_file.os.is_empty() && config_file.os != "linux" {
        return Err(VesselError::ImagePullFailed(format!(
            "image OS {} is not supported",
            config_file.os
        )));
    }
    if !config_file.architecture.is_empty()
        && config_file.architecture != platform()
        && !options.platform.is_some()
    {
        return Err(VesselError::ImagePullFailed(format!(
            "image architecture {} does not match host {}",
            config_file.architecture,
            platform()
        )));
    }
    if config_file.rootfs.diff_ids.len() != layer_descriptors.len() {
        return Err(VesselError::ImagePullFailed(format!(
            "image config has {} diffIDs but manifest has {} layers",
            config_file.rootfs.diff_ids.len(),
            layer_descriptors.len()
        )));
    }
    let chains = chain_ids(&config_file.rootfs.diff_ids)?;
    store.store_blob(&config_descriptor.digest, &config_bytes)?;

    let jobs: Vec<DownloadJob> = layer_descriptors
        .iter()
        .zip(config_file.rootfs.diff_ids.iter())
        .zip(chains.iter())
        .enumerate()
        .map(|(index, ((descriptor, diff_id), chain_id))| DownloadJob {
            index,
            descriptor: descriptor.clone(),
            diff_id: diff_id.clone(),
            chain_id: chain_id.clone(),
        })
        .collect();

    for job in &jobs {
        if let Some(sender) = &options.progress {
            let _ = sender.send(PullProgress {
                status: format!("pulling layer {}", job.descriptor.digest),
                layer: Some(job.descriptor.digest.clone()),
                current: Some(0),
                total: Some(job.descriptor.size),
            });
        }
    }
    let mut downloaded = 0_usize;
    if !options.lazy {
        downloaded = download_layers(store, &reference, &options.config, &jobs, &options.progress)?;
    }

    for job in &jobs {
        if let Some(sender) = &options.progress {
            let _ = sender.send(PullProgress {
                status: "downloaded".into(),
                layer: Some(job.descriptor.digest.clone()),
                current: Some(job.descriptor.size),
                total: Some(job.descriptor.size),
            });
        }
    }
    if let Some(sender) = &options.progress {
        let _ = sender.send(PullProgress {
            status: "verifying checksum".into(),
            layer: None,
            current: None,
            total: None,
        });
    }

    let mut previous_layer: Option<PathBuf> = None;
    let mut layers = Vec::with_capacity(jobs.len());
    if options.lazy {
        // Lazy pull: record layer metadata without downloading blobs or
        // unpacking. Layers are fetched on demand by `vessel run`.
        for job in &jobs {
            layers.push(LayerRecord {
                digest: job.descriptor.digest.clone(),
                diff_id: job.diff_id.clone(),
                chain_id: job.chain_id.clone(),
                size: job.descriptor.size,
                media_type: job.descriptor.media_type.clone(),
            });
        }
    } else {
        for job in &jobs {
            let final_dir = store.layer_path(&job.chain_id)?;
            if !final_dir.is_dir() {
                let blob = store.blob_path(&job.descriptor.digest)?;
                let temp = store.root().join("layers").join(format!(
                    ".tmp-{}-{}-{}",
                    paths::digest_hex(&job.chain_id)?,
                    std::process::id(),
                    job.index
                ));
                if temp.exists() {
                    fs::remove_dir_all(&temp)?;
                }
                let reader = layer_reader(&blob, &job.descriptor.media_type)?;
                let result = unpack_diff(reader, &temp, previous_layer.as_deref(), &job.diff_id);
                if let Err(error) = result {
                    let _ = fs::remove_dir_all(&temp);
                    return Err(error);
                }
                if let Some(parent) = final_dir.parent() {
                    fs::create_dir_all(parent)?;
                }
                if final_dir.exists() {
                    let _ = fs::remove_dir_all(&temp);
                } else {
                    fs::rename(&temp, &final_dir).map_err(|error| {
                        let _ = fs::remove_dir_all(&temp);
                        VesselError::Filesystem(format!(
                            "cannot publish layer {} at {}: {error}",
                            job.chain_id,
                            final_dir.display()
                        ))
                    })?;
                }
            }
            previous_layer = Some(final_dir);
            layers.push(LayerRecord {
                digest: job.descriptor.digest.clone(),
                diff_id: job.diff_id.clone(),
                chain_id: job.chain_id.clone(),
                size: job.descriptor.size,
                media_type: job.descriptor.media_type.clone(),
            });
        }
    }

    let config = ImageConfig {
        entrypoint: config_file.config.entrypoint,
        cmd: config_file.config.cmd,
        env: config_file.config.env,
        working_dir: config_file.config.working_dir,
        user: config_file.config.user,
        architecture: config_file.architecture,
        os: config_file.os,
        created: config_file.created,
    };
    let size = layers.iter().map(|layer| layer.size).sum::<u64>()
        + manifest.bytes.len() as u64
        + config_bytes.len() as u64;
    let record = ImageRecord {
        schema_version: 1,
        reference: reference_key(&reference),
        manifest_digest: manifest_digest.clone(),
        config_digest: config_descriptor.digest.clone(),
        platform: host_platform,
        size,
        layers,
        config,
    };
    store.save_record(&record)?;
    store.tag(&reference.whole(), &manifest_digest)?;

    if let Some(sender) = &options.progress {
        let _ = sender.send(PullProgress {
            status: format!("download: new with id {}", reference_key(&reference)),
            layer: None,
            current: None,
            total: None,
        });
        let _ = sender.send(PullProgress {
            status: "Pull complete".into(),
            layer: None,
            current: None,
            total: None,
        });
    }

    let reused_layers = jobs.len().saturating_sub(downloaded);
    Ok(PullResult {
        image: record,
        downloaded_layers: downloaded,
        reused_layers,
    })
}

#[derive(Debug, Clone)]
struct DownloadJob {
    index: usize,
    descriptor: Descriptor,
    diff_id: String,
    chain_id: String,
}

fn download_layers(
    store: &ImageStore,
    reference: &Reference,
    config: &RegistryConfig,
    jobs: &[DownloadJob],
    progress: &Option<std::sync::mpsc::Sender<PullProgress>>,
) -> Result<usize, VesselError> {
    let mut downloaded = 0_usize;
    let mut errors = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(jobs.len());
        for job in jobs {
            let reference = reference.clone();
            let config = config.clone();
            let descriptor = job.descriptor.clone();
            let chain_id = job.chain_id.clone();
            let progress = progress.clone();
            let blob = match store.blob_path(&descriptor.digest) {
                Ok(blob) => blob,
                Err(error) => {
                    errors.push(error);
                    continue;
                }
            };
            handles.push((
                job.index,
                scope.spawn(move || {
                    if blob.is_file() {
                        if let Some(sender) = &progress {
                            let _ = sender.send(PullProgress {
                                status: "downloaded".into(),
                                layer: Some(descriptor.digest.clone()),
                                current: Some(descriptor.size),
                                total: Some(descriptor.size),
                            });
                        }
                        return Ok(false);
                    }
                    let mut client = RegistryClient::new(reference, config)?;
                    client.blob_to_file(&descriptor.digest, descriptor.size, &blob)?;
                    if let Some(sender) = &progress {
                        let _ = sender.send(PullProgress {
                            status: "downloaded".into(),
                            layer: Some(descriptor.digest.clone()),
                            current: Some(descriptor.size),
                            total: Some(descriptor.size),
                        });
                    }
                    if !blob.is_file() {
                        return Err(VesselError::ImagePullFailed(format!(
                            "blob {} was not written for layer {chain_id}",
                            descriptor.digest
                        )));
                    }
                    Ok(true)
                }),
            ));
        }
        for (index, handle) in handles {
            match handle.join() {
                Ok(Ok(wrote)) => {
                    if wrote {
                        downloaded += 1;
                    }
                }
                Ok(Err(error)) => {
                    tracing::warn!(layer = index, %error, "layer download failed");
                    errors.push(error);
                }
                Err(_) => errors.push(VesselError::ImagePullFailed(format!(
                    "layer download thread {index} panicked"
                ))),
            }
        }
    });
    if let Some(error) = errors.into_iter().next() {
        return Err(error);
    }
    Ok(downloaded)
}

/// Ensures all layer blobs are downloaded and all layers are unpacked.
/// Skips layers whose blob or unpacked directory already exists. Used by
/// `vessel pull` (eager mode) and by `vessel run` when resolving a
/// lazily-pulled image whose layers have not yet been fetched.
pub fn ensure_layers(
    store: &ImageStore,
    reference: &str,
    config: &RegistryConfig,
    layers: &[LayerRecord],
    progress: &Option<std::sync::mpsc::Sender<PullProgress>>,
) -> Result<Vec<LayerRecord>, VesselError> {
    let reference = normalize_reference(reference)?;
    let jobs: Vec<DownloadJob> = layers
        .iter()
        .enumerate()
        .map(|(index, layer)| DownloadJob {
            index,
            descriptor: Descriptor {
                media_type: layer.media_type.clone(),
                digest: layer.digest.clone(),
                size: layer.size,
                platform: None,
            },
            diff_id: layer.diff_id.clone(),
            chain_id: layer.chain_id.clone(),
        })
        .collect();
    let _downloaded = download_layers(store, &reference, config, &jobs, progress)?;

    if let Some(sender) = &progress {
        let _ = sender.send(PullProgress {
            status: "verifying checksum".into(),
            layer: None,
            current: None,
            total: None,
        });
    }

    let mut previous_layer: Option<PathBuf> = None;
    let mut unpacked = Vec::with_capacity(jobs.len());
    for job in &jobs {
        let final_dir = store.layer_path(&job.chain_id)?;
        if !final_dir.is_dir() {
            let blob = store.blob_path(&job.descriptor.digest)?;
            let temp = store.root().join("layers").join(format!(
                ".tmp-{}-{}-{}",
                paths::digest_hex(&job.chain_id)?,
                std::process::id(),
                job.index
            ));
            if temp.exists() {
                fs::remove_dir_all(&temp)?;
            }
            let reader = layer_reader(&blob, &job.descriptor.media_type)?;
            let result = unpack_diff(reader, &temp, previous_layer.as_deref(), &job.diff_id);
            if let Err(error) = result {
                let _ = fs::remove_dir_all(&temp);
                return Err(error);
            }
            if let Some(parent) = final_dir.parent() {
                fs::create_dir_all(parent)?;
            }
            if final_dir.exists() {
                let _ = fs::remove_dir_all(&temp);
            } else {
                fs::rename(&temp, &final_dir).map_err(|error| {
                    let _ = fs::remove_dir_all(&temp);
                    VesselError::Filesystem(format!(
                        "cannot publish layer {} at {}: {error}",
                        job.chain_id,
                        final_dir.display()
                    ))
                })?;
            }
        }
        previous_layer = Some(final_dir);
        unpacked.push(LayerRecord {
            digest: job.descriptor.digest.clone(),
            diff_id: job.diff_id.clone(),
            chain_id: job.chain_id.clone(),
            size: job.descriptor.size,
            media_type: job.descriptor.media_type.clone(),
        });
    }

    Ok(unpacked)
}

/// Result of a `vessel push`.
#[derive(Debug, Clone)]
pub struct PushResult {
    pub reference: String,
    pub manifest_digest: String,
    pub config_digest: String,
    pub pushed_layers: usize,
    pub total_layers: usize,
}

/// Push an image to a registry: upload every layer blob, the config blob, and
/// the manifest. All blobs are read from the local content store; the manifest
/// is re-uploaded as stored. If `signing_key` is provided, the manifest digest
/// is signed and the signature is written to the content store.
pub fn push(
    store: &ImageStore,
    reference: &Reference,
    config: &RegistryConfig,
    progress: &Option<std::sync::mpsc::Sender<PullProgress>>,
    signing_key: Option<&crate::signing::SigningKey>,
) -> Result<PushResult, VesselError> {
    let image = store.resolve(&reference.whole())?;
    let mut client = RegistryClient::new(reference.clone(), config.clone())?;

    let mut pushed_layers = 0_usize;
    for (index, layer) in image.layers.iter().enumerate() {
        if let Some(sender) = &progress {
            let _ = sender.send(PullProgress {
                status: format!("pushing layer {}", layer.digest),
                layer: Some(layer.digest.clone()),
                current: Some(0),
                total: Some(layer.size),
            });
        }
        let blob_path = store.blob_path(&layer.digest)?;
        let bytes = fs::read(&blob_path).map_err(|error| {
            VesselError::ImagePullFailed(format!(
                "cannot read layer blob {}: {error}",
                layer.digest
            ))
        })?;
        client.blob_put(&layer.digest, &bytes)?;
        pushed_layers += 1;
        if let Some(sender) = &progress {
            let _ = sender.send(PullProgress {
                status: "pushed".into(),
                layer: Some(layer.digest.clone()),
                current: Some(layer.size),
                total: Some(layer.size),
            });
        }
        let _ = index;
    }

    // Upload the config blob.
    if let Some(sender) = &progress {
        let _ = sender.send(PullProgress {
            status: "pushing config".into(),
            layer: None,
            current: Some(0),
            total: None,
        });
    }
    let config_blob_path = store.blob_path(&image.config_digest)?;
    let config_bytes = fs::read(&config_blob_path).map_err(|error| {
        VesselError::ImagePullFailed(format!(
            "cannot read config blob {}: {error}",
            image.config_digest
        ))
    })?;
    client.blob_put(&image.config_digest, &config_bytes)?;
    if let Some(sender) = &progress {
        let _ = sender.send(PullProgress {
            status: "pushed".into(),
            layer: None,
            current: None,
            total: None,
        });
    }

    // Upload the manifest.
    let manifest_blob_path = store.blob_path(&image.manifest_digest)?;
    let manifest_bytes = fs::read(&manifest_blob_path).map_err(|error| {
        VesselError::ImagePullFailed(format!(
            "cannot read manifest blob {}: {error}",
            image.manifest_digest
        ))
    })?;
    let manifest_digest = client.manifest_put(
        &reference.whole(),
        &manifest_bytes,
        "application/vnd.oci.image.manifest.v1+json",
    )?;

    // Sign the manifest if a key was provided.
    if let Some(key) = signing_key {
        let sig = key.sign(manifest_digest.as_bytes());
        crate::signing::write_signature(store.root(), &image.manifest_digest, &sig)?;
    }

    if let Some(sender) = &progress {
        let _ = sender.send(PullProgress {
            status: format!("push: new with id {}", reference_key(reference)),
            layer: None,
            current: None,
            total: None,
        });
        let _ = sender.send(PullProgress {
            status: "Push complete".into(),
            layer: None,
            current: None,
            total: None,
        });
    }

    Ok(PushResult {
        reference: reference.whole(),
        manifest_digest,
        config_digest: image.config_digest,
        pushed_layers,
        total_layers: image.layers.len(),
    })
}

fn select_manifest<'a>(
    manifests: &'a [Descriptor],
    wanted: &str,
) -> Result<&'a Descriptor, VesselError> {
    if let Some(found) = manifests.iter().find(|descriptor| {
        descriptor
            .platform
            .as_ref()
            .is_some_and(|platform| format!("{}/{}", platform.os, platform.architecture) == wanted)
    }) {
        return Ok(found);
    }
    // A digest-only reference may point at a single-platform index without a
    // platform annotation; prefer the first linux entry if there is one.
    manifests
        .iter()
        .find(|descriptor| {
            descriptor
                .platform
                .as_ref()
                .is_some_and(|platform| platform.os == "linux")
        })
        .or_else(|| manifests.first())
        .ok_or_else(|| {
            VesselError::ImagePullFailed(format!("image index has no manifest for {wanted}"))
        })
}

pub(crate) fn layer_reader(
    path: &Path,
    media_type: &str,
) -> Result<Box<dyn Read + Send>, VesselError> {
    let file = File::open(path).map_err(|error| {
        VesselError::Filesystem(format!("cannot open layer {}: {error}", path.display()))
    })?;
    let media = media_type.to_ascii_lowercase();
    if media.contains("zstd") {
        let decoder = zstd::stream::read::Decoder::new(file).map_err(|error| {
            VesselError::ImagePullFailed(format!(
                "cannot start zstd decoder for {}: {error}",
                path.display()
            ))
        })?;
        Ok(Box::new(decoder))
    } else if media.contains("gzip") || media.contains("tar+gzip") {
        Ok(Box::new(GzDecoder::new(file)))
    } else {
        Ok(Box::new(file))
    }
}

/// Small helper used by `vessel run` and image inspect to show the effective
/// command without reimplementing Docker's merge rules in the CLI.
pub fn effective_command(
    image: &ImageConfig,
    cli_args: &[String],
    entrypoint_override: Option<&str>,
) -> Vec<String> {
    if let Some(entrypoint) = entrypoint_override {
        if !entrypoint.is_empty() {
            let mut command = vec![entrypoint.to_string()];
            command.extend(cli_args.iter().cloned());
            return command;
        }
        // `--entrypoint ""` clears the image entrypoint, so CLI args become
        // the command (or the image Cmd when no args were supplied).
        let mut command = cli_args.to_vec();
        if command.is_empty() {
            command.extend(image.cmd.clone().unwrap_or_default());
        }
        if command.is_empty() {
            command.push("/bin/sh".into());
        }
        return command;
    }
    let mut command = image.entrypoint.clone().unwrap_or_default();
    if !cli_args.is_empty() {
        command.extend(cli_args.iter().cloned());
    } else if let Some(cmd) = &image.cmd {
        command.extend(cmd.iter().cloned());
    }
    if command.is_empty() {
        command.push("/bin/sh".into());
    }
    command
}

/// Merges image `Env` entries with `KEY=VALUE` overrides. A bare `KEY` copies
/// the host value, matching Docker's `-e KEY` behaviour.
pub fn merged_env(image: &ImageConfig, overrides: &[String]) -> Result<Vec<String>, VesselError> {
    let mut values = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in image.env.iter().chain(overrides.iter()) {
        let key = entry.split_once('=').map(|(key, _)| key).unwrap_or(entry);
        let value = if entry.contains('=') {
            entry.clone()
        } else {
            match std::env::var(key) {
                Ok(value) => format!("{key}={value}"),
                Err(_) => {
                    return Err(VesselError::InvalidArgument(format!(
                        "environment variable {key} is not set on the host"
                    )))
                }
            }
        };
        if seen.insert(key.to_string()) {
            values.push(value);
        } else if let Some(existing) = values
            .iter_mut()
            .find(|item| item.split_once('=').map(|(name, _)| name).unwrap_or(item) == key)
        {
            *existing = value;
        }
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn config() -> ImageConfig {
        ImageConfig {
            entrypoint: Some(vec!["/docker-entrypoint.sh".into()]),
            cmd: Some(vec!["nginx".into(), "-g".into(), "daemon off;".into()]),
            ..Default::default()
        }
    }

    #[test]
    fn command_merge_matches_docker() {
        assert_eq!(
            effective_command(&config(), &[], None),
            vec!["/docker-entrypoint.sh", "nginx", "-g", "daemon off;"]
        );
        assert_eq!(
            effective_command(&config(), &["sh".into()], None),
            vec!["/docker-entrypoint.sh", "sh"]
        );
        assert_eq!(
            effective_command(&config(), &["sh".into()], Some("/bin/sh")),
            vec!["/bin/sh", "sh"]
        );
    }

    #[test]
    fn env_override_replaces_in_place() {
        let image = ImageConfig {
            env: vec!["A=1".into(), "B=2".into()],
            ..Default::default()
        };
        let merged = merged_env(&image, &["B=3".into(), "C=4".into()]).unwrap();
        assert_eq!(merged, vec!["A=1", "B=3", "C=4"]);
    }

    #[test]
    fn empty_entrypoint_clears_the_image_entrypoint() {
        assert_eq!(
            effective_command(&config(), &[], Some("")),
            vec!["nginx", "-g", "daemon off;"]
        );
        assert_eq!(
            effective_command(&config(), &["sh".into()], Some("")),
            vec!["sh"]
        );
    }

    #[test]
    fn zstd_layer_is_decoded_and_verified() {
        let source = temp_path("zstd-layer");
        let destination = temp_path("zstd-unpacked");
        let tar_bytes = {
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(5);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, "hello.txt", &b"hello"[..])
                .unwrap();
            builder.into_inner().unwrap()
        };
        let compressed = zstd::stream::encode_all(&tar_bytes[..], 3).unwrap();
        fs::write(&source, &compressed).unwrap();
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(&tar_bytes)));
        let reader = layer_reader(&source, "application/vnd.oci.image.layer.v1.tar+zstd").unwrap();
        unpack_diff(reader, &destination, None, &expected).unwrap();
        assert_eq!(fs::read(destination.join("hello.txt")).unwrap(), b"hello");
        let _ = fs::remove_file(&source);
        let _ = fs::remove_dir_all(&destination);
    }

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "vessel-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }
}
