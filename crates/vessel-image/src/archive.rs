//! OCI image archives and hand-made rootfs import.
//!
//! Save uses the OCI image layout (`oci-layout`, `index.json`, `blobs/`).
//! Load verifies every digest and reuses the same safe unpacker as registry
//! pulls. Import wraps a local directory in a single uncompressed layer.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use vessel_core::error::VesselError;
use vessel_core::paths;

use crate::pull::layer_reader;
use crate::reference::{normalize_reference, platform, reference_key};
use crate::registry::digest_of_file;
use crate::store::{chain_ids, ImageConfig, ImageRecord, ImageStore, LayerRecord};
use crate::unpack::unpack_diff;

#[derive(Debug, Deserialize)]
struct ArchiveIndex {
    #[serde(default)]
    manifests: Vec<ArchiveDescriptor>,
}

#[derive(Debug, Deserialize)]
struct ArchiveDescriptor {
    digest: String,
    #[serde(default)]
    annotations: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ManifestDoc {
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Option<Vec<Descriptor>>,
}

#[derive(Debug, Clone, Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
}

#[derive(Debug, Deserialize)]
struct ConfigDoc {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    config: DockerConfig,
    rootfs: Rootfs,
}

#[derive(Debug, Default, Deserialize)]
struct DockerConfig {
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

pub fn save(store: &ImageStore, image: &ImageRecord, output: &Path) -> Result<(), VesselError> {
    save_many(store, std::slice::from_ref(image), output)
}

pub fn save_many(
    store: &ImageStore,
    images: &[ImageRecord],
    output: &Path,
) -> Result<(), VesselError> {
    let mut blobs = BTreeSet::new();
    let mut manifests = Vec::with_capacity(images.len());
    for image in images {
        let manifest = fs::read(store.blob_path(&image.manifest_digest)?)?;
        blobs.insert(image.manifest_digest.clone());
        blobs.insert(image.config_digest.clone());
        for layer in &image.layers {
            blobs.insert(layer.digest.clone());
        }
        manifests.push(json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": image.manifest_digest,
            "size": manifest.len(),
            "annotations": { "org.opencontainers.image.ref.name": image.reference }
        }));
    }

    let index = json!({
        "schemaVersion": 2,
        "manifests": manifests
    });
    let index_bytes = serde_json::to_vec_pretty(&index)
        .map_err(|error| VesselError::Internal(format!("cannot encode index: {error}")))?;
    let layout = json!({"imageLayoutVersion":"1.0.0"});
    let layout_bytes = serde_json::to_vec(&layout)
        .map_err(|error| VesselError::Internal(format!("cannot encode layout: {error}")))?;

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = File::create(output)?;
    let mut builder = tar::Builder::new(file);
    append_bytes(&mut builder, "oci-layout", &layout_bytes)?;
    append_bytes(&mut builder, "index.json", &index_bytes)?;
    for digest in blobs {
        let path = store.blob_path(&digest)?;
        let hex = paths::digest_hex(&digest)?;
        builder.append_path_with_name(&path, format!("blobs/sha256/{hex}"))?;
    }
    builder.finish()?;
    Ok(())
}

pub fn load(store: &ImageStore, input: &Path) -> Result<Vec<String>, VesselError> {
    let archive_digest = digest_of_file(input)?;
    let temp = paths::data_root().join(format!(".archive-load-{}", std::process::id()));
    if temp.exists() {
        fs::remove_dir_all(&temp)?;
    }
    let mut file = File::open(input)?;
    unpack_diff(&mut file, &temp, None, &archive_digest)?;

    let index_path = temp.join("index.json");
    let index: ArchiveIndex = serde_json::from_slice(&fs::read(&index_path).map_err(|error| {
        VesselError::ImagePullFailed(format!(
            "archive has no usable index.json ({}): {error}",
            index_path.display()
        ))
    })?)
    .map_err(|error| VesselError::ImagePullFailed(format!("invalid archive index: {error}")))?;

    let mut loaded = Vec::new();
    for descriptor in index.manifests {
        let manifest_bytes = read_archive_blob(&temp, &descriptor.digest)?;
        let manifest_digest = digest_bytes(&manifest_bytes);
        if manifest_digest != descriptor.digest {
            return Err(VesselError::ImagePullFailed(format!(
                "archive manifest digest mismatch: expected {}, got {manifest_digest}",
                descriptor.digest
            )));
        }
        let manifest: ManifestDoc = serde_json::from_slice(&manifest_bytes).map_err(|error| {
            VesselError::ImagePullFailed(format!("invalid archive manifest: {error}"))
        })?;
        let config_descriptor = manifest
            .config
            .ok_or_else(|| VesselError::ImagePullFailed("archive manifest has no config".into()))?;
        let layer_descriptors = manifest
            .layers
            .ok_or_else(|| VesselError::ImagePullFailed("archive manifest has no layers".into()))?;
        let config_bytes = read_archive_blob(&temp, &config_descriptor.digest)?;
        let config: ConfigDoc = serde_json::from_slice(&config_bytes).map_err(|error| {
            VesselError::ImagePullFailed(format!("invalid archive config: {error}"))
        })?;
        if config.rootfs.diff_ids.len() != layer_descriptors.len() {
            return Err(VesselError::ImagePullFailed(
                "archive diffID count does not match layers".into(),
            ));
        }
        let chains = chain_ids(&config.rootfs.diff_ids)?;
        store.store_blob(&manifest_digest, &manifest_bytes)?;
        store.store_blob(&config_descriptor.digest, &config_bytes)?;
        let mut previous = None;
        let mut layers = Vec::new();
        for (descriptor, (diff_id, chain_id)) in layer_descriptors
            .iter()
            .zip(config.rootfs.diff_ids.iter().zip(chains.iter()))
        {
            let blob_bytes = read_archive_blob(&temp, &descriptor.digest)?;
            let actual = digest_bytes(&blob_bytes);
            if actual != descriptor.digest {
                return Err(VesselError::ImagePullFailed(format!(
                    "archive layer digest mismatch: expected {}, got {actual}",
                    descriptor.digest
                )));
            }
            store.store_blob(&descriptor.digest, &blob_bytes)?;
            let final_dir = store.layer_path(chain_id)?;
            if !final_dir.is_dir() {
                let blob_path = store.blob_path(&descriptor.digest)?;
                let reader = layer_reader(&blob_path, &descriptor.media_type)?;
                let temp_layer = paths::layers_dir().join(format!(
                    ".tmp-{}-archive-{}",
                    paths::digest_hex(chain_id)?,
                    std::process::id()
                ));
                if temp_layer.exists() {
                    fs::remove_dir_all(&temp_layer)?;
                }
                if let Err(error) = unpack_diff(reader, &temp_layer, previous.as_deref(), diff_id) {
                    let _ = fs::remove_dir_all(&temp_layer);
                    return Err(error);
                }
                fs::rename(&temp_layer, &final_dir)?;
            }
            previous = Some(final_dir);
            layers.push(LayerRecord {
                digest: descriptor.digest.clone(),
                diff_id: diff_id.clone(),
                chain_id: chain_id.clone(),
                size: blob_bytes.len() as u64,
                media_type: descriptor.media_type.clone(),
            });
        }
        let reference = descriptor
            .annotations
            .get("org.opencontainers.image.ref.name")
            .cloned()
            .unwrap_or_else(|| manifest_digest.clone());
        let record = ImageRecord {
            schema_version: 1,
            reference: reference.clone(),
            manifest_digest: manifest_digest.clone(),
            config_digest: config_descriptor.digest.clone(),
            platform: format!(
                "{}/{}",
                if config.os.is_empty() {
                    "linux"
                } else {
                    &config.os
                },
                if config.architecture.is_empty() {
                    platform()
                } else {
                    &config.architecture
                }
            ),
            size: layers.iter().map(|layer| layer.size).sum(),
            layers,
            config: ImageConfig {
                entrypoint: config.config.entrypoint,
                cmd: config.config.cmd,
                env: config.config.env,
                working_dir: config.config.working_dir,
                user: config.config.user,
                architecture: config.architecture,
                os: config.os,
                created: config.created,
            },
        };
        store.save_record(&record)?;
        if reference != manifest_digest {
            store.tag(&reference, &manifest_digest)?;
        }
        loaded.push(reference);
    }
    let _ = fs::remove_dir_all(&temp);
    Ok(loaded)
}

pub fn import(
    store: &ImageStore,
    directory: &Path,
    reference: &str,
) -> Result<ImageRecord, VesselError> {
    if !directory.is_dir() {
        return Err(VesselError::InvalidArgument(format!(
            "import source {} is not a directory",
            directory.display()
        )));
    }
    let reference = normalize_reference(reference)?;
    let temp = paths::data_root().join(format!(".import-{}.tar", std::process::id()));
    let file = File::create(&temp)?;
    let mut builder = tar::Builder::new(file);
    append_tree(&mut builder, directory)?;
    builder.finish()?;
    drop(builder);

    let diff_id = digest_of_file(&temp)?;
    let layer_size = fs::metadata(&temp)?.len();
    let layer_blob = store.blob_path(&diff_id)?;
    if !layer_blob.is_file() {
        fs::copy(&temp, &layer_blob)?;
    }
    let layer_dir = store.layer_path(&diff_id)?;
    if !layer_dir.is_dir() {
        let temp_layer = paths::layers_dir().join(format!(
            ".tmp-{}-import-{}",
            paths::digest_hex(&diff_id)?,
            std::process::id()
        ));
        if temp_layer.exists() {
            fs::remove_dir_all(&temp_layer)?;
        }
        let reader = File::open(&temp)?;
        if let Err(error) = unpack_diff(reader, &temp_layer, None, &diff_id) {
            let _ = fs::remove_dir_all(&temp_layer);
            return Err(error);
        }
        fs::rename(&temp_layer, &layer_dir)?;
    }
    let _ = fs::remove_file(&temp);

    let config = json!({
        "architecture": platform(),
        "os": "linux",
        "rootfs": { "type": "layers", "diff_ids": [diff_id] },
        "config": {}
    });
    let config_bytes = serde_json::to_vec(&config)
        .map_err(|error| VesselError::Internal(format!("cannot encode config: {error}")))?;
    let config_digest = digest_bytes(&config_bytes);
    store.store_blob(&config_digest, &config_bytes)?;
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_bytes.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": diff_id,
            "size": layer_size
        }]
    });
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|error| VesselError::Internal(format!("cannot encode manifest: {error}")))?;
    let manifest_digest = digest_bytes(&manifest_bytes);
    store.store_blob(&manifest_digest, &manifest_bytes)?;

    let record = ImageRecord {
        schema_version: 1,
        reference: reference_key(&reference),
        manifest_digest: manifest_digest.clone(),
        config_digest,
        platform: format!("linux/{}", platform()),
        size: layer_size,
        layers: vec![LayerRecord {
            digest: diff_id.clone(),
            diff_id: diff_id.clone(),
            chain_id: diff_id,
            size: layer_size,
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
        }],
        config: ImageConfig {
            architecture: platform().into(),
            os: "linux".into(),
            ..Default::default()
        },
    };
    store.save_record(&record)?;
    store.tag(&reference.whole(), &manifest_digest)?;
    Ok(record)
}

fn read_archive_blob(root: &Path, digest: &str) -> Result<Vec<u8>, VesselError> {
    let hex = paths::digest_hex(digest)?;
    let path = root.join("blobs/sha256").join(hex);
    fs::read(&path).map_err(|error| {
        VesselError::ImagePullFailed(format!(
            "archive is missing blob {digest} at {}: {error}",
            path.display()
        ))
    })
}

/// Archives a local directory without following symlinks. Hand-extracted
/// rootfs trees commonly contain absolute symlinks and FIFOs; following a link
/// would archive host files, and a broken link would abort the import.
fn append_tree<W: Write>(builder: &mut tar::Builder<W>, root: &Path) -> Result<(), VesselError> {
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        let entries = fs::read_dir(&directory).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read import directory {}: {error}",
                directory.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot read an entry in {}: {error}",
                    directory.display()
                ))
            })?;
            let path = entry.path();
            let relative = match path.strip_prefix(root) {
                Ok(relative) => relative,
                Err(_) => {
                    return Err(VesselError::Filesystem(format!(
                        "import path {} escaped {}",
                        path.display(),
                        root.display()
                    )))
                }
            };
            let metadata = fs::symlink_metadata(&path).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot inspect import path {}: {error}",
                    path.display()
                ))
            })?;
            let file_type = metadata.file_type();
            if file_type.is_dir() {
                append_metadata(
                    builder,
                    &path,
                    relative,
                    &metadata,
                    tar::EntryType::Directory,
                    None,
                )?;
                directories.push(path);
            } else if file_type.is_file() {
                append_metadata(
                    builder,
                    &path,
                    relative,
                    &metadata,
                    tar::EntryType::Regular,
                    None,
                )?;
            } else if file_type.is_symlink() {
                let target = fs::read_link(&path).map_err(|error| {
                    VesselError::Filesystem(format!(
                        "cannot read symlink {}: {error}",
                        path.display()
                    ))
                })?;
                append_metadata(
                    builder,
                    &path,
                    relative,
                    &metadata,
                    tar::EntryType::Symlink,
                    Some(target.as_path()),
                )?;
            } else {
                tracing::warn!(
                    path = %path.display(),
                    "skipping special file during image import"
                );
            }
        }
    }
    Ok(())
}

fn append_metadata<W: Write>(
    builder: &mut tar::Builder<W>,
    source: &Path,
    name: &Path,
    metadata: &fs::Metadata,
    entry_type: tar::EntryType,
    link: Option<&Path>,
) -> Result<(), VesselError> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_mode(metadata.permissions().mode() & 0o7777);
    header.set_uid(metadata.uid() as u64);
    header.set_gid(metadata.gid() as u64);
    header.set_mtime(metadata.mtime().max(0) as u64);
    if let Some(link) = link {
        header.set_link_name(link).map_err(|error| {
            VesselError::Filesystem(format!(
                "invalid symlink target for {}: {error}",
                source.display()
            ))
        })?;
    }
    if entry_type == tar::EntryType::Regular {
        header.set_size(metadata.len());
        header.set_cksum();
        let mut file = File::open(source)?;
        builder.append_data(&mut header, name, &mut file)?;
    } else {
        header.set_size(0);
        header.set_cksum();
        builder.append_data(&mut header, name, io::empty())?;
    }
    Ok(())
}

fn append_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    name: &str,
    bytes: &[u8],
) -> Result<(), VesselError> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    builder.append_data(&mut header, name, bytes)?;
    Ok(())
}

fn digest_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_canonical() {
        assert_eq!(
            digest_bytes(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
