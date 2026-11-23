//! Content-addressed blob store, unpacked layer snapshots and the image index.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vessel_core::error::VesselError;
use vessel_core::paths;

use crate::reference::{normalize_reference, reference_key};

const RECORD_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<Vec<String>>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

impl Default for ImageConfig {
    fn default() -> Self {
        ImageConfig {
            entrypoint: None,
            cmd: None,
            env: Vec::new(),
            working_dir: None,
            user: None,
            architecture: crate::reference::platform().to_string(),
            os: "linux".to_string(),
            created: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerRecord {
    pub digest: String,
    pub diff_id: String,
    pub chain_id: String,
    pub size: u64,
    #[serde(default)]
    pub media_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageRecord {
    #[serde(default = "record_schema")]
    pub schema_version: u32,
    pub reference: String,
    pub manifest_digest: String,
    pub config_digest: String,
    pub platform: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub layers: Vec<LayerRecord>,
    pub config: ImageConfig,
}

fn record_schema() -> u32 {
    RECORD_SCHEMA
}

impl ImageRecord {
    pub fn layer_path(&self) -> Result<PathBuf, VesselError> {
        self.layer_path_for(false)
    }

    /// Rootless-aware layer path. The rootless store lives under the per-user
    /// data root, so the unpacked layer snapshot must be resolved there too.
    pub fn layer_path_for(&self, rootless: bool) -> Result<PathBuf, VesselError> {
        let last = self.layers.last().ok_or_else(|| {
            VesselError::ImagePullFailed(format!("image {} has no layers", self.reference))
        })?;
        paths::layer_dir_for(&last.chain_id, rootless)
    }

    pub fn all_layer_paths(&self) -> Result<Vec<PathBuf>, VesselError> {
        self.all_layer_paths_for(false)
    }

    pub fn all_layer_paths_for(&self, rootless: bool) -> Result<Vec<PathBuf>, VesselError> {
        self.layers
            .iter()
            .map(|layer| paths::layer_dir_for(&layer.chain_id, rootless))
            .collect()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ImageIndex {
    #[serde(default)]
    images: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ImageStore {
    root: PathBuf,
}

impl ImageStore {
    /// Opens a content-addressed store rooted at `root`, creating the
    /// directories it needs (content blobs, layer snapshots and image records).
    pub fn open(root: PathBuf) -> Result<Self, VesselError> {
        for directory in [
            root.join("content").join("sha256"),
            root.join("layers"),
            root.join("images").join("records"),
        ] {
            fs::create_dir_all(&directory).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create image store directory {}: {error}",
                    directory.display()
                ))
            })?;
        }
        let store = ImageStore { root };
        store.load_index()?;
        Ok(store)
    }

    /// Opens the default (rootful) data root.
    pub fn open_default() -> Result<Self, VesselError> {
        ImageStore::open(paths::data_root())
    }

    /// Opens the rootless data root (`$XDG_DATA_HOME/vessel`).
    pub fn open_rootless() -> Result<Self, VesselError> {
        ImageStore::open(paths::rootless_data_root())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn resolve(&self, input: &str) -> Result<ImageRecord, VesselError> {
        let reference = normalize_reference(input)?;
        let key = reference_key(&reference);
        let index = self.load_index()?;
        if let Some(digest) = index.images.get(&key) {
            return self.record_by_digest(digest);
        }
        if let Some(digest) = reference.digest() {
            let wanted = digest.to_string();
            return self
                .all_records()?
                .into_iter()
                .find(|record| record.manifest_digest == wanted)
                .ok_or_else(|| {
                    VesselError::ImageNotFound(format!("{input} (no image with that digest)"))
                });
        }
        Err(VesselError::ImageNotFound(format!(
            "{input} (run `vessel pull {input}` first)"
        )))
    }

    /// Like [`resolve`], but accepts a hand-extracted rootfs as a fallback so
    /// tag/remove work for images that were never pulled into the content
    /// store (the root, security and OCI suites still use `vessel import`).
    pub fn resolve_or_handextracted(&self, input: &str) -> Result<ImageRecord, VesselError> {
        match self.resolve(input) {
            Ok(record) => Ok(record),
            Err(VesselError::ImageNotFound(_)) => {
                let reference = normalize_reference(input)?;
                let key = reference_key(&reference);
                // A hand-extracted rootfs has no content digest; synthesize a
                // stable one from the reference so tag/remove round-trip.
                let digest = format!("sha256:{}", sha256_hex(key.as_bytes()));
                Ok(ImageRecord {
                    schema_version: RECORD_SCHEMA,
                    reference: reference.to_string(),
                    manifest_digest: digest,
                    config_digest: String::new(),
                    platform: "linux/amd64".to_string(),
                    size: 0,
                    layers: Vec::new(),
                    config: ImageConfig::default(),
                })
            }
            Err(error) => Err(error),
        }
    }

    pub fn list(&self) -> Result<Vec<ImageRecord>, VesselError> {
        let mut records = self.all_records()?;
        records.sort_by(|left, right| left.reference.cmp(&right.reference));
        Ok(records)
    }

    pub fn tags(&self) -> Result<BTreeMap<String, String>, VesselError> {
        Ok(self.load_index()?.images)
    }

    pub fn save_record(&self, record: &ImageRecord) -> Result<(), VesselError> {
        let path = self.record_path(&record.manifest_digest)?;
        let bytes = serde_json::to_vec_pretty(record).map_err(|error| {
            VesselError::Internal(format!("cannot encode image record: {error}"))
        })?;
        write_atomic(&path, &bytes)
    }

    pub fn tag(&self, reference: &str, digest: &str) -> Result<(), VesselError> {
        let reference = normalize_reference(reference)?;
        let key = reference_key(&reference);
        let mut index = self.load_index()?;
        index.images.insert(key, digest.to_string());
        self.save_index(&index)
    }

    /// Removes one tag. The record and layer snapshots are deleted only when no
    /// other tag references the same manifest. A hand-extracted rootfs (no
    /// record file) is removed by deleting its rootfs directory.
    pub fn remove(&self, input: &str) -> Result<Option<ImageRecord>, VesselError> {
        let reference = normalize_reference(input)?;
        let key = reference_key(&reference);
        let mut index = self.load_index()?;
        let Some(digest) = index.images.remove(&key) else {
            return Err(VesselError::ImageNotFound(format!(
                "{input} (no such image)"
            )));
        };
        let still_referenced = index.images.values().any(|value| value == &digest);
        self.save_index(&index)?;
        if still_referenced {
            return Ok(None);
        }
        match self.record_by_digest(&digest) {
            Ok(record) => {
                if let Ok(path) = self.record_path(&digest) {
                    let _ = fs::remove_file(path);
                }
                self.remove_unreferenced_layers(&record.layers)?;
                Ok(Some(record))
            }
            Err(VesselError::ImageNotFound(_)) => {
                // Hand-extracted rootfs: nothing to remove from the content
                // store, but the rootfs directory may still exist.
                let rootfs = self
                    .root
                    .join("images")
                    .join(paths::digest_hex(&digest)?)
                    .join("rootfs");
                if rootfs.is_dir() {
                    let _ = fs::remove_dir_all(&rootfs);
                }
                Ok(Some(ImageRecord {
                    schema_version: RECORD_SCHEMA,
                    reference: reference.to_string(),
                    manifest_digest: digest,
                    config_digest: String::new(),
                    platform: "linux/amd64".to_string(),
                    size: 0,
                    layers: Vec::new(),
                    config: ImageConfig::default(),
                }))
            }
            Err(error) => Err(error),
        }
    }

    pub fn prune(&self) -> Result<Vec<String>, VesselError> {
        let index = self.load_index()?;
        let referenced: BTreeSet<&String> = index.images.values().collect();
        let mut removed = Vec::new();
        let mut removed_layers = Vec::new();
        for record in self.all_records()? {
            if referenced.contains(&record.manifest_digest) {
                continue;
            }
            removed.push(record.reference.clone());
            if let Ok(path) = self.record_path(&record.manifest_digest) {
                let _ = fs::remove_file(path);
            }
            removed_layers.extend(record.layers);
        }
        self.remove_unreferenced_layers(&removed_layers)?;
        Ok(removed)
    }

    pub fn record_by_digest(&self, digest: &str) -> Result<ImageRecord, VesselError> {
        let path = self.record_path(digest)?;
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
                VesselError::Filesystem(format!("invalid image record {}: {error}", path.display()))
            }),
            Err(_) => {
                // Hand-extracted rootfs: no record file, but the tag index
                // may still point at this digest. Synthesize a record so
                // inspect/remove round-trip against the same digest; the
                // caller is responsible for removing the rootfs by name.
                let reference = self
                    .load_index()?
                    .images
                    .iter()
                    .find(|(_, stored)| *stored == digest)
                    .map(|(reference, _)| reference.clone())
                    .unwrap_or_default();
                let reference = if reference.is_empty() {
                    digest.to_string()
                } else {
                    reference
                };
                Ok(ImageRecord {
                    schema_version: RECORD_SCHEMA,
                    reference,
                    manifest_digest: digest.to_string(),
                    config_digest: String::new(),
                    platform: "linux/amd64".to_string(),
                    size: 0,
                    layers: Vec::new(),
                    config: ImageConfig::default(),
                })
            }
        }
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf, VesselError> {
        let hex = paths::digest_hex(digest)?;
        Ok(self.root.join("content").join("sha256").join(hex))
    }

    pub fn layer_path(&self, chain_id: &str) -> Result<PathBuf, VesselError> {
        let hex = paths::digest_hex(chain_id)?;
        Ok(self.root.join("layers").join(hex))
    }

    pub fn blob_exists(&self, digest: &str) -> bool {
        self.blob_path(digest)
            .map(|path| path.is_file())
            .unwrap_or(false)
    }

    pub fn layer_exists(&self, chain_id: &str) -> bool {
        self.layer_path(chain_id)
            .map(|path| path.is_dir())
            .unwrap_or(false)
    }

    pub fn store_blob(&self, digest: &str, bytes: &[u8]) -> Result<PathBuf, VesselError> {
        let path = self.blob_path(digest)?;
        if path.is_file() {
            return Ok(path);
        }
        write_atomic(&path, bytes)?;
        Ok(path)
    }

    /// Creates all overlay directories for a container. They live under the
    /// container state directory so `rm` removes them with the record.
    pub fn prepare_overlay(&self, id: &str) -> Result<PathBuf, VesselError> {
        let overlay = self.root.join("containers").join(id).join("overlay");
        for directory in [
            overlay.join("upper"),
            overlay.join("work"),
            overlay.join("merged"),
        ] {
            fs::create_dir_all(&directory).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create overlay directory {}: {error}",
                    directory.display()
                ))
            })?;
        }
        Ok(overlay.join("merged"))
    }

    /// Deletes layer snapshots that no remaining image record references. Two
    /// images can share a base chain, so deleting every layer of a removed
    /// record would corrupt the other image.
    pub fn remove_unreferenced_layers(
        &self,
        candidates: &[LayerRecord],
    ) -> Result<(), VesselError> {
        let referenced: BTreeSet<String> = self
            .all_records()?
            .into_iter()
            .flat_map(|record| record.layers.into_iter().map(|layer| layer.chain_id))
            .collect();
        let mut attempted = BTreeSet::new();
        for layer in candidates {
            if referenced.contains(&layer.chain_id) || !attempted.insert(&layer.chain_id) {
                continue;
            }
            if let Ok(path) = paths::layer_dir(&layer.chain_id) {
                if path.is_dir() {
                    fs::remove_dir_all(&path).map_err(|error| {
                        VesselError::Filesystem(format!(
                            "cannot remove layer {}: {error}",
                            path.display()
                        ))
                    })?;
                }
            }
        }
        Ok(())
    }

    pub fn record_path(&self, digest: &str) -> Result<PathBuf, VesselError> {
        let hex = paths::digest_hex(digest)?;
        Ok(self
            .root
            .join("images")
            .join("records")
            .join(format!("{hex}.json")))
    }

    pub fn all_records(&self) -> Result<Vec<ImageRecord>, VesselError> {
        let mut records = Vec::new();
        let directory = self.root.join("images").join("records");
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(records),
            Err(error) => {
                return Err(VesselError::Filesystem(format!(
                    "cannot read image records {}: {error}",
                    directory.display()
                )))
            }
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path)?;
            match serde_json::from_slice::<ImageRecord>(&bytes) {
                Ok(record) => records.push(record),
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "ignoring invalid image record");
                }
            }
        }
        Ok(records)
    }

    fn load_index(&self) -> Result<ImageIndex, VesselError> {
        let path = self.root.join("images").join("index.json");
        if !path.is_file() {
            return Ok(ImageIndex::default());
        }
        let bytes = fs::read(&path).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read image index {}: {error}",
                path.display()
            ))
        })?;
        serde_json::from_slice(&bytes).map_err(|error| {
            VesselError::Filesystem(format!("invalid image index {}: {error}", path.display()))
        })
    }

    fn save_index(&self, index: &ImageIndex) -> Result<(), VesselError> {
        let bytes = serde_json::to_vec_pretty(index).map_err(|error| {
            VesselError::Internal(format!("cannot encode image index: {error}"))
        })?;
        write_atomic(&self.root.join("images").join("index.json"), &bytes)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Docker's chain ID: the first diffID, then
/// `sha256(previous_chain_id + " " + diff_id)`.
pub fn chain_ids(diff_ids: &[String]) -> Result<Vec<String>, VesselError> {
    let mut chains = Vec::with_capacity(diff_ids.len());
    let mut previous: Option<String> = None;
    for diff_id in diff_ids {
        paths::digest_hex(diff_id)?;
        let chain = match &previous {
            None => diff_id.clone(),
            Some(previous) => {
                let mut hasher = Sha256::new();
                hasher.update(previous.as_bytes());
                hasher.update(b" ");
                hasher.update(diff_id.as_bytes());
                format!("sha256:{}", hex::encode(hasher.finalize()))
            }
        };
        chains.push(chain.clone());
        previous = Some(chain);
    }
    Ok(chains)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), VesselError> {
    let parent = path.parent().ok_or_else(|| {
        VesselError::Filesystem(format!("path {} has no parent directory", path.display()))
    })?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("vessel"),
        std::process::id()
    ));
    let mut file = fs::File::create(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temp, path)?;
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_id_matches_docker_algorithm() {
        let first = format!("sha256:{}", "a".repeat(64));
        let second = format!("sha256:{}", "b".repeat(64));
        let chains = chain_ids(&[first.clone(), second.clone()]).unwrap();
        assert_eq!(chains[0], first);
        let mut hasher = Sha256::new();
        hasher.update(format!("{first} {second}").as_bytes());
        assert_eq!(
            chains[1],
            format!("sha256:{}", hex::encode(hasher.finalize()))
        );
    }

    #[test]
    fn invalid_digest_is_rejected() {
        assert!(chain_ids(&["sha256:nothex".into()]).is_err());
    }
}
