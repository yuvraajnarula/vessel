//! `vessel diff` - inspect changes to a container's filesystem.
//!
//! The upper layer is read directly (it is host-visible even while the
//! container runs), so diff needs no mount namespace. Rootless containers use
//! their rootless overlay paths.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use vessel_core::paths;
use vessel_core::policy::Principal;
use vessel_engine::PolicyEngine;

use crate::client::Client;

/// File change type for diff output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeType {
    /// File or directory was added.
    Added,
    /// File or directory was deleted (whiteout).
    Deleted,
    /// File or directory was modified.
    Modified,
}

/// A single filesystem change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub kind: ChangeType,
    pub path: String,
}

/// Executes `vessel diff`.
pub fn execute(container_selector: &str, json_output: bool) -> Result<i32> {
    let container = resolve_container(container_selector)?;

    let engine = PolicyEngine::global();
    let current_uid = nix::unistd::Uid::current().as_raw();
    let current_gid = nix::unistd::Gid::current().as_raw();
    let principal = Principal {
        uid: current_uid,
        gid: current_gid,
        profile: engine
            .resolve_profile_name(current_uid, current_gid)
            .to_string(),
        on_behalf_of: None,
    };
    let decision = engine.check_diff(&principal, container.config.creator_uid);
    if let vessel_engine::policy::PolicyDecision::Deny { ref rule } = decision {
        engine.audit(
            &principal,
            "diff".to_string(),
            serde_json::json!({ "container": container_selector }),
            &decision,
        );
        bail!("policy denied: {}", rule);
    }
    engine.audit(
        &principal,
        "diff".to_string(),
        serde_json::json!({ "container": container_selector }),
        &decision,
    );

    let rootless = container.config.rootless.unwrap_or(false);
    let upper_dir = paths::overlay_upper_for(&container.id, rootless);
    let lower_dir = container.config.overlay_lowerdir.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "container {} has no lower layer (not a storage-backed image)",
            container.name
        )
    })?;

    let changes = compute_diff(lower_dir, &upper_dir)?;

    if json_output {
        println!("{}", serde_json::to_string(&changes)?);
    } else {
        for change in changes {
            let kind_char = match change.kind {
                ChangeType::Added => 'A',
                ChangeType::Deleted => 'D',
                ChangeType::Modified => 'C',
            };
            println!("{}\t{}", kind_char, change.path);
        }
    }
    Ok(0)
}

fn resolve_container(selector: &str) -> Result<vessel_core::config::Container> {
    let client = Client::new();
    let value = client.request("GET", &format!("/v1/containers/{selector}"), None)?;
    let container: vessel_core::config::Container =
        serde_json::from_value(value).context("daemon returned invalid container data")?;
    Ok(container)
}

fn compute_diff(lower: &Path, upper: &Path) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    if !upper.is_dir() {
        return Ok(changes);
    }

    // min_depth(1) skips the upper directory itself, whose mtime changes on
    // every write and would otherwise show up as a spurious `C /`.
    for entry in WalkDir::new(upper)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .filter_map(|entry| entry.ok())
    {
        let path = entry.path();
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        let relative = path
            .strip_prefix(upper)
            .with_context(|| format!("cannot relativize {}", path.display()))?
            .to_path_buf();

        if is_whiteout(&metadata, path) {
            let deleted = relative
                .parent()
                .map(|parent| parent.join(whiteout_name(path)))
                .unwrap_or_else(|| PathBuf::from(whiteout_name(path)));
            changes.push(Change {
                kind: ChangeType::Deleted,
                path: display_path(&deleted),
            });
            continue;
        }

        if metadata.is_dir() && is_opaque_dir(path) {
            // An opaque upper directory hides every lower entry under it. Add
            // deletions for lower entries that the upper layer does not have;
            // entries present in both are reported by the normal comparison.
            let lower_dir = lower.join(&relative);
            if let Ok(entries) = fs::read_dir(&lower_dir) {
                for entry in entries.flatten() {
                    let child = relative.join(entry.file_name());
                    if fs::symlink_metadata(upper.join(&child)).is_err() {
                        changes.push(Change {
                            kind: ChangeType::Deleted,
                            path: display_path(&child),
                        });
                    }
                }
            }
        }

        let lower_path = lower.join(&relative);
        let lower_metadata = match fs::symlink_metadata(&lower_path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot inspect {}", lower_path.display()))
            }
        };
        match lower_metadata {
            None => changes.push(Change {
                kind: ChangeType::Added,
                path: display_path(&relative),
            }),
            Some(lower_metadata) => {
                if metadata_is_different(&metadata, &lower_metadata, path, &lower_path) {
                    changes.push(Change {
                        kind: ChangeType::Modified,
                        path: display_path(&relative),
                    });
                }
            }
        }
    }

    changes.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| format!("{:?}", left.kind).cmp(&format!("{:?}", right.kind)))
    });
    changes.dedup_by(|left, right| left.kind == right.kind && left.path == right.path);
    Ok(changes)
}

fn display_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text.starts_with('/') {
        text.into_owned()
    } else {
        format!("/{text}")
    }
}

fn is_whiteout(metadata: &fs::Metadata, path: &Path) -> bool {
    if metadata.file_type().is_char_device() {
        let device = metadata.rdev();
        if libc::major(device) == 0 && libc::minor(device) == 0 {
            return true;
        }
    }
    // OCI archive-style whiteouts use a `.wh.NAME` regular file. OverlayFS
    // itself uses the character device above, but accepting both keeps diff
    // useful for layers that were unpacked from a tar.
    metadata.is_file()
        && path
            .file_name()
            .and_then(OsStr::to_str)
            .map(|name| name.starts_with(".wh."))
            .unwrap_or(false)
}

fn is_opaque_dir(path: &Path) -> bool {
    xattr::get(path, "trusted.overlay.opaque")
        .ok()
        .flatten()
        .map(|value| value == b"y")
        .unwrap_or(false)
}

fn whiteout_name(path: &Path) -> OsString {
    let name = path.file_name().unwrap_or_default();
    match name.to_str().and_then(|name| name.strip_prefix(".wh.")) {
        Some(stripped) => OsString::from(stripped),
        None => name.to_os_string(),
    }
}

fn metadata_is_different(a: &fs::Metadata, b: &fs::Metadata, path_a: &Path, path_b: &Path) -> bool {
    if a.file_type() != b.file_type() {
        return true;
    }
    if a.len() != b.len() {
        return true;
    }
    if a.mode() != b.mode() {
        return true;
    }
    if a.mtime() != b.mtime() {
        return true;
    }
    if a.file_type().is_symlink() {
        match (fs::read_link(path_a), fs::read_link(path_b)) {
            (Ok(target_a), Ok(target_b)) => target_a != target_b,
            _ => true,
        }
    } else {
        false
    }
}
