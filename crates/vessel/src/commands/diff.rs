//! `vessel diff` - inspect changes to a container's filesystem.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use vessel_core::paths;
use vessel_core::policy::{PolicyEngine, Principal};
use vessel_engine::PolicyEngine as EnginePolicyEngine;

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
    // Resolve container
    let container = resolve_container(container_selector)?;

    // Policy check
    let engine = EnginePolicyEngine::global();
    let principal = Principal {
        uid: nix::unistd::Uid::current().as_raw(),
        gid: nix::unistd::Gid::current().as_raw(),
        profile: engine.config.resolve_profile(
            nix::unistd::Uid::current().as_raw(),
            nix::unistd::Gid::current().as_raw(),
        ).to_string(),
        on_behalf_of: None,
    };
    let decision = engine.check_diff(&principal, container.config.creator_uid);
    if let vessel_engine::policy::PolicyDecision::Deny { rule } = decision {
        engine.audit(&principal, "diff".to_string(), serde_json::json!({
            "container": container_selector,
        }), &decision);
        bail!("policy denied: {}", rule);
    }
    engine.audit(&principal, "diff".to_string(), serde_json::json!({
        "container": container_selector,
    }), &decision);

    // Get the overlay directories
    let upper_dir = paths::overlay_upper(&container.id);
    let lower_dir = container.config.overlay_lowerdir.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "container {} has no lower layer (not a storage-backed image)",
            container.name
        )
    })?;

    // Compute diff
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

    // Walk the upper directory to find added/modified files and whiteouts
    if upper.exists() {
        walk_upper(upper, lower, PathBuf::new(), &mut changes)?;
    }

    // Sort by path for consistent output
    changes.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(changes)
}

fn walk_upper(
    upper: &Path,
    lower: &Path,
    prefix: PathBuf,
    changes: &mut Vec<Change>,
) -> Result<()> {
    if !upper.exists() {
        return Ok(());
    }

    for entry in WalkDir::new(upper)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        let rel_path = path.strip_prefix(upper).unwrap_or(path);
        let full_path = prefix.join(rel_path);
        let path_str = full_path.to_string_lossy().to_string();

        let metadata = fs::symlink_metadata(path)?;

        // Check for whiteout files (deleted in lower)
        if is_whiteout(&metadata, path) {
            // This is a deletion marker
            let original_name = whiteout_name(path);
            let original_path = prefix.join(original_name);
            changes.push(Change {
                kind: ChangeType::Deleted,
                path: original_path.to_string_lossy().to_string(),
            });
            continue;
        }

        // Check if file exists in lower
        let lower_path = lower.join(rel_path);
        let exists_in_lower = lower_path.exists();

        if !exists_in_lower {
            // New file/directory
            changes.push(Change {
                kind: ChangeType::Added,
                path: path_str,
            });
        } else {
            // Check if modified
            let lower_metadata = fs::symlink_metadata(&lower_path)?;
            if metadata_is_different(&metadata, &lower_metadata, path, &lower_path) {
                changes.push(Change {
                    kind: ChangeType::Modified,
                    path: path_str,
                });
            }
        }
    }

    Ok(())
}

fn is_whiteout(metadata: &fs::Metadata, path: &Path) -> bool {
    // Whiteout files are character devices with major/minor 0/0
    // or special extended attributes
    if metadata.file_type().is_char_device() {
        let rdev = metadata.rdev();
        let major = libc::major(rdev);
        let minor = libc::minor(rdev);
        if major == 0 && minor == 0 {
            return true;
        }
    }
    // Also check for overlayfs whiteout xattr
    #[cfg(target_os = "linux")]
    {
        if let Ok(attrs) = xattr::list(path) {
            for attr in attrs {
                if attr.to_string_lossy().contains("trusted.overlay.opaque")
                    || attr.to_string_lossy().contains("trusted.overlay.redirect")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn whiteout_name(path: &Path) -> &std::ffi::OsStr {
    // Whiteout files are named like .wh.filename
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|s| s.strip_prefix(".wh."))
        .map(std::ffi::OsStr::new)
        .unwrap_or(path.file_name().unwrap())
}

fn metadata_is_different(a: &fs::Metadata, b: &fs::Metadata, path_a: &Path, path_b: &Path) -> bool {
    // Compare file type, size, mode, mtime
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
    // For symlinks, compare targets
    if a.file_type().is_symlink() {
        if let (Ok(target_a), Ok(target_b)) = (fs::read_link(path_a), fs::read_link(path_b)) {
            if target_a != target_b {
                return true;
            }
        }
    }
    false
}
