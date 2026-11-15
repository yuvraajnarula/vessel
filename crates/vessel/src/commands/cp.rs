//! `vessel cp` - copy files between a container and the host.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use tar::{Archive, Builder, EntryType, Header};
use walkdir::WalkDir;

use vessel_core::paths;
use vessel_core::policy::{PolicyEngine, Principal};
use vessel_engine::PolicyEngine as EnginePolicyEngine;

use crate::client::Client;

/// Executes `vessel cp`.
pub fn execute(
    source: &str,
    dest: &str,
    archive: bool,
    follow_link: bool,
    json_output: bool,
) -> Result<i32> {
    // Parse source and dest to determine direction and paths
    let (container_id, container_path, host_path, to_container) = parse_cp_args(source, dest)?;

    // Resolve container
    let container = resolve_container(&container_id)?;
    let merged_path = paths::overlay_merged(&container.id);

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
    let decision = engine.check_cp(&principal, container.config.creator_uid);
    if let vessel_engine::policy::PolicyDecision::Deny { rule } = decision {
        engine.audit(&principal, "cp".to_string(), serde_json::json!({
            "container": &container_id,
            "to_container": to_container,
        }), &decision);
        bail!("policy denied: {}", rule);
    }
    engine.audit(&principal, "cp".to_string(), serde_json::json!({
        "container": &container_id,
        "to_container": to_container,
    }), &decision);

    if to_container {
        // Host -> Container
        copy_to_container(
            &merged_path,
            &container_path,
            &host_path,
            archive,
            follow_link,
            json_output,
        )?;
    } else {
        // Container -> Host
        copy_from_container(
            &merged_path,
            &container_path,
            &host_path,
            archive,
            follow_link,
            json_output,
        )?;
    }

    Ok(0)
}

fn parse_cp_args(source: &str, dest: &str) -> Result<(String, String, PathBuf, bool)> {
    // Format: [container:]path or path [container:]path
    let source_has_colon = source.contains(':');
    let dest_has_colon = dest.contains(':');

    if source_has_colon && dest_has_colon {
        bail!("cp: only one of source and dest can be a container path");
    }
    if !source_has_colon && !dest_has_colon {
        bail!(
            "cp: at least one of source and dest must be a container path (format: container:path)"
        );
    }

    if source_has_colon {
        // container -> host
        let (container_id, container_path) = source.split_once(':').unwrap();
        let host_path = PathBuf::from(dest);
        Ok((
            container_id.to_string(),
            container_path.to_string(),
            host_path,
            false,
        ))
    } else {
        // host -> container
        let (container_id, container_path) = dest.split_once(':').unwrap();
        let host_path = PathBuf::from(source);
        Ok((
            container_id.to_string(),
            container_path.to_string(),
            host_path,
            true,
        ))
    }
}

fn resolve_container(selector: &str) -> Result<vessel_core::config::Container> {
    let client = Client::new();
    let value = client.request("GET", &format!("/v1/containers/{selector}"), None)?;
    let container: vessel_core::config::Container =
        serde_json::from_value(value).context("daemon returned invalid container data")?;
    Ok(container)
}

fn copy_to_container(
    merged_path: &Path,
    container_path: &str,
    host_path: &Path,
    archive: bool,
    follow_link: bool,
    json_output: bool,
) -> Result<()> {
    let target_path = merged_path.join(container_path.strip_prefix('/').unwrap_or(container_path));

    if !host_path.exists() {
        bail!("source path {} does not exist", host_path.display());
    }

    // Create parent directories
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create parent directory {}", parent.display()))?;
    }

    if host_path.is_dir() {
        copy_dir_to_container(host_path, &target_path, archive, follow_link)?;
    } else {
        copy_file_to_container(host_path, &target_path, archive, follow_link)?;
    }

    if json_output {
        println!("{}", serde_json::json!({ "copied": true }));
    }
    Ok(())
}

fn copy_from_container(
    merged_path: &Path,
    container_path: &str,
    host_path: &Path,
    archive: bool,
    follow_link: bool,
    json_output: bool,
) -> Result<()> {
    let source_path = merged_path.join(container_path.strip_prefix('/').unwrap_or(container_path));

    if !source_path.exists() {
        bail!("container path {} does not exist", container_path);
    }

    // Create parent directories on host
    if let Some(parent) = host_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create parent directory {}", parent.display()))?;
    }

    if source_path.is_dir() {
        copy_dir_from_container(&source_path, host_path, archive, follow_link)?;
    } else {
        copy_file_from_container(&source_path, host_path, archive, follow_link)?;
    }

    if json_output {
        println!("{}", serde_json::json!({ "copied": true }));
    }
    Ok(())
}

fn copy_file_to_container(src: &Path, dst: &Path, archive: bool, follow_link: bool) -> Result<()> {
    let metadata = if follow_link {
        fs::metadata(src)?
    } else {
        fs::symlink_metadata(src)?
    };

    if metadata.is_symlink() && !follow_link {
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(target, dst)?;
        return Ok(());
    }

    let mut src_file = fs::File::open(src)?;
    let mut dst_file = fs::File::create(dst)?;

    io::copy(&mut src_file, &mut dst_file)?;

    if archive {
        let perms = fs::Permissions::from_mode(metadata.mode() & 0o7777);
        fs::set_permissions(dst, perms)?;
        // Note: ownership and timestamps require root/CAP_CHOWN which we don't assume
    }

    Ok(())
}

fn copy_file_from_container(
    src: &Path,
    dst: &Path,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let metadata = if follow_link {
        fs::metadata(src)?
    } else {
        fs::symlink_metadata(src)?
    };

    if metadata.is_symlink() && !follow_link {
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(target, dst)?;
        return Ok(());
    }

    let mut src_file = fs::File::open(src)?;
    let mut dst_file = fs::File::create(dst)?;

    io::copy(&mut src_file, &mut dst_file)?;

    if archive {
        let perms = fs::Permissions::from_mode(metadata.mode() & 0o7777);
        fs::set_permissions(dst, perms)?;
    }

    Ok(())
}

fn copy_dir_to_container(src: &Path, dst: &Path, archive: bool, follow_link: bool) -> Result<()> {
    // Use tar for efficient directory copy preserving attributes
    let mut archive_builder = Builder::new(Vec::new());
    add_dir_to_tar(&mut archive_builder, src, archive, follow_link)?;
    let data = archive_builder.into_inner()?;

    // Extract to destination
    let mut archive_reader = Archive::new(std::io::Cursor::new(data));
    archive_reader.unpack(dst)?;

    Ok(())
}

fn copy_dir_from_container(src: &Path, dst: &Path, archive: bool, follow_link: bool) -> Result<()> {
    // Use tar for efficient directory copy preserving attributes
    let mut archive_builder = Builder::new(Vec::new());
    add_dir_to_tar(&mut archive_builder, src, archive, follow_link)?;
    let data = archive_builder.into_inner()?;

    // Extract to destination
    let mut archive_reader = Archive::new(std::io::Cursor::new(data));
    archive_reader.unpack(dst)?;

    Ok(())
}

fn add_dir_to_tar<W: Write>(
    builder: &mut Builder<W>,
    dir: &Path,
    _archive: bool,
    follow_link: bool,
) -> Result<()> {
    let prefix = dir.file_name().unwrap_or_default();
    let prefix_path = PathBuf::from(prefix);
    for entry in WalkDir::new(dir).follow_links(follow_link) {
        let entry = entry?;
        let path = entry.path();
        let rel_path = path.strip_prefix(dir).unwrap();
        let tar_path = prefix_path.join(rel_path);

        let metadata = if follow_link {
            fs::metadata(path)?
        } else {
            fs::symlink_metadata(path)?
        };

        let mut header = Header::new_gnu();
        if metadata.is_symlink() && !follow_link {
            let target = fs::read_link(path)?;
            header.set_entry_type(EntryType::Symlink);
            header.set_link_name(&target)?;
        } else if metadata.is_dir() {
            header.set_entry_type(EntryType::Directory);
        } else if metadata.is_file() {
            header.set_entry_type(EntryType::Regular);
        } else {
            continue; // Skip other types
        }

        header.set_path(&tar_path)?;
        header.set_size(metadata.len());
        header.set_mode(metadata.mode() & 0o7777);
        header.set_mtime(metadata.mtime() as u64);

        if metadata.is_file() {
            builder.append(&header, fs::File::open(path)?)?;
        } else {
            builder.append(&header, std::io::empty())?;
        }
    }
    Ok(())
}
