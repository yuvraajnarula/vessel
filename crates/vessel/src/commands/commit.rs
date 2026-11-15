//! `vessel commit` - create an image from a container's changes.

use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};
use walkdir::WalkDir;

use vessel_core::config::ContainerConfig;
use vessel_core::paths;
use vessel_core::policy::{PolicyEngine, Principal};
use vessel_engine::PolicyEngine as EnginePolicyEngine;
use vessel_image::store::{ImageConfig, ImageRecord, ImageStore, LayerRecord};

use crate::client::Client;

/// Executes `vessel commit`.
pub fn execute(
    container_selector: &str,
    reference: Option<String>,
    author: Option<String>,
    message: Option<String>,
    changes: &[String],
    pause: bool,
    json_output: bool,
) -> Result<i32> {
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
    let decision = engine.check_commit(&principal, container.config.creator_uid);
    if let vessel_engine::policy::PolicyDecision::Deny { rule } = decision {
        engine.audit(&principal, "commit".to_string(), serde_json::json!({
            "container": container_selector,
        }), &decision);
        bail!("policy denied: {}", rule);
    }
    engine.audit(&principal, "commit".to_string(), serde_json::json!({
        "container": container_selector,
    }), &decision);

    // Get container config and state
    let config = &container.config;

    // Pause container if requested and running
    let was_running = config_restart_if_needed(&container, pause)?;

    // Get the overlay upper directory (writable layer)
    let upper_dir = paths::overlay_upper(&container.id);
    if !upper_dir.exists() {
        bail!(
            "container {} has no writable layer (overlay upper)",
            container.name
        );
    }

    // Create a new layer from the upper directory
    let layer_digest = create_layer_from_upper(&upper_dir)?;

    // Build the new image config based on container config
    let image_config = build_image_config(config, author, message, changes)?;

    // Create the image record
    let image_record = create_image_record(&container, &layer_digest, &image_config)?;

    // Save to image store
    let image_store = ImageStore::open_default()?;
    image_store.save_record(&image_record)?;

    // Tag if reference provided
    let reference_clone = reference.clone();
    if let Some(ref_str) = reference {
        image_store.tag(&ref_str, &image_record.manifest_digest)?;
    }

    // Resume container if it was paused
    if was_running {
        resume_container(&container.id)?;
    }

    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "id": image_record.manifest_digest,
                "reference": reference_clone.unwrap_or_else(|| image_record.reference.clone()),
            })
        );
    } else {
        println!("{}", image_record.manifest_digest);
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

fn config_restart_if_needed(
    container: &vessel_core::config::Container,
    pause: bool,
) -> Result<bool> {
    if !pause || container.state.status != vessel_core::config::ContainerStatus::Running {
        return Ok(false);
    }

    let client = Client::new();
    client.request(
        "POST",
        &format!("/v1/containers/{}/pause", container.id),
        None,
    )?;
    Ok(true)
}

fn resume_container(container_id: &str) -> Result<()> {
    let client = Client::new();
    client.request(
        "POST",
        &format!("/v1/containers/{}/unpause", container_id),
        None,
    )?;
    Ok(())
}

fn create_layer_from_upper(upper_dir: &Path) -> Result<String> {
    // Create a tar archive of the upper directory
    let mut archive_data = Vec::new();
    {
        let mut builder = Builder::new(&mut archive_data);
        add_dir_to_tar(&mut builder, upper_dir, false)?;
        builder.finish()?;
    }

    // Compute SHA256 of the tar data
    let mut hasher = Sha256::new();
    hasher.update(&archive_data);
    let digest = format!("sha256:{}", hex::encode(hasher.finalize()));

    // Store the blob in the content store
    let image_store = ImageStore::open_default()?;
    image_store.store_blob(&digest, &archive_data)?;

    Ok(digest)
}

fn build_image_config(
    config: &ContainerConfig,
    author: Option<String>,
    _message: Option<String>,
    changes: &[String],
) -> Result<ImageConfig> {
    let mut image_config = ImageConfig {
        entrypoint: if config.command.is_empty() {
            None
        } else {
            Some(config.command.clone())
        },
        cmd: if config.command.is_empty() {
            None
        } else {
            Some(config.command.clone())
        },
        env: config.env.clone(),
        working_dir: config.working_dir.clone(),
        user: config.user.clone(),
        architecture: "amd64".to_string(), // TODO: detect
        os: "linux".to_string(),
        created: Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string(),
        ),
    };

    // Apply changes (Dockerfile instructions)
    for change in changes {
        apply_change(&mut image_config, change)?;
    }

    if let Some(author) = author {
        image_config.env.push(format!("AUTHOR={author}"));
    }

    Ok(image_config)
}

fn apply_change(image_config: &mut ImageConfig, change: &str) -> Result<()> {
    let parts: Vec<&str> = change.splitn(2, '=').collect();
    if parts.len() != 2 {
        bail!("change must be KEY=VALUE format");
    }
    let key = parts[0].to_ascii_uppercase();
    let value = parts[1];

    match key.as_str() {
        "ENTRYPOINT" => {
            // Parse as JSON array or shell command
            if value.starts_with('[') {
                let parsed: Vec<String> = serde_json::from_str(value)?;
                image_config.entrypoint = Some(parsed);
            } else {
                image_config.entrypoint = Some(vec!["/bin/sh".into(), "-c".into(), value.into()]);
            }
        }
        "CMD" => {
            if value.starts_with('[') {
                let parsed: Vec<String> = serde_json::from_str(value)?;
                image_config.cmd = Some(parsed);
            } else {
                image_config.cmd = Some(vec!["/bin/sh".into(), "-c".into(), value.into()]);
            }
        }
        "ENV" => {
            // Format: KEY=VALUE
            if let Some((k, v)) = value.split_once('=') {
                image_config.env.push(format!("{k}={v}"));
            }
        }
        "WORKDIR" => {
            image_config.working_dir = Some(value.into());
        }
        "USER" => {
            image_config.user = Some(value.into());
        }
        "EXPOSE" | "VOLUME" | "LABEL" | "ONBUILD" => {
            // These are not stored in ImageConfig directly but could be added to annotations
            // For now, ignore them
        }
        _ => {
            bail!("unsupported change instruction: {}", key);
        }
    }
    Ok(())
}

fn create_image_record(
    container: &vessel_core::config::Container,
    layer_digest: &str,
    image_config: &ImageConfig,
) -> Result<ImageRecord> {
    let diff_id = compute_diff_id(layer_digest)?;
    let chain_id = diff_id.clone(); // First layer

    let layer = LayerRecord {
        digest: layer_digest.to_string(),
        diff_id: diff_id.clone(),
        chain_id: chain_id.clone(),
        size: 0, // Will be filled
        media_type: "application/vnd.oci.image.layer.v1.tar".to_string(),
    };

    // Get actual layer size
    let image_store = ImageStore::open_default()?;
    let blob_path = image_store.blob_path(layer_digest)?;
    let size = fs::metadata(&blob_path)?.len();
    let mut layer = layer;
    layer.size = size;

    let manifest_digest = compute_manifest_digest(&layer, image_config)?;
    let _config_digest = compute_config_digest(image_config)?;

    let reference = format!(
        "{}:latest",
        container
            .config
            .image
            .split('/')
            .next_back()
            .unwrap_or("committed")
    );

    Ok(ImageRecord {
        schema_version: 1,
        reference,
        manifest_digest,
        config_digest: String::new(), // Will be computed by store
        platform: "linux/amd64".to_string(),
        size,
        layers: vec![layer],
        config: image_config.clone(),
    })
}

fn compute_diff_id(layer_digest: &str) -> Result<String> {
    // For a tar layer, the diff_id is the SHA256 of the uncompressed tar
    // Since we store uncompressed tar, we can just read it and hash
    let image_store = ImageStore::open_default()?;
    let blob_path = image_store.blob_path(layer_digest)?;
    let data = fs::read(&blob_path)?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn compute_manifest_digest(layer: &LayerRecord, image_config: &ImageConfig) -> Result<String> {
    // Simplified manifest digest computation
    let mut hasher = Sha256::new();
    hasher.update(layer.digest.as_bytes());
    hasher.update(b" ");
    let config_bytes = serde_json::to_vec(image_config)?;
    hasher.update(&config_bytes);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn compute_config_digest(image_config: &ImageConfig) -> Result<String> {
    let config_bytes = serde_json::to_vec(image_config)?;
    let mut hasher = Sha256::new();
    hasher.update(&config_bytes);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn add_dir_to_tar<W: Write>(builder: &mut Builder<W>, dir: &Path, follow_link: bool) -> Result<()> {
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
            continue;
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
