//! `vessel commit` - create an image from a container's merged filesystem.
//!
//! The snapshot is the complete merged rootfs, not the overlay upper
//! directory: committing an unmodified container still produces a runnable
//! image. The result is stored as one cumulative layer (tar blob plus an
//! unpacked snapshot under `layers/<chainID>`), so later `vessel run` calls use
//! the same overlay path as pulled images.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde_json::json;
use sha2::{Digest, Sha256};

use vessel_core::config::Container;
use vessel_core::paths;
use vessel_core::policy::Principal;
use vessel_engine::PolicyEngine;
use vessel_image::store::{ImageConfig, ImageRecord, ImageStore, LayerRecord};
use vessel_image::unpack::unpack_diff;

use crate::client::Client;
use crate::commands::rootfs::RootView;

const LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";
const CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// Executes `vessel commit`.
pub fn execute(
    container_selector: &str,
    reference: Option<String>,
    _author: Option<String>,
    _message: Option<String>,
    changes: &[String],
    pause: bool,
    json_output: bool,
) -> Result<i32> {
    let container = resolve_container(container_selector)?;
    let tag = reference.clone();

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
    let decision = engine.check_commit(&principal, container.config.creator_uid);
    if let vessel_engine::policy::PolicyDecision::Deny { ref rule } = decision {
        engine.audit(
            &principal,
            "commit".to_string(),
            serde_json::json!({ "container": container_selector }),
            &decision,
        );
        bail!("policy denied: {}", rule);
    }
    engine.audit(
        &principal,
        "commit".to_string(),
        serde_json::json!({ "container": container_selector }),
        &decision,
    );

    if pause && container.state.status == vessel_core::config::ContainerStatus::Running {
        // There is no daemon pause endpoint in this phase. The root-view
        // snapshot below is taken through /proc/<pid>/root and does not need
        // the container to stop; keep the flag accepted for CLI compatibility.
        eprintln!(
            "vessel commit: --pause is accepted but the container is not paused; \
             the snapshot is taken from the live merged root"
        );
    }

    let store = ImageStore::open_default()?;
    let layers = paths::layers_dir();
    fs::create_dir_all(&layers)
        .with_context(|| format!("cannot create layer directory {}", layers.display()))?;
    let temporary = layers.join(format!(
        ".commit-{}-{}.tar",
        container.id,
        std::process::id()
    ));
    let _ = fs::remove_file(&temporary);

    let result = (|| -> Result<ImageRecord> {
        {
            let view = RootView::open(&container)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .with_context(|| format!("cannot create {}", temporary.display()))?;
            crate::commands::rootfs::write_root_tar(&view, &mut file)?;
            file.flush().context("cannot flush image tar")?;
            file.sync_all().context("cannot sync image tar")?;
        }

        let (diff_id, size) = hash_file(&temporary)?;
        let chain_id = diff_id.clone();
        let layer_dir = store.layer_path(&chain_id)?;
        if !layer_dir.is_dir() {
            let temporary_layer = layers.join(format!(
                ".commit-layer-{}-{}",
                paths::digest_hex(&chain_id)?,
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&temporary_layer);
            let reader = File::open(&temporary)
                .with_context(|| format!("cannot reopen {}", temporary.display()))?;
            let unpacked = unpack_diff(reader, &temporary_layer, None, &diff_id);
            if let Err(error) = unpacked {
                let _ = fs::remove_dir_all(&temporary_layer);
                return Err(error).context("cannot unpack the committed layer");
            }
            if let Some(parent) = layer_dir.parent() {
                fs::create_dir_all(parent)?;
            }
            if layer_dir.exists() {
                let _ = fs::remove_dir_all(&temporary_layer);
            } else {
                fs::rename(&temporary_layer, &layer_dir).with_context(|| {
                    format!("cannot move committed layer into {}", layer_dir.display())
                })?;
            }
        }

        // Store the tar under its diffID. Vessel layers are uncompressed, so
        // the blob digest and the diffID are the same value.
        let blob = store.blob_path(&diff_id)?;
        if !blob.is_file() {
            if let Some(parent) = blob.parent() {
                fs::create_dir_all(parent)?;
            }
            let temporary_blob = blob.with_extension(format!("tmp-{}", std::process::id()));
            fs::copy(&temporary, &temporary_blob).with_context(|| {
                format!(
                    "cannot copy committed layer to {}",
                    temporary_blob.display()
                )
            })?;
            fs::set_permissions(&temporary_blob, fs::Permissions::from_mode(0o600))?;
            fs::rename(&temporary_blob, &blob)
                .with_context(|| format!("cannot move committed blob into {}", blob.display()))?;
        }

        let image_config = build_image_config(&container, changes)?;
        let config_bytes = serde_json::to_vec(&image_config)?;
        let config_digest = digest_bytes(&config_bytes);
        store.store_blob(&config_digest, &config_bytes)?;

        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": CONFIG_MEDIA_TYPE,
                "digest": config_digest,
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": LAYER_MEDIA_TYPE,
                "digest": diff_id,
                "size": size,
            }],
        });
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_digest = digest_bytes(&manifest_bytes);
        store.store_blob(&manifest_digest, &manifest_bytes)?;

        let default_reference = default_reference(&container);
        let record = ImageRecord {
            schema_version: 1,
            reference: tag.clone().unwrap_or_else(|| default_reference.clone()),
            manifest_digest: manifest_digest.clone(),
            config_digest,
            platform: vessel_image::reference::platform().to_string(),
            size,
            layers: vec![LayerRecord {
                digest: diff_id.clone(),
                diff_id,
                chain_id,
                size,
                media_type: LAYER_MEDIA_TYPE.to_string(),
            }],
            config: image_config,
        };
        store.save_record(&record)?;
        store.tag(
            tag.as_deref().unwrap_or(&default_reference),
            &record.manifest_digest,
        )?;
        Ok(record)
    })();

    let _ = fs::remove_file(&temporary);
    let record = result?;

    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "id": record.manifest_digest,
                "reference": tag.unwrap_or(record.reference),
            })
        );
    } else {
        println!("{}", record.manifest_digest);
    }
    Ok(0)
}

fn resolve_container(selector: &str) -> Result<Container> {
    let client = Client::new();
    let value = client.request("GET", &format!("/v1/containers/{selector}"), None)?;
    let container: Container =
        serde_json::from_value(value).context("daemon returned invalid container data")?;
    Ok(container)
}

fn default_reference(container: &Container) -> String {
    let name = container
        .config
        .image
        .rsplit('/')
        .next()
        .unwrap_or("committed");
    let name = name.split('@').next().unwrap_or(name);
    let name = name.split(':').next().unwrap_or(name);
    let name = if name.is_empty() { "committed" } else { name };
    format!("{name}-committed:latest")
}

fn build_image_config(container: &Container, changes: &[String]) -> Result<ImageConfig> {
    let source = &container.config;
    let mut image_config = ImageConfig {
        // The container's command is already the effective entrypoint+cmd; keep
        // it as Cmd so running the committed image executes the same payload.
        entrypoint: None,
        cmd: if source.command.is_empty() {
            Some(vec!["/bin/sh".to_string()])
        } else {
            Some(source.command.clone())
        },
        env: source.env.clone(),
        working_dir: source.working_dir.clone(),
        user: source.user.clone(),
        ..ImageConfig::default()
    };
    image_config.created = Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
            .to_string(),
    );

    for change in changes {
        apply_change(&mut image_config, change)?;
    }
    Ok(image_config)
}

fn apply_change(image_config: &mut ImageConfig, change: &str) -> Result<()> {
    let Some((key, value)) = change.split_once('=') else {
        bail!("change must be KEY=VALUE format");
    };
    match key.to_ascii_uppercase().as_str() {
        "ENTRYPOINT" => {
            image_config.entrypoint = Some(parse_command(value)?);
        }
        "CMD" => {
            image_config.cmd = Some(parse_command(value)?);
        }
        "ENV" => {
            let Some((name, value)) = value.split_once('=') else {
                bail!("ENV change must be KEY=VALUE");
            };
            image_config.env.push(format!("{name}={value}"));
        }
        "WORKDIR" => image_config.working_dir = Some(value.to_string()),
        "USER" => image_config.user = Some(value.to_string()),
        "EXPOSE" | "VOLUME" | "LABEL" | "ONBUILD" => {
            // Not represented in ImageConfig in this phase.
        }
        other => bail!("unsupported change instruction: {other}"),
    }
    Ok(())
}

fn parse_command(value: &str) -> Result<Vec<String>> {
    if value.starts_with('[') {
        Ok(serde_json::from_str(value)?)
    } else {
        Ok(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            value.to_string(),
        ])
    }
}

fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), size))
}

fn digest_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}
