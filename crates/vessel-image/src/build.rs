//! Native Dockerfile subset builder.
//!
//! Parses a Dockerfile and builds an image by executing each instruction
//! sequentially. Supported instructions:
//!   FROM           - base image (required, first)
//!   RUN <command>         - execute against the staging rootfs, commit result
//!   COPY <src> <dest>     - copy files into the working directory
//!   ENV <key> <value>     - set environment variable
//!   WORKDIR <path>        - set working directory
//!   ENTRYPOINT <cmd>      - set entrypoint
//!   CMD <cmd>             - set default command
//!
//! RUN steps execute directly against the staging rootfs (the build host's
//! kernel), and the resulting filesystem is committed as a new layer. This
//! avoids the complexity of container isolation during builds while still
//! producing OCI-compliant images.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::reference::platform;
use crate::store::{write_atomic, ImageConfig, ImageRecord, ImageStore, LayerRecord};
use crate::unpack::unpack_diff;
use vessel_core::error::VesselError;
use vessel_core::paths;

const LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";
const CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// Parsed Dockerfile instruction.
#[derive(Debug, Clone)]
pub enum Instruction {
    From(String),
    Run(String),
    Copy { src: String, dest: String },
    Env { key: String, value: String },
    Workdir(String),
    Entrypoint(String),
    Cmd(String),
}

/// Result of `vessel build`.
#[derive(Debug)]
pub struct BuildResult {
    pub reference: String,
    pub manifest_digest: String,
    pub config_digest: String,
}

/// Parse a Dockerfile into a vector of instructions.
pub fn parse_dockerfile(content: &str) -> Result<Vec<Instruction>> {
    let mut instructions = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0].to_ascii_uppercase().as_str() {
            "FROM" => {
                if parts.len() < 2 {
                    bail!("FROM requires an image reference");
                }
                instructions.push(Instruction::From(parts[1].to_string()));
            }
            "RUN" => {
                let command = line[4..].trim();
                if command.is_empty() {
                    bail!("RUN requires a command");
                }
                instructions.push(Instruction::Run(command.to_string()));
            }
            "COPY" => {
                if parts.len() < 3 {
                    bail!("COPY requires <src> <dest>");
                }
                instructions.push(Instruction::Copy {
                    src: parts[1].to_string(),
                    dest: parts[2].to_string(),
                });
            }
            "ENV" => {
                let rest = line[4..].trim();
                let (key, value) = if let Some((k, v)) = rest.split_once('=') {
                    (k.to_string(), v.to_string())
                } else if let Some((k, v)) = rest.split_once(' ') {
                    (k.to_string(), v.to_string())
                } else {
                    bail!("ENV requires <key> <value> or <key>=<value>");
                };
                instructions.push(Instruction::Env { key, value });
            }
            "WORKDIR" => {
                if parts.len() < 2 {
                    bail!("WORKDIR requires <path>");
                }
                instructions.push(Instruction::Workdir(parts[1].to_string()));
            }
            "ENTRYPOINT" => {
                if parts.len() < 2 {
                    bail!("ENTRYPOINT requires <command>");
                }
                instructions.push(Instruction::Entrypoint(line[11..].trim().to_string()));
            }
            "CMD" => {
                if parts.len() < 2 {
                    bail!("CMD requires <command>");
                }
                instructions.push(Instruction::Cmd(line[4..].trim().to_string()));
            }
            other => {
                tracing::debug!(instruction = %other, "ignoring unsupported Dockerfile instruction");
            }
        }
    }
    // The first instruction must be FROM.
    if instructions.is_empty() {
        bail!("Dockerfile is empty");
    }
    if !matches!(instructions[0], Instruction::From(_)) {
        bail!("first instruction must be FROM");
    }
    Ok(instructions)
}

/// Build an image from a Dockerfile.
///
/// `dockerfile_path` is the path to the Dockerfile. `context_dir` is the
/// build context (files referenced by COPY are resolved relative to this).
/// `tag` is the optional image tag.
pub fn build(dockerfile_path: &Path, context_dir: &Path, tag: Option<&str>) -> Result<BuildResult> {
    let content = fs::read_to_string(dockerfile_path)
        .with_context(|| format!("cannot read Dockerfile {}", dockerfile_path.display()))?;
    let instructions = parse_dockerfile(&content)?;

    // The first instruction must be FROM.
    let first = instructions.first().context("Dockerfile is empty")?;
    let base_image = match first {
        Instruction::From(image) => image.clone(),
        _ => bail!("first instruction must be FROM"),
    };

    let store = ImageStore::open_default()?;

    // Resolve the base image.
    let base_record = store
        .resolve(&base_image)
        .with_context(|| format!("cannot resolve base image {base_image}"))?;

    // Start from the base image's layers.
    let mut layers: Vec<LayerRecord> = base_record.layers.clone();
    let config = base_record.config.clone();

    // Configuration state updated by non-RUN instructions.
    let mut env: Vec<(String, String)> = config
        .env
        .iter()
        .filter_map(|e| {
            e.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect();
    let mut working_dir = config.working_dir.clone();
    let mut entrypoint = config.entrypoint.clone();
    let mut cmd = config.cmd.clone();

    // A staging directory for building up the rootfs between RUN steps.
    let staging_dir = std::env::temp_dir().join(format!("vessel-build-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir)?;

    // Unpack the base image's top layer into the staging directory.
    if let Some(last_layer) = layers.last() {
        let layer_dir = store.layer_path(&last_layer.chain_id)?;
        copy_dir_recursive(&layer_dir, &staging_dir)?;
    }

    for instruction in &instructions[1..] {
        match instruction {
            Instruction::Run(command) => {
                // Execute the command directly against the staging rootfs.
                let status = Command::new("sh")
                    .arg("-c")
                    .arg(command)
                    .current_dir(&staging_dir)
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                    .status()
                    .with_context(|| format!("failed to execute RUN command: {command}"))?;
                if !status.success() {
                    bail!("RUN command failed with exit status: {status}");
                }

                // Commit the staging directory as a new layer.
                let layer_record = commit_layer(&store, &staging_dir, &mut layers)?;
                layers.push(layer_record);
            }
            Instruction::Copy { src, dest } => {
                let src_path = context_dir.join(src);
                if !src_path.exists() {
                    bail!("COPY source {} does not exist", src_path.display());
                }
                let dest_dir = staging_dir.join(dest.trim_start_matches('/'));
                if let Some(parent) = dest_dir.parent() {
                    fs::create_dir_all(parent)?;
                }
                if src_path.is_dir() {
                    copy_dir_recursive(&src_path, &dest_dir)?;
                } else {
                    fs::copy(&src_path, &dest_dir)?;
                }
            }
            Instruction::Env { key, value } => {
                env.push((key.clone(), value.clone()));
            }
            Instruction::Workdir(path) => {
                working_dir = Some(path.clone());
            }
            Instruction::Entrypoint(cmd_str) => {
                entrypoint = Some(parse_command(cmd_str)?);
            }
            Instruction::Cmd(cmd_str) => {
                cmd = Some(parse_command(cmd_str)?);
            }
            Instruction::From(_) => {
                // Already handled as base image.
            }
        }
    }

    // Build the final image config.
    let image_config = ImageConfig {
        entrypoint,
        cmd,
        env: env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        working_dir,
        user: None,
        architecture: platform().to_string(),
        os: "linux".to_string(),
        created: Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
                .to_string(),
        ),
    };

    // Serialize config and manifest.
    let config_bytes = serde_json::to_vec(&image_config)?;
    let config_digest = digest_bytes(&config_bytes);
    store.store_blob(&config_digest, &config_bytes)?;

    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": CONFIG_MEDIA_TYPE,
                "digest": config_digest.clone(),
                "size": config_bytes.len(),
            },
        "layers": layers.iter().map(|l| {
            json!({
                "mediaType": l.media_type,
                "digest": l.digest,
                "size": l.size,
            })
        }).collect::<Vec<_>>()
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let manifest_digest = digest_bytes(&manifest_bytes);
    store.store_blob(&manifest_digest, &manifest_bytes)?;

    let default_tag = "built:latest".to_string();
    let reference = tag.unwrap_or(&default_tag).to_string();
    let record = ImageRecord {
        schema_version: 1,
        reference: reference.clone(),
        manifest_digest: manifest_digest.clone(),
        config_digest: config_digest.clone(),
        platform: platform().to_string(),
        size: layers.iter().map(|l| l.size).sum(),
        layers,
        config: image_config,
    };
    store.save_record(&record)?;
    store.tag(&reference, &record.manifest_digest)?;

    // Clean up staging.
    let _ = fs::remove_dir_all(&staging_dir);

    Ok(BuildResult {
        reference,
        manifest_digest,
        config_digest,
    })
}

/// Build an image from a deterministic `BuildPlan` (DG3: native builder).
///
/// The plan describes what to copy, what dependencies to install, how to
/// build, and how to run. Dependency layers are cached by `cache_key` (hash of
/// lockfiles + base image + install command), so code-only edits do not
/// re-download dependencies.
///
/// Returns the build result and a bool indicating whether dependency layers
/// were cache hits.
pub fn build_plan(plan: &vessel_core::plan::BuildPlan, tag: Option<&str>) -> Result<BuildResult> {
    let store = ImageStore::open_default()?;

    // Resolve the base image.
    let base_record = store
        .resolve(&plan.base_image)
        .with_context(|| format!("cannot resolve base image {}", plan.base_image))?;

    let mut layers: Vec<LayerRecord> = base_record.layers.clone();
    let mut cache_hit = false;

    // Check dependency-layer cache: if the cache_key matches an existing
    // layer digest, skip dependency install and build steps.
    if !plan.cache_key.is_empty() {
        if let Ok(Some(_)) = cache_key_layer(&store, &plan.cache_key) {
            cache_hit = true;
        }
    }

    if cache_hit {
        // Layers already exist; just rebuild the config/manifest.
        return finalize_plan_image(&store, plan, &layers, tag, true);
    }

    // A staging directory for building up the rootfs between steps.
    let staging_dir =
        std::env::temp_dir().join(format!("vessel-build-plan-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir)?;

    // Unpack the base image's top layer into the staging directory.
    if let Some(last_layer) = layers.last() {
        let layer_dir = store.layer_path(&last_layer.chain_id)?;
        copy_dir_recursive(&layer_dir, &staging_dir)?;
    }

    // Apply copy entries.
    for entry in &plan.copy {
        let src_path = std::env::temp_dir().join(&entry.src); // resolved from plan context
        if src_path.exists() {
            let dest_dir = staging_dir.join(entry.dest.trim_start_matches('/'));
            if let Some(parent) = dest_dir.parent() {
                fs::create_dir_all(parent)?;
            }
            if src_path.is_dir() {
                copy_dir_recursive(&src_path, &dest_dir)?;
            } else {
                fs::copy(&src_path, &dest_dir)?;
            }
        }
    }

    // Dependency install step.
    if let Some(deps) = &plan.deps {
        let status = Command::new(&deps.manager)
            .args(deps.command.iter().skip(1)) // skip the manager name itself
            .current_dir(&staging_dir)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| format!("dependency install failed: {:?}", deps.command))?;
        if !status.success() {
            bail!("dependency install failed with exit status: {status}");
        }

        // Commit the dependency layer and record its cache key.
        let layer_record = commit_layer(&store, &staging_dir, &mut layers)?;
        layers.push(layer_record);

        // Store a cache-key -> chain_id mapping for future cache hits.
        store_cache_key_layer(
            &store,
            &plan.cache_key,
            layers.last().unwrap().chain_id.clone(),
        )?;
    }

    // Build step.
    if let Some(build_step) = &plan.build {
        let status = Command::new(&build_step.command[0])
            .args(build_step.command.iter().skip(1))
            .current_dir(
                build_step
                    .workdir
                    .as_deref()
                    .unwrap_or_else(|| staging_dir.to_str().unwrap()),
            )
            .envs(build_step.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| format!("build step failed: {:?}", build_step.command))?;
        if !status.success() {
            bail!("build step failed with exit status: {status}");
        }

        let layer_record = commit_layer(&store, &staging_dir, &mut layers)?;
        layers.push(layer_record);
    }

    // Finalize: build config, manifest, save record, tag.
    let result = finalize_plan_image(&store, plan, &layers, tag, false)?;

    // Clean up staging.
    let _ = fs::remove_dir_all(&staging_dir);

    Ok(result)
}

/// Finalize a plan-built image: write config, manifest, save record, tag.
fn finalize_plan_image(
    store: &ImageStore,
    plan: &vessel_core::plan::BuildPlan,
    layers: &[LayerRecord],
    tag: Option<&str>,
    cache_hit: bool,
) -> Result<BuildResult> {
    let image_config = ImageConfig {
        entrypoint: if plan.entrypoint.is_empty() {
            None
        } else {
            Some(plan.entrypoint.clone())
        },
        cmd: if plan.cmd.is_empty() {
            None
        } else {
            Some(plan.cmd.clone())
        },
        env: plan.env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        working_dir: plan.runtime.workdir.clone(),
        user: plan.runtime.user.clone(),
        architecture: crate::reference::platform().to_string(),
        os: "linux".to_string(),
        created: Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs().to_string())
                .unwrap_or_default(),
        ),
    };

    let config_bytes = serde_json::to_vec(&image_config)?;
    let config_digest = digest_bytes(&config_bytes);
    store.store_blob(&config_digest, &config_bytes)?;

    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": CONFIG_MEDIA_TYPE,
            "digest": config_digest.clone(),
            "size": config_bytes.len(),
        },
        "layers": layers.iter().map(|l| {
            json!({
                "mediaType": l.media_type,
                "digest": l.digest,
                "size": l.size,
            })
        }).collect::<Vec<_>>()
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let manifest_digest = digest_bytes(&manifest_bytes);
    store.store_blob(&manifest_digest, &manifest_bytes)?;

    let default_tag = "built:latest".to_string();
    let reference = tag.unwrap_or(&default_tag).to_string();
    let record = ImageRecord {
        schema_version: 1,
        reference: reference.clone(),
        manifest_digest: manifest_digest.clone(),
        config_digest: config_digest.clone(),
        platform: crate::reference::platform().to_string(),
        size: layers.iter().map(|l| l.size).sum(),
        layers: layers.to_vec(),
        config: image_config,
    };
    store.save_record(&record)?;
    store.tag(&reference, &record.manifest_digest)?;

    // Run SBOM/provenance hooks (external commands, never executed via shell).
    if let Some(prov) = &plan.provenance {
        if let Some(cmd) = &prov.sbom_command {
            let status = Command::new(&cmd[0])
                .args(cmd.iter().skip(1))
                .arg(&reference)
                .status()
                .with_context(|| format!("SBOM command failed: {:?}", cmd))?;
            if !status.success() {
                tracing::warn!("SBOM command exited with status {status}");
            }
        }
        if let Some(cmd) = &prov.sign_command {
            let status = Command::new(&cmd[0])
                .args(cmd.iter().skip(1))
                .arg(&reference)
                .status()
                .with_context(|| format!("sign command failed: {:?}", cmd))?;
            if !status.success() {
                tracing::warn!("sign command exited with status {status}");
            }
        }
    }

    if cache_hit {
        tracing::info!("dependency layers were cache hits");
    }

    Ok(BuildResult {
        reference,
        manifest_digest,
        config_digest,
    })
}

/// Look up a cached layer by cache key.
fn cache_key_layer(store: &ImageStore, cache_key: &str) -> Result<Option<String>, VesselError> {
    let path = store.root().join("cache-keys").join(cache_key);
    if path.is_file() {
        let contents = fs::read_to_string(&path)?;
        Ok(Some(contents.trim().to_string()))
    } else {
        Ok(None)
    }
}

/// Record a cache-key -> chain_id mapping.
fn store_cache_key_layer(
    store: &ImageStore,
    cache_key: &str,
    chain_id: String,
) -> Result<(), VesselError> {
    let dir = store.root().join("cache-keys");
    fs::create_dir_all(&dir)?;
    let path = dir.join(cache_key);
    write_atomic(&path, chain_id.as_bytes())
}

/// Commit the current staging directory as a new layer.
fn commit_layer(
    store: &ImageStore,
    staging_dir: &Path,
    layers: &mut [LayerRecord],
) -> Result<LayerRecord> {
    let layers_dir = paths::layers_dir();
    fs::create_dir_all(&layers_dir)?;
    let temporary = layers_dir.join(format!(".build-layer-{}.tar", std::process::id()));
    let _ = fs::remove_file(&temporary);

    // Create a tar of the staging dir (excluding build artifacts).
    let mut tar_builder = tar::Builder::new(File::create(&temporary)?);
    for entry in walkdir::WalkDir::new(staging_dir) {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(staging_dir).unwrap_or(path);
        // Skip build metadata files.
        if let Some(first) = rel.components().next() {
            if first
                .as_os_str()
                .to_str()
                .is_some_and(|s| s.starts_with('.'))
            {
                continue;
            }
        }
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            continue;
        }
        let mut file = File::open(path)?;
        tar_builder.append_file(rel.to_string_lossy().as_ref(), &mut file)?;
    }
    tar_builder.finish()?;
    drop(tar_builder);

    let (diff_id, size) = hash_file(&temporary)?;
    let previous_chain_id = layers.last().map(|l| l.chain_id.clone());

    // Compute the chain ID using Docker's algorithm.
    let chain_id = match &previous_chain_id {
        None => diff_id.clone(),
        Some(previous) => {
            let mut hasher = Sha256::new();
            hasher.update(previous.as_bytes());
            hasher.update(b" ");
            hasher.update(diff_id.as_bytes());
            format!("sha256:{}", hex::encode(hasher.finalize()))
        }
    };

    let layer_dir = store.layer_path(&chain_id)?;
    if !layer_dir.is_dir() {
        let temporary_layer = layers_dir.join(format!(
            ".build-layer-unpack-{}-{}",
            paths::digest_hex(&chain_id)?,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temporary_layer);
        let reader = File::open(&temporary)?;
        let base_path = previous_chain_id.as_deref().map(Path::new);
        unpack_diff(reader, &temporary_layer, base_path, &diff_id)?;
        if let Some(parent) = layer_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&temporary_layer, &layer_dir)?;
    }

    // Store the blob.
    let blob = store.blob_path(&diff_id)?;
    if !blob.is_file() {
        if let Some(parent) = blob.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&temporary, &blob)?;
    }

    let _ = fs::remove_file(&temporary);

    Ok(LayerRecord {
        digest: diff_id.clone(),
        diff_id,
        chain_id,
        size,
        media_type: LAYER_MEDIA_TYPE.to_string(),
    })
}

/// Copy a directory recursively.
fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Parse a command string (JSON array or shell command).
fn parse_command(value: &str) -> Result<Vec<String>> {
    if value.starts_with('[') {
        Ok(serde_json::from_str::<Vec<String>>(value)?)
    } else {
        Ok(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            value.to_string(),
        ])
    }
}

/// Compute the sha256 digest and size of a file.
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

/// Compute the sha256 digest of bytes.
fn digest_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_dockerfile() {
        let content = r#"
            FROM alpine:latest
            RUN echo hello
            COPY src/ /app/
            ENV MY_VAR=value
            WORKDIR /app
            CMD ["myapp"]
        "#;
        let instructions = parse_dockerfile(content).unwrap();
        assert_eq!(instructions.len(), 6);
        assert!(matches!(instructions[0], Instruction::From(ref s) if s == "alpine:latest"));
        assert!(matches!(instructions[1], Instruction::Run(ref s) if s == "echo hello"));
        assert!(
            matches!(instructions[2], Instruction::Copy { ref src, ref dest } if src == "src/" && dest == "/app/")
        );
        assert!(
            matches!(instructions[3], Instruction::Env { ref key, ref value } if key == "MY_VAR" && value == "value")
        );
        assert!(matches!(instructions[4], Instruction::Workdir(ref wd) if wd == "/app"));
        assert!(matches!(instructions[5], Instruction::Cmd(ref c) if c == "[\"myapp\"]"));
    }

    #[test]
    fn ignores_comments_and_blank_lines() {
        let content = r#"
            # comment
            
            FROM alpine:latest
        "#;
        let instructions = parse_dockerfile(content).unwrap();
        assert_eq!(instructions.len(), 1);
    }

    #[test]
    fn rejects_empty_dockerfile() {
        let result = parse_dockerfile("");
        assert!(result.is_err());
    }

    #[test]
    fn rejects_missing_from() {
        let content = "RUN echo hello";
        let result = parse_dockerfile(content);
        assert!(result.is_err());
    }
}
