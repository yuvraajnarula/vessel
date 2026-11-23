use anyhow::Result;
use serde_json::json;
use std::fs::File;
use std::io::{stdin, stdout};
use std::path::Path;

use vessel_image::archive::{
    import as import_archive, load as load_archive, save_many as save_many_archive,
};
use vessel_image::pull::{pull, PullOptions};
use vessel_image::store::ImageStore;
use vessel_image::{trust, RegistryConfig};

pub fn list(digests: bool, json_output: bool) -> Result<()> {
    let store = ImageStore::open_default()?;
    let images = store.list()?;

    if json_output {
        let output: Vec<serde_json::Value> = images
            .into_iter()
            .map(|img| {
                let mut obj = json!({
                    "reference": img.reference,
                    "digest": img.manifest_digest,
                    "size": img.size,
                    "platform": img.platform,
                    "created": img.config.created,
                    "layers": img.layers.len(),
                });
                if digests {
                    obj["layer_digests"] =
                        json!(img.layers.iter().map(|l| &l.digest).collect::<Vec<_>>());
                }
                obj
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        if images.is_empty() {
            println!("REPOSITORY          TAG       IMAGE ID       CREATED        SIZE");
            return Ok(());
        }
        println!("REPOSITORY                    TAG       IMAGE ID       CREATED        SIZE");
        for img in images {
            let display = img
                .reference
                .strip_prefix("docker.io/")
                .unwrap_or(&img.reference);
            let display = display.strip_prefix("library/").unwrap_or(display);
            let (repo, tag) = match display.rsplit_once(':') {
                Some((repo, tag)) if !tag.contains('/') => (repo, tag),
                _ => (display, "latest"),
            };
            let short_digest = img
                .manifest_digest
                .strip_prefix("sha256:")
                .map(|hex| &hex[..12.min(hex.len())])
                .unwrap_or(&img.manifest_digest);
            let created = img.config.created.as_deref().unwrap_or("unknown");
            let size = format_bytes(img.size);
            println!(
                "{:<28} {:<10} {:<12} {:<12} {}",
                repo, tag, short_digest, created, size
            );
        }
    }
    Ok(())
}

pub fn remove(images: &[String], force: bool, json_output: bool) -> Result<()> {
    let store = ImageStore::open_default()?;
    let mut removed = Vec::new();
    let mut errors = Vec::new();

    for image in images {
        match store.remove(image) {
            Ok(Some(_)) | Ok(None) => removed.push(image.clone()),
            Err(e) => {
                if force {
                    continue;
                }
                errors.push(format!("{image}: {e}"));
            }
        }
    }

    if json_output {
        let output = json!({
            "removed": removed,
            "errors": errors,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        for img in &removed {
            println!("Untagged: {img}");
        }
        for err in &errors {
            eprintln!("Error: {err}");
        }
    }

    if !errors.is_empty() && !force {
        anyhow::bail!("{} image(s) not removed", errors.len());
    }
    Ok(())
}

pub fn prune(_all: bool, json_output: bool) -> Result<()> {
    let store = ImageStore::open_default()?;
    let removed = store.prune()?;

    if json_output {
        let output = json!({
            "pruned": removed,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        if removed.is_empty() {
            println!("No images pruned");
        } else {
            println!("Deleted images:");
            for img in &removed {
                println!("  {img}");
            }
        }
    }
    Ok(())
}

pub fn inspect(images: &[String], json_output: bool) -> Result<()> {
    let store = ImageStore::open_default()?;
    let mut results = Vec::new();

    for image in images {
        match store.resolve(image) {
            Ok(record) => {
                if json_output {
                    let obj = json!({
                        "reference": record.reference,
                        "manifest_digest": record.manifest_digest,
                        "config_digest": record.config_digest,
                        "platform": record.platform,
                        "size": record.size,
                        "layers": record.layers.iter().map(|l| json!({
                            "digest": l.digest,
                            "diff_id": l.diff_id,
                            "chain_id": l.chain_id,
                            "size": l.size,
                            "media_type": l.media_type,
                        })).collect::<Vec<_>>(),
                        "config": {
                            "architecture": record.config.architecture,
                            "os": record.config.os,
                            "created": record.config.created,
                            "entrypoint": record.config.entrypoint,
                            "cmd": record.config.cmd,
                            "env": record.config.env,
                            "working_dir": record.config.working_dir,
                            "user": record.config.user,
                        },
                    });
                    results.push(obj);
                } else {
                    println!("Reference: {}", record.reference);
                    println!("Manifest Digest: {}", record.manifest_digest);
                    println!("Config Digest: {}", record.config_digest);
                    println!("Platform: {}", record.platform);
                    println!("Size: {}", format_bytes(record.size));
                    println!("Layers: {}", record.layers.len());
                    for (i, layer) in record.layers.iter().enumerate() {
                        println!(
                            "  [{}] {} ({})",
                            i,
                            &layer.digest[7..19],
                            format_bytes(layer.size)
                        );
                    }
                    println!("Config:");
                    println!("  Architecture: {}", record.config.architecture);
                    println!("  OS: {}", record.config.os);
                    if let Some(created) = &record.config.created {
                        println!("  Created: {created}");
                    }
                    if let Some(entrypoint) = &record.config.entrypoint {
                        println!("  Entrypoint: {entrypoint:?}");
                    }
                    if let Some(cmd) = &record.config.cmd {
                        println!("  Cmd: {cmd:?}");
                    }
                    if !record.config.env.is_empty() {
                        println!("  Env:");
                        for env in &record.config.env {
                            println!("    {env}");
                        }
                    }
                    if let Some(wd) = &record.config.working_dir {
                        println!("  WorkingDir: {wd}");
                    }
                    if let Some(user) = &record.config.user {
                        println!("  User: {user}");
                    }
                    println!();
                }
            }
            Err(e) => {
                if json_output {
                    results.push(json!({
                        "error": {
                            "code": e.code(),
                            "message": e.to_string(),
                        }
                    }));
                } else {
                    eprintln!("{image}: {e}");
                }
            }
        }
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }
    Ok(())
}

pub fn save(images: &[String], output: Option<&str>, json_output: bool) -> Result<()> {
    if json_output && output.is_none_or(|path| path == "-") {
        anyhow::bail!(
            "--json requires --output <file> so the archive and JSON do not share stdout"
        );
    }
    let store = ImageStore::open_default()?;
    let mut records = Vec::new();
    let mut saved = Vec::new();
    let mut errors = Vec::new();

    for image in images {
        match store.resolve(image) {
            Ok(record) => {
                records.push(record);
                saved.push(image.clone());
            }
            Err(error) => {
                if json_output {
                    errors.push(json!({
                        "image": image,
                        "code": error.code(),
                        "message": error.to_string(),
                    }));
                } else {
                    eprintln!("{image}: {error}");
                }
            }
        }
    }

    if !records.is_empty() {
        if let Some(path_str) = output.filter(|path| *path != "-") {
            save_many_archive(&store, &records, Path::new(path_str))?;
        } else {
            let temp_path =
                std::env::temp_dir().join(format!("vessel-save-{}.tar", std::process::id()));
            save_many_archive(&store, &records, &temp_path)?;
            let mut file = File::open(&temp_path)?;
            std::io::copy(&mut file, &mut stdout())?;
            let _ = std::fs::remove_file(&temp_path);
        }
    }

    if json_output {
        let output = json!({ "saved": saved, "errors": errors });
        println!("{}", serde_json::to_string(&output)?);
    }
    if !errors.is_empty() && saved.is_empty() {
        anyhow::bail!("no images were saved");
    }
    Ok(())
}

pub fn load(input: Option<&str>, json_output: bool) -> Result<()> {
    let store = ImageStore::open_default()?;

    let loaded = if let Some(path_str) = input.filter(|p| *p != "-") {
        let input_path = Path::new(path_str);
        load_archive(&store, input_path)?
    } else {
        // Read from stdin to a temp file
        let temp_path =
            std::env::temp_dir().join(format!("vessel-load-{}.tar", std::process::id()));
        let mut file = File::create(&temp_path)?;
        std::io::copy(&mut stdin(), &mut file)?;
        let result = load_archive(&store, &temp_path);
        let _ = std::fs::remove_file(&temp_path);
        result?
    };

    if json_output {
        let output = json!({ "loaded": loaded });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!("Loaded images: {}", loaded.join(", "));
    }
    Ok(())
}

pub fn import(source: &str, reference: &str, json_output: bool) -> Result<()> {
    let store = ImageStore::open_default()?;
    let path = Path::new(source);

    let record = import_archive(&store, path, reference)?;

    if json_output {
        let output = json!({
            "reference": record.reference,
            "manifest_digest": record.manifest_digest,
            "config_digest": record.config_digest,
            "size": record.size,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!("Imported {reference} ({})", format_bytes(record.size));
    }
    Ok(())
}

pub fn execute_pull(
    image: &str,
    platform: Option<&str>,
    json_output: bool,
    rootless: bool,
    lazy: bool,
) -> Result<()> {
    let store = if rootless {
        ImageStore::open_rootless()?
    } else {
        ImageStore::open_default()?
    };
    let config = RegistryConfig::load()?;
    let policy = vessel_core::policy::PolicyConfig::load().unwrap_or_default();

    // 14.4 Image trust: refuse images whose reference is not pinned to a
    // digest when the policy requires signed or pinned images. Tagged
    // references are mutable and can be re-pointed at an attacker-controlled
    // manifest.
    let reference = image;
    let require_digest = policy.require_digest_pinned
        || config.require_digest_pinned.unwrap_or(false)
        || config.require_signed_images.unwrap_or(false)
        || policy.require_signed_images;
    if require_digest && !reference.contains('@') {
        return Err(vessel_core::VesselError::PolicyDenied(format!(
            "image {reference:?} is not digest-pinned; use @sha256:... or \
             disable require_digest_pinned/require_signed_images"
        ))
        .into());
    }

    let options = PullOptions {
        reference: reference.to_string(),
        platform: platform.map(String::from),
        config,
        progress: None,
        lazy,
    };

    let result = pull(&store, &options)?;

    // External signature verification (for example cosign). The detached
    // ed25519 path remains available when no verifier is configured.
    if policy.require_signed_images || options.config.require_signed_images.unwrap_or(false) {
        if let Some(verifier) = &options.config.signature_verifier {
            trust::verify_external(verifier, reference, &result.image.manifest_digest)?;
        }
    }

    // Optional external vulnerability scanner (14.4). Vessel never embeds a
    // scanner; it runs the configured command and can block the image.
    let scan = match &options.config.scanner {
        Some(scanner) => trust::run_scanner(scanner, reference, &result.image.manifest_digest)?,
        None => None,
    };

    if json_output {
        let output = json!({
            "reference": result.image.reference,
            "manifest_digest": result.image.manifest_digest,
            "config_digest": result.image.config_digest,
            "platform": result.image.platform,
            "size": result.image.size,
            "downloaded_layers": result.downloaded_layers,
            "reused_layers": result.reused_layers,
            "scan": scan,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!(
            "Pulled {} ({}) - {} layers downloaded, {} reused",
            result.image.reference,
            format_bytes(result.image.size),
            result.downloaded_layers,
            result.reused_layers
        );
    }
    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_idx = 0;
    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx += 1;
    }
    if unit_idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{:.1} {}", size, UNITS[unit_idx])
    }
}
