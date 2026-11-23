//! `vessel system` commands: disk usage reporting and garbage collection.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::Result;
use serde_json::json;
use vessel_core::paths;
use vessel_core::VesselError;
use vessel_engine::Engine;
use vessel_image::ImageStore;

/// Recursively calculates the total size (in bytes) of all files under `dir`.
/// Symlinks are not followed. Missing directories report 0.
fn dir_size(dir: &Path) -> u64 {
    let mut total = 0_u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                total += dir_size(&path);
            } else if let Ok(metadata) = fs::metadata(&path) {
                if metadata.is_file() {
                    total += metadata.len();
                }
            }
        }
    }
    total
}

/// Disk usage broken down by subsystem.
#[derive(Debug, Default, Clone)]
pub struct DiskUsage {
    pub images: u64,
    pub containers: u64,
    pub volumes: u64,
    pub total: u64,
}

impl DiskUsage {
    pub fn for_rootless(rootless: bool) -> Self {
        let images_dir = paths::images_dir_for(rootless);
        let containers_dir = paths::containers_dir_for(rootless);
        let volumes_dir = paths::volumes_dir_for(rootless);

        let images = dir_size(&images_dir);
        let containers = dir_size(&containers_dir);
        let volumes = dir_size(&volumes_dir);
        let total = images + containers + volumes;

        DiskUsage {
            images,
            containers,
            volumes,
            total,
        }
    }
}

/// Returns the set of image digests referenced by at least one container record.
fn referenced_image_digests(rootless: bool) -> BTreeSet<String> {
    let store = match Engine::open_for(rootless).store().list() {
        Ok(containers) => containers,
        Err(_) => return BTreeSet::new(),
    };
    store
        .into_iter()
        .filter_map(|c| c.config.image_digest.clone())
        .collect()
}

/// Prunes images not referenced by any container record. Returns the list of
/// removed image references.
fn prune_images(rootless: bool) -> Result<Vec<String>, VesselError> {
    let store = if rootless {
        ImageStore::open_rootless()?
    } else {
        ImageStore::open_default()?
    };
    let referenced = referenced_image_digests(rootless);
    let mut removed = Vec::new();
    let mut removed_layers = Vec::new();
    for record in store.all_records()? {
        if referenced.contains(&record.manifest_digest) {
            continue;
        }
        removed.push(record.reference.clone());
        if let Ok(path) = store.record_path(&record.manifest_digest) {
            let _ = fs::remove_file(path);
        }
        removed_layers.extend(record.layers);
    }
    store.remove_unreferenced_layers(&removed_layers)?;
    Ok(removed)
}

/// Prunes exited or dead container records. Returns the list of removed ids.
fn prune_containers(rootless: bool) -> Result<Vec<String>, VesselError> {
    let engine = Engine::open_for(rootless);
    let containers = engine.store().list()?;
    let mut removed = Vec::new();
    for container in containers {
        let status = container.state.status;
        if status == vessel_core::config::ContainerStatus::Exited
            || status == vessel_core::config::ContainerStatus::Dead
            || status == vessel_core::config::ContainerStatus::Checkpointed
        {
            let id = container.id.clone();
            engine.remove(&id, true)?;
            removed.push(id);
        }
    }
    Ok(removed)
}

/// Prunes named volumes not mounted by any container. Returns removed names.
fn prune_volumes(rootless: bool) -> Result<Vec<String>, VesselError> {
    let engine = Engine::open_for(rootless);
    let containers = engine.store().list()?;
    let mut used: BTreeSet<String> = BTreeSet::new();
    for container in containers {
        for mount in &container.config.mounts {
            if let vessel_core::config::Mount::Bind { source, named, .. } = mount {
                if *named {
                    used.insert(source.clone());
                }
            }
        }
    }

    let volumes_dir = paths::volumes_dir_for(rootless);
    let mut removed = Vec::new();
    if let Ok(entries) = fs::read_dir(&volumes_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !used.contains(&name) {
                let path = entry.path();
                if path.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                }
                removed.push(name);
            }
        }
    }
    Ok(removed)
}

/// Executes `vessel system df`. Returns JSON-serializable disk usage.
pub fn df(rootless: bool, json_output: bool) -> Result<()> {
    let usage = DiskUsage::for_rootless(rootless);
    if json_output {
        let output = json!({
            "images": usage.images,
            "containers": usage.containers,
            "volumes": usage.volumes,
            "total": usage.total,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!("TYPE\t\tTOTAL (bytes)");
        println!("images\t\t{}", usage.images);
        println!("containers\t{}", usage.containers);
        println!("volumes\t\t{}", usage.volumes);
        println!("total\t\t{}", usage.total);
    }
    Ok(())
}

/// Executes `vessel system prune [--volumes]`.
pub fn prune(rootless: bool, volumes: bool, json_output: bool) -> Result<()> {
    let images_removed = prune_images(rootless)?;
    let containers_removed = prune_containers(rootless)?;
    let volumes_removed = if volumes {
        prune_volumes(rootless)?
    } else {
        Vec::new()
    };

    if json_output {
        let output = json!({
            "images_removed": images_removed.len(),
            "containers_removed": containers_removed.len(),
            "volumes_removed": volumes_removed.len(),
            "images": images_removed,
            "containers": containers_removed,
            "volumes": volumes_removed,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        if images_removed.is_empty() && containers_removed.is_empty() && volumes_removed.is_empty()
        {
            println!("Nothing to prune.");
        } else {
            if !images_removed.is_empty() {
                println!("Deleted images:");
                for img in &images_removed {
                    println!("  {img}");
                }
            }
            if !containers_removed.is_empty() {
                println!("Deleted containers:");
                for id in &containers_removed {
                    println!("  {id}");
                }
            }
            if !volumes_removed.is_empty() {
                println!("Deleted volumes:");
                for name in &volumes_removed {
                    println!("  {name}");
                }
            }
        }
    }
    Ok(())
}
