//! Named volume storage under `<data-root>/volumes/<name>`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use vessel_core::error::VesselError;
use vessel_core::name::validate_volume_name;
use vessel_core::paths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub name: String,
    pub mountpoint: String,
}

fn volume_dir(name: &str, rootless: bool) -> PathBuf {
    paths::volume_dir_for(name, rootless)
}

pub fn data_dir(name: &str, rootless: bool) -> PathBuf {
    paths::volume_data_dir_for(name, rootless)
}

fn meta_path(name: &str, rootless: bool) -> PathBuf {
    volume_dir(name, rootless).join("meta.json")
}

pub fn create(name: &str, rootless: bool) -> Result<VolumeInfo, VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name, rootless);
    if dir.exists() {
        return Err(VesselError::InvalidArgument(format!(
            "volume {name} already exists"
        )));
    }
    let data = data_dir(name, rootless);
    fs::create_dir_all(&data).map_err(|error| {
        VesselError::Filesystem(format!("cannot create volume {}: {error}", data.display()))
    })?;
    let info = VolumeInfo {
        name: name.to_string(),
        mountpoint: data.to_string_lossy().to_string(),
    };
    let meta = serde_json::to_vec_pretty(&info).map_err(|error| {
        VesselError::Internal(format!("cannot encode volume metadata: {error}"))
    })?;
    let path = meta_path(name, rootless);
    let mut file = fs::File::create(&path).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write volume metadata {}: {error}",
            path.display()
        ))
    })?;
    file.write_all(&meta).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write volume metadata {}: {error}",
            path.display()
        ))
    })?;
    Ok(info)
}

pub fn ensure(name: &str, rootless: bool) -> Result<PathBuf, VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name, rootless);
    if !dir.exists() {
        let _ = create(name, rootless)?;
    } else {
        let data = data_dir(name, rootless);
        fs::create_dir_all(&data).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create volume data directory {}: {error}",
                data.display()
            ))
        })?;
    }
    Ok(data_dir(name, rootless))
}

pub fn list(rootless: bool) -> Result<Vec<VolumeInfo>, VesselError> {
    let root = paths::volumes_dir_for(rootless);
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&root).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot read volumes directory {}: {error}",
            root.display()
        ))
    })? {
        let entry = entry.map_err(|error| {
            VesselError::Filesystem(format!("cannot read volumes directory entry: {error}"))
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_volume_name(&name).is_err() {
            continue;
        }
        out.push(inspect(&name, rootless)?);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn inspect(name: &str, rootless: bool) -> Result<VolumeInfo, VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name, rootless);
    if !dir.exists() {
        return Err(VesselError::InvalidArgument(format!(
            "volume {name} not found"
        )));
    }
    let path = meta_path(name, rootless);
    match fs::read_to_string(&path) {
        Ok(text) => {
            return serde_json::from_str::<VolumeInfo>(&text).map_err(|error| {
                VesselError::Internal(format!(
                    "cannot decode volume metadata {}: {error}",
                    path.display()
                ))
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot read volume metadata {}: {error}",
                path.display()
            )))
        }
    }
    Ok(VolumeInfo {
        name: name.to_string(),
        mountpoint: data_dir(name, rootless).to_string_lossy().to_string(),
    })
}

pub fn remove(name: &str, rootless: bool) -> Result<(), VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name, rootless);
    if !dir.exists() {
        return Err(VesselError::InvalidArgument(format!(
            "volume {name} not found"
        )));
    }
    // Refuse to delete data that a container record still references, even a
    // stopped one: restarting that container must not silently get a fresh
    // volume.
    for container in crate::store::ContainerStore::open_for(rootless).list()? {
        for mount in &container.config.mounts {
            if let vessel_core::config::Mount::Bind {
                source,
                named: true,
                ..
            } = mount
            {
                if source == name {
                    return Err(VesselError::InvalidArgument(format!(
                        "volume {name} is in use by container {} ({})",
                        container.name, container.id
                    )));
                }
            }
        }
    }
    fs::remove_dir_all(&dir).map_err(|error| {
        VesselError::Filesystem(format!("cannot remove volume {}: {error}", dir.display()))
    })
}

pub fn is_named_volume_source(source: &str) -> bool {
    if source.is_empty() || source.starts_with('/') || source.starts_with('.') {
        return false;
    }
    if source.contains('/') || source.contains('\\') || source.contains(':') {
        return false;
    }
    validate_volume_name(source).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_name_detection() {
        assert!(is_named_volume_source("data"));
        assert!(is_named_volume_source("my_volume-1"));
        assert!(!is_named_volume_source("/tmp/data"));
        assert!(!is_named_volume_source("./data"));
        assert!(!is_named_volume_source("../data"));
        assert!(!is_named_volume_source(""));
        assert!(!is_named_volume_source("C:\\data"));
    }
}
