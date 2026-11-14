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

fn volume_dir(name: &str) -> PathBuf {
    paths::volume_dir(name)
}

pub fn data_dir(name: &str) -> PathBuf {
    paths::volume_data_dir(name)
}

fn meta_path(name: &str) -> PathBuf {
    volume_dir(name).join("meta.json")
}

pub fn create(name: &str) -> Result<VolumeInfo, VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name);
    if dir.exists() {
        return Err(VesselError::InvalidArgument(format!(
            "volume {name} already exists"
        )));
    }
    let data = data_dir(name);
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
    let path = meta_path(name);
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

pub fn ensure(name: &str) -> Result<PathBuf, VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name);
    if !dir.exists() {
        let _ = create(name)?;
    } else {
        let data = data_dir(name);
        fs::create_dir_all(&data).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create volume data directory {}: {error}",
                data.display()
            ))
        })?;
    }
    Ok(data_dir(name))
}

pub fn list() -> Result<Vec<VolumeInfo>, VesselError> {
    let root = paths::volumes_dir();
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
        out.push(inspect(&name).unwrap_or(VolumeInfo {
            name: name.clone(),
            mountpoint: data_dir(&name).to_string_lossy().to_string(),
        }));
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn inspect(name: &str) -> Result<VolumeInfo, VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name);
    if !dir.exists() {
        return Err(VesselError::InvalidArgument(format!(
            "volume {name} not found"
        )));
    }
    let path = meta_path(name);
    if path.exists() {
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(info) = serde_json::from_str::<VolumeInfo>(&text) {
                return Ok(info);
            }
        }
    }
    Ok(VolumeInfo {
        name: name.to_string(),
        mountpoint: data_dir(name).to_string_lossy().to_string(),
    })
}

pub fn remove(name: &str) -> Result<(), VesselError> {
    validate_volume_name(name)?;
    let dir = volume_dir(name);
    if !dir.exists() {
        return Err(VesselError::InvalidArgument(format!(
            "volume {name} not found"
        )));
    }
    fs::remove_dir_all(&dir).map_err(|error| {
        VesselError::Filesystem(format!("cannot remove volume {}: {error}", dir.display()))
    })
}

/// Best-effort safe resolution for host bind sources.
/// Tries `openat2` with `RESOLVE_IN_ROOT|RESOLVE_NO_SYMLINKS` when available;
/// falls back to canonicalization (rejects non-existent paths).
pub fn resolve_bind_source(source: &std::path::Path) -> Result<PathBuf, VesselError> {
    if !source.is_absolute() {
        return Err(VesselError::InvalidArgument(format!(
            "bind source {} must be an absolute path",
            source.display()
        )));
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(resolved) = resolve_with_openat2(source) {
            return Ok(resolved);
        }
    }
    source.canonicalize().map_err(|error| {
        VesselError::InvalidArgument(format!(
            "bind source {} cannot be resolved safely: {error}",
            source.display()
        ))
    })
}

#[cfg(target_os = "linux")]
fn resolve_with_openat2(path: &std::path::Path) -> Result<PathBuf, std::io::Error> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    const SYS_OPENAT2: libc::c_long = 437;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    let dir = std::fs::File::open("/")?;
    let rel = path.strip_prefix("/").unwrap_or(path);
    let c_path = CString::new(rel.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_IN_ROOT,
    };
    // SAFETY: syscall arguments are valid for the duration of the call.
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            dir.as_raw_fd(),
            c_path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a valid open descriptor on success.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
    let proc_path = format!("/proc/self/fd/{}", owned.as_raw_fd());
    std::fs::canonicalize(proc_path)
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
