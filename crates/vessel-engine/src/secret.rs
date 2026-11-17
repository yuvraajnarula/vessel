//! Root-only secret store. Values live in `<data-root>/secrets/<name>` with
//! mode 0600; only names and targets are ever written to container records.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use vessel_core::error::VesselError;
use vessel_core::name::validate_secret_name;
use vessel_core::paths;
use vessel_core::time::now_unix;

/// Upper bound for one secret value. Keeps a hostile caller from exhausting
/// memory in the shim and matches the tmpfs size used at mount time.
pub const MAX_SECRET_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretInfo {
    pub name: String,
    pub created_at: u64,
}

fn ensure_store(rootless: bool) -> Result<PathBuf, VesselError> {
    paths::ensure_data_root_for(rootless)?;
    let directory = paths::secrets_dir_for(rootless);
    fs::create_dir_all(&directory).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot create secret directory {}: {error}",
            directory.display()
        ))
    })?;
    Ok(directory)
}

/// Stores a new secret. Existing names are never overwritten implicitly.
pub fn create(name: &str, value: &[u8], rootless: bool) -> Result<SecretInfo, VesselError> {
    validate_secret_name(name)?;
    if value.len() > MAX_SECRET_BYTES {
        return Err(VesselError::InvalidArgument(format!(
            "secret {name} is larger than {MAX_SECRET_BYTES} bytes"
        )));
    }
    let _directory = ensure_store(rootless)?;
    let path = paths::secret_path_for(rootless, name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(VesselError::InvalidArgument(format!(
                "secret {name} already exists"
            )))
        }
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot create secret {}: {error}",
                path.display()
            )))
        }
    };
    file.write_all(value).map_err(|error| {
        VesselError::Filesystem(format!("cannot write secret {}: {error}", path.display()))
    })?;
    file.sync_all().map_err(|error| {
        VesselError::Filesystem(format!("cannot sync secret {}: {error}", path.display()))
    })?;
    drop(file);
    // `mode(0o600)` is filtered by the umask, but never widened. Keep the
    // explicit chmod for stores created under an unusual umask.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot restrict secret {}: {error}",
            path.display()
        ))
    })?;
    Ok(SecretInfo {
        name: name.to_string(),
        created_at: now_unix(),
    })
}

/// Reads one secret value for a container start. The value is never logged or
/// serialized; callers must place it in a memfd or pass it directly to mount
/// setup.
pub fn read(name: &str, rootless: bool) -> Result<Vec<u8>, VesselError> {
    validate_secret_name(name)?;
    let path = paths::secret_path_for(rootless, name);
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(VesselError::InvalidArgument(format!(
                "secret {name} does not exist"
            )))
        }
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot open secret {name}: {error}"
            )))
        }
    };
    let metadata = file.metadata().map_err(|error| {
        VesselError::Filesystem(format!("cannot inspect secret {name}: {error}"))
    })?;
    if !metadata.file_type().is_file() {
        return Err(VesselError::Filesystem(format!(
            "secret {name} is not a regular file"
        )));
    }
    if metadata.len() > MAX_SECRET_BYTES as u64 {
        return Err(VesselError::InvalidArgument(format!(
            "secret {name} is larger than {MAX_SECRET_BYTES} bytes"
        )));
    }
    let mut value = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut value)
        .map_err(|error| VesselError::Filesystem(format!("cannot read secret {name}: {error}")))?;
    if value.len() > MAX_SECRET_BYTES {
        return Err(VesselError::InvalidArgument(format!(
            "secret {name} is larger than {MAX_SECRET_BYTES} bytes"
        )));
    }
    Ok(value)
}

/// Lists secret names and creation times, never values.
pub fn list(rootless: bool) -> Result<Vec<SecretInfo>, VesselError> {
    let directory = ensure_store(rootless)?;
    let entries = fs::read_dir(&directory).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot read secret directory {}: {error}",
            directory.display()
        ))
    })?;
    let mut secrets = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                return Err(VesselError::Filesystem(format!(
                    "cannot read secret directory entry: {error}"
                )))
            }
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if validate_secret_name(name).is_err() {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) if metadata.file_type().is_file() => metadata,
            _ => continue,
        };
        let created_at = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        secrets.push(SecretInfo {
            name: name.to_string(),
            created_at,
        });
    }
    secrets.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(secrets)
}

/// Removes one secret. Existing containers keep the value they received at
/// start time; a stopped container that is restarted will fail clearly.
pub fn remove(name: &str, rootless: bool) -> Result<(), VesselError> {
    validate_secret_name(name)?;
    let path = paths::secret_path_for(rootless, name);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(
            VesselError::InvalidArgument(format!("secret {name} does not exist")),
        ),
        Err(error) => Err(VesselError::Filesystem(format!(
            "cannot remove secret {name}: {error}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_names_that_are_paths() {
        assert!(validate_secret_name("../etc/shadow").is_err());
        assert!(validate_secret_name("ok").is_ok());
    }
}
