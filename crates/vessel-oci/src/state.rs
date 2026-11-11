//! OCI container state, stored under `--root <id>/`.
//!
//! `state.json` is the document callers see through `state`. `internal.json`
//! holds the PID start time and cgroup name, which are runtime bookkeeping and
//! not part of the OCI state schema.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const OCI_VERSION_MIN: &str = "1.0.0";
pub const OCI_VERSION_MAX: &str = "1.3.0";

pub const STATUS_CREATED: &str = "created";
pub const STATUS_RUNNING: &str = "running";
#[allow(dead_code)]
pub const STATUS_STOPPED: &str = "stopped";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciState {
    pub oci_version: String,
    pub id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    pub bundle: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<HashMap<String, String>>,
}

impl OciState {
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).context("cannot serialize OCI state")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InternalState {
    pub pid_start_time: Option<u64>,
    pub cgroup_id: String,
    #[serde(default = "default_true")]
    pub has_process: bool,
}

fn default_true() -> bool {
    true
}

pub struct StatePaths {
    id: String,
    dir: PathBuf,
}

impl StatePaths {
    pub fn new(root: &Path, id: &str) -> Result<Self> {
        validate_id(id)?;
        Ok(StatePaths {
            id: id.to_string(),
            dir: root.join(id),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn state_file(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn internal_file(&self) -> PathBuf {
        self.dir.join("internal.json")
    }

    pub fn start_fifo(&self) -> PathBuf {
        self.dir.join("start.fifo")
    }

    pub fn gate_fifo(&self) -> PathBuf {
        self.dir.join("create.fifo")
    }

    pub fn exists(&self) -> bool {
        self.dir.exists()
    }

    pub fn create(&self) -> Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("cannot create state directory {}", self.dir.display()))?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot secure state directory {}", self.dir.display()))?;
        Ok(())
    }

    pub fn remove(&self) -> Result<()> {
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error)
                .with_context(|| format!("cannot remove state directory {}", self.dir.display())),
        }
    }

    pub fn load(&self) -> Result<(OciState, InternalState)> {
        let state = load_json(&self.state_file())?;
        let internal = load_json(&self.internal_file())?;
        Ok((state, internal))
    }

    pub fn save_state(&self, state: &OciState) -> Result<()> {
        write_json(&self.state_file(), state)
    }

    pub fn save_internal(&self, internal: &InternalState) -> Result<()> {
        write_json(&self.internal_file(), internal)
    }
}

/// Container IDs become directory names. The OCI spec requires a single path
/// component with no slash; everything else is accepted.
pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 255
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\0')
    {
        bail!("invalid container id {id:?}");
    }
    Ok(())
}

/// Maps an OCI ID onto a cgroup v2 directory name. Vessel's cgroup helper only
/// accepts 64 hex characters, so unusual IDs are hashed deterministically.
pub fn cgroup_name(id: &str) -> String {
    if id.len() == 64 && id.chars().all(|character| character.is_ascii_hexdigit()) {
        return id.to_ascii_lowercase();
    }
    let first = fnv1a(id.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let second = fnv1a(id.as_bytes(), 0x8422_2325_cbf2_9ce4);
    format!(
        "{first:016x}{second:016x}{:016x}{:016x}",
        first.rotate_left(23),
        second.rotate_left(41)
    )
}

fn fnv1a(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub fn mkfifo(path: &Path) -> Result<()> {
    use nix::sys::stat::Mode;
    nix::unistd::mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)
        .with_context(|| format!("cannot create fifo {}", path.display()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let temporary = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(value).context("cannot serialize state")?;
    fs::write(&temporary, &bytes)
        .with_context(|| format!("cannot write {}", temporary.display()))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot secure {}", temporary.display()))?;
    fs::rename(&temporary, path).with_context(|| format!("cannot replace {}", path.display()))?;
    Ok(())
}

fn load_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_single_path_components() {
        assert!(validate_id("abc-123").is_ok());
        assert!(validate_id("").is_err());
        assert!(validate_id("../etc").is_err());
        assert!(validate_id("a/b").is_err());
        assert!(validate_id(".").is_err());
    }

    #[test]
    fn cgroup_names_are_always_64_hex() {
        for id in ["abc", &"a".repeat(64), "runtime-tools__123"] {
            let name = cgroup_name(id);
            assert_eq!(name.len(), 64);
            assert!(name.chars().all(|character| character.is_ascii_hexdigit()));
        }
        assert_eq!(cgroup_name(&"A".repeat(64)), "a".repeat(64));
        assert_eq!(cgroup_name("stable"), cgroup_name("stable"));
        assert_ne!(cgroup_name("one"), cgroup_name("two"));
    }
}
