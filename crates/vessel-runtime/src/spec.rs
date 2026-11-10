//! The container specification shared by the launcher and the post-fork code.
//!
//! Modelled on the OCI `config.json` fields Vessel needs now, so moving the
//! runtime behind the OCI interface in phase 3 does not reshape the core.

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ContainerSpec {
    pub rootfs: PathBuf,
    pub hostname: String,
    pub command: Vec<String>,
    pub no_init: bool,
    /// Already-created per-container cgroup that the setup child joins before
    /// unsharing. Its descendants inherit membership.
    pub cgroup_path: Option<PathBuf>,
}
