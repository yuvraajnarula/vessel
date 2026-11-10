//! cgroup v2 management for the rootful runtime.
//!
//! The parent cgroup (`/sys/fs/cgroup/vessel`) holds no processes; every
//! container gets its own child cgroup. Controllers are enabled in the parent
//! before a child is created, as cgroup v2 requires.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use vessel_core::config::CgroupLimits;
use vessel_core::error::VesselError;
use vessel_core::paths::CGROUP_ROOT;

const NEEDED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
const REMOVE_ATTEMPTS: usize = 100;
const REMOVE_DELAY: Duration = Duration::from_millis(20);

#[derive(Debug, Clone)]
pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    /// Creates `/sys/fs/cgroup/vessel/<id>` and applies limits.
    ///
    /// The caller must have validated `id` (the runtime uses generated IDs, and
    /// the state store only accepts 64 hex characters).
    pub fn create(id: &str, limits: &CgroupLimits) -> Result<Self, VesselError> {
        if !is_valid_id(id) {
            return Err(VesselError::InvalidArgument(format!(
                "invalid container id {id:?}"
            )));
        }

        let parent = PathBuf::from(CGROUP_ROOT);
        fs::create_dir_all(&parent).map_err(|error| {
            VesselError::Cgroup(format!("cannot create {}: {error}", parent.display()))
        })?;

        let available = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
        let available: Vec<&str> = available.split_whitespace().collect();
        let missing: Vec<&str> = NEEDED_CONTROLLERS
            .iter()
            .copied()
            .filter(|controller| !available.contains(controller))
            .collect();
        if !missing.is_empty() {
            return Err(VesselError::Cgroup(format!(
                "kernel is missing cgroup controller(s): {} (available: {})",
                missing.join(", "),
                available.join(" ")
            )));
        }

        let processes = fs::read_to_string(parent.join("cgroup.procs")).unwrap_or_default();
        if !processes.trim().is_empty() {
            return Err(VesselError::Cgroup(format!(
                "{} contains processes; the parent cgroup must stay empty",
                parent.display()
            )));
        }

        ensure_controllers(&parent, limits)?;

        let path = parent.join(id);
        fs::create_dir(&path).map_err(|error| {
            VesselError::Cgroup(format!("cannot create cgroup {}: {error}", path.display()))
        })?;

        let cgroup = Cgroup { path };
        if let Err(error) = cgroup.apply(limits) {
            let _ = cgroup.remove();
            return Err(error);
        }
        Ok(cgroup)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn apply(&self, limits: &CgroupLimits) -> Result<(), VesselError> {
        if let Some(memory) = limits.memory_max {
            self.write("memory.max", &format!("{memory}\n"))?;
            // Kill the whole cgroup on OOM so the shell cannot keep going with
            // a half-dead pipeline (phase 2.7 uses memory.events).
            self.write("memory.oom.group", "1\n")?;
        }
        if let Some(swap) = limits.memory_swap_max {
            self.write("memory.swap.max", &format!("{swap}\n"))?;
        }
        if let Some(quota) = limits.cpu_quota {
            self.write("cpu.max", &format!("{quota} {}\n", limits.cpu_period))?;
        }
        if let Some(pids) = limits.pids_max {
            self.write("pids.max", &format!("{pids}\n"))?;
        }
        Ok(())
    }

    fn write(&self, file: &str, value: &str) -> Result<(), VesselError> {
        write_file(&self.path.join(file), value, file)
    }

    /// True when the kernel recorded at least one OOM kill for this cgroup.
    pub fn oom_killed(&self) -> Result<bool, VesselError> {
        let path = self.path.join("memory.events");
        let events = fs::read_to_string(&path).map_err(|error| {
            VesselError::Cgroup(format!("cannot read {}: {error}", path.display()))
        })?;
        for line in events.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() == Some("oom_kill") {
                return Ok(fields
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    > 0);
            }
        }
        Ok(false)
    }

    /// Removes the cgroup, retrying while processes are still exiting.
    pub fn remove(&self) -> Result<(), VesselError> {
        remove_path(&self.path)
    }
}

/// Removes a cgroup by ID without requiring a `Cgroup` value. Used by the state
/// store when reconciling containers whose supervisor disappeared.
pub fn remove_by_id(id: &str) -> Result<(), VesselError> {
    if !is_valid_id(id) {
        return Err(VesselError::InvalidArgument(format!(
            "invalid container id {id:?}"
        )));
    }
    remove_path(&PathBuf::from(CGROUP_ROOT).join(id))
}

/// Enables the controllers a container needs at the Vessel parent.
///
/// On systemd hosts the root `cgroup.subtree_control` often exposes only some
/// controllers (this WSL2 host starts with memory and pids). A controller can
/// only be enabled in a child after it is enabled at the root, and the root is
/// exempt from the "no internal processes" rule, so Vessel enables missing
/// controllers at the root first. Controllers that are not needed by this
/// container are best-effort: a host may forbid enabling them, and that must
/// not block a run that did not ask for them.
fn ensure_controllers(parent: &Path, limits: &CgroupLimits) -> Result<(), VesselError> {
    let needed = |controller: &str| match controller {
        "memory" => limits.memory_max.is_some() || limits.memory_swap_max.is_some(),
        "cpu" => limits.cpu_quota.is_some(),
        "pids" => limits.pids_max.is_some(),
        _ => false,
    };

    for controller in ["memory", "pids", "cpu"] {
        if let Err(error) = enable_controller(Path::new("/sys/fs/cgroup"), parent, controller) {
            if needed(controller) {
                return Err(VesselError::Cgroup(format!(
                    "cannot enable {controller} controller: {error}"
                )));
            }
            tracing::debug!(controller, %error, "optional cgroup controller unavailable");
        }
    }
    Ok(())
}

fn enable_controller(root: &Path, parent: &Path, controller: &str) -> Result<(), String> {
    let root_control = fs::read_to_string(root.join("cgroup.subtree_control"))
        .map_err(|error| format!("cannot read root subtree_control: {error}"))?;
    if !root_control
        .split_whitespace()
        .any(|item| item == controller)
    {
        write_file(
            &root.join("cgroup.subtree_control"),
            &format!("+{controller}\n"),
            "enable root controller",
        )
        .map_err(|error| error.to_string())?;
    }

    let parent_control = fs::read_to_string(parent.join("cgroup.subtree_control"))
        .map_err(|error| format!("cannot read parent subtree_control: {error}"))?;
    if !parent_control
        .split_whitespace()
        .any(|item| item == controller)
    {
        write_file(
            &parent.join("cgroup.subtree_control"),
            &format!("+{controller}\n"),
            "enable controller",
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn remove_path(path: &Path) -> Result<(), VesselError> {
    let mut last_error = None;
    for _ in 0..REMOVE_ATTEMPTS {
        match fs::remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                let busy = matches!(
                    error.raw_os_error(),
                    Some(libc::EBUSY) | Some(libc::ENOTEMPTY) | Some(libc::EAGAIN)
                );
                last_error = Some(error);
                if !busy {
                    break;
                }
                sleep(REMOVE_DELAY);
            }
        }
    }
    Err(VesselError::Cgroup(format!(
        "cannot remove cgroup {}: {}",
        path.display(),
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "unknown error".into())
    )))
}

fn write_file(path: &Path, value: &str, label: &str) -> Result<(), VesselError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| {
            VesselError::Cgroup(format!(
                "cannot open {} for {label}: {error}",
                path.display()
            ))
        })?;
    file.write_all(value.as_bytes()).map_err(|error| {
        VesselError::Cgroup(format!(
            "cannot write {} for {label}: {error}",
            path.display()
        ))
    })
}

fn is_valid_id(id: &str) -> bool {
    id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_must_be_full_hex() {
        assert!(!is_valid_id("../../etc"));
        assert!(!is_valid_id("abc"));
        assert!(is_valid_id(&"a".repeat(64)));
    }
}
