//! cgroup v2 management for the rootful and rootless runtime.
//!
//! The parent cgroup holds no processes; every container gets its own child
//! cgroup. Controllers are enabled in the parent before a child is created, as
//! cgroup v2 requires.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use vessel_core::config::CgroupLimits;
use vessel_core::error::VesselError;
use vessel_core::paths::cgroup_root_for;

const REMOVE_ATTEMPTS: usize = 100;
const REMOVE_DELAY: Duration = Duration::from_millis(20);

fn needed_controllers(rootless: bool) -> Vec<&'static str> {
    let mut controllers = vec!["memory", "pids"];
    if !rootless {
        controllers.push("cpu");
    }
    controllers
}

#[derive(Debug, Clone)]
pub struct Cgroup {
    path: Option<PathBuf>,
}

impl Cgroup {
    /// Returns an unmanaged cgroup handle for runtimes that apply OCI resource
    /// limits themselves.
    pub fn unmanaged() -> Self {
        Cgroup { path: None }
    }

    /// Creates the container cgroup and applies limits.
    ///
    /// The caller must have validated `id` (the runtime uses generated IDs, and
    /// the state store only accepts 64 hex characters).
    /// `rootless` indicates whether to use the rootless cgroup root (systemd delegation).
    pub fn create(id: &str, limits: &CgroupLimits, rootless: bool) -> Result<Self, VesselError> {
        if !is_valid_id(id) {
            return Err(VesselError::InvalidArgument(format!(
                "invalid container id {id:?}"
            )));
        }

        let parent = cgroup_root_for(rootless);
        if rootless && !has_limits(limits) {
            // User cgroup delegation is implemented in phase 10.5. Until
            // then, an unlimited rootless run does not join a child cgroup;
            // writing cgroup.procs may be denied even when mkdir succeeds.
            return Ok(Cgroup { path: None });
        }
        fs::create_dir_all(&parent).map_err(|error| {
            VesselError::Cgroup(format!("cannot create {}: {error}", parent.display()))
        })?;

        let root = if rootless {
            parent.parent().unwrap_or(Path::new("/sys/fs/cgroup"))
        } else {
            Path::new("/sys/fs/cgroup")
        };
        let available = fs::read_to_string(root.join("cgroup.controllers")).unwrap_or_default();
        let available: Vec<&str> = available.split_whitespace().collect();
        let missing: Vec<&str> = needed_controllers(rootless)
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

        ensure_controllers(&parent, limits, rootless)?;

        let path = parent.join(id);
        fs::create_dir(&path).map_err(|error| {
            VesselError::Cgroup(format!("cannot create cgroup {}: {error}", path.display()))
        })?;

        let cgroup = Cgroup { path: Some(path) };
        if let Err(error) = cgroup.apply(limits) {
            let _ = cgroup.remove();
            return Err(error);
        }
        Ok(cgroup)
    }

    /// Wraps an already-created cgroup directory (e.g. from a warm pool).
    /// Limits must be applied separately via [`Cgroup::apply`].
    pub fn from_existing(path: PathBuf) -> Self {
        Cgroup { path: Some(path) }
    }

    pub fn path(&self) -> &Path {
        self.path.as_deref().expect("unmanaged cgroup has no path")
    }

    /// Path for the runtime child to join, or `None` when rootless execution
    /// is allowed without delegated cgroups and no limits were requested.
    pub fn runtime_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn apply(&self, limits: &CgroupLimits) -> Result<(), VesselError> {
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
            // Rootless delegations may not expose cpu.max. The controller
            // setup already logs the degradation; do not fail the run.
            if self
                .path
                .as_ref()
                .is_some_and(|path| path.join("cpu.max").exists())
            {
                self.write("cpu.max", &format!("{quota} {}\n", limits.cpu_period))?;
            }
        }
        if let Some(pids) = limits.pids_max {
            self.write("pids.max", &format!("{pids}\n"))?;
        }
        Ok(())
    }

    fn write(&self, file: &str, value: &str) -> Result<(), VesselError> {
        let Some(path) = &self.path else {
            return Err(VesselError::Cgroup(
                "cannot apply a resource limit without a delegated cgroup".into(),
            ));
        };
        write_file(&path.join(file), value, file)
    }

    /// True when the kernel recorded at least one OOM kill for this cgroup.
    pub fn oom_killed(&self) -> Result<bool, VesselError> {
        let Some(cgroup) = &self.path else {
            return Ok(false);
        };
        let path = cgroup.join("memory.events");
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
        match &self.path {
            Some(path) => remove_path(path),
            None => Ok(()),
        }
    }
}

fn has_limits(limits: &CgroupLimits) -> bool {
    limits.memory_max.is_some()
        || limits.memory_swap_max.is_some()
        || limits.cpu_quota.is_some()
        || limits.pids_max.is_some()
}

/// Removes a cgroup by ID without requiring a `Cgroup` value. Used by the state
/// store when reconciling containers whose supervisor disappeared.
pub fn remove_by_id(id: &str) -> Result<(), VesselError> {
    if !is_valid_id(id) {
        return Err(VesselError::InvalidArgument(format!(
            "invalid container id {id:?}"
        )));
    }
    remove_path(&cgroup_root_for(false).join(id))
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
fn ensure_controllers(
    parent: &Path,
    limits: &CgroupLimits,
    rootless: bool,
) -> Result<(), VesselError> {
    let needed = |controller: &str| match controller {
        "memory" => limits.memory_max.is_some() || limits.memory_swap_max.is_some(),
        "cpu" => limits.cpu_quota.is_some(),
        "pids" => limits.pids_max.is_some(),
        _ => false,
    };

    let root = if rootless {
        // The delegated service cgroup is the effective root for a rootless
        // user. Do not try to write to its parent (`user-<uid>.slice`): that
        // slice belongs to systemd, not to the user.
        parent
    } else {
        Path::new("/sys/fs/cgroup")
    };

    for controller in ["memory", "pids", "cpu"] {
        // A rootless delegation commonly exposes only memory and pids. The
        // cpu controller cannot be enabled from inside the user slice, so an
        // unprivileged `--cpus` request degrades to no CPU quota instead of
        // failing the whole container.
        if rootless && controller == "cpu" {
            if needed(controller) {
                tracing::debug!("cpu controller is unavailable in rootless mode");
            }
            continue;
        }
        if let Err(error) = enable_controller(root, parent, controller) {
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
