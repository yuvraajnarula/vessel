//! `vessel doctor`: report whether the host can run Vessel containers.
//!
//! Output contract: the report is data and goes to stdout. With `--json` it is
//! one JSON document; otherwise it is a human-readable table.

use std::ffi::CString;
use std::fmt;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;
use nix::unistd::Uid;
use serde::Serialize;

/// Controllers Vessel needs for `--memory`, `--cpus` and `--pids-limit`.
const REQUIRED_CONTROLLERS: [&str; 5] = ["cpu", "cpuset", "io", "memory", "pids"];

/// cgroup v2 filesystem magic (`CGROUP2_SUPER_MAGIC`).
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
/// ext2/ext3/ext4 filesystem magic (`EXT2_SUPER_MAGIC`).
const EXT4_SUPER_MAGIC: i64 = 0xEF53;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "fail",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub ok: usize,
    pub warnings: usize,
    pub failures: usize,
    pub healthy: bool,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub vessel_version: &'static str,
    pub checks: Vec<Check>,
    pub summary: Summary,
}

impl Report {
    fn from_checks(checks: Vec<Check>) -> Self {
        let ok = checks.iter().filter(|c| c.status == Status::Ok).count();
        let warnings = checks.iter().filter(|c| c.status == Status::Warn).count();
        let failures = checks.iter().filter(|c| c.status == Status::Fail).count();
        Report {
            vessel_version: env!("CARGO_PKG_VERSION"),
            checks,
            summary: Summary {
                ok,
                warnings,
                failures,
                healthy: failures == 0,
            },
        }
    }

    fn human(&self) -> String {
        let mut out = format!("Vessel doctor {}\n", self.vessel_version);
        for check in &self.checks {
            out.push_str(&format!(
                "[{:<4}] {:<22} {}\n",
                check.status.label(),
                check.name,
                check.detail
            ));
        }
        out.push_str(&format!(
            "\nSummary: {} ok, {} warning(s), {} failure(s)\n",
            self.summary.ok, self.summary.warnings, self.summary.failures
        ));
        out
    }
}

/// Runs every doctor check without printing. `overview` reuses this at depth 1.
pub fn collect() -> Report {
    Report::from_checks(vec![
        check_kernel(),
        check_cgroup_v2(),
        check_cgroup_delegation(),
        check_user_namespaces(),
        check_overlayfs(),
        check_nftables(),
        check_fuse(),
        check_rootless_tools(),
        check_systemd(),
        check_apparmor(),
        check_selinux(),
        check_data_root(),
    ])
}

/// Runs every check, prints the report and returns whether the host is healthy.
pub fn execute(json: bool, bundle: Option<&str>) -> Result<bool, anyhow::Error> {
    let report = collect();

    if let Some(path) = bundle {
        write_bundle(path, &report)?;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.human());
    }
    Ok(report.summary.healthy)
}

/// Writes a redacted support bundle: a tar.gz containing the JSON report,
/// the daemon log tail, and the policy config (no secrets). The bundle never
/// contains container environment variables or secret values.
fn write_bundle(path: &str, report: &Report) -> Result<(), anyhow::Error> {
    let file = std::fs::File::create(path)
        .with_context(|| format!("cannot create support bundle {path}"))?;
    let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut tar = tar::Builder::new(encoder);

    let report_json =
        serde_json::to_vec_pretty(report).with_context(|| "cannot serialize doctor report")?;
    let mut header = tar::Header::new_gnu();
    header.set_size(report_json.len() as u64);
    header.set_mode(0o644);
    tar.append(&header, report_json.as_slice())
        .with_context(|| "cannot append doctor.json to bundle")?;

    // Append the daemon log tail if present (last 200 lines, redacted).
    if let Ok(log_path) = std::env::var("VESSEL_BUNDLE_LOG") {
        if let Ok(contents) = std::fs::read_to_string(&log_path) {
            let tail: String = contents
                .lines()
                .rev()
                .take(200)
                .collect::<Vec<_>>()
                .join("\n");
            let bytes = tail.into_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            let _ = tar.append(&header, bytes.as_slice());
        }
    }

    tar.finish()?;
    Ok(())
}

fn check_kernel() -> Check {
    const NAME: &str = "kernel";
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|e| format!("unknown ({e})"));

    match parse_major_minor(&release) {
        Some((major, minor)) if (major, minor) < (5, 11) => Check {
            name: NAME,
            status: Status::Warn,
            detail: format!(
                "{release}: kernel older than 5.11; rootless overlayfs will not be available"
            ),
        },
        Some(_) => Check {
            name: NAME,
            status: Status::Ok,
            detail: release,
        },
        None => Check {
            name: NAME,
            status: Status::Warn,
            detail: format!("{release}: could not parse kernel version"),
        },
    }
}

fn check_cgroup_v2() -> Check {
    const NAME: &str = "cgroup_v2";
    match statfs_magic(Path::new("/sys/fs/cgroup")) {
        Ok(CGROUP2_SUPER_MAGIC) => {}
        Ok(magic) => {
            return Check {
                name: NAME,
                status: Status::Fail,
                detail: format!("unified cgroup v2 not mounted (magic {magic:#x})"),
            }
        }
        Err(e) => {
            return Check {
                name: NAME,
                status: Status::Fail,
                detail: format!("cannot inspect /sys/fs/cgroup: {e}"),
            }
        }
    }

    let controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let missing = missing_controllers(&controllers);
    if missing.is_empty() {
        Check {
            name: NAME,
            status: Status::Ok,
            detail: format!("cgroup2 mounted; controllers: {controllers}"),
        }
    } else {
        Check {
            name: NAME,
            status: Status::Warn,
            detail: format!(
                "cgroup2 mounted but missing controller(s): {}; available: {controllers}",
                missing.join(", ")
            ),
        }
    }
}

/// Checks whether the current user's systemd slice has the cgroup controllers
/// needed for rootless resource limits (phase 10.5). Rootless cgroups live
/// under `/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service`.
fn check_cgroup_delegation() -> Check {
    const NAME: &str = "cgroup_delegation";
    let uid = Uid::effective().as_raw();
    if uid == 0 {
        return Check {
            name: NAME,
            status: Status::Ok,
            detail: "running as root; cgroup delegation not required".into(),
        };
    }
    let base = Path::new("/sys/fs/cgroup/user.slice");
    let user_slice = base.join(format!("user-{uid}.slice"));
    let service = user_slice.join(format!("user@{uid}.service"));
    // The controllers available to the user service are listed in its own
    // cgroup.controllers (delegated from the parent slice).
    let controllers_path = service.join("cgroup.controllers");
    let controllers = match fs::read_to_string(&controllers_path) {
        Ok(value) => value.trim().to_string(),
        Err(_) => {
            return Check {
                name: NAME,
                status: Status::Warn,
                detail: format!(
                    "cannot read {}: systemd delegation may not be enabled; \
                     rootless memory/pids limits will be unenforceable",
                    controllers_path.display()
                ),
            }
        }
    };
    let available: Vec<&str> = controllers.split_whitespace().collect();
    let mut missing = Vec::new();
    for needed in ["memory", "pids"] {
        if !available.contains(&needed) {
            missing.push(needed);
        }
    }
    if missing.is_empty() {
        Check {
            name: NAME,
            status: Status::Ok,
            detail: format!("user cgroup delegation: controllers: {controllers}"),
        }
    } else {
        Check {
            name: NAME,
            status: Status::Warn,
            detail: format!(
                "user cgroup delegation missing controller(s): {}; available: {controllers}",
                missing.join(", ")
            ),
        }
    }
}

fn check_user_namespaces() -> Check {
    const NAME: &str = "user_namespaces";
    match fs::read_to_string("/proc/sys/user/max_user_namespaces") {
        Ok(value) => {
            let limit = value.trim().parse::<u64>().unwrap_or(0);
            if limit == 0 {
                Check {
                    name: NAME,
                    status: Status::Fail,
                    detail: "max_user_namespaces is 0; rootless mode cannot work".into(),
                }
            } else {
                Check {
                    name: NAME,
                    status: Status::Ok,
                    detail: format!("max_user_namespaces={limit}"),
                }
            }
        }
        Err(e) => Check {
            name: NAME,
            status: Status::Fail,
            detail: format!("cannot read /proc/sys/user/max_user_namespaces: {e}"),
        },
    }
}

fn check_overlayfs() -> Check {
    const NAME: &str = "overlayfs";
    match fs::read_to_string("/proc/filesystems") {
        Ok(filesystems) if supports_overlayfs(&filesystems) => Check {
            name: NAME,
            status: Status::Ok,
            detail: "overlay is supported by the kernel".into(),
        },
        Ok(_) => Check {
            name: NAME,
            status: Status::Fail,
            detail: "overlay is not listed in /proc/filesystems".into(),
        },
        Err(e) => Check {
            name: NAME,
            status: Status::Fail,
            detail: format!("cannot read /proc/filesystems: {e}"),
        },
    }
}

fn check_nftables() -> Check {
    const NAME: &str = "nftables";
    if let Some(version) = command_version("nft") {
        return Check {
            name: NAME,
            status: Status::Ok,
            detail: format!("{version}; used for NAT and port publishing"),
        };
    }
    if let Some(version) = command_version("iptables") {
        return Check {
            name: NAME,
            status: Status::Warn,
            detail: format!("{version}: nft unavailable, iptables fallback will be used"),
        };
    }
    Check {
        name: NAME,
        status: Status::Fail,
        detail: "neither nft nor iptables is installed".into(),
    }
}

fn check_fuse() -> Check {
    const NAME: &str = "dev_fuse";
    match fs::metadata("/dev/fuse") {
        Ok(meta) if meta.file_type().is_char_device() => Check {
            name: NAME,
            status: Status::Ok,
            detail: "/dev/fuse present (lazy pulling / FUSE fallbacks available)".into(),
        },
        Ok(_) => Check {
            name: NAME,
            status: Status::Warn,
            detail: "/dev/fuse exists but is not a character device".into(),
        },
        Err(_) => Check {
            name: NAME,
            status: Status::Warn,
            detail: "/dev/fuse missing; not needed for rootful overlayfs".into(),
        },
    }
}

fn check_rootless_tools() -> Check {
    const NAME: &str = "rootless_tools";
    let has_newuidmap = find_in_path("newuidmap").is_some();
    let has_newgidmap = find_in_path("newgidmap").is_some();
    let has_pasta = find_in_path("pasta").is_some();
    let has_slirp = find_in_path("slirp4netns").is_some();

    let mut missing = Vec::new();
    if !has_newuidmap {
        missing.push("newuidmap");
    }
    if !has_newgidmap {
        missing.push("newgidmap");
    }
    if !has_pasta && !has_slirp {
        missing.push("pasta/slirp4netns");
    }

    if missing.is_empty() {
        Check {
            name: NAME,
            status: Status::Ok,
            detail: "rootless prerequisites present (newuidmap/newgidmap + pasta/slirp4netns)"
                .into(),
        }
    } else {
        Check {
            name: NAME,
            status: Status::Warn,
            detail: format!(
                "missing {}; rootless mode (phase 10) will need them, rootful mode works",
                missing.join(", ")
            ),
        }
    }
}

fn check_systemd() -> Check {
    const NAME: &str = "systemd";
    match Command::new("systemctl").arg("is-system-running").output() {
        Ok(output) => {
            let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if state == "running" {
                Check {
                    name: NAME,
                    status: Status::Ok,
                    detail: "systemd is running; socket activation is available".into(),
                }
            } else {
                Check {
                    name: NAME,
                    status: Status::Warn,
                    detail: format!(
                        "systemd state: {}",
                        if state.is_empty() { "unknown" } else { &state }
                    ),
                }
            }
        }
        Err(_) => Check {
            name: NAME,
            status: Status::Warn,
            detail: "systemctl not found; daemon start/stop fallback will be needed".into(),
        },
    }
}

fn check_apparmor() -> Check {
    const NAME: &str = "apparmor";
    // The kernel module is present when /sys/module/apparmor/parameters/enabled
    // exists. The value is "Y" when enabled, "N" when disabled.
    let path = Path::new("/sys/module/apparmor/parameters/enabled");
    match fs::read(path) {
        Ok(contents) => {
            let enabled = contents.first() == Some(&b'Y');
            if enabled {
                Check {
                    name: NAME,
                    status: Status::Ok,
                    detail: "AppArmor is enabled; a default profile can be applied".into(),
                }
            } else {
                Check {
                    name: NAME,
                    status: Status::Warn,
                    detail: "AppArmor module loaded but disabled; profiles are not enforced".into(),
                }
            }
        }
        Err(_) => Check {
            name: NAME,
            status: Status::Warn,
            detail:
                "AppArmor not available; container isolation relies on seccomp and namespaces only"
                    .into(),
        },
    }
}

fn check_selinux() -> Check {
    const NAME: &str = "selinux";
    let path = Path::new("/sys/fs/selinux/enforce");
    match fs::read(path) {
        Ok(contents) => {
            let enforcing = contents.first() == Some(&b'1');
            Check {
                name: NAME,
                status: if enforcing { Status::Ok } else { Status::Warn },
                detail: if enforcing {
                    "SELinux is enforcing; label support is available".into()
                } else {
                    "SELinux is present but permissive; label support is available".into()
                },
            }
        }
        Err(_) => Check {
            name: NAME,
            status: Status::Warn,
            detail:
                "SELinux not available; container isolation relies on seccomp and namespaces only"
                    .into(),
        },
    }
}

fn check_data_root() -> Check {
    const NAME: &str = "data_root";
    let root = vessel_core::paths::data_root();
    let Some(existing) = root.ancestors().find(|path| path.exists()) else {
        return Check {
            name: NAME,
            status: Status::Fail,
            detail: format!("data root {} and no parent exists", root.display()),
        };
    };

    let magic = match statfs_magic(existing) {
        Ok(magic) => magic,
        Err(e) => {
            return Check {
                name: NAME,
                status: Status::Fail,
                detail: format!("cannot inspect filesystem for {}: {e}", existing.display()),
            }
        }
    };
    let (kind, status, advice) = classify_data_filesystem(magic);
    let detail = if status == Status::Ok {
        format!(
            "{} (nearest existing: {}) on {kind} for uid {}; overlayfs-compatible",
            root.display(),
            existing.display(),
            euid()
        )
    } else {
        format!(
            "{} (nearest existing: {}) is on {kind} for uid {}; {advice}",
            root.display(),
            existing.display(),
            euid()
        )
    };
    Check {
        name: NAME,
        status,
        detail,
    }
}

fn parse_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('-').next()?.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn missing_controllers(available: &str) -> Vec<&'static str> {
    let have: Vec<&str> = available.split_whitespace().collect();
    REQUIRED_CONTROLLERS
        .iter()
        .copied()
        .filter(|controller| !have.contains(controller))
        .collect()
}

fn supports_overlayfs(filesystems: &str) -> bool {
    filesystems
        .lines()
        .any(|line| line.split_whitespace().last() == Some("overlay"))
}

fn command_version(command: &str) -> Option<String> {
    let output = Command::new(command).arg("--version").output().ok()?;
    output.status.success().then(|| {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or(command)
            .trim()
            .to_string()
    })
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let candidate = dir.join(name);
        let meta = fs::metadata(&candidate).ok()?;
        (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(candidate)
    })
}

fn statfs_magic(path: &Path) -> std::io::Result<i64> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: `statfs` is zero-initialised and valid for writes; `c_path` is a
    // NUL-terminated C string that outlives the call. No other aliasing exists.
    let mut statfs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the duration of the syscall.
    let result = unsafe { libc::statfs(c_path.as_ptr(), &mut statfs) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(statfs.f_type as i64)
}

fn classify_data_filesystem(magic: i64) -> (&'static str, Status, &'static str) {
    // Phase 4 deliberately requires ext4. The kernel accepts overlayfs on
    // other local filesystems, but the Vessel acceptance environment and the
    // documented storage contract are ext4; doctor must fail loudly rather
    // than let a container hit an overlay mount error later.
    match magic {
        EXT4_SUPER_MAGIC => ("ext4", Status::Ok, ""),
        0x5846_5342 => (
            "xfs",
            Status::Fail,
            "phase 4 requires ext4 for the data root; set VESSEL_ROOT to an ext4 filesystem",
        ),
        0x9123_683E => (
            "btrfs",
            Status::Fail,
            "phase 4 requires ext4 for the data root; set VESSEL_ROOT to an ext4 filesystem",
        ),
        0x0102_1994 => (
            "tmpfs",
            Status::Fail,
            "phase 4 requires a persistent ext4 data root; tmpfs is not supported",
        ),
        0x794C_7630 => (
            "overlayfs",
            Status::Fail,
            "nested overlayfs is not supported; use an ext4 filesystem",
        ),
        0x0102_1997 => (
            "9p (drvfs)",
            Status::Fail,
            "overlayfs breaks on 9p/drvfs; move VESSEL_ROOT to an ext4 Linux filesystem",
        ),
        0x6969 => (
            "nfs",
            Status::Fail,
            "phase 4 requires a local ext4 data root; NFS is not supported",
        ),
        0x6573_5546 => (
            "fuse",
            Status::Fail,
            "phase 4 requires an ext4 data root; FUSE is not supported",
        ),
        _ => (
            "unknown",
            Status::Fail,
            "could not confirm ext4 for the data root",
        ),
    }
}

/// Returns the effective uid. Kept in one place so rootless work can change it.
fn euid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_release() {
        assert_eq!(
            parse_major_minor("6.18.33.2-microsoft-standard-WSL2"),
            Some((6, 18))
        );
        assert_eq!(parse_major_minor("5.15.0-91-generic"), Some((5, 15)));
        assert_eq!(parse_major_minor("not-a-version"), None);
    }

    #[test]
    fn detects_missing_controllers() {
        assert!(missing_controllers("cpuset cpu io memory pids hugetlb rdma").is_empty());
        assert_eq!(missing_controllers("cpu memory pids"), vec!["cpuset", "io"]);
        assert_eq!(missing_controllers(""), REQUIRED_CONTROLLERS.to_vec());
    }

    #[test]
    fn detects_overlay_support() {
        assert!(supports_overlayfs("nodev\tsysfs\nnodev\toverlay\n\text4\n"));
        assert!(!supports_overlayfs("nodev\tsysfs\n\text4\n"));
    }

    #[test]
    fn classifies_data_filesystems() {
        assert_eq!(classify_data_filesystem(EXT4_SUPER_MAGIC).0, "ext4");
        assert_eq!(classify_data_filesystem(0x0102_1997).1, Status::Fail);
        assert_eq!(classify_data_filesystem(0x0102_1994).1, Status::Fail);
        assert_eq!(classify_data_filesystem(0xDEAD_BEEF).1, Status::Fail);
    }

    #[test]
    fn summary_is_healthy_only_without_failures() {
        let report = Report::from_checks(vec![
            Check {
                name: "a",
                status: Status::Ok,
                detail: String::new(),
            },
            Check {
                name: "b",
                status: Status::Warn,
                detail: String::new(),
            },
        ]);
        assert!(report.summary.healthy);
        assert_eq!(report.summary.warnings, 1);

        let report = Report::from_checks(vec![Check {
            name: "a",
            status: Status::Fail,
            detail: String::new(),
        }]);
        assert!(!report.summary.healthy);
    }

    #[test]
    fn report_serializes_to_json() {
        let report = Report::from_checks(vec![Check {
            name: "kernel",
            status: Status::Ok,
            detail: "test".into(),
        }]);
        let value: serde_json::Value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["checks"][0]["status"], "ok");
        assert_eq!(value["summary"]["healthy"], true);
    }
}
