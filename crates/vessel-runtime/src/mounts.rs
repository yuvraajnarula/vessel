//! OCI mount option parsing (parent side, before `fork`).

use std::path::{Component, Path, PathBuf};

use nix::mount::MsFlags;

use vessel_core::error::VesselError;

use crate::spec::MountSpec;

/// Parses one OCI mount entry. The destination must be an absolute path with no
/// `..` components; it is later resolved under the container root.
pub fn parse_mount(
    destination: &Path,
    source: Option<&Path>,
    fstype: Option<&str>,
    options: &[String],
) -> Result<MountSpec, VesselError> {
    if !destination.is_absolute() {
        return Err(VesselError::InvalidArgument(format!(
            "mount destination {} is not absolute",
            destination.display()
        )));
    }
    if destination
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(VesselError::InvalidArgument(format!(
            "mount destination {} contains '..'",
            destination.display()
        )));
    }

    let mut flags = MsFlags::empty();
    let mut bind = false;
    let mut recursive = false;
    let mut propagation = None;
    let mut data = Vec::new();

    for option in options {
        match option.as_str() {
            "ro" => flags |= MsFlags::MS_RDONLY,
            "rw" => flags.remove(MsFlags::MS_RDONLY),
            "suid" => flags.remove(MsFlags::MS_NOSUID),
            "nosuid" => flags |= MsFlags::MS_NOSUID,
            "dev" => flags.remove(MsFlags::MS_NODEV),
            "nodev" => flags |= MsFlags::MS_NODEV,
            "exec" => flags.remove(MsFlags::MS_NOEXEC),
            "noexec" => flags |= MsFlags::MS_NOEXEC,
            "sync" => flags |= MsFlags::MS_SYNCHRONOUS,
            "async" => flags.remove(MsFlags::MS_SYNCHRONOUS),
            "dirsync" => flags |= MsFlags::MS_DIRSYNC,
            "remount" => flags |= MsFlags::MS_REMOUNT,
            "mand" => flags |= MsFlags::MS_MANDLOCK,
            "nomand" => flags.remove(MsFlags::MS_MANDLOCK),
            "atime" => flags.remove(MsFlags::MS_NOATIME),
            "noatime" => flags |= MsFlags::MS_NOATIME,
            "diratime" => flags.remove(MsFlags::MS_NODIRATIME),
            "nodiratime" => flags |= MsFlags::MS_NODIRATIME,
            "relatime" => flags |= MsFlags::MS_RELATIME,
            "norelatime" => flags.remove(MsFlags::MS_RELATIME),
            "strictatime" => flags |= MsFlags::MS_STRICTATIME,
            "nostrictatime" => flags.remove(MsFlags::MS_STRICTATIME),
            "lazytime" => flags |= MsFlags::MS_LAZYTIME,
            "nolazytime" => flags.remove(MsFlags::MS_LAZYTIME),
            "silent" => flags |= MsFlags::MS_SILENT,
            "bind" => bind = true,
            "rbind" => {
                bind = true;
                recursive = true;
            }
            "private" => propagation = Some(MsFlags::MS_PRIVATE),
            "rprivate" => propagation = Some(MsFlags::MS_PRIVATE | MsFlags::MS_REC),
            "shared" => propagation = Some(MsFlags::MS_SHARED),
            "rshared" => propagation = Some(MsFlags::MS_SHARED | MsFlags::MS_REC),
            "slave" => propagation = Some(MsFlags::MS_SLAVE),
            "rslave" => propagation = Some(MsFlags::MS_SLAVE | MsFlags::MS_REC),
            "unbindable" => propagation = Some(MsFlags::MS_UNBINDABLE),
            "runbindable" => propagation = Some(MsFlags::MS_UNBINDABLE | MsFlags::MS_REC),
            // devpts requires newinstance as a mount option, not an fstab
            // flag; pass it through as filesystem data.
            "defaults" | "seclabel" => {}
            "newinstance" => data.push(option.to_string()),
            option if option.contains('=') => data.push(option.to_string()),
            other => {
                return Err(VesselError::InvalidArgument(format!(
                    "unsupported mount option {other:?} on {}",
                    destination.display()
                )))
            }
        }
    }

    if bind && source.is_none() {
        return Err(VesselError::InvalidArgument(format!(
            "bind mount {} has no source",
            destination.display()
        )));
    }

    Ok(MountSpec {
        destination: destination.to_path_buf(),
        source: source.map(Path::to_path_buf),
        fstype: fstype
            .filter(|kind| !kind.is_empty() && *kind != "bind")
            .map(str::to_string),
        flags,
        data: if data.is_empty() {
            None
        } else {
            Some(data.join(","))
        },
        bind,
        recursive,
        propagation,
    })
}

/// Returns the path under `root` for an absolute container destination.
pub fn under_root(root: &Path, destination: &Path) -> PathBuf {
    let relative = destination.strip_prefix("/").unwrap_or(destination);
    root.join(relative)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_mount() {
        let mount = parse_mount(
            Path::new("/proc"),
            Some(Path::new("proc")),
            Some("proc"),
            &["nosuid".into(), "noexec".into()],
        )
        .unwrap();
        assert!(mount.flags.contains(MsFlags::MS_NOSUID));
        assert!(mount.flags.contains(MsFlags::MS_NOEXEC));
        assert!(!mount.bind);
        assert_eq!(mount.fstype.as_deref(), Some("proc"));
    }

    #[test]
    fn parses_recursive_read_only_bind() {
        let mount = parse_mount(
            Path::new("/etc/hosts"),
            Some(Path::new("/var/lib/docker/containers/hosts")),
            Some("bind"),
            &["rbind".into(), "ro".into(), "rprivate".into()],
        )
        .unwrap();
        assert!(mount.bind);
        assert!(mount.recursive);
        assert!(mount.flags.contains(MsFlags::MS_RDONLY));
        assert_eq!(
            mount.propagation,
            Some(MsFlags::MS_PRIVATE | MsFlags::MS_REC)
        );
        assert_eq!(mount.fstype, None);
    }

    #[test]
    fn preserves_filesystem_data_options() {
        let mount = parse_mount(
            Path::new("/dev/shm"),
            Some(Path::new("tmpfs")),
            Some("tmpfs"),
            &[
                "nosuid".into(),
                "nodev".into(),
                "mode=1777".into(),
                "size=64k".into(),
            ],
        )
        .unwrap();
        assert_eq!(mount.data.as_deref(), Some("mode=1777,size=64k"));
    }

    #[test]
    fn rejects_relative_and_traversing_destinations() {
        assert!(parse_mount(Path::new("proc"), None, Some("proc"), &[]).is_err());
        assert!(parse_mount(Path::new("/a/../b"), None, Some("tmpfs"), &[]).is_err());
    }

    #[test]
    fn passes_devpts_newinstance_as_data() {
        let mount = parse_mount(
            Path::new("/dev/pts"),
            Some(Path::new("devpts")),
            Some("devpts"),
            &[
                "newinstance".into(),
                "ptmxmode=0666".into(),
                "mode=0620".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            mount.data.as_deref(),
            Some("newinstance,ptmxmode=0666,mode=0620")
        );
    }

    #[test]
    fn rejects_unknown_options() {
        assert!(parse_mount(Path::new("/x"), None, Some("tmpfs"), &["mystery".into()]).is_err());
    }

    #[test]
    fn bind_mount_requires_a_source() {
        assert!(parse_mount(Path::new("/x"), None, Some("tmpfs"), &["bind".into()]).is_err());
    }
}
