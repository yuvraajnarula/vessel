//! OCI mount option parsing (parent side, before `fork`).

use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use nix::mount::MsFlags;

use vessel_core::error::VesselError;

use crate::spec::MountSpec;

/// Opens a bind source without following symlinks and returns its path plus a
/// handle that pins the inode through setup.
pub fn pin_bind_source(source: &Path) -> Result<(PathBuf, Arc<File>), VesselError> {
    if !source.is_absolute()
        || source.components().any(|component| {
            matches!(
                component,
                Component::CurDir | Component::ParentDir | Component::Prefix(_)
            )
        })
    {
        return Err(VesselError::InvalidArgument(format!(
            "bind source {} must be an absolute path without . or .. components",
            source.display()
        )));
    }

    let mut current = match File::open("/") {
        Ok(file) => file,
        Err(error) => {
            return Err(VesselError::Filesystem(format!(
                "cannot open filesystem root for bind source: {error}"
            )))
        }
    };
    let components: Vec<_> = source
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();

    for (index, component) in components.iter().enumerate() {
        let name = match CString::new(component.as_bytes()) {
            Ok(name) => name,
            Err(_) => {
                return Err(VesselError::InvalidArgument(format!(
                    "bind source {} contains a NUL byte",
                    source.display()
                )))
            }
        };
        let final_component = index + 1 == components.len();
        let mut flags = libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if !final_component {
            flags |= libc::O_DIRECTORY;
        }
        // SAFETY: the name is NUL-terminated and current is an open directory
        // descriptor; openat does not retain either pointer.
        let fd = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return Err(VesselError::InvalidArgument(format!(
                "bind source {} cannot be resolved without following symlinks: {error}",
                source.display()
            )));
        }
        // SAFETY: openat returned a new descriptor on success.
        let next = unsafe { File::from_raw_fd(fd) };
        if final_component {
            let metadata = match next.metadata() {
                Ok(metadata) => metadata,
                Err(error) => {
                    return Err(VesselError::Filesystem(format!(
                        "cannot inspect bind source {}: {error}",
                        source.display()
                    )))
                }
            };
            if metadata.file_type().is_symlink() {
                return Err(VesselError::InvalidArgument(format!(
                    "bind source {} must not be a symlink",
                    source.display()
                )));
            }
        }
        current = next;
    }

    let handle = Arc::new(current);
    Ok((source.to_path_buf(), handle))
}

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
        bind_source_fd: None,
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
    use std::fs;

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

    #[test]
    fn pinned_bind_source_cannot_be_redirected_by_a_symlink_swap() {
        let root = std::env::temp_dir().join(format!(
            "vessel-pinned-bind-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source");
        let moved_source = root.join("source-opened");
        let outside = root.join("outside");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(source.join("marker"), "inside").unwrap();
        fs::write(outside.join("marker"), "outside").unwrap();

        let (_, handle) = pin_bind_source(&source).unwrap();
        fs::rename(&source, &moved_source).unwrap();
        std::os::unix::fs::symlink(&outside, &source).unwrap();

        assert_eq!(
            fs::read_to_string(
                PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd())).join("marker")
            )
            .unwrap(),
            "inside"
        );
        assert!(pin_bind_source(&source).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
