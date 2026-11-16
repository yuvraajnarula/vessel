//! A safe view of a container's merged root filesystem for `cp`, `commit` and
//! `diff`-adjacent tooling.
//!
//! Running containers are read through `/proc/<pid>/root` after verifying the
//! recorded start time. Stopped overlay containers are mounted inside a private
//! mount namespace created with `unshare(CLONE_NEWNS)`, so the temporary mount
//! can never appear in the host namespace or another process. All container
//! paths are resolved with `openat2(RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS)` and
//! directory creation walks components with `O_NOFOLLOW`; a symlink inside the
//! image therefore cannot redirect a copy outside the container.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use tar::{Builder, EntryType, Header};
use walkdir::WalkDir;

use vessel_core::config::{Container, ContainerStatus};
use vessel_core::paths;
use vessel_runtime::process;

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// A filesystem view whose root is the container's merged rootfs.
pub struct RootView {
    root: File,
    /// Set only for a temporary overlay mount in this process's private mount
    /// namespace; dropped (unmounted) when the view goes away.
    private_mount: Option<PathBuf>,
    /// For a running container, `/proc/<pid>/mountinfo` is used to exclude
    /// mounts (proc, sys, devices, secrets, volumes) from `commit`. A check is
    /// not a container filesystem change and must never be baked into an image.
    mountinfo_pid: Option<i32>,
}

impl RootView {
    pub fn open(container: &Container) -> Result<Self> {
        // A running container already has its merged root mounted in its own
        // mount namespace. The magic link gives access without a second overlay
        // mount (which would conflict on the shared workdir).
        if container.state.status == ContainerStatus::Running {
            if let Some(pid) = container.state.pid {
                if pid_is_current(pid, container.state.pid_start_time) {
                    let path = format!("/proc/{pid}/root");
                    let root = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
                        .open(&path)
                        .with_context(|| {
                            format!(
                                "cannot open the root of running container {}; cp/commit need root or the container owner",
                                container.name
                            )
                        })?;
                    return Ok(RootView {
                        root,
                        private_mount: None,
                        mountinfo_pid: Some(pid),
                    });
                }
            }
        }

        if container.config.overlay_lowerdir.is_some() {
            if container.config.rootless.unwrap_or(false) {
                bail!(
                    "cp/commit for a stopped rootless container is not implemented yet; start the container first"
                );
            }
            // A stopped container has no live mount namespace. Mount its
            // overlay in a private namespace so the mount is invisible to the
            // host and automatically disappears when this process exits.
            unshare_private_mount_namespace()?;
            let merged = paths::overlay_merged(&container.id);
            fs::create_dir_all(&merged)
                .with_context(|| format!("cannot create {}", merged.display()))?;
            let lower = container
                .config
                .overlay_lowerdir
                .as_ref()
                .context("container has no lower layer")?;
            let upper = paths::overlay_upper(&container.id);
            let work = paths::overlay_work(&container.id);
            let options = format!(
                "lowerdir={},upperdir={},workdir={}",
                lower.display(),
                upper.display(),
                work.display()
            );
            mount(
                Some(options.as_str()),
                merged.as_path(),
                Some("overlay"),
                MsFlags::MS_NODEV | MsFlags::MS_NOSUID,
                None::<&str>,
            )
            .with_context(|| {
                format!(
                    "cannot mount the overlay for stopped container {} (is another process using it?)",
                    container.name
                )
            })?;
            let root = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
                .open(&merged)
                .with_context(|| format!("cannot open {}", merged.display()))?;
            return Ok(RootView {
                root,
                private_mount: Some(merged),
                mountinfo_pid: None,
            });
        }

        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&container.config.rootfs)
            .with_context(|| {
                format!(
                    "cannot open rootfs {} for container {}",
                    container.config.rootfs.display(),
                    container.name
                )
            })?;
        Ok(RootView {
            root,
            private_mount: None,
            mountinfo_pid: None,
        })
    }

    pub fn fd(&self) -> RawFd {
        self.root.as_raw_fd()
    }

    /// Container-relative paths that are mounts and must be skipped by
    /// `commit`: `/proc`, `/sys`, `/dev`, secret tmpfs mounts, volumes and
    /// single-file bind mounts. Returns an empty list for a stopped container,
    /// whose temporary overlay contains only image and upper-layer content.
    pub fn exclusions(&self) -> Result<Vec<PathBuf>> {
        let Some(pid) = self.mountinfo_pid else {
            return Ok(Vec::new());
        };
        let contents = fs::read_to_string(format!("/proc/{pid}/mountinfo"))
            .with_context(|| format!("cannot read mount table for container process {pid}"))?;
        let mut paths = Vec::new();
        for line in contents.lines() {
            let mut fields = line.split_whitespace();
            // id, parent, major:minor, root, mount point.
            let Some(_id) = fields.next() else { continue };
            let Some(_parent) = fields.next() else {
                continue;
            };
            let Some(_device) = fields.next() else {
                continue;
            };
            let Some(_root) = fields.next() else { continue };
            let Some(mount_point) = fields.next() else {
                continue;
            };
            if mount_point == "/" {
                continue;
            }
            let relative = unescape_mount_path(mount_point.trim_start_matches('/'));
            if !relative.as_os_str().is_empty() {
                paths.push(relative);
            }
        }
        Ok(paths)
    }
}

impl Drop for RootView {
    fn drop(&mut self) {
        if let Some(path) = &self.private_mount {
            // SAFETY: lazy unmount only detaches mounts created in this
            // process's private namespace; integer/path arguments are valid.
            let _ = umount2(path.as_path(), MntFlags::MNT_DETACH);
        }
    }
}

fn pid_is_current(pid: i32, recorded: Option<u64>) -> bool {
    if !Path::new(&format!("/proc/{pid}")).exists() {
        return false;
    }
    match recorded {
        Some(recorded) => process::start_time(pid) == Some(recorded),
        None => true,
    }
}

fn unshare_private_mount_namespace() -> Result<()> {
    // SAFETY: unshare only takes integer flags.
    let result = unsafe { libc::unshare(libc::CLONE_NEWNS) };
    if result != 0 {
        bail!(
            "cannot create a private mount namespace for cp/commit: {} (run as root)",
            io::Error::last_os_error()
        );
    }
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .context("cannot make the private mount namespace private")?;
    Ok(())
}

/// Normalizes a container path into a relative path with no `.`, `..`, root or
/// NUL components. An empty result means the container root.
fn normalize_container_path(path: &str) -> Result<PathBuf> {
    if path.as_bytes().contains(&0) {
        bail!("container path contains a NUL byte");
    }
    let mut normalized = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir => bail!("container path {path:?} must not contain .."),
            Component::Prefix(_) => bail!("container path {path:?} is not a Unix path"),
        }
    }
    Ok(normalized)
}

/// mountinfo escapes space, tab, newline and backslash as `\NNN` octal. Paths
/// with other bytes are passed through unchanged.
fn unescape_mount_path(value: &str) -> PathBuf {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1..index + 4]
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'7'))
        {
            let code = (bytes[index + 1] - b'0') * 64
                + (bytes[index + 2] - b'0') * 8
                + (bytes[index + 3] - b'0');
            decoded.push(code);
            index += 4;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    PathBuf::from(OsString::from_vec(decoded))
}

fn openat2_in_root(root: RawFd, path: &Path, flags: i32) -> io::Result<OwnedFd> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let how = OpenHow {
        flags: flags as u64 | libc::O_CLOEXEC as u64,
        mode: 0,
        resolve: RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
    };
    // SAFETY: name is NUL-terminated and how is a correctly sized open_how
    // structure for the duration of the syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root,
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    } as i32;
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: openat2 returned a new descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn dup_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: fcntl duplicates a live descriptor and takes only integers.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: fcntl returned a new descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
    }
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains a NUL byte"))
}

fn open_dir_at(dir: RawFd, name: &OsStr, create: bool) -> io::Result<OwnedFd> {
    let name = c_name(name)?;
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: dir is an open directory and name is NUL-terminated.
    let mut fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOENT) {
            return Err(error);
        }
        if !create {
            return Err(error);
        }
        // SAFETY: dir and name are valid; mkdirat does not retain the name.
        let created = unsafe { libc::mkdirat(dir, name.as_ptr(), 0o755) };
        if created != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EEXIST) {
                return Err(error);
            }
        }
        // SAFETY: same arguments as the first openat.
        fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: openat returned a new descriptor on success.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_dir_create_in_root(root: RawFd, path: &Path) -> Result<OwnedFd> {
    let mut current = dup_fd(root).context("cannot duplicate the container root descriptor")?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            bail!(
                "container path {} contains an invalid component",
                path.display()
            );
        };
        let next = open_dir_at(current.as_raw_fd(), name, true).with_context(|| {
            format!(
                "cannot create directory {} while resolving {}",
                name.to_string_lossy(),
                path.display()
            )
        })?;
        current = next;
    }
    Ok(current)
}

fn split_target(path: &Path) -> Result<(PathBuf, OsString)> {
    let name = path
        .file_name()
        .with_context(|| format!("target path {} has no file name", path.display()))?
        .to_owned();
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    Ok((parent, name))
}

fn fd_stat(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: stat is a plain output struct and fd is a live descriptor.
    let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a live descriptor and `metadata` points to writable storage.
    if unsafe { libc::fstat(fd, &mut metadata) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(metadata)
}

fn is_dir(metadata: &libc::stat) -> bool {
    metadata.st_mode & libc::S_IFMT == libc::S_IFDIR
}

fn is_symlink(metadata: &libc::stat) -> bool {
    metadata.st_mode & libc::S_IFMT == libc::S_IFLNK
}

fn is_regular(metadata: &libc::stat) -> bool {
    metadata.st_mode & libc::S_IFMT == libc::S_IFREG
}

fn remove_existing(dir: RawFd, name: &OsStr) -> Result<()> {
    let name_c = c_name(name)?;
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: dir and name are valid for openat.
    let fd = unsafe { libc::openat(dir, name_c.as_ptr(), flags) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(error)
            .with_context(|| format!("cannot inspect existing entry {}", name.to_string_lossy()));
    }
    // SAFETY: openat returned a new descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let metadata = fd_stat(fd.as_raw_fd())?;
    if is_dir(&metadata) {
        bail!(
            "destination {} is an existing directory; refusing to replace it",
            name.to_string_lossy()
        );
    }
    // SAFETY: dir and name are valid for unlinkat.
    let result = unsafe { libc::unlinkat(dir, name_c.as_ptr(), 0) };
    if result != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot replace {}", name.to_string_lossy()));
    }
    Ok(())
}

fn mode_of(metadata: &libc::stat) -> u32 {
    metadata.st_mode & 0o7777
}

fn apply_owner(fd: RawFd, metadata: &libc::stat, archive: bool) {
    // SAFETY: fchmod/fchown take a live descriptor and integer arguments.
    unsafe {
        libc::fchmod(fd, mode_of(metadata));
        if archive {
            let _ = libc::fchown(fd, metadata.st_uid, metadata.st_gid);
        }
    }
}

fn copy_file_from_host(
    source: &Path,
    dest_dir: RawFd,
    name: &OsStr,
    metadata: &fs::Metadata,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    if !follow_link {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut source_file = options
        .open(source)
        .with_context(|| format!("cannot open {}", source.display()))?;
    remove_existing(dest_dir, name)?;
    let name_c = c_name(name)?;
    // SAFETY: dest_dir/name are valid and mode is filtered by umask.
    let fd = unsafe {
        libc::openat(
            dest_dir,
            name_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot create container file {}", name.to_string_lossy()));
    }
    // SAFETY: openat returned a new descriptor.
    let mut dest_file = unsafe { File::from_raw_fd(fd) };
    io::copy(&mut source_file, &mut dest_file)
        .with_context(|| format!("cannot copy {}", source.display()))?;
    // SAFETY: dest_file is a live descriptor.
    unsafe {
        libc::fchmod(dest_file.as_raw_fd(), metadata.mode() & 0o7777);
        if archive {
            let _ = libc::fchown(dest_file.as_raw_fd(), metadata.uid(), metadata.gid());
        }
    }
    Ok(())
}

fn copy_symlink_from_host(
    source: &Path,
    dest_dir: RawFd,
    name: &OsStr,
    archive: bool,
) -> Result<()> {
    let target = fs::read_link(source)
        .with_context(|| format!("cannot read symlink {}", source.display()))?;
    remove_existing(dest_dir, name)?;
    let target = c_name(target.as_os_str())?;
    let name_c = c_name(name)?;
    // SAFETY: dest_dir and the NUL-terminated names are valid for symlinkat.
    let result = unsafe { libc::symlinkat(target.as_ptr(), dest_dir, name_c.as_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!("cannot create container symlink {}", name.to_string_lossy())
        });
    }
    if archive {
        let metadata = fs::symlink_metadata(source)?;
        // SAFETY: fchownat only reads the integer uid/gid and the NUL-terminated
        // name; AT_SYMLINK_NOFOLLOW keeps it on the symlink we just created.
        unsafe {
            libc::fchownat(
                dest_dir,
                name_c.as_ptr(),
                metadata.uid(),
                metadata.gid(),
                libc::AT_SYMLINK_NOFOLLOW,
            );
        }
    }
    Ok(())
}

fn copy_host_entry(
    source: &Path,
    dest_dir: RawFd,
    name: &OsStr,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let metadata = if follow_link {
        fs::metadata(source)
    } else {
        fs::symlink_metadata(source)
    }
    .with_context(|| format!("cannot inspect {}", source.display()))?;

    if metadata.file_type().is_symlink() && !follow_link {
        return copy_symlink_from_host(source, dest_dir, name, archive);
    }
    if metadata.is_dir() {
        let dir = match open_dir_at(dest_dir, name, true) {
            Ok(dir) => dir,
            Err(_) => {
                // Replace a file/symlink that occupies the directory name.
                remove_existing(dest_dir, name)?;
                open_dir_at(dest_dir, name, true)?
            }
        };
        for entry in fs::read_dir(source)
            .with_context(|| format!("cannot read directory {}", source.display()))?
        {
            let entry = entry.with_context(|| format!("cannot read {}", source.display()))?;
            copy_host_entry(
                &entry.path(),
                dir.as_raw_fd(),
                &entry.file_name(),
                archive,
                follow_link,
            )?;
        }
        // SAFETY: dir is a live directory descriptor and stat has mode bits.
        unsafe {
            libc::fchmod(dir.as_raw_fd(), metadata.mode() & 0o7777);
            if archive {
                let _ = libc::fchown(dir.as_raw_fd(), metadata.uid(), metadata.gid());
            }
        }
        return Ok(());
    }
    if metadata.is_file() {
        return copy_file_from_host(source, dest_dir, name, &metadata, archive, follow_link);
    }
    bail!(
        "{} is a special file; Vessel does not copy devices, sockets or FIFOs",
        source.display()
    )
}

fn open_host_dir(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("cannot open host directory {}", path.display()))
}

fn copy_to_container_inner(
    view: &RootView,
    container_path: &str,
    host_source: &Path,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let destination = normalize_container_path(container_path)?;
    let metadata = if follow_link {
        fs::metadata(host_source)
    } else {
        fs::symlink_metadata(host_source)
    }
    .with_context(|| format!("source path {} does not exist", host_source.display()))?;
    let source_name = host_source
        .file_name()
        .with_context(|| format!("source path {} has no file name", host_source.display()))?
        .to_owned();

    if metadata.is_dir() {
        // Copy the directory's contents into the destination directory. This
        // matches `cp -r source/. container:/destination`.
        let dir = open_dir_create_in_root(view.fd(), &destination)?;
        for entry in fs::read_dir(host_source)
            .with_context(|| format!("cannot read directory {}", host_source.display()))?
        {
            let entry = entry.with_context(|| format!("cannot read {}", host_source.display()))?;
            copy_host_entry(
                &entry.path(),
                dir.as_raw_fd(),
                &entry.file_name(),
                archive,
                follow_link,
            )?;
        }
        return Ok(());
    }

    // A non-directory source goes to `/dir/name` when the destination is an
    // existing directory or ends with `/`; otherwise the last component is the
    // new file name.
    let destination_is_dir = openat2_in_root(
        view.fd(),
        &destination,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
    .is_ok();
    if destination_is_dir || container_path.ends_with('/') {
        let dir = open_dir_create_in_root(view.fd(), &destination)?;
        copy_host_entry(
            host_source,
            dir.as_raw_fd(),
            &source_name,
            archive,
            follow_link,
        )
    } else {
        let (parent, name) = split_target(&destination)?;
        let dir = open_dir_create_in_root(view.fd(), &parent)?;
        copy_host_entry(host_source, dir.as_raw_fd(), &name, archive, follow_link)
    }
}

pub fn copy_to_container(
    container: &Container,
    container_path: &str,
    host_source: &Path,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let view = RootView::open(container)?;
    copy_to_container_inner(&view, container_path, host_source, archive, follow_link)
}

fn readlink_fd(fd: RawFd) -> io::Result<PathBuf> {
    let mut buffer = vec![0u8; 4096];
    loop {
        // SAFETY: buffer is writable and its length is passed exactly. The
        // empty path asks readlinkat to act on the O_PATH descriptor itself.
        let length =
            unsafe { libc::readlinkat(fd, c"".as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        let length = length as usize;
        if length < buffer.len() {
            buffer.truncate(length);
            return Ok(PathBuf::from(OsString::from_vec(buffer)));
        }
        buffer.resize(buffer.len() * 2, 0);
        if buffer.len() > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "symlink target is too long",
            ));
        }
    }
}

fn copy_symlink_to_host(fd: RawFd, dest_dir: RawFd, name: &OsStr) -> Result<()> {
    let target = readlink_fd(fd).context("cannot read container symlink")?;
    remove_existing(dest_dir, name)?;
    let target = c_name(target.as_os_str())?;
    let name_c = c_name(name)?;
    // SAFETY: dest_dir and the NUL-terminated names are valid for symlinkat.
    let result = unsafe { libc::symlinkat(target.as_ptr(), dest_dir, name_c.as_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot create host symlink {}", name.to_string_lossy()));
    }
    Ok(())
}

fn copy_container_entry(
    view: &RootView,
    relative: &Path,
    dest_name: &OsStr,
    dest_dir: RawFd,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let flags = libc::O_PATH | if follow_link { 0 } else { libc::O_NOFOLLOW };
    let source = openat2_in_root(view.fd(), relative, flags)
        .with_context(|| format!("cannot open container path /{}", relative.display()))?;
    let metadata = fd_stat(source.as_raw_fd())
        .with_context(|| format!("cannot inspect container path /{}", relative.display()))?;

    if is_symlink(&metadata) && !follow_link {
        return copy_symlink_to_host(source.as_raw_fd(), dest_dir, dest_name);
    }
    if is_dir(&metadata) {
        let dir = match open_dir_at(dest_dir, dest_name, true) {
            Ok(dir) => dir,
            Err(_) => {
                remove_existing(dest_dir, dest_name)?;
                open_dir_at(dest_dir, dest_name, true)?
            }
        };
        // /proc/self/fd/N names the opened directory without resolving the
        // container path again, so a rename race cannot redirect the walk.
        let proc_path = format!("/proc/self/fd/{}", source.as_raw_fd());
        for entry in fs::read_dir(&proc_path)
            .with_context(|| format!("cannot read container directory /{}", relative.display()))?
        {
            let entry = entry.with_context(|| {
                format!("cannot read container directory /{}", relative.display())
            })?;
            let child = relative.join(entry.file_name());
            copy_container_entry(
                view,
                &child,
                &entry.file_name(),
                dir.as_raw_fd(),
                archive,
                follow_link,
            )?;
        }
        apply_owner(dir.as_raw_fd(), &metadata, archive);
        return Ok(());
    }
    if is_regular(&metadata) {
        let input_flags = libc::O_RDONLY | if follow_link { 0 } else { libc::O_NOFOLLOW };
        let input = openat2_in_root(view.fd(), relative, input_flags)
            .with_context(|| format!("cannot open container file /{}", relative.display()))?;
        let mut input = File::from(input);
        remove_existing(dest_dir, dest_name)?;
        let name_c = c_name(dest_name)?;
        // SAFETY: dest_dir/name are valid and mode is filtered by umask.
        let fd = unsafe {
            libc::openat(
                dest_dir,
                name_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!("cannot create host file {}", dest_name.to_string_lossy())
            });
        }
        // SAFETY: openat returned a new descriptor.
        let mut output = unsafe { File::from_raw_fd(fd) };
        io::copy(&mut input, &mut output)
            .with_context(|| format!("cannot copy container path /{}", relative.display()))?;
        apply_owner(output.as_raw_fd(), &metadata, archive);
        return Ok(());
    }
    bail!(
        "container path /{} is a special file; Vessel does not copy devices, sockets or FIFOs",
        relative.display()
    )
}

fn copy_from_container_inner(
    view: &RootView,
    container_path: &str,
    host_destination: &Path,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let relative = normalize_container_path(container_path)?;
    if relative.as_os_str().is_empty() {
        bail!("refusing to copy the container root; name a file or directory instead");
    }
    let flags = libc::O_PATH | if follow_link { 0 } else { libc::O_NOFOLLOW };
    let source = openat2_in_root(view.fd(), &relative, flags)
        .with_context(|| format!("container path {container_path} does not exist"))?;
    let metadata = fd_stat(source.as_raw_fd())?;
    let source_name = relative
        .file_name()
        .with_context(|| format!("container path {container_path} has no file name"))?
        .to_owned();

    let host_is_dir = fs::metadata(host_destination)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false);
    let trailing_slash = host_destination.as_os_str().as_bytes().ends_with(b"/");

    if is_dir(&metadata) {
        fs::create_dir_all(host_destination).with_context(|| {
            format!(
                "cannot create host directory {}",
                host_destination.display()
            )
        })?;
        let dir = open_host_dir(host_destination)?;
        let proc_path = format!("/proc/self/fd/{}", source.as_raw_fd());
        for entry in fs::read_dir(&proc_path)
            .with_context(|| format!("cannot read container directory {container_path}"))?
        {
            let entry = entry
                .with_context(|| format!("cannot read container directory {container_path}"))?;
            let child = relative.join(entry.file_name());
            copy_container_entry(
                view,
                &child,
                &entry.file_name(),
                dir.as_raw_fd(),
                archive,
                follow_link,
            )?;
        }
        apply_owner(dir.as_raw_fd(), &metadata, archive);
        return Ok(());
    }

    if host_is_dir || trailing_slash {
        fs::create_dir_all(host_destination).with_context(|| {
            format!(
                "cannot create host directory {}",
                host_destination.display()
            )
        })?;
        let dir = open_host_dir(host_destination)?;
        copy_container_entry(
            view,
            &relative,
            &source_name,
            dir.as_raw_fd(),
            archive,
            follow_link,
        )
    } else {
        let (parent, name) = split_target(host_destination)?;
        fs::create_dir_all(&parent)
            .with_context(|| format!("cannot create host directory {}", parent.display()))?;
        let dir = open_host_dir(&parent)?;
        copy_container_entry(
            view,
            &relative,
            &name,
            dir.as_raw_fd(),
            archive,
            follow_link,
        )
    }
}

pub fn copy_from_container(
    container: &Container,
    container_path: &str,
    host_destination: &Path,
    archive: bool,
    follow_link: bool,
) -> Result<()> {
    let view = RootView::open(container)?;
    copy_from_container_inner(
        &view,
        container_path,
        host_destination,
        archive,
        follow_link,
    )
}

/// Writes the full merged rootfs as an uncompressed tar stream. Used by
/// `vessel commit`; the resulting layer is self-contained (no base stacking).
pub fn write_root_tar(view: &RootView, writer: impl Write) -> Result<()> {
    let mut builder = Builder::new(writer);
    builder.follow_symlinks(false);
    let excluded = view.exclusions()?;
    let root = format!("/proc/self/fd/{}", view.fd());
    let entries = WalkDir::new(&root)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .filter_entry(|entry| {
            let Ok(relative) = entry.path().strip_prefix(&root) else {
                return false;
            };
            !excluded
                .iter()
                .any(|exclude| relative == exclude || relative.starts_with(exclude))
        });
    for entry in entries {
        let entry = entry.with_context(|| format!("cannot walk {root}"))?;
        let path = entry.path();
        let relative = path
            .strip_prefix(&root)
            .with_context(|| format!("cannot relativize {}", path.display()))?;
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        if metadata.is_file() {
            let mut file =
                fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
            builder
                .append_file(relative, &mut file)
                .with_context(|| format!("cannot archive {}", path.display()))?;
        } else if metadata.is_dir() {
            builder
                .append_dir(relative, path)
                .with_context(|| format!("cannot archive {}", path.display()))?;
        } else if metadata.is_symlink() {
            let mut header = Header::new_gnu();
            header.set_metadata(&metadata);
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_link_name(fs::read_link(path)?)?;
            builder
                .append_data(&mut header, relative, io::empty())
                .with_context(|| format!("cannot archive {}", path.display()))?;
        } else {
            // Devices, sockets and FIFOs are not valid image content for this
            // path; skip rather than propagate host device nodes into a layer.
            continue;
        }
    }
    builder.finish().context("cannot finish image tar")?;
    Ok(())
}
