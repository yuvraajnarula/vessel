//! Safe extraction of uncompressed OCI layer tar streams.
//!
//! The rules implemented here are deliberately strict:
//!
//! * entry paths must stay inside the destination, with no absolute paths,
//!   NUL bytes or `..` components;
//! * symlinks are never followed while extracting, so a lower-layer symlink
//!   cannot redirect a new file outside the snapshot;
//! * device nodes, fifos and other unsupported entry types are rejected;
//! * base snapshots are cloned with hard links where possible, but an existing
//!   path is always unlinked before it is replaced so a lower-layer inode is
//!   never mutated;
//! * directory metadata is applied after all children, which allows 0555
//!   directories to be unpacked by an unprivileged process.
//!
//! The SHA-256 of the entire uncompressed stream is computed while the tar
//! archive is parsed and is verified against the manifest diffID at the end.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};

use filetime::FileTime;
use sha2::{Digest, Sha256};
use tar::EntryType;
use vessel_core::error::VesselError;

/// Extracts one uncompressed OCI layer tar stream into `destination`.
///
/// `base` is an optional previous cumulative layer directory to clone first.
/// Returns the computed sha256 diffID (`sha256:<hex>`).
pub fn unpack_diff<R: Read>(
    reader: R,
    destination: &Path,
    base: Option<&Path>,
    expected_diff_id: &str,
) -> Result<String, VesselError> {
    let expected = parse_expected_diff_id(expected_diff_id)?;
    prepare_destination(destination, base)?;

    if let Some(base) = base {
        clone_base(base, destination)?;
    }

    let mut pending_dirs: HashMap<PathBuf, NodeMetadata> = HashMap::new();
    let mut archive = tar::Archive::new(HashingReader::new(reader));

    {
        let entries = archive
            .entries()
            .map_err(|error| fs_error("read tar archive", destination, error))?;
        for entry in entries {
            let mut entry =
                entry.map_err(|error| fs_error("read tar entry", destination, error))?;
            unpack_entry(&mut entry, destination, &mut pending_dirs)?;
        }
    }

    // `tar::Archive` stops at the first zero block. Drain the rest so the
    // diffID covers the complete uncompressed layer, including trailing
    // zero padding.
    let mut hashing_reader = archive.into_inner();
    io::copy(&mut hashing_reader, &mut io::sink())
        .map_err(|error| fs_error("read tar trailer", destination, error))?;
    let computed = hashing_reader.finish();
    let computed_hex = hex::encode(computed);

    if computed != expected {
        return Err(VesselError::InvalidArgument(format!(
            "layer diffID mismatch: expected {expected_diff_id}, computed sha256:{computed_hex}"
        )));
    }

    apply_pending_dirs(destination, pending_dirs)?;

    Ok(format!("sha256:{computed_hex}"))
}

/// A reader wrapper that hashes every byte read from the underlying stream.
struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R> HashingReader<R> {
    fn new(inner: R) -> Self {
        HashingReader {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.hasher.update(&buffer[..read]);
        Ok(read)
    }
}

#[derive(Clone)]
struct Xattr {
    name: OsString,
    value: Vec<u8>,
}

struct NodeMetadata {
    mode: u32,
    uid: u32,
    gid: u32,
    atime: FileTime,
    mtime: FileTime,
    xattrs: Vec<Xattr>,
}

impl NodeMetadata {
    fn from_tar(header: &tar::Header, xattrs: Vec<Xattr>) -> Result<NodeMetadata, VesselError> {
        let mode = header
            .mode()
            .map_err(|error| invalid_header("mode", error))?;
        let uid = u32::try_from(header.uid().map_err(|error| invalid_header("uid", error))?)
            .map_err(|_| {
                VesselError::InvalidArgument("tar header uid does not fit in u32".into())
            })?;
        let gid = u32::try_from(header.gid().map_err(|error| invalid_header("gid", error))?)
            .map_err(|_| {
                VesselError::InvalidArgument("tar header gid does not fit in u32".into())
            })?;
        let mtime_seconds = i64::try_from(
            header
                .mtime()
                .map_err(|error| invalid_header("mtime", error))?,
        )
        .map_err(|_| VesselError::InvalidArgument("tar header mtime does not fit in i64".into()))?;
        let mtime = FileTime::from_unix_time(mtime_seconds, 0);

        Ok(NodeMetadata {
            mode,
            uid,
            gid,
            atime: mtime,
            mtime,
            xattrs,
        })
    }

    fn from_fs(path: &Path, metadata: &fs::Metadata) -> Result<NodeMetadata, VesselError> {
        Ok(NodeMetadata {
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            atime: file_time(metadata.atime(), metadata.atime_nsec()),
            mtime: file_time(metadata.mtime(), metadata.mtime_nsec()),
            xattrs: read_fs_xattrs(path)?,
        })
    }
}

fn file_time(seconds: i64, nanos: i64) -> FileTime {
    FileTime::from_unix_time(seconds, u32::try_from(nanos).unwrap_or(0))
}

fn invalid_header(field: &str, error: io::Error) -> VesselError {
    VesselError::InvalidArgument(format!("invalid tar header {field}: {error}"))
}

fn fs_error(action: &str, path: &Path, error: impl std::fmt::Display) -> VesselError {
    VesselError::Filesystem(format!("{action} {}: {error}", path.display()))
}

fn is_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn parse_expected_diff_id(expected: &str) -> Result<[u8; 32], VesselError> {
    let hex_part = expected.strip_prefix("sha256:").unwrap_or(expected);
    let decoded = hex::decode(hex_part).map_err(|error| {
        VesselError::InvalidArgument(format!("invalid expected diffID {expected:?}: {error}"))
    })?;
    let digest: [u8; 32] = decoded.try_into().map_err(|_| {
        VesselError::InvalidArgument(format!(
            "invalid expected diffID {expected:?}: expected 64 hex characters"
        ))
    })?;
    Ok(digest)
}

fn prepare_destination(destination: &Path, base: Option<&Path>) -> Result<(), VesselError> {
    if destination.as_os_str().is_empty() {
        return Err(VesselError::InvalidArgument(
            "destination path is empty".into(),
        ));
    }

    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                return Err(VesselError::Filesystem(format!(
                    "destination {} exists and is not a directory",
                    destination.display()
                )));
            }
            let mut entries = fs::read_dir(destination)
                .map_err(|error| fs_error("read destination", destination, error))?;
            match entries.next() {
                Some(Ok(_)) => {
                    return Err(VesselError::Filesystem(format!(
                        "destination {} is not empty",
                        destination.display()
                    )));
                }
                Some(Err(error)) => {
                    return Err(fs_error("read destination", destination, error));
                }
                None => {}
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(destination)
                .map_err(|error| fs_error("create destination", destination, error))?;
        }
        Err(error) => {
            return Err(fs_error("inspect destination", destination, error));
        }
    }

    if let Some(base) = base {
        let metadata =
            fs::symlink_metadata(base).map_err(|error| fs_error("inspect base", base, error))?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            return Err(VesselError::InvalidArgument(format!(
                "base {} is not a directory",
                base.display()
            )));
        }

        // Cloning a base that contains the destination would recurse forever.
        let base_canonical =
            fs::canonicalize(base).map_err(|error| fs_error("resolve base", base, error))?;
        let destination_canonical = fs::canonicalize(destination)
            .map_err(|error| fs_error("resolve destination", destination, error))?;
        if destination_canonical.starts_with(&base_canonical) {
            return Err(VesselError::InvalidArgument(format!(
                "destination {} must not be inside base {}",
                destination.display(),
                base.display()
            )));
        }
    }

    Ok(())
}

fn clone_base(base: &Path, destination: &Path) -> Result<(), VesselError> {
    let root_metadata =
        fs::symlink_metadata(base).map_err(|error| fs_error("inspect base", base, error))?;
    if root_metadata.file_type().is_symlink() || !root_metadata.file_type().is_dir() {
        return Err(VesselError::InvalidArgument(format!(
            "base {} is not a directory",
            base.display()
        )));
    }

    fs::set_permissions(destination, fs::Permissions::from_mode(0o700))
        .map_err(|error| fs_error("make destination writable", destination, error))?;

    clone_directory_contents(base, destination)?;

    let metadata = NodeMetadata::from_fs(base, &root_metadata)?;
    apply_dir_metadata(destination, &metadata)
}

fn clone_directory_contents(source: &Path, destination: &Path) -> Result<(), VesselError> {
    let entries =
        fs::read_dir(source).map_err(|error| fs_error("read base directory", source, error))?;

    for entry in entries {
        let entry = entry.map_err(|error| fs_error("read base entry", source, error))?;
        let name = entry.file_name();
        let source_path = source.join(&name);
        let destination_path = destination.join(&name);
        let metadata = fs::symlink_metadata(&source_path)
            .map_err(|error| fs_error("inspect base entry", &source_path, error))?;
        let file_type = metadata.file_type();

        if file_type.is_symlink() {
            let target = fs::read_link(&source_path)
                .map_err(|error| fs_error("read base symlink", &source_path, error))?;
            symlink(&target, &destination_path)
                .map_err(|error| fs_error("clone base symlink", &destination_path, error))?;
            let cloned_metadata = NodeMetadata::from_fs(&source_path, &metadata)?;
            apply_symlink_metadata(&destination_path, &cloned_metadata, false)?;
        } else if file_type.is_dir() {
            create_writable_dir(&destination_path)?;
            clone_directory_contents(&source_path, &destination_path)?;
            let cloned_metadata = NodeMetadata::from_fs(&source_path, &metadata)?;
            apply_dir_metadata(&destination_path, &cloned_metadata)?;
        } else if file_type.is_file() {
            match fs::hard_link(&source_path, &destination_path) {
                Ok(()) => {}
                Err(link_error) => {
                    tracing::debug!(
                        source = %source_path.display(),
                        destination = %destination_path.display(),
                        error = %link_error,
                        "hard link unavailable, copying base file"
                    );
                    let cloned_metadata = NodeMetadata::from_fs(&source_path, &metadata)?;
                    copy_file(&source_path, &destination_path, &cloned_metadata)?;
                }
            }
        } else {
            return Err(VesselError::Filesystem(format!(
                "base snapshot contains an unsupported file type at {}",
                source_path.display()
            )));
        }
    }

    Ok(())
}

fn copy_file(
    source: &Path,
    destination: &Path,
    metadata: &NodeMetadata,
) -> Result<(), VesselError> {
    let mut input =
        File::open(source).map_err(|error| fs_error("open base file", source, error))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)
        .map_err(|error| fs_error("create copied file", destination, error))?;

    io::copy(&mut input, &mut output)
        .map_err(|error| fs_error("copy base file", destination, error))?;
    output
        .flush()
        .map_err(|error| fs_error("flush copied file", destination, error))?;

    apply_file_metadata(&output, destination, metadata)
}

fn unpack_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    destination: &Path,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    let relative_path = {
        let path = entry.path().map_err(|error| {
            VesselError::InvalidArgument(format!("invalid tar entry path: {error}"))
        })?;
        normalize_relative_path(&path)?
    };

    if let Some(whiteout) = whiteout_target(&relative_path)? {
        handle_whiteout(destination, &whiteout, pending_dirs)?;
        return Ok(());
    }

    let entry_type = entry.header().entry_type();
    if relative_path.as_os_str().is_empty() && entry_type != EntryType::Directory {
        return Err(VesselError::InvalidArgument(
            "empty tar entry path is only valid for a directory".into(),
        ));
    }

    match entry_type {
        EntryType::Directory => unpack_directory(entry, &relative_path, destination, pending_dirs),
        EntryType::Regular => unpack_regular_file(entry, &relative_path, destination, pending_dirs),
        EntryType::Symlink => unpack_symlink(entry, &relative_path, destination, pending_dirs),
        EntryType::Link => unpack_hardlink(entry, &relative_path, destination, pending_dirs),
        other => Err(VesselError::InvalidArgument(format!(
            "unsupported tar entry type {other:?} at {}",
            relative_path.display()
        ))),
    }
}

enum Whiteout {
    Opaque(PathBuf),
    Remove(PathBuf),
}

fn whiteout_target(relative_path: &Path) -> Result<Option<Whiteout>, VesselError> {
    let Some(name) = relative_path.file_name() else {
        return Ok(None);
    };
    let name = name.as_bytes();

    if name == b".wh..wh..opq" {
        let parent = relative_path
            .parent()
            .unwrap_or(Path::new(""))
            .to_path_buf();
        return Ok(Some(Whiteout::Opaque(parent)));
    }

    if let Some(target_name) = name.strip_prefix(b".wh.") {
        if target_name.is_empty()
            || target_name == b"."
            || target_name == b".."
            || target_name.contains(&0)
        {
            return Err(VesselError::InvalidArgument(format!(
                "invalid whiteout entry name at {}",
                relative_path.display()
            )));
        }
        let parent = relative_path.parent().unwrap_or(Path::new(""));
        let target = parent.join(Path::new(OsStr::from_bytes(target_name)));
        return Ok(Some(Whiteout::Remove(target)));
    }

    Ok(None)
}

fn handle_whiteout(
    destination: &Path,
    whiteout: &Whiteout,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    match whiteout {
        Whiteout::Opaque(parent_relative) => {
            if let Some(parent) = existing_dir_path(destination, parent_relative, true)? {
                clear_directory(&parent, parent_relative, pending_dirs)?;
            }
        }
        Whiteout::Remove(relative_path) => {
            if !parents_are_dirs(destination, relative_path)? {
                return Ok(());
            }
            let path = destination.join(relative_path);
            remove_existing(&path)?;
            forget_pending(pending_dirs, relative_path);
        }
    }

    Ok(())
}

fn clear_directory(
    directory: &Path,
    relative_directory: &Path,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    let entries = fs::read_dir(directory)
        .map_err(|error| fs_error("read opaque directory", directory, error))?;

    for entry in entries {
        let entry = entry.map_err(|error| fs_error("read opaque entry", directory, error))?;
        let child = entry.path();
        let child_relative = relative_directory.join(entry.file_name());
        remove_existing(&child)?;
        forget_pending(pending_dirs, &child_relative);
    }

    Ok(())
}

fn unpack_directory<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    relative_path: &Path,
    destination: &Path,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    let xattrs = read_tar_xattrs(entry, relative_path)?;
    let metadata = NodeMetadata::from_tar(entry.header(), xattrs)?;

    prepare_directory(destination, relative_path)?;
    pending_dirs.insert(relative_path.to_path_buf(), metadata);

    Ok(())
}

fn unpack_regular_file<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    relative_path: &Path,
    destination: &Path,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    let xattrs = read_tar_xattrs(entry, relative_path)?;
    let metadata = NodeMetadata::from_tar(entry.header(), xattrs)?;
    let expected_size = entry.size();

    let path = prepare_new_entry(destination, relative_path, pending_dirs)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| fs_error("create file", &path, error))?;

    let written =
        io::copy(entry, &mut file).map_err(|error| fs_error("write file", &path, error))?;
    if written != expected_size {
        return Err(VesselError::Filesystem(format!(
            "truncated tar entry {}: expected {expected_size} bytes, wrote {written}",
            relative_path.display()
        )));
    }
    file.flush()
        .map_err(|error| fs_error("flush file", &path, error))?;

    apply_file_metadata(&file, &path, &metadata)
}

fn unpack_symlink<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    relative_path: &Path,
    destination: &Path,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    let target = entry
        .link_name()
        .map_err(|error| VesselError::InvalidArgument(format!("invalid symlink target: {error}")))?
        .ok_or_else(|| {
            VesselError::InvalidArgument(format!(
                "symlink entry {} has no target",
                relative_path.display()
            ))
        })?
        .into_owned();
    validate_symlink_target(&target, relative_path)?;

    let xattrs = read_tar_xattrs(entry, relative_path)?;
    let metadata = NodeMetadata::from_tar(entry.header(), xattrs)?;

    let path = prepare_new_entry(destination, relative_path, pending_dirs)?;
    symlink(&target, &path).map_err(|error| fs_error("create symlink", &path, error))?;
    apply_symlink_metadata(&path, &metadata, true)
}

fn unpack_hardlink<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    relative_path: &Path,
    destination: &Path,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    let target = entry
        .link_name()
        .map_err(|error| VesselError::InvalidArgument(format!("invalid hardlink target: {error}")))?
        .ok_or_else(|| {
            VesselError::InvalidArgument(format!(
                "hardlink entry {} has no target",
                relative_path.display()
            ))
        })?
        .into_owned();
    let target_relative = normalize_relative_path(&target)?;

    if target_relative.as_os_str().is_empty() {
        return Err(VesselError::InvalidArgument(format!(
            "hardlink entry {} has an empty target",
            relative_path.display()
        )));
    }
    if target_relative == relative_path {
        return Err(VesselError::InvalidArgument(format!(
            "hardlink entry {} points at itself",
            relative_path.display()
        )));
    }
    if target_relative.starts_with(relative_path) {
        return Err(VesselError::InvalidArgument(format!(
            "hardlink entry {} would remove its own target {}",
            relative_path.display(),
            target_relative.display()
        )));
    }
    if !parents_are_dirs(destination, &target_relative)? {
        return Err(VesselError::InvalidArgument(format!(
            "hardlink target {} does not exist",
            target_relative.display()
        )));
    }

    let target_path = destination.join(&target_relative);
    let target_metadata = fs::symlink_metadata(&target_path).map_err(|error| {
        fs_error(
            "inspect hardlink target",
            &target_path,
            format!("hardlink target does not exist: {error}"),
        )
    })?;
    if target_metadata.file_type().is_symlink() || !target_metadata.file_type().is_file() {
        return Err(VesselError::InvalidArgument(format!(
            "hardlink target {} is not a regular file",
            target_relative.display()
        )));
    }

    let path = prepare_new_entry(destination, relative_path, pending_dirs)?;
    fs::hard_link(&target_path, &path)
        .map_err(|error| fs_error("create hardlink", &path, error))?;

    Ok(())
}

fn prepare_new_entry(
    destination: &Path,
    relative_path: &Path,
    pending_dirs: &mut HashMap<PathBuf, NodeMetadata>,
) -> Result<PathBuf, VesselError> {
    ensure_parent_dirs(destination, relative_path)?;
    let path = destination.join(relative_path);
    remove_existing(&path)?;
    forget_pending(pending_dirs, relative_path);
    Ok(path)
}

fn prepare_directory(destination: &Path, relative_path: &Path) -> Result<(), VesselError> {
    ensure_parent_dirs(destination, relative_path)?;
    let path = destination.join(relative_path);

    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                remove_existing(&path)?;
                create_writable_dir(&path)?;
            } else {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .map_err(|error| fs_error("make directory writable", &path, error))?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_writable_dir(&path)?;
        }
        Err(error) => {
            return Err(fs_error("inspect directory", &path, error));
        }
    }

    Ok(())
}

fn create_writable_dir(path: &Path) -> Result<(), VesselError> {
    fs::create_dir(path).map_err(|error| fs_error("create directory", path, error))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| fs_error("make directory writable", path, error))?;
    Ok(())
}

fn ensure_parent_dirs(destination: &Path, relative_path: &Path) -> Result<(), VesselError> {
    let Some(parent) = relative_path.parent() else {
        return Ok(());
    };

    let mut current = destination.to_path_buf();
    for component in parent.components() {
        let Component::Normal(name) = component else {
            return Err(VesselError::InvalidArgument(format!(
                "invalid relative path {}",
                relative_path.display()
            )));
        };
        current.push(name);

        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(VesselError::InvalidArgument(format!(
                        "refusing to traverse symlink parent {}",
                        current.display()
                    )));
                }
                if !metadata.file_type().is_dir() {
                    return Err(VesselError::Filesystem(format!(
                        "parent {} is not a directory",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current)
                    .map_err(|error| fs_error("create parent directory", &current, error))?;
                fs::set_permissions(&current, fs::Permissions::from_mode(0o755))
                    .map_err(|error| fs_error("set parent permissions", &current, error))?;
            }
            Err(error) => {
                return Err(fs_error("inspect parent directory", &current, error));
            }
        }
    }

    Ok(())
}

fn parents_are_dirs(destination: &Path, relative_path: &Path) -> Result<bool, VesselError> {
    let Some(parent) = relative_path.parent() else {
        return Ok(true);
    };

    let mut current = destination.to_path_buf();
    for component in parent.components() {
        let Component::Normal(name) = component else {
            return Err(VesselError::InvalidArgument(format!(
                "invalid relative path {}",
                relative_path.display()
            )));
        };
        current.push(name);

        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(VesselError::InvalidArgument(format!(
                        "refusing to traverse symlink parent {}",
                        current.display()
                    )));
                }
                if !metadata.file_type().is_dir() {
                    return Ok(false);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(fs_error("inspect parent directory", &current, error));
            }
        }
    }

    Ok(true)
}

fn existing_dir_path(
    destination: &Path,
    relative_path: &Path,
    reject_symlink: bool,
) -> Result<Option<PathBuf>, VesselError> {
    let mut current = destination.to_path_buf();

    for component in relative_path.components() {
        let Component::Normal(name) = component else {
            return Err(VesselError::InvalidArgument(format!(
                "invalid relative path {}",
                relative_path.display()
            )));
        };
        current.push(name);

        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    if reject_symlink {
                        return Err(VesselError::InvalidArgument(format!(
                            "refusing to traverse symlink {}",
                            current.display()
                        )));
                    }
                    return Ok(None);
                }
                if !metadata.file_type().is_dir() {
                    return Ok(None);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(fs_error("inspect path", &current, error));
            }
        }
    }

    Ok(Some(current))
}

fn remove_existing(path: &Path) -> Result<(), VesselError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => remove_any(path, &metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(fs_error("inspect path", path, error)),
    }
}

fn remove_any(path: &Path, metadata: &fs::Metadata) -> Result<(), VesselError> {
    if metadata.file_type().is_dir() {
        remove_tree(path)
    } else {
        fs::remove_file(path).map_err(|error| fs_error("remove path", path, error))
    }
}

fn remove_tree(directory: &Path) -> Result<(), VesselError> {
    let entries = fs::read_dir(directory)
        .map_err(|error| fs_error("read directory for removal", directory, error))?;

    for entry in entries {
        let entry = entry.map_err(|error| fs_error("read entry for removal", directory, error))?;
        let child = entry.path();
        match fs::symlink_metadata(&child) {
            Ok(metadata) => remove_any(&child, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(fs_error("inspect path for removal", &child, error));
            }
        }
    }

    fs::remove_dir(directory).map_err(|error| fs_error("remove directory", directory, error))
}

fn forget_pending(pending_dirs: &mut HashMap<PathBuf, NodeMetadata>, relative_path: &Path) {
    if relative_path.as_os_str().is_empty() {
        pending_dirs.retain(|key, _| key.as_os_str().is_empty());
    } else {
        pending_dirs
            .retain(|key, _| key.as_path() != relative_path && !key.starts_with(relative_path));
    }
}

fn apply_pending_dirs(
    destination: &Path,
    pending_dirs: HashMap<PathBuf, NodeMetadata>,
) -> Result<(), VesselError> {
    let mut directories: Vec<(PathBuf, NodeMetadata)> = pending_dirs.into_iter().collect();
    directories.sort_by_key(|(path, _)| Reverse(path.components().count()));

    for (relative_path, metadata) in directories {
        if relative_path.as_os_str().is_empty() {
            apply_dir_metadata(destination, &metadata)?;
            continue;
        }

        // A later entry may have replaced a directory with a file or symlink.
        // In that case the pending metadata is stale and must be skipped.
        if let Some(path) = existing_dir_path(destination, &relative_path, false)? {
            apply_dir_metadata(&path, &metadata)?;
        }
    }

    Ok(())
}

fn apply_file_metadata(
    file: &File,
    path: &Path,
    metadata: &NodeMetadata,
) -> Result<(), VesselError> {
    if is_root() {
        fchown(file, metadata.uid, metadata.gid)
            .map_err(|error| fs_error("chown file", path, error))?;
    }

    // Apply xattrs before the final chmod so an unprivileged unpacker can set
    // user xattrs while the writable creation mode is still in effect.
    apply_path_xattrs(path, &metadata.xattrs, true)?;
    file.set_permissions(fs::Permissions::from_mode(metadata.mode & 0o7777))
        .map_err(|error| fs_error("set file mode", path, error))?;
    filetime::set_file_times(path, metadata.atime, metadata.mtime)
        .map_err(|error| fs_error("set file times", path, error))?;

    Ok(())
}

fn apply_dir_metadata(path: &Path, metadata: &NodeMetadata) -> Result<(), VesselError> {
    let directory = open_directory_for_metadata(path)?;

    if is_root() {
        fchown(&directory, metadata.uid, metadata.gid)
            .map_err(|error| fs_error("chown directory", path, error))?;
    }

    apply_path_xattrs(path, &metadata.xattrs, true)?;
    directory
        .set_permissions(fs::Permissions::from_mode(metadata.mode & 0o7777))
        .map_err(|error| fs_error("set directory mode", path, error))?;
    filetime::set_file_times(path, metadata.atime, metadata.mtime)
        .map_err(|error| fs_error("set directory times", path, error))?;

    Ok(())
}

fn open_directory_for_metadata(path: &Path) -> Result<File, VesselError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| fs_error("open directory for metadata", path, error))
}

fn apply_symlink_metadata(
    path: &Path,
    metadata: &NodeMetadata,
    strict: bool,
) -> Result<(), VesselError> {
    if is_root() {
        lchown(path, metadata.uid, metadata.gid)
            .map_err(|error| fs_error("chown symlink", path, error))?;
    }

    if strict {
        filetime::set_symlink_file_times(path, metadata.atime, metadata.mtime)
            .map_err(|error| fs_error("set symlink times", path, error))?;
        apply_symlink_xattrs(path, &metadata.xattrs, true)
    } else {
        if let Err(error) = filetime::set_symlink_file_times(path, metadata.atime, metadata.mtime) {
            tracing::warn!(
                path = %path.display(),
                error = %error,
                "cannot preserve symlink times"
            );
        }
        apply_symlink_xattrs(path, &metadata.xattrs, false)
    }
}

fn apply_path_xattrs(path: &Path, xattrs: &[Xattr], strict: bool) -> Result<(), VesselError> {
    for xattr in xattrs {
        if let Err(error) = xattr::set(path, &xattr.name, &xattr.value) {
            if strict && !is_ignorable_security_xattr(&xattr.name) {
                return Err(fs_error("apply xattr", path, error));
            }
            tracing::warn!(
                path = %path.display(),
                name = %xattr.name.to_string_lossy(),
                error = %error,
                "cannot apply xattr"
            );
        }
    }

    Ok(())
}

fn apply_symlink_xattrs(path: &Path, xattrs: &[Xattr], strict: bool) -> Result<(), VesselError> {
    for xattr in xattrs {
        if let Err(error) = lsetxattr(path, &xattr.name, &xattr.value) {
            if strict && !is_ignorable_security_xattr(&xattr.name) {
                return Err(fs_error("apply symlink xattr", path, error));
            }
            tracing::warn!(
                path = %path.display(),
                name = %xattr.name.to_string_lossy(),
                error = %error,
                "cannot apply symlink xattr"
            );
        }
    }

    Ok(())
}

fn is_ignorable_security_xattr(name: &OsStr) -> bool {
    matches!(name.as_bytes(), b"security.selinux" | b"security.ima")
}

fn read_tar_xattrs<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    relative_path: &Path,
) -> Result<Vec<Xattr>, VesselError> {
    let Some(extensions) = entry.pax_extensions().map_err(|error| {
        VesselError::InvalidArgument(format!(
            "invalid pax extensions for {}: {error}",
            relative_path.display()
        ))
    })?
    else {
        return Ok(Vec::new());
    };

    let mut xattrs = Vec::new();
    for extension in extensions {
        let extension = extension.map_err(|error| {
            VesselError::InvalidArgument(format!(
                "invalid pax extension for {}: {error}",
                relative_path.display()
            ))
        })?;

        let key = extension.key_bytes();
        let name = key
            .strip_prefix(b"SCHILY.xattr.")
            .or_else(|| key.strip_prefix(b"LIBARCHIVE.xattr."));
        let Some(name) = name else {
            continue;
        };

        if name.is_empty() || name.contains(&0) {
            return Err(VesselError::InvalidArgument(format!(
                "invalid xattr name in pax header for {}",
                relative_path.display()
            )));
        }

        xattrs.push(Xattr {
            name: OsStr::from_bytes(name).to_os_string(),
            value: extension.value_bytes().to_vec(),
        });
    }

    Ok(xattrs)
}

fn read_fs_xattrs(path: &Path) -> Result<Vec<Xattr>, VesselError> {
    let names = match xattr::list(path) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::Unsupported => return Ok(Vec::new()),
        Err(error) => return Err(fs_error("list xattrs", path, error)),
    };

    let mut xattrs = Vec::new();
    for name in names {
        match xattr::get(path, &name) {
            Ok(Some(value)) => xattrs.push(Xattr { name, value }),
            Ok(None) => {}
            Err(error) if error.raw_os_error() == Some(libc::ENODATA) => {}
            Err(error) => {
                return Err(fs_error(
                    "read xattr",
                    path,
                    format!("{}: {error}", name.to_string_lossy()),
                ));
            }
        }
    }

    Ok(xattrs)
}

fn normalize_relative_path(path: &Path) -> Result<PathBuf, VesselError> {
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(VesselError::InvalidArgument(format!(
            "tar entry path contains a NUL byte: {}",
            path.display()
        )));
    }
    if path.is_absolute() {
        return Err(VesselError::InvalidArgument(format!(
            "tar entry path is absolute: {}",
            path.display()
        )));
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir => {
                return Err(VesselError::InvalidArgument(format!(
                    "tar entry path contains '..': {}",
                    path.display()
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(VesselError::InvalidArgument(format!(
                    "tar entry path is absolute: {}",
                    path.display()
                )));
            }
        }
    }

    Ok(normalized)
}

fn validate_symlink_target(target: &Path, relative_path: &Path) -> Result<(), VesselError> {
    let bytes = target.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(VesselError::InvalidArgument(format!(
            "symlink entry {} has an empty target",
            relative_path.display()
        )));
    }
    if bytes.contains(&0) {
        return Err(VesselError::InvalidArgument(format!(
            "symlink entry {} has a target containing a NUL byte",
            relative_path.display()
        )));
    }
    Ok(())
}

fn c_path(path: &Path) -> Result<CString, VesselError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        VesselError::InvalidArgument(format!("path contains a NUL byte: {}", path.display()))
    })
}

fn c_name(name: &OsStr) -> Result<CString, VesselError> {
    CString::new(name.as_bytes()).map_err(|_| {
        VesselError::InvalidArgument(format!(
            "xattr name contains a NUL byte: {}",
            name.to_string_lossy()
        ))
    })
}

fn fchown(file: &File, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: `file.as_raw_fd()` is a valid open descriptor for the lifetime
    // of `file`, and `fchown` only reads the descriptor and the two integers.
    let result = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn lchown(path: &Path, uid: u32, gid: u32) -> Result<(), VesselError> {
    let path = c_path(path)?;
    // SAFETY: `path` is a valid NUL-terminated string and the integer
    // arguments are passed by value. `lchown` does not retain the pointer.
    let result = unsafe { libc::lchown(path.as_ptr(), uid, gid) };
    if result == -1 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

fn lsetxattr(path: &Path, name: &OsStr, value: &[u8]) -> io::Result<()> {
    let path = c_path(path).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let name = c_name(name).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let value_pointer = if value.is_empty() {
        std::ptr::null()
    } else {
        value.as_ptr().cast()
    };

    // SAFETY: both strings are valid NUL-terminated buffers for the duration
    // of the call. `value_pointer` points to `value.len()` initialized bytes,
    // or is null when the length is zero. `lsetxattr` does not retain either
    // pointer.
    let result =
        unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), value_pointer, value.len(), 0) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tar::{Builder, Header};
    use vessel_core::error::E_INVALID_ARGUMENT;

    const MTIME: u64 = 1_700_000_000;

    fn build_tar(build: impl FnOnce(&mut Builder<Vec<u8>>)) -> Vec<u8> {
        let mut builder = Builder::new(Vec::new());
        build(&mut builder);
        builder.into_inner().expect("finish tar archive")
    }

    fn diff_id(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        format!("sha256:{}", hex::encode(digest))
    }

    fn regular_header(path: &str, size: u64, mode: u32, uid: u32, gid: u32, mtime: u64) -> Header {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(size);
        header.set_mode(mode);
        header.set_uid(u64::from(uid));
        header.set_gid(u64::from(gid));
        header.set_mtime(mtime);
        header.set_path(path).expect("set header path");
        header.set_cksum();
        header
    }

    fn dir_header(path: &str, mode: u32, uid: u32, gid: u32, mtime: u64) -> Header {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Directory);
        header.set_size(0);
        header.set_mode(mode);
        header.set_uid(u64::from(uid));
        header.set_gid(u64::from(gid));
        header.set_mtime(mtime);
        header.set_path(path).expect("set header path");
        header.set_cksum();
        header
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path)
            .expect("stat path")
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn extracts_files_and_directories_and_matches_diff_id() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let mut directory = dir_header("etc", 0o755, 0, 0, MTIME);
            builder
                .append_data(&mut directory, "etc", io::empty())
                .expect("append directory");

            let data = b"hello\n";
            let mut file = regular_header("etc/hello", data.len() as u64, 0o640, 0, 0, MTIME + 1);
            builder
                .append_data(&mut file, "etc/hello", &data[..])
                .expect("append file");
        });

        let expected = diff_id(&archive);
        let returned = unpack_diff(&archive[..], &destination, None, &expected)
            .expect("unpack should succeed");
        assert_eq!(returned, expected);

        assert_eq!(
            fs::read(destination.join("etc/hello")).expect("read extracted file"),
            b"hello\n"
        );
        assert_eq!(mode_of(&destination.join("etc")), 0o755);
        assert_eq!(mode_of(&destination.join("etc/hello")), 0o640);

        let file_metadata = fs::metadata(destination.join("etc/hello")).expect("file metadata");
        assert_eq!(file_metadata.mtime(), (MTIME + 1) as i64);
        let directory_metadata =
            fs::symlink_metadata(destination.join("etc")).expect("directory metadata");
        assert_eq!(directory_metadata.mtime(), MTIME as i64);
    }

    #[test]
    fn rejects_absolute_paths() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(0);
            header.set_mode(0o644);
            header
                .set_path_absolute("/etc/passwd")
                .expect("absolute path");
            header.set_cksum();
            builder
                .append(&header, io::empty())
                .expect("append absolute entry");
        });

        let error = unpack_diff(&archive[..], &destination, None, &diff_id(&archive))
            .expect_err("absolute path must be rejected");
        assert_eq!(error.code(), E_INVALID_ARGUMENT);
        assert!(error.to_string().contains("absolute"));
        assert!(!destination.join("etc/passwd").exists());
    }

    #[test]
    fn rejects_parent_dir_components() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(0);
            header.set_mode(0o644);
            let name = b"../escape";
            header.as_old_mut().name[..name.len()].copy_from_slice(name);
            header.set_cksum();
            builder
                .append(&header, io::empty())
                .expect("append parent traversal entry");
        });

        let error = unpack_diff(&archive[..], &destination, None, &diff_id(&archive))
            .expect_err("parent traversal must be rejected");
        assert_eq!(error.code(), E_INVALID_ARGUMENT);
        assert!(error.to_string().contains(".."));
        assert!(!temporary.path().join("escape").exists());
    }

    #[test]
    fn rejects_symlink_parent_traversal() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let base = temporary.path().join("base");
        let destination = temporary.path().join("root");
        fs::create_dir(&base).expect("create base");
        symlink(temporary.path(), base.join("link")).expect("create base symlink");

        let archive = build_tar(|builder| {
            let data = b"escaped";
            let mut header = regular_header("link/escape", data.len() as u64, 0o644, 0, 0, MTIME);
            builder
                .append_data(&mut header, "link/escape", &data[..])
                .expect("append file through symlink");
        });

        let error = unpack_diff(&archive[..], &destination, Some(&base), &diff_id(&archive))
            .expect_err("symlink parent traversal must be rejected");
        assert_eq!(error.code(), E_INVALID_ARGUMENT);
        assert!(error.to_string().contains("symlink"));
        assert!(!temporary.path().join("escape").exists());
    }

    #[test]
    fn applies_whiteout_file_and_opaque_directory() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let base = temporary.path().join("base");
        let destination = temporary.path().join("root");

        fs::create_dir(&base).expect("create base");
        fs::write(base.join("keep.txt"), b"keep").expect("write keep");
        fs::write(base.join("remove.txt"), b"remove").expect("write remove");
        fs::create_dir(base.join("opaque")).expect("create opaque");
        fs::write(base.join("opaque/one.txt"), b"one").expect("write one");
        fs::write(base.join("opaque/two.txt"), b"two").expect("write two");

        let archive = build_tar(|builder| {
            let mut whiteout = regular_header(".wh.remove.txt", 0, 0o600, 0, 0, MTIME);
            builder
                .append_data(&mut whiteout, ".wh.remove.txt", io::empty())
                .expect("append file whiteout");

            let mut opaque = regular_header("opaque/.wh..wh..opq", 0, 0o600, 0, 0, MTIME);
            builder
                .append_data(&mut opaque, "opaque/.wh..wh..opq", io::empty())
                .expect("append opaque whiteout");

            let data = b"new";
            let mut new_file =
                regular_header("opaque/new.txt", data.len() as u64, 0o644, 0, 0, MTIME);
            builder
                .append_data(&mut new_file, "opaque/new.txt", &data[..])
                .expect("append new file");
        });

        unpack_diff(&archive[..], &destination, Some(&base), &diff_id(&archive))
            .expect("whiteout extraction should succeed");

        assert_eq!(
            fs::read(destination.join("keep.txt")).expect("read keep"),
            b"keep"
        );
        assert!(!destination.join("remove.txt").exists());
        assert!(!destination.join("opaque/one.txt").exists());
        assert!(!destination.join("opaque/two.txt").exists());
        assert!(destination.join("opaque").is_dir());
        assert_eq!(
            fs::read(destination.join("opaque/new.txt")).expect("read new file"),
            b"new"
        );
    }

    #[test]
    fn replaces_base_paths_without_mutating_the_base() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let base = temporary.path().join("base");
        let destination = temporary.path().join("root");

        fs::create_dir(&base).expect("create base");
        fs::write(base.join("file.txt"), b"old contents").expect("write base file");
        fs::set_permissions(base.join("file.txt"), fs::Permissions::from_mode(0o600))
            .expect("set base file mode");
        fs::create_dir(base.join("dir")).expect("create base directory");
        fs::write(base.join("dir/child.txt"), b"base child").expect("write base child");

        let archive = build_tar(|builder| {
            let file_data = b"new contents";
            let mut file = regular_header("file.txt", file_data.len() as u64, 0o644, 0, 0, MTIME);
            builder
                .append_data(&mut file, "file.txt", &file_data[..])
                .expect("append replacement file");

            let dir_data = b"replacement";
            let mut dir_entry = regular_header("dir", dir_data.len() as u64, 0o644, 0, 0, MTIME);
            builder
                .append_data(&mut dir_entry, "dir", &dir_data[..])
                .expect("append directory replacement");
        });

        unpack_diff(&archive[..], &destination, Some(&base), &diff_id(&archive))
            .expect("replacement extraction should succeed");

        assert_eq!(
            fs::read(base.join("file.txt")).expect("read base file"),
            b"old contents"
        );
        assert_eq!(mode_of(&base.join("file.txt")), 0o600);
        assert_eq!(
            fs::read(base.join("dir/child.txt")).expect("read base child"),
            b"base child"
        );
        assert_eq!(
            fs::read(destination.join("file.txt")).expect("read destination file"),
            b"new contents"
        );
        assert_eq!(mode_of(&destination.join("file.txt")), 0o644);
        assert_eq!(
            fs::read(destination.join("dir")).expect("read destination replacement"),
            b"replacement"
        );
    }

    #[test]
    fn preserves_hardlinks() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let data = b"hardlinked payload";
            let mut file = regular_header("original.txt", data.len() as u64, 0o640, 0, 0, MTIME);
            builder
                .append_data(&mut file, "original.txt", &data[..])
                .expect("append original");

            let mut link = Header::new_gnu();
            link.set_entry_type(EntryType::Link);
            link.set_size(0);
            link.set_mode(0o640);
            link.set_uid(0);
            link.set_gid(0);
            link.set_mtime(MTIME);
            builder
                .append_link(&mut link, "link.txt", "original.txt")
                .expect("append hardlink");
        });

        unpack_diff(&archive[..], &destination, None, &diff_id(&archive))
            .expect("hardlink extraction should succeed");

        let original = fs::metadata(destination.join("original.txt")).expect("original metadata");
        let link = fs::metadata(destination.join("link.txt")).expect("link metadata");
        assert_eq!(original.ino(), link.ino());
        assert_eq!(original.nlink(), 2);
        assert_eq!(
            fs::read(destination.join("link.txt")).expect("read hardlink"),
            b"hardlinked payload"
        );
    }

    #[test]
    fn preserves_mode_uid_gid_and_mtime() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let mut restricted = dir_header("restricted", 0o750, 0, 0, MTIME);
            builder
                .append_data(&mut restricted, "restricted", io::empty())
                .expect("append restricted");

            let mut locked = dir_header("restricted/locked", 0o555, 0, 0, MTIME + 1);
            builder
                .append_data(&mut locked, "restricted/locked", io::empty())
                .expect("append locked");

            let data = b"inside";
            let mut file = regular_header(
                "restricted/locked/data",
                data.len() as u64,
                0o640,
                0,
                0,
                MTIME + 2,
            );
            builder
                .append_data(&mut file, "restricted/locked/data", &data[..])
                .expect("append data file");
        });

        unpack_diff(&archive[..], &destination, None, &diff_id(&archive))
            .expect("metadata extraction should succeed");

        let file_path = destination.join("restricted/locked/data");
        let file_metadata = fs::metadata(&file_path).expect("file metadata");
        assert_eq!(file_metadata.permissions().mode() & 0o7777, 0o640);
        assert_eq!(file_metadata.mtime(), (MTIME + 2) as i64);
        assert_eq!(mode_of(&destination.join("restricted")), 0o750);
        assert_eq!(mode_of(&destination.join("restricted/locked")), 0o555);
        assert_eq!(
            fs::symlink_metadata(destination.join("restricted"))
                .expect("restricted metadata")
                .mtime(),
            MTIME as i64
        );

        // SAFETY: `geteuid` has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(file_metadata.uid(), 0);
            assert_eq!(file_metadata.gid(), 0);
            assert_eq!(
                fs::symlink_metadata(destination.join("restricted"))
                    .expect("restricted metadata")
                    .uid(),
                0
            );
        }

        // Restore write permission so TempDir cleanup can remove the tree.
        fs::set_permissions(
            destination.join("restricted/locked"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("restore permissions");
    }

    #[test]
    fn rejects_unsupported_entry_types() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Char);
            header.set_size(0);
            header.set_mode(0o600);
            header.set_device_major(0).expect("device major");
            header.set_device_minor(0).expect("device minor");
            header.set_path("dev/null").expect("set path");
            header.set_cksum();
            builder
                .append(&header, io::empty())
                .expect("append char device");
        });

        let error = unpack_diff(&archive[..], &destination, None, &diff_id(&archive))
            .expect_err("char device must be rejected");
        assert_eq!(error.code(), E_INVALID_ARGUMENT);
        assert!(error.to_string().contains("unsupported"));
    }

    #[test]
    fn rejects_unsafe_hardlink_targets() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let data = b"target";
            let mut file = regular_header("target.txt", data.len() as u64, 0o644, 0, 0, MTIME);
            builder
                .append_data(&mut file, "target.txt", &data[..])
                .expect("append target");

            let mut link = Header::new_gnu();
            link.set_entry_type(EntryType::Link);
            link.set_size(0);
            link.set_mode(0o644);
            link.set_uid(0);
            link.set_gid(0);
            link.set_mtime(MTIME);
            builder
                .append_link(&mut link, "link.txt", "../outside")
                .expect("append unsafe hardlink");
        });

        let error = unpack_diff(&archive[..], &destination, None, &diff_id(&archive))
            .expect_err("escaping hardlink target must be rejected");
        assert_eq!(error.code(), E_INVALID_ARGUMENT);
        assert!(!temporary.path().join("outside").exists());
    }

    #[test]
    fn rejects_diff_id_mismatch() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let destination = temporary.path().join("root");

        let archive = build_tar(|builder| {
            let data = b"content";
            let mut file = regular_header("file.txt", data.len() as u64, 0o644, 0, 0, MTIME);
            builder
                .append_data(&mut file, "file.txt", &data[..])
                .expect("append file");
        });

        let wrong = format!("sha256:{}", "00".repeat(32));
        let error = unpack_diff(&archive[..], &destination, None, &wrong)
            .expect_err("diffID mismatch must fail");
        assert_eq!(error.code(), E_INVALID_ARGUMENT);
        assert!(error.to_string().contains("diffID mismatch"));
    }
}
