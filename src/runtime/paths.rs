//! Path and identifier rules for the local image store.
//!
//! Phase 4 replaces the hand-extracted image layout with the content store, but
//! the validation and data-root decisions stay valid.

use std::env;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::VesselError;

/// Rootful data root, overridable with `VESSEL_ROOT` for development/tests.
pub fn data_root() -> PathBuf {
    env::var_os("VESSEL_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/vessel"))
}

/// Resolves `<data-root>/images/<name>/rootfs`.
///
/// While the image store is still hand-extracted, a missing primary store falls
/// back to `$HOME/.vessel` (documented dev fallback, removed in phase 4).
pub fn resolve_rootfs(image: &str) -> Result<PathBuf, VesselError> {
    validate_image_name(image)?;

    let root = data_root();
    let primary = root.join("images").join(image).join("rootfs");
    if primary.is_dir() {
        return canonical_rootfs(&primary, &root, image);
    }

    if root == Path::new("/var/lib/vessel") {
        if let Some(home) = env::var_os("HOME") {
            let legacy_root = PathBuf::from(home).join(".vessel");
            let legacy = legacy_root.join("images").join(image).join("rootfs");
            if legacy.is_dir() {
                tracing::warn!(
                    path = %legacy.display(),
                    "using legacy ~/.vessel image store; set VESSEL_ROOT to silence this warning"
                );
                return canonical_rootfs(&legacy, &legacy_root, image);
            }
        }
    }

    Err(VesselError::ImageNotFound(format!(
        "{image} (looked under {})",
        root.join("images").join(image).join("rootfs").display()
    )))
}

fn canonical_rootfs(rootfs: &Path, base: &Path, image: &str) -> Result<PathBuf, VesselError> {
    let canonical = rootfs.canonicalize().map_err(|e| {
        VesselError::Filesystem(format!("cannot resolve rootfs {}: {e}", rootfs.display()))
    })?;
    if !canonical.is_dir() {
        return Err(VesselError::ImageNotFound(format!(
            "{image} (rootfs {} is not a directory)",
            canonical.display()
        )));
    }
    if let Ok(base) = base.canonicalize() {
        if !canonical.starts_with(&base) {
            return Err(VesselError::Filesystem(format!(
                "image rootfs {} escapes the data root {}",
                canonical.display(),
                base.display()
            )));
        }
    }
    Ok(canonical)
}

/// Accepts the local `name[:tag]` grammar used before the registry client lands.
///
/// Rejecting traversal, absolute paths and dot segments here keeps the image
/// name from ever reaching a path join unchecked.
pub fn validate_image_name(name: &str) -> Result<(), VesselError> {
    let invalid = |reason: &str| {
        Err(VesselError::InvalidArgument(format!(
            "image name {name:?} {reason}"
        )))
    };

    if name.is_empty() {
        return invalid("is empty");
    }
    if name.len() > 255 {
        return invalid("is longer than 255 bytes");
    }
    if name.contains('\0') || name.contains('\\') || name.contains('@') {
        return invalid("contains a forbidden character");
    }

    let (repo, tag) = match name.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => (repo, Some(tag)),
        _ => (name, None),
    };

    if let Some(tag) = tag {
        if tag.is_empty() {
            return invalid("has an empty tag");
        }
        if tag.len() > 128 {
            return invalid("has a tag longer than 128 bytes");
        }
        let mut chars = tag.chars();
        let first = chars.next().unwrap_or(' ');
        if !(first.is_ascii_alphanumeric() || first == '_')
            || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return invalid("has an invalid tag");
        }
    }

    if repo.is_empty() || repo.starts_with('/') || repo.ends_with('/') || repo.contains("//") {
        return invalid("has an empty or absolute path component");
    }

    for component in repo.split('/') {
        if !valid_component(component) {
            return invalid("has an invalid repository component");
        }
    }

    Ok(())
}

fn valid_component(component: &str) -> bool {
    let Some(first) = component.chars().next() else {
        return false;
    };
    let Some(last) = component.chars().last() else {
        return false;
    };
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    alnum(first)
        && alnum(last)
        && component
            .chars()
            .all(|c| alnum(c) || matches!(c, '_' | '.' | '-'))
}

/// UTS hostname rules: short, non-empty, no path separators or control bytes.
pub fn validate_hostname(hostname: &str) -> Result<(), VesselError> {
    if hostname.is_empty() || hostname.len() > 64 {
        return Err(VesselError::InvalidArgument(
            "hostname must be 1-64 bytes".into(),
        ));
    }
    if hostname
        .bytes()
        .any(|b| b == 0 || b == b'/' || b.is_ascii_control() || b == b' ')
    {
        return Err(VesselError::InvalidArgument(format!(
            "hostname {hostname:?} contains a forbidden character"
        )));
    }
    Ok(())
}

/// 12 hex chars, used as the default hostname until container IDs exist.
pub fn short_id() -> Result<String, VesselError> {
    let mut bytes = [0_u8; 6];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|e| VesselError::Internal(format!("cannot read /dev/urandom: {e}")))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::E_INVALID_ARGUMENT;

    #[test]
    fn accepts_local_image_names() {
        for name in ["alpine", "library/alpine", "alpine:3.20", "my_image-1.2"] {
            assert!(validate_image_name(name).is_ok(), "{name} should be valid");
        }
    }

    #[test]
    fn rejects_traversal_and_bad_names() {
        for name in [
            "",
            "../../etc",
            "/etc",
            "a/../b",
            "a//b",
            "a/",
            "alpine:",
            "alpine:bad/tag",
            "Alpine",
            "a b",
            "a\\b",
            "alpine@sha256:abc",
        ] {
            assert!(
                validate_image_name(name).is_err(),
                "{name:?} should be invalid"
            );
        }
    }

    #[test]
    fn validates_hostnames() {
        assert!(validate_hostname("a1b2c3d4e5f6").is_ok());
        assert!(validate_hostname("").is_err());
        assert!(validate_hostname("has/slash").is_err());
        assert!(validate_hostname("has space").is_err());
        assert!(validate_hostname(&"a".repeat(65)).is_err());
    }

    #[test]
    fn short_ids_are_twelve_hex_chars() {
        let id = short_id().unwrap();
        assert_eq!(id.len(), 12);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn invalid_argument_has_stable_code() {
        assert_eq!(
            validate_image_name("../../etc").unwrap_err().code(),
            E_INVALID_ARGUMENT
        );
    }
}
