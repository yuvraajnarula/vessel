//! Validation for names that may be used as path components or identifiers.

use crate::error::VesselError;

/// Container names are user-facing and unique while the container exists.
///
/// Grammar: one to 64 bytes, starting with an ASCII alphanumeric, followed by
/// alphanumerics, `_`, `.` or `-`. Slashes, spaces, control bytes and leading
/// punctuation are refused so a name can never be a path segment trick.
pub fn validate_container_name(name: &str) -> Result<(), VesselError> {
    let invalid = |reason: &str| {
        Err(VesselError::InvalidArgument(format!(
            "container name {name:?} {reason}"
        )))
    };

    if name.is_empty() {
        return invalid("is empty");
    }
    if name.len() > 64 {
        return invalid("is longer than 64 bytes");
    }
    let Some(first) = name.chars().next() else {
        return invalid("is empty");
    };
    if !first.is_ascii_alphanumeric() {
        return invalid("must start with an ASCII letter or digit");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return invalid("contains a forbidden character");
    }
    Ok(())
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

/// Named volumes are stored as `<data-root>/volumes/<name>/_data`, so the name
/// must be a single safe path component.
pub fn validate_volume_name(name: &str) -> Result<(), VesselError> {
    let invalid = |reason: &str| {
        Err(VesselError::InvalidArgument(format!(
            "volume name {name:?} {reason}"
        )))
    };
    if name.is_empty() {
        return invalid("is empty");
    }
    if name.len() > 255 {
        return invalid("is longer than 255 bytes");
    }
    if name == "." || name == ".." {
        return invalid("is not allowed");
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return invalid("contains a forbidden character");
    }
    if name.chars().any(|c| c.is_ascii_control()) {
        return invalid("contains control characters");
    }
    Ok(())
}

/// Secrets are stored as one file under `<data-root>/secrets`, so the name must
/// be a single safe path component. Unlike volume names, a leading dot is
/// refused so a secret can never collide with the store's own metadata files.
pub fn validate_secret_name(name: &str) -> Result<(), VesselError> {
    let invalid = |reason: &str| {
        Err(VesselError::InvalidArgument(format!(
            "secret name {name:?} {reason}"
        )))
    };
    if name.is_empty() {
        return invalid("is empty");
    }
    if name.len() > 128 {
        return invalid("is longer than 128 bytes");
    }
    if name.starts_with('.') {
        return invalid("must not start with a dot");
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return invalid("contains a forbidden character");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return invalid("contains a forbidden character");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::E_INVALID_ARGUMENT;

    #[test]
    fn accepts_valid_container_names() {
        for name in ["a", "web", "web-1", "my_app.2", "A9"] {
            assert!(
                validate_container_name(name).is_ok(),
                "{name} should be valid"
            );
        }
    }

    #[test]
    fn rejects_hidden_or_path_like_container_names() {
        for name in [
            "",
            "-a",
            ".a",
            "_a",
            "a/b",
            "a b",
            "a:b",
            "../x",
            &"a".repeat(65),
        ] {
            assert!(
                validate_container_name(name).is_err(),
                "{name:?} should be invalid"
            );
        }
        assert_eq!(
            validate_container_name("../x").unwrap_err().code(),
            E_INVALID_ARGUMENT
        );
    }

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
    fn invalid_argument_has_stable_code() {
        assert_eq!(
            validate_image_name("../../etc").unwrap_err().code(),
            E_INVALID_ARGUMENT
        );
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
    fn accepts_valid_volume_names() {
        for name in ["data", "my-volume", "vol_1", "A.B"] {
            assert!(validate_volume_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn rejects_unsafe_volume_names() {
        for name in ["", ".", "..", "a/b", "a\\b"] {
            assert!(validate_volume_name(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn secret_names_are_single_safe_components() {
        for name in ["token", "db-password", "api.key_1", "A9"] {
            assert!(validate_secret_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a\\b",
            "has space",
            "nul\0",
        ] {
            assert!(validate_secret_name(name).is_err(), "{name:?}");
        }
        assert!(validate_secret_name(&"a".repeat(129)).is_err());
    }
}
