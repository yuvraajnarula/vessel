//! Image reference normalization and host platform selection.

use oci_spec::distribution::Reference;
use vessel_core::error::VesselError;

/// Parses `alpine` into `docker.io/library/alpine:latest` using the same
/// `oci-spec` parser that `oci-client` exposes as `oci_client::Reference`.
pub fn normalize_reference(input: &str) -> Result<Reference, VesselError> {
    input.parse::<Reference>().map_err(|error| {
        VesselError::InvalidArgument(format!("invalid image reference {input:?}: {error}"))
    })
}

/// Normalized reference key used in the image index.
pub fn reference_key(reference: &Reference) -> String {
    reference.whole()
}

/// The OCI platform architecture Vessel runs on this host.
pub fn platform() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorthand_is_normalized() {
        let reference = normalize_reference("alpine").unwrap();
        assert_eq!(reference.registry(), "docker.io");
        assert_eq!(reference.repository(), "library/alpine");
        assert_eq!(reference.tag(), Some("latest"));
        assert_eq!(reference_key(&reference), "docker.io/library/alpine:latest");
    }

    #[test]
    fn registry_and_tag_are_preserved() {
        let reference = normalize_reference("ghcr.io/example/app:1.2").unwrap();
        assert_eq!(reference.registry(), "ghcr.io");
        assert_eq!(reference.repository(), "example/app");
        assert_eq!(reference.tag(), Some("1.2"));
    }

    #[test]
    fn digest_reference_is_accepted() {
        let reference = normalize_reference(
            "alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        assert_eq!(reference.digest().unwrap().len(), 71);
        assert_eq!(reference.tag(), None);
    }

    #[test]
    fn invalid_reference_is_an_argument_error() {
        let error = normalize_reference("Alpine").unwrap_err();
        assert_eq!(error.code(), "E_INVALID_ARGUMENT");
    }
}
