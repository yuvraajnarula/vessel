//! Random container identifiers and hostnames.
//!
//! 32 random bytes as 64 hex characters, with a 12-character short form, per
//! roadmap section 2. Entropy comes from `/dev/urandom`; no extra crate.

use std::fs::File;
use std::io::Read;

use crate::error::VesselError;

/// Full container ID: 32 random bytes rendered as 64 lowercase hex characters.
pub fn full_id() -> Result<String, VesselError> {
    random_hex(32)
}

/// True for the 64-hex-character form. Nothing else may become a directory
/// name under the container store.
pub fn is_full_id(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// Short ID used for hostnames and display: the first 12 hex characters.
pub fn short_id() -> Result<String, VesselError> {
    let full = full_id()?;
    Ok(full[..12].to_string())
}

/// 12 random hex characters, kept for API compatibility with the phase 1 code.
pub fn short_id_only() -> Result<String, VesselError> {
    random_hex(6)
}

fn random_hex(bytes: usize) -> Result<String, VesselError> {
    let mut buffer = vec![0_u8; bytes];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut buffer))
        .map_err(|error| VesselError::Internal(format!("cannot read /dev/urandom: {error}")))?;
    Ok(buffer.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_ids_are_sixty_four_hex_chars() {
        let id = full_id().unwrap();
        assert_eq!(id.len(), 64);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn short_ids_are_twelve_hex_chars() {
        let id = short_id().unwrap();
        assert_eq!(id.len(), 12);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(short_id_only().unwrap().len(), 12);
    }

    #[test]
    fn recognises_full_ids_only() {
        assert!(is_full_id(&"a".repeat(64)));
        assert!(!is_full_id("../../etc"));
        assert!(!is_full_id(&"a".repeat(63)));
    }
}
