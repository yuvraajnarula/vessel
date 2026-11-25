//! Image signing: detached ed25519 signatures for container image manifests.
//!
//! Signatures are stored as separate content-addressed blobs under the
//! `signatures/` prefix of the content store. The signature file contains the
//! ed25519 signature bytes followed by the public key in raw form, so
//! verification can be done without a separate key store.
//!
//! Trust is configured via `RegistryConfig.trusted_keys`, which maps a
//! registry to a list of PEM-encoded ed25519 public keys. `PolicyConfig`
//! carries `require_signed_images` to enforce signature verification at
//! container start time.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signer, Verifier as _};
use rand::Rng;
use serde::{Deserialize, Serialize};
use vessel_core::error::VesselError;

/// A detached signature for an image manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageSignature {
    /// Base64-encoded ed25519 signature over the manifest digest bytes.
    pub signature: String,
    /// Base64-encoded ed25519 public key used to verify the signature.
    pub public_key: String,
}

/// Generates an ed25519 keypair for signing images.
#[derive(Debug)]
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// Generates a new random signing key.
    pub fn generate() -> Result<Self, VesselError> {
        let mut rng = rand::rngs::OsRng;
        let mut secret = [0_u8; 32];
        rng.fill(&mut secret);
        let key = ed25519_dalek::SigningKey::from_bytes(&secret);
        Ok(SigningKey(key))
    }

    /// Loads a signing key from PEM-encoded PKCS8 bytes.
    pub fn from_pem(pem: &str) -> Result<Self, VesselError> {
        let pem = pem.trim();
        let pem = pem
            .strip_prefix("-----BEGIN PRIVATE KEY-----")
            .ok_or_else(|| VesselError::InvalidArgument("not a PKCS8 private key".into()))?
            .strip_suffix("-----END PRIVATE KEY-----")
            .ok_or_else(|| VesselError::InvalidArgument("not a PKCS8 private key".into()))?;
        let der = BASE64.decode(pem.trim()).map_err(|error| {
            VesselError::InvalidArgument(format!("invalid base64 in private key: {error}"))
        })?;
        let key =
            ed25519_dalek::SigningKey::from_bytes(&der.try_into().map_err(|_| {
                VesselError::InvalidArgument("private key must be 32 bytes".into())
            })?);
        Ok(SigningKey(key))
    }

    /// Returns the PEM-encoded public key.
    pub fn public_key_pem(&self) -> String {
        let der = self.0.verifying_key().to_bytes();
        let encoded = BASE64.encode(der);
        format!("-----BEGIN PUBLIC KEY-----\n{encoded}\n-----END PUBLIC KEY-----\n")
    }

    /// Signs the manifest digest bytes and returns an `ImageSignature`.
    pub fn sign(&self, digest_bytes: &[u8]) -> ImageSignature {
        let signature = self.0.sign(digest_bytes);
        let public_key = BASE64.encode(self.0.verifying_key().to_bytes());
        ImageSignature {
            signature: BASE64.encode(signature.to_bytes()),
            public_key,
        }
    }
}

/// A verifying key loaded from PEM.
#[derive(Debug)]
#[allow(dead_code)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey {
    /// Loads a verifying key from PEM-encoded SPKI bytes.
    pub fn from_pem(pem: &str) -> Result<Self, VesselError> {
        let pem = pem.trim();
        let pem = pem
            .strip_prefix("-----BEGIN PUBLIC KEY-----")
            .ok_or_else(|| VesselError::InvalidArgument("not a public key".into()))?
            .strip_suffix("-----END PUBLIC KEY-----")
            .ok_or_else(|| VesselError::InvalidArgument("not a public key".into()))?;
        let der = BASE64.decode(pem.trim()).map_err(|error| {
            VesselError::InvalidArgument(format!("invalid base64 in public key: {error}"))
        })?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(
            &der.try_into()
                .map_err(|_| VesselError::InvalidArgument("public key must be 32 bytes".into()))?,
        )
        .map_err(|error| VesselError::InvalidArgument(format!("invalid public key: {error}")))?;
        Ok(VerifyingKey(key))
    }

    /// Verifies an `ImageSignature` over manifest digest bytes.
    pub fn verify(&self, digest_bytes: &[u8], sig: &ImageSignature) -> Result<(), VesselError> {
        let signature_bytes = BASE64.decode(&sig.signature).map_err(|error| {
            VesselError::RegistryAuth(format!("invalid signature encoding: {error}"))
        })?;
        let public_key_bytes = BASE64.decode(&sig.public_key).map_err(|error| {
            VesselError::RegistryAuth(format!("invalid public key encoding: {error}"))
        })?;
        let signature = ed25519_dalek::Signature::from_bytes(
            &signature_bytes
                .try_into()
                .map_err(|_| VesselError::RegistryAuth("signature must be 64 bytes".into()))?,
        );
        let public_key = ed25519_dalek::VerifyingKey::from_bytes(
            &public_key_bytes
                .try_into()
                .map_err(|_| VesselError::RegistryAuth("public key must be 32 bytes".into()))?,
        )
        .map_err(|error| VesselError::RegistryAuth(format!("invalid public key: {error}")))?;
        public_key
            .verify(digest_bytes, &signature)
            .map_err(|_| VesselError::RegistryAuth("signature verification failed".into()))
    }
}

/// Serializes an `ImageSignature` to JSON bytes.
pub fn serialize_signature(sig: &ImageSignature) -> Result<Vec<u8>, VesselError> {
    serde_json::to_vec(sig)
        .map_err(|error| VesselError::Internal(format!("cannot encode signature: {error}")))
}

/// Deserializes an `ImageSignature` from JSON bytes.
pub fn deserialize_signature(bytes: &[u8]) -> Result<ImageSignature, VesselError> {
    serde_json::from_slice(bytes)
        .map_err(|error| VesselError::Internal(format!("cannot decode signature: {error}")))
}

/// Computes the content-addressed path for a signature blob.
pub fn signature_path(root: &std::path::Path, manifest_digest: &str) -> std::path::PathBuf {
    root.join("signatures").join(manifest_digest)
}

/// Checks whether a signature blob exists for a manifest digest.
pub fn signature_exists(root: &std::path::Path, manifest_digest: &str) -> bool {
    signature_path(root, manifest_digest).is_file()
}

/// Reads a signature blob from the content store.
pub fn read_signature(
    root: &std::path::Path,
    manifest_digest: &str,
) -> Result<ImageSignature, VesselError> {
    let path = signature_path(root, manifest_digest);
    let bytes = std::fs::read(&path).map_err(|error| {
        VesselError::Filesystem(format!("cannot read signature {}: {error}", path.display()))
    })?;
    deserialize_signature(&bytes)
}

/// Writes a signature blob to the content store.
pub fn write_signature(
    root: &std::path::Path,
    manifest_digest: &str,
    sig: &ImageSignature,
) -> Result<(), VesselError> {
    let path = signature_path(root, manifest_digest);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            VesselError::Filesystem(format!("cannot create signatures directory: {error}"))
        })?;
    }
    let bytes = serialize_signature(sig)?;
    crate::store::write_atomic(&path, &bytes).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write signature {}: {error}",
            path.display()
        ))
    })
}

/// Verifies a stored signature for `manifest_digest` against the configured
/// trusted keys. Returns `Ok(())` if any trusted key verifies the signature,
/// or `Err(VesselError::RegistryAuth)` if no key verifies it or no signature
/// exists.
pub fn verify_signature(
    root: &std::path::Path,
    manifest_digest: &str,
    trusted_keys: &[String],
) -> Result<(), VesselError> {
    if trusted_keys.is_empty() {
        return Err(VesselError::RegistryAuth(
            "no trusted keys configured for signature verification".into(),
        ));
    }
    if !signature_exists(root, manifest_digest) {
        return Err(VesselError::RegistryAuth(format!(
            "no signature found for manifest {manifest_digest}"
        )));
    }
    let sig = read_signature(root, manifest_digest)?;
    let digest_bytes = manifest_digest.as_bytes();
    for pem in trusted_keys {
        match VerifyingKey::from_pem(pem) {
            Ok(key) => {
                if key.verify(digest_bytes, &sig).is_ok() {
                    return Ok(());
                }
            }
            Err(error) => {
                tracing::warn!(key = %pem, "ignoring unparseable trusted key: {error}");
            }
        }
    }
    Err(VesselError::RegistryAuth(
        "no trusted key verified the image signature".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_keypair() -> (SigningKey, String) {
        let signing_key = SigningKey::generate().unwrap();
        let pem = signing_key.public_key_pem();
        (signing_key, pem)
    }

    fn write_signed_manifest(dir: &std::path::Path, digest: &str, key: &SigningKey) {
        let sig = key.sign(digest.as_bytes());
        let path = signature_path(dir, digest);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let bytes = serialize_signature(&sig).unwrap();
        std::fs::write(&path, &bytes).unwrap();
    }

    #[test]
    fn verify_signature_matching_key_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let (key, pem) = make_keypair();
        write_signed_manifest(dir.path(), "sha256:abcd", &key);
        assert!(verify_signature(dir.path(), "sha256:abcd", &[pem]).is_ok());
    }

    #[test]
    fn verify_signature_no_signature_file_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (_, pem) = make_keypair();
        let error = verify_signature(dir.path(), "sha256:abcd", &[pem]).unwrap_err();
        assert_eq!(error.code(), "E_REGISTRY_AUTH");
        assert!(error.to_string().contains("no signature found"));
    }

    #[test]
    fn verify_signature_no_trusted_keys_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (key, _) = make_keypair();
        write_signed_manifest(dir.path(), "sha256:abcd", &key);
        let error = verify_signature(dir.path(), "sha256:abcd", &[]).unwrap_err();
        assert_eq!(error.code(), "E_REGISTRY_AUTH");
        assert!(error.to_string().contains("no trusted keys"));
    }

    #[test]
    fn verify_signature_wrong_key_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (key, _) = make_keypair();
        let wrong_pem = "not a valid PEM key at all";
        write_signed_manifest(dir.path(), "sha256:abcd", &key);
        let error =
            verify_signature(dir.path(), "sha256:abcd", &[wrong_pem.to_string()]).unwrap_err();
        assert_eq!(error.code(), "E_REGISTRY_AUTH");
        assert!(error.to_string().contains("no trusted key verified"));
    }
}
