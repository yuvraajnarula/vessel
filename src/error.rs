use thiserror::Error;

/// Typed engine errors with stable codes (roadmap section 2).
///
/// The CLI and daemon wire this up in roadmap task 1.11; until then the enum is
/// intentionally unused so the error codes live in one place from the start.
#[allow(dead_code)]
#[derive(Debug, Error)]
pub enum VesselError {
    #[error("image not found: {0}")]
    ImageNotFound(String),

    #[error("container runtime error: {0}")]
    ContainerRuntimeError(String),

    #[error("namespace setup failed: {0}")]
    Namespace(String),

    #[error("cgroup setup failed: {0}")]
    Cgroup(String),

    #[error("filesystem error: {0}")]
    Filesystem(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Nix(#[from] nix::Error),
}
