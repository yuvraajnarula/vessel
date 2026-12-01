use thiserror::Error;

/// Stable error codes from roadmap section 2.
pub const E_IMAGE_NOT_FOUND: &str = "E_IMAGE_NOT_FOUND";
pub const E_AMBIGUOUS_STACK: &str = "E_AMBIGUOUS_STACK";
pub const E_IMAGE_PULL_FAILED: &str = "E_IMAGE_PULL_FAILED";
pub const E_REGISTRY_AUTH: &str = "E_REGISTRY_AUTH";
pub const E_CONTAINER_NOT_FOUND: &str = "E_CONTAINER_NOT_FOUND";
pub const E_CONTAINER_NAME_CONFLICT: &str = "E_CONTAINER_NAME_CONFLICT";
pub const E_CONTAINER_NOT_RUNNING: &str = "E_CONTAINER_NOT_RUNNING";
pub const E_RUNTIME_SETUP: &str = "E_RUNTIME_SETUP";
pub const E_NAMESPACE: &str = "E_NAMESPACE";
pub const E_CGROUP: &str = "E_CGROUP";
pub const E_FILESYSTEM: &str = "E_FILESYSTEM";
pub const E_NETWORK: &str = "E_NETWORK";
pub const E_POLICY_DENIED: &str = "E_POLICY_DENIED";
pub const E_INVALID_ARGUMENT: &str = "E_INVALID_ARGUMENT";
pub const E_DAEMON_UNAVAILABLE: &str = "E_DAEMON_UNAVAILABLE";
pub const E_DISK_FULL: &str = "E_DISK_FULL";
pub const E_INTERNAL: &str = "E_INTERNAL";

/// Typed engine errors. The string codes are a public contract: never rename one
/// without an API version bump and a changelog entry.
///
/// Variants are declared ahead of the phases that construct them so the code
/// table lives in one place.
#[allow(dead_code)]
#[derive(Debug, Error)]
pub enum VesselError {
    #[error("image not found: {0}")]
    ImageNotFound(String),

    /// Multiple build stacks detected in the same directory; use --plan to disambiguate.
    #[error("ambiguous build stack: {0}")]
    AmbiguousStack(String),

    #[error("image pull failed: {0}")]
    ImagePullFailed(String),

    #[error("registry authentication failed: {0}")]
    RegistryAuth(String),

    #[error("container not found: {0}")]
    ContainerNotFound(String),

    #[error("container name already in use: {0}")]
    ContainerNameConflict(String),

    #[error("container is not running: {0}")]
    ContainerNotRunning(String),

    #[error("runtime setup failed: {0}")]
    RuntimeSetup(String),

    #[error("namespace setup failed: {0}")]
    Namespace(String),

    #[error("cgroup setup failed: {0}")]
    Cgroup(String),

    #[error("filesystem error: {0}")]
    Filesystem(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("policy denied the request: {0}")]
    PolicyDenied(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("daemon unavailable: {0}")]
    DaemonUnavailable(String),

    #[error("no space left on device: {0}")]
    DiskFull(String),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("command not found: {0}")]
    CommandNotFound(String),

    #[error("command is not executable: {0}")]
    CommandNotExecutable(String),

    /// An error reported by the forked setup child over the close-on-exec pipe.
    #[error("{message}")]
    ChildFailure {
        code: &'static str,
        exit_code: i32,
        message: String,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Nix(#[from] nix::Error),
}

impl VesselError {
    /// Stable machine-readable code (`E_*`).
    pub fn code(&self) -> &'static str {
        match self {
            VesselError::ImageNotFound(_) => E_IMAGE_NOT_FOUND,
            VesselError::AmbiguousStack(_) => E_AMBIGUOUS_STACK,
            VesselError::ImagePullFailed(_) => E_IMAGE_PULL_FAILED,
            VesselError::RegistryAuth(_) => E_REGISTRY_AUTH,
            VesselError::ContainerNotFound(_) => E_CONTAINER_NOT_FOUND,
            VesselError::ContainerNameConflict(_) => E_CONTAINER_NAME_CONFLICT,
            VesselError::ContainerNotRunning(_) => E_CONTAINER_NOT_RUNNING,
            VesselError::RuntimeSetup(_)
            | VesselError::CommandNotFound(_)
            | VesselError::CommandNotExecutable(_) => E_RUNTIME_SETUP,
            VesselError::Namespace(_) => E_NAMESPACE,
            VesselError::Cgroup(_) => E_CGROUP,
            VesselError::Filesystem(_) => E_FILESYSTEM,
            VesselError::Network(_) => E_NETWORK,
            VesselError::PolicyDenied(_) => E_POLICY_DENIED,
            VesselError::InvalidArgument(_) => E_INVALID_ARGUMENT,
            VesselError::DaemonUnavailable(_) => E_DAEMON_UNAVAILABLE,
            VesselError::DiskFull(_) => E_DISK_FULL,
            VesselError::Internal(_) | VesselError::Io(_) | VesselError::Nix(_) => E_INTERNAL,
            VesselError::ChildFailure { code, .. } => code,
        }
    }

    /// Docker-compatible process exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            VesselError::CommandNotFound(_) => 127,
            VesselError::CommandNotExecutable(_) => 126,
            VesselError::ChildFailure { exit_code, .. } => *exit_code,
            _ => 125,
        }
    }
}

/// Maps a code received over the child error pipe back to its static string.
pub fn code_from_wire(code: &str) -> &'static str {
    match code {
        E_IMAGE_NOT_FOUND => E_IMAGE_NOT_FOUND,
        E_AMBIGUOUS_STACK => E_AMBIGUOUS_STACK,
        E_IMAGE_PULL_FAILED => E_IMAGE_PULL_FAILED,
        E_REGISTRY_AUTH => E_REGISTRY_AUTH,
        E_CONTAINER_NOT_FOUND => E_CONTAINER_NOT_FOUND,
        E_CONTAINER_NAME_CONFLICT => E_CONTAINER_NAME_CONFLICT,
        E_CONTAINER_NOT_RUNNING => E_CONTAINER_NOT_RUNNING,
        E_RUNTIME_SETUP => E_RUNTIME_SETUP,
        E_NAMESPACE => E_NAMESPACE,
        E_CGROUP => E_CGROUP,
        E_FILESYSTEM => E_FILESYSTEM,
        E_NETWORK => E_NETWORK,
        E_POLICY_DENIED => E_POLICY_DENIED,
        E_INVALID_ARGUMENT => E_INVALID_ARGUMENT,
        E_DAEMON_UNAVAILABLE => E_DAEMON_UNAVAILABLE,
        E_DISK_FULL => E_DISK_FULL,
        _ => E_INTERNAL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        assert_eq!(
            VesselError::ImageNotFound("x".into()).code(),
            "E_IMAGE_NOT_FOUND"
        );
        assert_eq!(VesselError::Namespace("x".into()).code(), "E_NAMESPACE");
        assert_eq!(VesselError::Filesystem("x".into()).code(), "E_FILESYSTEM");
        assert_eq!(
            VesselError::InvalidArgument("x".into()).code(),
            "E_INVALID_ARGUMENT"
        );
        assert_eq!(VesselError::DiskFull("x".into()).code(), "E_DISK_FULL");
        assert_eq!(code_from_wire("E_DISK_FULL"), "E_DISK_FULL");
    }

    #[test]
    fn docker_compatible_exit_codes() {
        assert_eq!(VesselError::CommandNotFound("x".into()).exit_code(), 127);
        assert_eq!(
            VesselError::CommandNotExecutable("x".into()).exit_code(),
            126
        );
        assert_eq!(VesselError::Namespace("x".into()).exit_code(), 125);
        assert_eq!(
            VesselError::ChildFailure {
                code: E_NAMESPACE,
                exit_code: 42,
                message: "x".into()
            }
            .exit_code(),
            42
        );
    }

    #[test]
    fn unknown_wire_codes_become_internal() {
        assert_eq!(code_from_wire("E_NAMESPACE"), "E_NAMESPACE");
        assert_eq!(code_from_wire("E_MADE_UP"), "E_INTERNAL");
    }
}
