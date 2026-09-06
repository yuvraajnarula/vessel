use thiserror::Error;

#[derive(Debug, Error)]

pub enum VesselError {
    #[error("image not found : {0}")]
    ImageNotFound(String),

    #[error("container runtime error : {0}")]
    ContainerRuntimeError(String),

    #[error("namespace setup failed : {0}")]
    Namespace(String),

    #[error("cgroup namespace failed : {0}")]
    Cgroup(String),

    #[error("filesystem error : {0}")]
    Filesystem(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Nix(#[from] nix::Error),
}