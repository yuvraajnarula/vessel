//! Shared types for Vessel: errors, container records, identifiers and paths.

pub mod caps;
pub mod config;
pub mod disk;
pub mod error;
pub mod events;
pub mod explain;
pub mod id;
pub mod labels;
pub mod name;
pub mod paths;
pub mod plan;
pub mod policy;
pub mod redact;
pub mod time;
pub mod tls;
pub mod units;

pub use config::{
    BindMount, CgroupLimits, Container, ContainerConfig, ContainerSecurity, ContainerState,
    ContainerStatus, HealthConfig, HealthStatus, Mount, RestartMode, RestartPolicy, SeccompPolicy,
};
pub use error::{code_from_wire, VesselError};
pub use events::{Event, EventLog};
pub use plan::{
    BuildPlan, CopyEntry, DepInstall, ProvenanceHooks, RuntimeStage, Stack, PLAN_IR_VERSION,
};
pub use policy::{AuditEntry, PolicyConfig, Principal, Profile};
pub use tls::{ProxyRoute, ProxyState};
