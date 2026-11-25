//! Registry pull, content-addressed storage, safe layer unpacking and image
//! metadata for Vessel.
//!
//! This crate is deliberately synchronous. `oci-client` re-exports the
//! `oci-spec` reference parser used here; depending on the async registry
//! client would pull tokio into the engine, which the repository forbids
//! outside the daemon/API crates.

pub mod archive;
pub mod build;
pub mod config;
pub mod git_fetch;
pub mod pull;
pub mod reference;
pub mod registry;
pub mod signing;
pub mod store;
pub mod trust;
pub mod unpack;

pub use config::{RegistryConfig, ScannerConfig};
pub use pull::{ensure_layers, pull, push, PullOptions, PullProgress, PullResult, PushResult};
pub use reference::{normalize_reference, platform};
pub use store::{ImageConfig, ImageRecord, ImageStore, LayerRecord};
