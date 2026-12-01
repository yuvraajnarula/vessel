//! Library surface for the OCI runtime.
//!
//! The `vessel-oci` binary is the OCI entry point; this library exposes the
//! config conversion and state modules so fuzz targets and integration tests
//! can exercise them without spawning the CLI.

pub mod convert;
pub mod hooks;
pub mod state;
