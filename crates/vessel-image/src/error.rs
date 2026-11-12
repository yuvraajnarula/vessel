//! Crate-local result alias. Errors use Vessel's stable `E_*` codes.

pub type Result<T> = std::result::Result<T, vessel_core::error::VesselError>;
