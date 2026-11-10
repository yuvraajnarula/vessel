//! Unix time helper kept dependency-free.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch. Clock errors are clamped to 0.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
