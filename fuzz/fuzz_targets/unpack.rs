#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    // Exercise the hostile-input path with a real expected diffID half the
    // time, and a deliberately wrong one otherwise. Both paths must reject or
    // extract without panicking, unwinding, or escaping the destination.
    let expected = if data.first().copied().unwrap_or(0) & 1 == 0 {
        let mut hasher = Sha256::new();
        hasher.update(data);
        format!("sha256:{}", hex::encode(hasher.finalize()))
    } else {
        format!("sha256:{}", "0".repeat(64))
    };

    let destination = std::env::temp_dir().join("vessel-fuzz-unpack");
    let _ = std::fs::remove_dir_all(&destination);
    let _ = vessel_image::unpack::unpack_diff(
        Cursor::new(data),
        &destination,
        None,
        &expected,
    );
    let _ = std::fs::remove_dir_all(&destination);
});
