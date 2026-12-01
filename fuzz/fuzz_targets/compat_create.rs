#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Docker Engine API clients are untrusted. The create-body parser must
    // reject malformed JSON and unsafe mount/name combinations without panic.
    let _ = vessel_compat::parse_create_body(data, Some("fuzz"), None);
});
