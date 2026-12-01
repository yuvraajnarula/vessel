#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // policy.toml is untrusted input. Parsing must reject malformed documents
    // without panicking, and every accepted document must resolve a profile.
    let Ok(content) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(config) = vessel_core::policy::PolicyConfig::parse(content) {
        let _ = config.resolve_profile(1000, 1000);
        let _ = config.get_profile("agent");
    }
});
