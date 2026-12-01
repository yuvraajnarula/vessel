#![no_main]

use std::fs;
use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // OCI bundles come from external callers. Conversion must reject unsafe
    // config.json documents (paths, mounts, capabilities) without panicking or
    // writing to the host.
    let bundle = PathBuf::from(std::env::temp_dir())
        .join(format!("vessel-fuzz-oci-{}", std::process::id()));
    let _ = fs::remove_dir_all(&bundle);
    if fs::create_dir_all(bundle.join("rootfs")).is_err() {
        return;
    }
    let _ = fs::write(bundle.join("config.json"), data);
    let state_dir = bundle.join("state");
    let _ = vessel_oci::convert::prepare(&bundle, "fuzz", &state_dir);
    let _ = fs::remove_dir_all(&bundle);
});
