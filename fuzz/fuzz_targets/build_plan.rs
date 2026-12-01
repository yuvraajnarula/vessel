#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // `vessel.plan.json` is attacker-controlled when a repository is untrusted.
    // Parsing and copy-path validation must never panic or accept traversal.
    if let Ok(plan) = serde_json::from_slice::<vessel_core::plan::BuildPlan>(data) {
        let _ = vessel_core::plan::validate_copy_entries(&plan.copy);
        let _ = serde_json::to_vec(&plan);
    }
});
