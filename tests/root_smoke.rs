//! Root-only integration tests.
//!
//! Mark tests with `#[ignore = "..."]` and run them with `make test-root`.
//! The root suite must use the isolated state root from `VESSEL_ROOT`; never
//! read or write `/var/lib/vessel` from a test.

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn root_suite_uses_isolated_state() {
    let root = std::env::var("VESSEL_ROOT")
        .expect("make test-root must set VESSEL_ROOT to an isolated directory");
    assert_ne!(
        root, "/var/lib/vessel",
        "root tests must not use real state"
    );
    assert!(
        root.contains("test"),
        "VESSEL_ROOT should point at a test directory, got {root}"
    );
}
