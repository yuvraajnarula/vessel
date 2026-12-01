//! Root-only smoke test for the opt-in raw-netlink network backend.
//!
//! Run through `make test-netlink`, which enters a new user and network
//! namespace. The test refuses to run in the host network namespace so a
//! developer's interfaces and routes are never touched.
#![cfg(feature = "netlink")]

use vessel_runtime::network::{DefaultNetlinkOps, NetlinkOps};

#[test]
#[ignore = "run with make test-netlink (enters a private network namespace)"]
fn netlink_backend_manages_a_bridge_in_an_isolated_netns() {
    assert_eq!(
        std::env::var("VESSEL_NETNS_ISOLATED").as_deref(),
        Ok("1"),
        "refusing to touch the host network namespace; run `make test-netlink`"
    );

    let ops = DefaultNetlinkOps::new().expect("open netlink socket");
    let name = format!("vessel-nl-{}", std::process::id() % 100_000);
    assert!(name.len() <= 15, "interface name must fit IFNAMSIZ");

    let _ = ops.delete_interface(&name);
    assert!(!ops.interface_exists(&name).expect("probe interface"));
    ops.ensure_bridge(&name, "10.203.0.1", 24)
        .expect("create bridge with netlink");
    assert!(ops.interface_exists(&name).expect("probe bridge"));

    // Bringing loopback up exercises the RTM_NEWLINK/ifinfomsg path too.
    ops.bring_up_loopback().expect("bring up loopback");

    ops.delete_interface(&name).expect("delete bridge");
    assert!(!ops.interface_exists(&name).expect("probe deleted bridge"));
}
