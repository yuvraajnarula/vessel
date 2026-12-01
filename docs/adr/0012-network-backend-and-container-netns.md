# 0012: Network backend boundary and container network namespaces

## Context

The bridge controller used `ip` and `nft` subprocesses, while the networking
task left their replacement seam incomplete. Container-to-container namespace
sharing also resolved `/proc/<pid>/ns/net` only after a child was forked, where
PID reuse could select a different process's namespace.

## Decision

- Keep the initial command implementation, but put bridge, veth, route, NAT,
  port-rule, cleanup and loopback operations behind the semantic `NetlinkOps`
  interface. The controller does not construct `ip`/`nft` command arguments.
- Open the target namespace in the engine after verifying the recorded PID and
  start time. Keep that descriptor alive through `fork`; the setup child joins
  it and closes its inherited copy.
- Enforce target-container ownership at the engine boundary. Joining a
  namespace that resolves to host networking also requires the host-network
  policy. Preserve the daemon-authenticated principal in the daemon-owned shim
  request (the daemon overwrites any principal received from the client).
- Reject port publishing with non-bridge modes and reject container namespace
  joins in rootless mode until its namespace ownership rules are designed.

## Consequences

- A netlink backend can replace the command adapter without changing bridge
  lifecycle callers; fake implementations can test those callers unprivileged.
- `ip`/`nft` and `nsenter` remain runtime dependencies. The opt-in raw-netlink
  backend is validated for bridge, address and loopback operations by
  `make test-netlink` in a private network namespace; it stays opt-in until the
  full veth/NAT suite runs against it.
- Rootful `container:<id>` shares the target's network namespace. The target
  must be running when the namespace descriptor is acquired.
- Rootless container-network mode fails explicitly rather than relying on a
  later `setns` permission error.
