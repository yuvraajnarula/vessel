# 0021: Prototype a default-off runtime-handler seam

## Status

Accepted for the Phase 19.2 prototype after an owner-led async G0 design review
on 2026-12-01. This is not approval to ship an external isolation backend.

## Context

The existing engine starts containers through `vessel-runtime::spawn`, and the
shim owns stdio, logs, exec sessions, restart policy and durable state.
gVisor/Kata and the containerd shim require a separable runtime lifecycle
boundary, but replacing the native path before the evidence and ownership
questions are settled would widen the trust boundary prematurely.

## Decision

- Add a synchronous handler abstraction in `vessel-engine`, surfaced to
  `vessel-shim`, for create/start/exec/kill/delete/state operations.
- Preserve the existing native implementation as the default and keep its
  runtime behavior unchanged.
- Prototype with a fake handler and persistent handler state so lifecycle and
  daemon-restart behavior can be tested without privileged namespaces.
- Do not expose a public isolation selector or wire runsc/Kata in 19.2; do not
  add a new dependency, change a default, or implement namespace joining.
- Keep the shim as the sole owner of stdio, logs, exec/attach sessions, restart
  supervision and the durable container state record. The handler is the
  lifecycle executor; engine/store reconciliation remains the source of truth
  for container state.
- If an explicitly selected external handler is unavailable, fail with a
  stable error; never retry through `native`. Rollback for trusted workloads
  is to disable the prototype and use the unchanged native path.
- The initial OCI exec adapter forwards shim-owned stdio through a private
  process-spec file. It explicitly refuses PTY exec until console-socket
  forwarding is implemented and tested.
- The initial bundle writer is a strict prototype subset: rootful containers
  with `network=none`, explicit `seccomp=unconfined`, and no user mounts,
  secrets, health checks, sysctls, custom ulimits, overlay setup, or PTY.
  Settings that cannot be represented faithfully are rejected before bundle
  creation; default seccomp and username resolution remain unsupported.
- The shim reconstructs an OCI handler from immutable container configuration
  after a daemon restart. `VESSEL_RUNTIME_HANDLER_BIN` and
  `VESSEL_RUNTIME_HANDLER_ROOT` seed the default-off prototype on initial
  daemon creation; `vessel-engine` owns the lifecycle state transition and the
  shim remains responsible for stdio, exec sessions, logs and restart policy.
- External exec is non-TTY only in this prototype. PTY console and exec remain
  refused rather than silently downgraded.

## G0 review

The owner-led async review was completed by Yuvraaj Narula
(@yuvraajnarula), the named implementation owner. Estimated ongoing maintenance
is approximately 1-2 hours/month for runtime interface changes, seccomp/cgroup
parity tests, and fuzz/CI regressions. The project owner's request is the
initial demand evidence; G2 must validate concrete workloads.

The review approved the prototype only. Findings required before G1 exit:

1. Demonstrate that fake-handler lifecycle state survives daemon restart.
2. Keep one documented owner for durable state reconciliation.
3. Prove native behavior is unchanged and unavailable external handlers never
   fall back silently.

## Consequences

- Native launch and supervision remain stable while the contract is exercised.
- A fake handler can validate lifecycle semantics without claiming stronger
  isolation or requiring runsc/Kata on the development host.
- External runtime integration, CLI/policy selection, gVisor/Kata conformance,
  performance claims and Kubernetes namespace joining remain gated work.
- The threat model must be updated with the concrete handler data flow and
  privilege boundary before implementation is merged.
