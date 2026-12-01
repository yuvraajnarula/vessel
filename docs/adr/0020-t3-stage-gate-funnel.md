# 0020: T3 work goes through a stage-gate funnel

## Status

Accepted for Phase 19.

## Context

Phase 14 left three T3 items deferred: independent security review (14.12),
Kubernetes (14.14) and stronger isolation (14.15). Each changes the trust
boundary, needs an external dependency or review, and is expensive to maintain.
The project already has a strong T1/T2 base, but several acceptance claims were
ahead of CI: the privileged suites, anti-rot checks, agent evals, supply-chain
gates and benchmarks did not all run automatically.

Starting T3 directly would build new security claims on an unverified base and
make it hard to tell a finished feature from a prototype.

## Decision

All T3 work goes through a five-gate funnel (G0 proposal, G1 prototype,
G2 evidence, G3 dogfood, G4 review/release) documented in
`docs/T3-FUNNEL.md`. The rules are:

- Phase 19.1 must make the evidence gate green before any T3 implementation.
- T3 features are opt-in and default-off; changing a default requires a DG.
- Stronger isolation delegates to existing OCI runtimes (`runsc`,
  `kata-runtime`) behind a runtime-handler seam; Vessel does not build a
  sandbox runtime.
- Kubernetes is delivered as a containerd shim v2, not a CRI server. Pod
  namespace joining needs its own ADR and policy-gated implementation.
- The external review happens in two stages: a design review before 14.15/14.14
  implementation and a full review after G3.
- A stronger backend never falls back silently to `native`; missing handlers
  fail with a stable error.

The work is broken into Phase 19 checkboxes; the original 14.12/14.14/14.15
checkboxes stay unchecked until their gates pass.

## Consequences

- T3 progress is slower at the start because CI evidence comes first, but every
  later claim is reproducible.
- The runtime gains an isolation seam that also serves Kubernetes and future
  sandbox backends.
- The project takes on two external runtime dependencies and a containerd shim
  boundary; both need packaging and support-matrix work.
- Operators can choose the isolation level explicitly and cannot be silently
  downgraded.
