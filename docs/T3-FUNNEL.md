# T3 execution funnel

Status: accepted for Phase 19 (ADR 0020).

This document defines how the deferred T3 items enter the roadmap, how they
are validated, and how they are released. The three items are independent
security review (14.12), Kubernetes (14.14) and stronger isolation (14.15).

## Why a funnel

T3 features change the trust boundary. A feature that is 90% finished is worse
than no feature: it creates a security claim operators may rely on. Every T3
item is therefore default-off, evidence-backed and reversible.

## Entry criteria

A T3 item may enter G0 only when:

- `make ci` is green on `main` and `make ci-root` is green on the nightly runner;
- there is no open high or critical security issue;
- `docs/threat-model.md` is current for the surface being changed;
- a named owner and a maintenance estimate exist;
- a DG answer exists if the item changes a default or adds a dependency.

## Gates

| Gate | Purpose | Required artifacts | Exit criterion |
|---|---|---|---|
| **G0 Proposal** | Decide whether the item is worth its maintenance cost | One-page proposal, ADR, scorecard, DG answer | Scorecard passes; default-off and rollback designs agreed |
| **G1 Prototype** | Prove it can exist without destabilizing the core | Feature flag or external handler; no default change | Existing suites green; the same image runs through the new path |
| **G2 Evidence** | Prove it is correct and safe | Upstream conformance run, negative tests, threat-model delta, fuzz coverage, performance overhead | No unexplained conformance failures; no high-severity findings |
| **G3 Dogfood** | Prove it survives real use | 2-4 weeks on a self-hosted runner or real workload | No leaks or state corruption; upgrade and rollback tested |
| **G4 Review and release** | Make a stranger trust it | Independent review, support-matrix entry, docs, rollback runbook | No open high or critical findings; opt-in release |

A gate can be failed. The item then returns to the previous gate or is dropped;
it does not proceed with a known security gap.

## Scorecard

| Criterion | Weight | Question |
|---|---:|---|
| Security gain | 30% | Does it reduce the impact of a compromised container or agent? |
| User demand | 25% | Is there a concrete user or workload waiting for it? |
| Reversibility | 15% | Can it be disabled or rolled back without data loss? |
| Maintenance cost | 20% | Can one maintainer keep it working across kernels and distros? |
| Blast radius | 10% | How much of the runtime, policy and state model does it change? |

A candidate with no rollback path fails G0 regardless of its score.

## Funnel rules

- T3 features are opt-in; changing a default requires a DG.
- A stronger isolation backend never falls back silently to `native`. If the
  handler is unavailable, the request fails with a stable error code.
- Every feature has a native fallback and a documented rollback.
- Every new parser or runtime handler gets fuzz coverage.
- Every trust-boundary change updates `docs/threat-model.md` before merge.
- No T3 work starts until the Phase 19.1 evidence gate is green.

## Isolation ladder

| Level | Backend | Intended use |
|---|---|---|
| `native` | `vessel-runtime` | Trusted workloads; default |
| `gvisor` | `runsc` | Untrusted code, agent sandboxes |
| `kata` | `kata-runtime` (optionally Firecracker-backed) | Strongest local isolation |

Do not build a sandbox runtime. Delegate to existing OCI runtimes through
`vessel-oci` and the runtime-handler seam.

## Work packages

### 14.15 Stronger isolation (first)

Smallest T3 item, highest security value per week, and it creates the seam
Kubernetes needs.

- Add an `IsolationBackend` / `RuntimeHandler` abstraction in the engine and
  shim. The native backend keeps the current path; external backends generate
  an OCI bundle and delegate to `runsc` or `kata-runtime`.
- Keep the shim as the owner of stdio, logs, exec, attach, restart and state.
  The handler owns `create`, `start`, `exec`, `kill`, `delete` and `state`.
- Add `--isolation` to `run`/`sandbox`, `allowed_isolation` to policy, and a
  `vessel doctor` report of available handlers. The agent profile requires the
  strongest available backend.
- Prove that logs, exec, attach, PTY, restart and daemon reconciliation work
  through an external handler.

### 14.14 Kubernetes (second)

Implement the **containerd shim v2**, not a CRI server. A CRI front end
duplicates containerd's pod, CNI and image work; a shim makes Vessel a runtime
handler and lets containerd's CRI plugin do the orchestration.

- Use a Rust shim (the ttrpc/shim v2 approach Youki uses) that delegates to
  `vessel-oci` or the runtime-handler seam.
- Map `RuntimeClass` `vessel` to `native` and `vessel-gvisor` to `gvisor`.
- Test with k3s or kind on a KVM-capable runner and run `critest`.
- The hard part is pod namespace joining: CRI pods share network, IPC and UTS
  namespaces through a sandbox, while `vessel-oci` currently refuses namespace
  joining by design. Write the ADR for a controlled, policy-gated join path
  before writing the shim. If that model is not acceptable, Kubernetes is not
  the right T3 item yet.

### 14.12 Independent review (last, design review early)

Book a lightweight design review before 14.15/14.14 implementation and a full
review or penetration test after G3.

- Review kit: architecture and data-flow diagrams, trust boundaries, privilege
  and policy matrix, threat model, fuzz corpora and results, SBOM, reproducible
  build instructions, test evidence, known gaps, remediation SLA, and an
  explicit out-of-scope list (kernel bugs, third-party registries, wasmtime).
- Design review: 2-3 days on the runtime-handler seam, namespace-joining model
  and shim v2 design.
- Full review: 2-4 weeks, followed by remediation and a retest gate.
- Publish a summary and track remediation in the roadmap. Do not mark 14.12
  complete until high and critical findings are closed and retested.

## Review kit checklist

- [ ] Architecture and data-flow diagrams
- [ ] Trust boundaries and privilege/policy matrix
- [ ] Current `docs/threat-model.md` with T3 deltas
- [ ] Fuzz corpora, targets and latest results
- [ ] SBOM and reproducible-build instructions
- [ ] Conformance results (OCI, Docker API, CRI where applicable)
- [ ] Known gaps and accepted residual risks
- [ ] Remediation SLA and disclosure contact

## Definition of done

A T3 item is done only when:

- the upstream conformance suite is green, or deltas are documented and accepted;
- the threat model is updated and negative tests prove the new boundary;
- performance overhead and resource cost are published;
- upgrade, rollback and "handler unavailable" paths are tested;
- `vessel doctor` and policy expose the capability honestly;
- an independent review has no open high or critical findings;
- the feature is opt-in, documented, and has a support-matrix entry.

## Roadmap mapping

Phase 19 breaks this funnel into checkboxes: 19.1 is the evidence gate, 19.2-19.4
build the isolation seam and backends, 19.5 is the Kubernetes spike, 19.6-19.7
cover the review, and 19.8 is the release gate. The original T3 checkboxes
(14.12, 14.14, 14.15) remain unchecked until their gates pass.
