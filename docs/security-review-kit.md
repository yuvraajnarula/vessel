# T3 design review kit

Status: G0 approved for the Phase 19.2 prototype after an owner-led async
design review on 2026-12-01. This kit is not a security assessment or approval
to ship an isolation backend.

## Review objective

Review the runtime-handler seam and the boundaries it creates before
implementing Phase 19.2-19.5. Decide whether the shim remains the sole owner of
stdio, logs, exec, attach, restart and durable state while native and external
handlers own runtime lifecycle operations. Review the separate, policy-gated
namespace-joining model needed for a future containerd shim v2.

## Proposal

Implement a default-off runtime-handler seam. Preserve the existing
`vessel-runtime` path as `native`; external OCI handlers must fail explicitly
when unavailable and must never fall back silently. Keep the Kubernetes
namespace-joining design out of scope until it has a separate ADR and ownership
checks. Rollback is disabling the external handler and using the unchanged
native path for trusted workloads; this is not a security-equivalent fallback
for untrusted workloads.

No new Rust dependency, public runtime selection, or default change is proposed.
The owner-led review approved these constraints for the prototype.

## Architecture and data flow

```text
vessel CLI / API
       |
       v
vesseld -> vessel-engine -> vessel-shim
                |                |
                |                +-- owns stdio, logs, exec/attach sessions,
                |                    restart supervision and durable state
                v
       RuntimeHandler interface
          |              |
       native         external OCI handler
          |              |
 vessel-runtime     OCI bundle -> runsc / kata-runtime
```

The daemon launches helpers with `std::process::Command`; it does not call raw
`fork()`. Runtime setup and the shim are synchronous and single-threaded. The
external handler boundary must define bundle ownership, process identity,
signals, exit status, state reconciliation, cleanup on partial create/start,
and recovery after daemon or shim restart before implementation begins.

See [ARCHITECTURE.md](./ARCHITECTURE.md), [CODEMAP.md](./CODEMAP.md), and
[ADR 0020](./adr/0020-t3-stage-gate-funnel.md).

## Trust boundaries and privilege/policy matrix

| Principal or component | Current authority | T3 review question |
|---|---|---|
| CLI/API caller | Requests operations subject to the selected policy profile | Who may select an isolation backend, and how is the choice persisted? |
| `vesseld` | Coordinates engine operations and starts helpers | Which binary paths and environment values are trusted/configurable? |
| `vessel-engine` | Owns lifecycle orchestration and durable JSON state | Which component is the single reconciliation owner? |
| `vessel-shim` | Supervises process I/O, logs, sessions and restart | How are handler process death and stale state reconciled without duplicate ownership? |
| Native handler | Uses Vessel namespace, cgroup and security setup | Existing behavior and native tests must remain unchanged. |
| External OCI handler | Would receive an OCI bundle and manage runtime lifecycle | Bundle path, rootfs, annotations, capabilities, credentials and cleanup must be constrained. |
| Container workload | Untrusted; output and filesystem data are untrusted | No output or container-provided configuration may alter handler selection or host paths. |
| Future containerd shim | Not implemented; may need pod namespace joining | Normal CLI callers must not gain namespace-join capability; define ownership and policy in a separate ADR. |

Current assumptions and boundaries are documented in
[threat-model.md](./threat-model.md). A T3-specific threat-model delta remains
required before merge.

## Candidate scorecard

| Criterion | Weight | Draft assessment | Open evidence |
|---|---:|---|---|
| Security gain | 30% | High potential for untrusted workloads using gVisor/Kata | Demonstrate isolation properties; backend labels are not proof. |
| User demand | 25% | Project owner requested the seam and isolation backends | Validate through workloads before G2. |
| Reversibility | 15% | Pass for prototype: opt-in, native path unchanged, no data migration | Prove rollback and unavailable-handler behavior. |
| Maintenance cost | 20% | Acceptable for prototype; owner estimates 1-2 hours/month | Revisit against actual runtime support matrix before G2. |
| Blast radius | 10% | High, bounded by default-off prototype and no namespace joining | Fake-handler restart tests and single state owner required. |

G0 passes for the prototype only. No production support or security claim is
approved.

## Current evidence inventory

- **CI:** `make ci` passed in [GitHub Actions run 46649717363](https://github.com/yuvraajnarula/vessel/actions/runs/46649717363).
- **Privileged tests:** the user reports full `make ci-root` passed, including
  all 17 root smoke tests. The push-triggered CI run above skipped `root-suite`;
  retain the privileged run URL/log with the review record.
- **Fuzz targets:** `unpack`, `policy`, `compat_create`, `oci_config`, and
  `build_plan` exist under `fuzz/fuzz_targets/`. Latest run results and corpus
  retention still need to be attached for the design review.
- **SBOM and reproducible build:** not attached. Record the generation command,
  tool/version, artifact, and locked build instructions before the external
  review.
- **Conformance:** existing OCI and Docker compatibility suites are available.
  No runsc, Kata, containerd shim v2, Kubernetes, or CRI conformance result is
  claimed here.
- **Performance:** [benchmarks.md](./benchmarks.md) has pending Phase 19.1
  measurements; do not claim T3 overhead until backend measurements are
  recorded.

## Known gaps and residual risk

- Rootful daemon compromise remains host-root compromise.
- The kernel and third-party runtime implementations are outside Vessel's
  direct control; supported versions and advisories need an explicit policy.
- AppArmor/SELinux profiles remain deferred on this environment.
- Runtime-handler state ownership, partial-failure cleanup and restart
  reconciliation are unresolved design questions.
- Kubernetes pod namespace joining is explicitly out of scope for the first
  seam and requires a separate ADR, policy gate and ownership checks.
- No independent design review or full penetration test is recorded yet.

The scope exclusions follow [threat-model.md](./threat-model.md): host kernel,
third-party registries, runtime dependencies, and applications inside
containers.

## Review logistics and remediation

- **Design-review date and participants:** 2026-12-01, async self-review by
  Yuvraaj Narula (@yuvraajnarula).
- **Named implementation owner:** Yuvraaj Narula (@yuvraajnarula).
- **Maintenance estimate:** approximately 1-2 hours/month for OCI runtime
  interface changes, seccomp/cgroup parity tests, and fuzz/CI regressions.
- **Full-review disclosure contact:** pending confirmation.
- **Remediation SLA:** set with the independent reviewer before G4; high and
  critical findings must be closed and retested before release.

### G0 decision and findings

Approved to prototype the engine/shim handler seam, with no public selector,
new dependency, default change, gVisor/Kata integration, or namespace joining
in this phase. Keep the existing native path as the rollback for trusted
workloads only; it is not equivalent isolation for untrusted workloads.
Prototype findings to resolve before G1 exit: document the single state
reconciliation owner, make fake-handler state survive daemon restart, and
preserve strict native behavior when no handler is selected.

## Review checklist

- [x] Architecture and initial data-flow sketch
- [x] Existing trust boundaries and privilege/policy questions
- [ ] Threat-model delta reviewed and updated before implementation merge
- [x] Fuzz target inventory
- [ ] Latest fuzz run results and corpus evidence attached
- [ ] SBOM artifact and reproducible-build instructions attached
- [ ] OCI, Docker API, and relevant CRI conformance results attached
- [x] Known gaps, residual risks, and explicit exclusions listed
- [ ] Remediation SLA and disclosure contact confirmed
- [x] G0 design review completed; prototype findings recorded with the named owner
