# 0016: Native image builder for deterministic build plans (DG3)

## Status

Accepted for Phase 16. Implemented in `crates/vessel-core/src/plan.rs`
(Plan IR), `crates/vessel-image/src/build.rs` (`build_plan()` OCI builder),
and `crates/vessel/src/cli.rs` (`--auto-generate`, `--plan`, `--dry-run`).
Phase 13.3 already has the native `vessel build` Dockerfile-subset builder.

## Context

Phase 16 (`--auto-generate`) produces a deterministic, validated build plan and
an optimized image without a hand-written Dockerfile, with dependency-layer
caching. Two approaches were considered:

- **Native builder**: Vessel builds images itself from `--auto-generate` plans
  and the existing Dockerfile-subset path. No external dependency. Fits the
  sync-only CLI model (`vessel`, `vessel-runtime`, `vessel-image` are sync;
  tokio is only in `vesseld`, `vessel-compat`, `vessel-mcp`).
- **BuildKit**: Delegate `docker build` to an external BuildKit instance. Adds a
  heavy external dependency, breaks the sync-only constraint, and conflicts with
  the "build plans are data, not scripts" design (DG3 decision recorded in
  Roadmap.md section 2).

## Decision

Use the **native builder**. Vessel builds images itself from `--auto-generate`
plans (generated from lockfiles + manifest detection) and the Dockerfile-subset
path in phase 13.3. BuildKit is not adopted. The plan IR is versioned,
schema-validated, and no shell is executed directly from it.

## Consequences

- No new external dependency beyond the already-accepted crates
  (`clap`, `nix`, `oci-spec`, `serde`, `serde_json`, `ureq`).
- `--auto-generate` works offline; deterministic-only mode is the default.
- `docker build` through the compat gateway (phase 11) still returns a clear
  error pointing to `vessel load` for images built elsewhere.
- LLM fallback (16.4) remains optional and gated behind DG6; it is not part of
  this decision.
