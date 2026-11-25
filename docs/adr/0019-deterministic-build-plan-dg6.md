# 0019: Deterministic-only build-plan generation (DG6)

## Status

Accepted for Phase 16.4. `--auto-generate` is deterministic-only and offline.

## Context

Phase 16.4 proposed an optional LLM fallback for polyglot or custom monorepos:
feed the directory tree and manifest snippets to an LLM with the plan JSON
Schema, validate the response, never execute raw shell, cap input/output tokens.

Two approaches were considered:

- **Deterministic-only**: `--auto-generate` detects lockfiles/manifests
  (`Cargo.toml`/`Cargo.lock`, `package.json` + lockfile, `requirements.txt` +
  lock, `go.mod`/`go.sum`, `pom.xml`/`gradle.lockfile`, polyglot markers) and
  maps them to base image, dependency manager, build command and runtime.
  Ambiguous repos raise `E_AMBIGUOUS_STACK`; the user must supply an explicit
  `--plan`. Works offline. No LLM.
- **Deterministic-plus-LLM**: adds an LLM fallback for polyglot/custom monorepos.
  Requires a provider crate, CI toggle, token handling, and offline behavior.

## Decision

Use **deterministic-only**. `--auto-generate` stays offline-only. Polyglot or
ambiguous repos continue to raise `E_AMBIGUOUS_STACK`; the user must supply an
explicit `--plan`. No LLM provider crate is added. CI never calls an LLM for
build-plan generation; no CI toggle is required because the path does not exist.

## Consequences

- No new dependency for LLM providers; the crate dependency policy is unchanged.
- `--auto-generate` works fully offline, suitable for air-gapped CI.
- Polyglot repos that deterministic detection cannot resolve require a
  user-supplied `vessel.plan.json` via `--plan`.
- The LLM fallback path is not implemented and will not be added unless a future
  DG revisits DG6.
