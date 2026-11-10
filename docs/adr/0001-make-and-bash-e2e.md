# 0001: Make plus a dependency-free bash e2e harness

## Context

Phase 0 needs one command per job (`build`, `test`, `test-root`, `lint`) and
CLI-level end-to-end checks. The roadmap suggests bats; this host does not have
bats installed, and adding a package just to run a handful of CLI checks makes
the baseline harder to reproduce.

## Decision

Use a `Makefile` as the task runner and a small `bash` script
(`tests/e2e/run.sh`) for CLI e2e checks. It requires only bash, the built
binary, and `jq` (already present on the target host). Root-only Rust tests use
`#[ignore]` and run through `make test-root` with an isolated `VESSEL_ROOT`.

## Consequences

- No extra tooling to install on WSL2 or CI; `make lint test` works out of the box.
- We own the harness (~100 lines). If the suite grows to require fixtures,
  setup/teardown or parallel cases, revisit bats or a Rust test runner and record
  a new ADR.
- Shell checks are not portable to Windows; Vessel targets Linux, so that is
  acceptable.
