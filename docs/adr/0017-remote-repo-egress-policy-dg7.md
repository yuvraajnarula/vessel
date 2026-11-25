# 0017: Remote repository execution egress and repo policy (DG7)

## Status

Accepted for Phase 17. Implemented in `crates/vessel-image/src/git_fetch.rs`
(`GitFetcher`, `GitCliFetcher`, allowlist checks), `crates/vessel/src/cli.rs`
(`--github` flag), and `crates/vessel/src/commands/run.rs` (`--github`
handling).

## Context

Phase 17 (`--github`) fetches a pinned commit from a remote repository, builds a
plan, and runs the result in an isolated sandbox. Remote repositories are
untrusted data (Roadmap.md rule 24). Four decisions were needed:

1. **Egress allowlist**: default-deny (registry + explicit git hosts only) vs
   allow-all. Default-deny is required for untrusted repo execution.
2. **`allowed_repos`**: which orgs/repos are allowed by default? Empty (none,
   opt-in allowlist) is the safe default; admins add entries explicitly.
3. **Token sources**: `GITHUB_TOKEN` env var, local Git credential helper, or
   both. Both are supported so users can choose; the token must never appear in
   argv, state, logs, `inspect` or `context` (negative test required).
4. **Fetch tool**: `git` CLI (current `GitCliFetcher` path) vs `git2` library.
   The crate dependency policy rejects async-only libs (`octocrab`); `git2` is
   conditional and must be isolated behind a trait with an ADR if adopted.

## Decision

- **Egress**: default-deny; registries and explicitly configured git hosts only.
- **`allowed_repos`**: empty by default (opt-in allowlist in `policy.toml`).
- **Token sources**: both `GITHUB_TOKEN` env var and the local Git credential
  helper. The token is scrubbed from all agent-facing output.
- **Fetch tool**: `git` CLI (`GitCliFetcher`). No `git2` unless a future ADR
  justifies it.

## Consequences

- Private repos require an explicit `allowed_repos` policy entry.
- A negative test greps every output (`ps`, `inspect`, `logs`, `context`) for
  the token and asserts it is absent.
- Egress to an unlisted host is denied with `E_EGRESS_DENIED`.
- Remote runs always use the `agent` profile (9.6): strict caps, read-only
  rootfs except the workspace, no host mounts, memory/cpu/pid ceilings, TTL.
- No `--privileged`, no host network for remote runs.
