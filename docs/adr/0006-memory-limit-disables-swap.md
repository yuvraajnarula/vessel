# 0006: A memory limit disables swap by default

## Context

Phase 2 maps `--memory` to `memory.max` and `--memory-swap` to
`memory.swap.max`. The acceptance check runs `--memory 32m` and expects the
kernel to OOM-kill a process that allocates 100 MiB. With the kernel default
(`memory.swap.max=max`) the process instead spilled into host swap and the run
succeeded, so the limit provided no containment on this host.

Docker defaults `--memory-swap` to twice `--memory` when only `--memory` is
given. Vessel could copy that, but a container that can consume twice its
memory limit in swap is surprising for an engine whose main use is bounding
untrusted agent workloads.

## Decision

When `--memory` is set and `--memory-swap` is omitted, write
`memory.swap.max=0`: the memory limit is the total budget. Users who want swap
must ask for it with `--memory-swap <total>`; `--memory-swap -1` restores the
kernel default (unlimited swap). Without `--memory`, no swap limit is written.

This deliberately diverges from Docker's 2x default. The CLI help and
`CgroupLimits` documentation state it, and inspect shows the stored values.

## Consequences

- `--memory` reliably causes an OOM kill rather than slow host swapping.
- `--memory-swap <total>` keeps Docker's meaning: it includes memory, so the
  kernel's swap-only limit is `total - memory`.
- `--memory-swap -1` keeps an escape hatch for workloads that need swap.
- A later Docker-compatibility layer can translate its 2x default explicitly
  without changing the engine's safe default.
