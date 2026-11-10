# 0003: Child-to-parent error pipe

## Context

After `fork()` the setup child cannot use `?`, `panic!`, `unwrap` or `expect`
(roadmap rule 5). If setup fails, the parent still needs the stable error code,
the exit code and a human-readable message. Exit status alone cannot carry all
three.

## Decision

Create a close-on-exec pipe before the fork. The write end is owned by the
setup child and PID 1; the read end belongs to the CLI. A failure writes one
line:

```
<code>\t<exit_code>\t<message>\n
```

The message is limited to 2000 bytes and has tabs/newlines replaced so the
protocol stays one line. The write end is close-on-exec, so a successful exec
produces EOF and no error. The parent reads to EOF, waits for the child, then
returns the parsed `VesselError::ChildFailure` if a line was present. Unknown
codes are treated as `E_INTERNAL`, never trusted as arbitrary strings.

## Consequences

- The parent gets typed, stable errors even though the child only calls
  async-signal-safe code and `_exit`.
- A child that dies before writing (for example SIGKILL) is reported through
  the exit status instead.
- Every new child failure path must use `fail()`; it must not invent writes.
- Task 1.13 uses `close_range(..., CLOSE_RANGE_CLOEXEC)` rather than closing
  descriptors immediately: the error pipe must stay writable until `exec` so an
  `exec` failure can still be reported. The fallback path sets `FD_CLOEXEC`.
