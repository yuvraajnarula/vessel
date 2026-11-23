# Security Policy

## Supported versions

Only the latest minor release is supported. Security fixes are backported
for at most one previous minor.

## Reporting a vulnerability

Email security@vessel.example with:

- A description of the issue and its impact.
- Steps to reproduce, including a minimal container image if the bug is in
  container isolation.
- Whether the bug requires root, a specific capability, or a network
  connection.

We acknowledge receipt within 48 hours and aim to publish a fix within 30
days for high and critical findings.

## Scope

This covers the Vessel runtime, the daemon, the shim, the OCI runtime
binary, and the Docker-compatibility gateway. It does not cover third-party
registry clients or the WebAssembly runtime (`wasmtime`).

## Coordinated disclosure

Please do not publish findings before the fix ships. We will credit every
reporter that requests it.