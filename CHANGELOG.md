# Changelog

All notable changes to Vessel are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/) (MAJOR.MINOR.PATCH).

## [0.1.0] - Unreleased

### Added

- **14.1 Garbage collection and disk accounting.** `vessel system df`,
  `vessel system prune [--volumes]`; automatic GC of unreferenced images and
  layers, exited containers past a retention period, and orphaned volumes.
  Disk-pressure enforcement via `E_DISK_FULL` (`VesselError::DiskFull`):
  pulls and creates are refused when the data root filesystem has fewer than
  `VESSEL_MIN_FREE` bytes (default 10 MiB). `vessel_core::disk` owns the
  statvfs probe.
- **14.2 Upgrades and state versioning.** `ContainerState.schema_version`
  (default 1) plus `ContainerState::migrate()` and
  `ContainerState::schema_version()`; the store calls `migrate()` on load so
  older state files round-trip. The daemon and shim negotiate
  `SHIM_PROTOCOL_VERSION` (currently 1) over the control socket; a mismatch
  is refused rather than silently misinterpreted.
- **14.3 AppArmor and SELinux reporting.** `vessel doctor` reports
  availability of both (`check_apparmor`, `check_selinux`). The generated
  default AppArmor profile and SELinux label support are deferred until a
  regular distro VM is available (WSL2 has neither enabled).
- **14.5 Metrics and health endpoints.** The daemon serves `GET /healthz`
  (liveness), `GET /readyz` (readiness) and `GET /metrics` (Prometheus text
  format) over the unix socket. `vessel doctor --bundle` produces a redacted
  support archive (tar.gz) containing the doctor report and the daemon log
  tail; the bundle never contains container environment variables or secret
  values.
- **14.4 Image trust.** `RegistryConfig.trusted_keys`,
  `RegistryConfig.require_signed_images`, `PolicyConfig.require_signed_images`
  and `PolicyConfig.require_digest_pinned` gate pulls and `vessel run`.
  `vessel_image::trust` runs an external signature verifier (for example
  cosign) and an optional vulnerability scanner via substituted argv (never a
  shell); `vessel pull` refuses digest-unpinned images when the policy
  requires signing or pinning.
- **14.6 Log drivers.** The shim flushes container JSON-lines logs to
  `json-file` (default), `journald` (UnixDatagram to
  `/run/systemd/journal/socket`) and `syslog` (RFC 3164 to `/dev/log`), with
  env-overridable socket paths and truncation.
- **14.7 Fault injection and churn soak.** `VESSEL_FAULT_IO_DELAY_MS` and
  `VESSEL_FAULT_WRITE_FAIL` exercise the slow-disk and injected-write-failure
  paths in `ContainerStore::atomic_write`; `tests/fault/run.sh` covers
  disk-pressure refusal (`E_DISK_FULL`), daemon/shim SIGKILL survival, OOM
  recording and corrupt-record tolerance; `scripts/soak.sh` samples daemon and
  shim RSS/FD growth over a churn window.
- **14.8 Pause/unpause and stop control.** `vessel pause`/`vessel unpause`
  (SIGSTOP/SIGCONT), `--stop-signal` and `--stop-timeout` on `vessel run`,
  and the Docker-compat gateway mapping of `host_config.LogConfig`,
  `StopSignal` and `StopTimeout`.
- **14.9 Packaging.** `packaging/deb/build.sh` and `packaging/rpm/build.sh`
  produce `.deb` and `.rpm` packages with installable systemd units and a
  post-install `vessel doctor`; `make deb`, `make rpm`, `make packages`.
- **14.13 Remote management (mTLS).** `vessel-core::tls` owns `TlsConfig`
  (enabled/bind/ca_cert/server_cert/server_key/require_client_cert); the
  daemon serves mTLS over a unix socket; `vessel remote host:6444` connects
  over mTLS.
- **13.4 Checkpoint/restore.** Filesystem-based snapshot/restore without
  CRIU: `vessel checkpoint <id> <bundle-dir>`, `vessel restore <bundle-dir>
  [--name X]`, `vessel restart <id>` runs a restored container again.
- **13.5 Local web dashboard.** `vessel dashboard [--port N]` serves an
  inlined HTML single-page app over JSON endpoints backed directly by
  `Engine`.

### Changed

- `ContainerState` gained a `schema_version` field; older state files are
  migrated on load.
- `vessel-image`'s `ImageStore` exposes `load_index`, `all_records`,
  `record_path` and `remove_unreferenced_layers` for GC.
- The daemon refuses a shim whose protocol version does not match.

## Deprecation policy

CLI flags and JSON shapes are deprecated for at least one minor version
before removal. A deprecation warning is printed to stderr and the old
behaviour is preserved until the next major version.