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