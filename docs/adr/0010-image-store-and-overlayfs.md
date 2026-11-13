# ADR 0010: Image store and per-container overlayfs

Status: Accepted

## Context

Phase 4 removes the hand-extracted `images/<name>/rootfs` workflow. `vessel
pull` must download OCI layers, verify them, unpack them safely, and let many
containers share the image without writing into it. The roadmap also names the
`oci-client` crate for reference parsing, but `oci-client` is async and the
engine is synchronous by invariant.

## Decision

- Parse references with `oci_spec::distribution::Reference`. `oci-client`
  re-exports this same type; importing it directly keeps tokio out of
  `vessel-image` and `vessel-engine`. The synchronous HTTP client is `ureq`.
- Store compressed blobs by digest at
  `$VESSEL_ROOT/content/sha256/<hex>`. Downloads run in parallel per layer,
  verify the compressed digest while streaming, and support HTTP range resume
  through a `.partial` file. Gzip and zstd layers are decoded explicitly.
- Unpack each cumulative layer snapshot into
  `$VESSEL_ROOT/layers/<chainID>/`. A layer is unpacked by cloning the previous
  cumulative snapshot and applying the next diff, including whiteouts and
  opaque directories, so the final snapshot contains exactly the image
  contents. Only the final cumulative snapshot is used as the overlay
  `lowerdir`; older snapshots are kept for reuse and debugging but are not
  stacked, because stacking would let a whiteout in a newer layer reveal a
  deleted path from an older snapshot.
- Give every container private `upper`, `work` and `merged` directories under
  its container state directory. The child mounts OverlayFS in its own mount
  namespace and uses relative paths after `chdir(data_root)` so the mount
  options fit the kernel's page-sized limit. Image layers are never mutated.
- Require an ext4 data root for phase 4. `vessel doctor` reports a failure for
  tmpfs, 9p/drvfs, overlayfs, NFS, FUSE, xfs and btrfs rather than discovering
  an unsupported overlay mount at container start. Rootless storage and
  `fuse-overlayfs` remain phase 10 work.
- Keep a read-only legacy fallback for the hand-extracted test image until the
  root, security and OCI suites migrate to `vessel import`. Pulled images
  always use the content store and OverlayFS.

## Consequences

- `vessel pull alpine && vessel run alpine` no longer needs a pre-extracted
  rootfs, and two containers can write the same path independently.
- Layer unpacking is deliberately hostile-input code. It rejects absolute
  paths, `..`, unsafe symlink parents, hardlink escapes and unsupported entry
  types; the `fuzz/unpack` target exercises it.
- `vessel save` writes an OCI image layout. `vessel import` wraps a directory
  in one uncompressed layer and skips FIFOs and device nodes, which cannot be
  represented by the safe unpacker yet.
- Content blobs are not garbage-collected in phase 4. Removing an image
  deletes only layer snapshots that no other image record references.
