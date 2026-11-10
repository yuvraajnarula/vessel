# 0004: Data root and image name validation

## Context

The old code derived the image store from `SUDO_HOME`/`HOME` and joined the
image name into a path without validation. That both broke under `sudo` and
allowed `../../` traversal.

## Decision

The data root is `VESSEL_ROOT` when set, otherwise `/var/lib/vessel`. While
images are still hand-extracted (until phase 4), a missing image under the real
root falls back to `$HOME/.vessel` with a warning. Tests must set `VESSEL_ROOT`
to an isolated directory and never touch `/var/lib/vessel`.

Image names are validated before any path join against a local `name[:tag]`
grammar: lowercase alphanumerics plus `_`, `.`, `-`; rejects empty names,
absolute paths, dot segments, `..`, `//`, backslashes, `@` and invalid tags.
The resolved rootfs is canonicalised and must stay under the data root.

## Consequences

- Image-name traversal is refused with `E_INVALID_ARGUMENT` (exit 125).
- The dev fallback is warning-only and will be removed in phase 4 when the
  content store and `vessel pull` land.
- Registry references (`docker.io/library/alpine:latest`) will extend, not
  replace, this validator in phase 4.
