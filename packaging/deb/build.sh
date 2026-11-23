#!/usr/bin/env bash
# Builds a .deb package for Vessel. Run from the repository root.
#
# Usage: packaging/deb/build.sh
#
# Produces target/deb/vessel_<version>_<arch>.deb

set -euo pipefail

VERSION="$(grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')"
ARCH="$(dpkg --print-architecture)"
OUTDIR="${1:-target/deb}"
STAGING="$(mktemp -d)"

cleanup() { rm -rf "$STAGING"; }
trap cleanup EXIT

echo "Building Vessel .deb v${VERSION} for ${ARCH}..."

# 1. Build the binaries.
cargo build --release

# 2. Lay out the package filesystem.
mkdir -p "$STAGING/DEBIAN"
mkdir -p "$STAGING/usr/bin"
mkdir -p "$STAGING/usr/lib/systemd/system"
mkdir -p "$STAGING/usr/lib/systemd/system/user"
mkdir -p "$STAGING/etc/vessel"

# 3. Install binaries.
install -m 0755 target/release/vessel "$STAGING/usr/bin/vessel"
install -m 0755 target/release/vesseld "$STAGING/usr/bin/vesseld"
install -m 0755 target/release/vessel-shim "$STAGING/usr/bin/vessel-shim"
install -m 0755 target/release/vessel-oci "$STAGING/usr/bin/vessel-oci"
install -m 0755 target/release/vessel-compat "$STAGING/usr/bin/vessel-compat"

# 4. Install systemd units.
install -m 0644 packaging/systemd/vesseld.service "$STAGING/usr/lib/systemd/system/vesseld.service"
install -m 0644 packaging/systemd/vesseld.socket "$STAGING/usr/lib/systemd/system/vesseld.socket"
install -m 0644 packaging/systemd/vessel-compat.service "$STAGING/usr/lib/systemd/system/vessel-compat.service"
install -m 0644 packaging/systemd/vessel-compat.socket "$STAGING/usr/lib/systemd/system/vessel-compat.socket"
install -m 0644 packaging/systemd/user/vesseld.service "$STAGING/usr/lib/systemd/system/user/vesseld.service"
install -m 0644 packaging/systemd/user/vesseld.socket "$STAGING/usr/lib/systemd/system/user/vesseld.socket"

# 5. Install default config.
install -m 0644 packaging/vessel/config.json "$STAGING/etc/vessel/config.json"

# 6. Write control file.
cat > "$STAGING/DEBIAN/control" <<EOF
Package: vessel
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Maintainer: Vessel Team <security@vessel.example>
Depends: libc6, libcap2, libsystemd0
Description: Vessel container engine
 Vessel is a lightweight container runtime that runs as a background
 service, is lighter than Docker, and is designed to be observed and
 controlled by both people and AI agents.
EOF

# 7. Write postinst.
cat > "$STAGING/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
systemctl daemon-reload || true
echo "Vessel installed. Run 'vessel doctor' to verify the host."
EOF
chmod 0755 "$STAGING/DEBIAN/postinst"

# 8. Build the .deb.
mkdir -p "$OUTDIR"
dpkg-deb --build "$STAGING" "$OUTDIR/vessel_${VERSION}_${ARCH}.deb"
echo "Wrote $OUTDIR/vessel_${VERSION}_${ARCH}.deb"