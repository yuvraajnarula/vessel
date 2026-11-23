#!/usr/bin/env bash
# Builds an RPM package for Vessel. Run from the repository root.
#
# Usage: packaging/rpm/build.sh
#
# Produces target/rpm/vessel-<version>-<release>.<arch>.rpm

set -euo pipefail

VERSION="$(grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')"
ARCH="$(rpm --eval '%{_arch}')"
RELEASE="1"
OUTDIR="${1:-target/rpm}"
STAGING="$(mktemp -d)"
RPMBUILD="$(mktemp -d)"

cleanup() { rm -rf "$STAGING" "$RPMBUILD"; }
trap cleanup EXIT

echo "Building Vessel RPM v${VERSION} for ${ARCH}..."

# 1. Build the binaries.
cargo build --release

# 2. Lay out the source tree for rpmbuild.
mkdir -p "$RPMBUILD/BUILD" "$RPMBUILD/RPMS" "$RPMBUILD/SOURCES" "$RPMBUILD/SPECS"

# 3. Install binaries into the build tree.
install -d "$RPMBUILD/BUILD/usr/bin"
install -d "$RPMBUILD/BUILD/usr/lib/systemd/system"
install -d "$RPMBUILD/BUILD/usr/lib/systemd/system/user"
install -d "$RPMBUILD/BUILD/etc/vessel"

install -m 0755 target/release/vessel "$RPMBUILD/BUILD/usr/bin/vessel"
install -m 0755 target/release/vesseld "$RPMBUILD/BUILD/usr/bin/vesseld"
install -m 0755 target/release/vessel-shim "$RPMBUILD/BUILD/usr/bin/vessel-shim"
install -m 0755 target/release/vessel-oci "$RPMBUILD/BUILD/usr/bin/vessel-oci"
install -m 0755 target/release/vessel-compat "$RPMBUILD/BUILD/usr/bin/vessel-compat"

install -m 0644 packaging/systemd/vesseld.service "$RPMBUILD/BUILD/usr/lib/systemd/system/vesseld.service"
install -m 0644 packaging/systemd/vesseld.socket "$RPMBUILD/BUILD/usr/lib/systemd/system/vesseld.socket"
install -m 0644 packaging/systemd/vessel-compat.service "$RPMBUILD/BUILD/usr/lib/systemd/system/vessel-compat.service"
install -m 0644 packaging/systemd/vessel-compat.socket "$RPMBUILD/BUILD/usr/lib/systemd/system/vessel-compat.socket"
install -m 0644 packaging/systemd/user/vesseld.service "$RPMBUILD/BUILD/usr/lib/systemd/system/user/vesseld.service"
install -m 0644 packaging/systemd/user/vesseld.socket "$RPMBUILD/BUILD/usr/lib/systemd/system/user/vesseld.socket"
install -m 0644 packaging/vessel/config.json "$RPMBUILD/BUILD/etc/vessel/config.json"

# 4. Write the spec file.
cat > "$RPMBUILD/SPECS/vessel.spec" <<EOF
Name:           vessel
Version:        ${VERSION}
Release:        ${RELEASE}
Summary:        Vessel container engine

Group:          System Environment/Daemons
License:        MIT
URL:            https://vessel.example
Source0:        %{name}-%{version}.tar.gz

Requires:       systemd
Requires:       glibc

%description
Vessel is a lightweight container engine that runs as a background
service, is lighter than Docker, and is designed to be observed and
controlled by both people and AI agents.

%prep

%build

%install
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/lib/systemd/system
mkdir -p %{buildroot}/usr/lib/systemd/system/user
mkdir -p %{buildroot}/etc/vessel

install -m 0755 %{_bindir}/vessel %{buildroot}/usr/bin/vessel
install -m 0755 %{_bindir}/vesseld %{buildroot}/usr/bin/vesseld
install -m 0755 %{_bindir}/vessel-shim %{buildroot}/usr/bin/vessel-shim
install -m 0755 %{_bindir}/vessel-oci %{buildroot}/usr/bin/vessel-oci
install -m 0755 %{_bindir}/vessel-compat %{buildroot}/usr/bin/vessel-compat

install -m 0644 %{_datadir}/systemd/vesseld.service %{buildroot}/usr/lib/systemd/system/vesseld.service
install -m 0644 %{_datadir}/systemd/vesseld.socket %{buildroot}/usr/lib/systemd/system/vesseld.socket
install -m 0644 %{_datadir}/systemd/vessel-compat.service %{buildroot}/usr/lib/systemd/system/vessel-compat.service
install -m 0644 %{_datadir}/systemd/vessel-compat.socket %{buildroot}/usr/lib/systemd/system/vessel-compat.socket
install -m 0644 %{_datadir}/systemd/user/vesseld.service %{buildroot}/usr/lib/systemd/system/user/vesseld.service
install -m 0644 %{_datadir}/systemd/user/vesseld.socket %{buildroot}/usr/lib/systemd/system/user/vesseld.socket
install -m 0644 %{_sysconfdir}/vessel/config.json %{buildroot}/etc/vessel/config.json

%post
systemctl daemon-reload || true

%files
%defattr(-,root,root,-)
/usr/bin/vessel
/usr/bin/vesseld
/usr/bin/vessel-shim
/usr/bin/vessel-oci
/usr/bin/vessel-compat
/usr/lib/systemd/system/vesseld.service
/usr/lib/systemd/system/vesseld.socket
/usr/lib/systemd/system/vessel-compat.service
/usr/lib/systemd/system/vessel-compat.socket
/usr/lib/systemd/system/user/vesseld.service
/usr/lib/systemd/system/user/vesseld.socket
/etc/vessel/config.json

%changelog
EOF

# 5. Build the RPM.
rpmbuild --define "_topdir $RPMBUILD" -bb "$RPMBUILD/SPECS/vessel.spec"
mkdir -p "$OUTDIR"
cp -v "$RPMBUILD/RPMS"/*/*.rpm "$OUTDIR/"
echo "Wrote $OUTDIR/vessel-${VERSION}-${RELEASE}.${ARCH}.rpm"