#!/bin/bash
set -e

# build_linux_pkgs.sh - Build Linux packages (RPM, DEB, tar.gz) for dag
# Usage: ./packaging/linux/build_linux_pkgs.sh [version] [output_dir]

VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
ARCH="$(uname -m)"

# Normalize ARCH names
case "$ARCH" in
    x86_64)  DEB_ARCH="amd64"; RPM_ARCH="x86_64" ;;
    aarch64) DEB_ARCH="arm64"; RPM_ARCH="aarch64" ;;
    armv7l)  DEB_ARCH="armhf"; RPM_ARCH="armv7hl" ;;
    *)       DEB_ARCH="$ARCH"; RPM_ARCH="$ARCH" ;;
esac

if [ ! -f dag ] || [ ! -f dnsqps ] || [ ! -f dnsherd ]; then
    echo "==> Building dag binary for Linux (${ARCH}, version ${VERSION})..."
    ./configure --march=none --with-db-drivers=none
    make clean || true
    make VERSION="${VERSION}" dag dnsherd
    # dnsqps without the AF_XDP path (DQ_XDP_CFLAGS empty): the packages must not need libxdp and libbpf at run time (docs/distribution.md)
    make VERSION="${VERSION}" DQ_XDP_CFLAGS= dnsqps
else
    echo "==> Using existing dag, dnsqps and dnsherd binaries for Linux (${ARCH}, version ${VERSION})..."
fi

mkdir -p "${OUT_DIR}"
# A package carries the owner and the mode of each file: they are root's, and nobody else may write them, whoever builds (tests/run_linux_pkg_owner_test.sh).
umask 022

# 1. Create Standalone Binary Tarball
echo "==> Packaging tar.gz release..."
TAR_DIR="$(mktemp -d -t dag-tar-XXXXXX)"
mkdir -p "${TAR_DIR}/dag-${VERSION}"
cp dag "${TAR_DIR}/dag-${VERSION}/"
cp dnsqps "${TAR_DIR}/dag-${VERSION}/"
cp dnsherd "${TAR_DIR}/dag-${VERSION}/"
cp LICENSE "${TAR_DIR}/dag-${VERSION}/" 2>/dev/null || true
cp README.md "${TAR_DIR}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dag.md "${TAR_DIR}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dag_replay.md "${TAR_DIR}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dnsqps.md "${TAR_DIR}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dnsherd.md "${TAR_DIR}/dag-${VERSION}/" 2>/dev/null || true
cp man/dag-replay.1 "${TAR_DIR}/dag-${VERSION}/"               # dag --replay (from docs/dag_replay.md)
cp man/dag.1 "${TAR_DIR}/dag-${VERSION}/"                      # the manual page (generated from docs/dag.md: make man)
cp man/dnsqps.1 "${TAR_DIR}/dag-${VERSION}/"                 # dnsqps(1), generated from docs/dnsqps.md
cp man/dnsherd.1 "${TAR_DIR}/dag-${VERSION}/"
tar -czf "${OUT_DIR}/dag-${VERSION}-linux-${RPM_ARCH}.tar.gz" --owner=0 --group=0 --numeric-owner --mode=go-w -C "${TAR_DIR}" "dag-${VERSION}"
rm -rf "${TAR_DIR}"

# 2. Create Debian Package (.deb)
if command -v dpkg-deb >/dev/null 2>&1; then
    echo "==> Packaging Debian (.deb) package..."
    DEB_DIR="$(mktemp -d -t dag-deb-XXXXXX)"
    mkdir -p "${DEB_DIR}/DEBIAN"
    mkdir -p "${DEB_DIR}/usr/share/doc/dag"

    # /usr/bin/dag, dnsqps and dnsherd, and their pages in /usr/share/man/man1, from the list of the Makefile (docs/building.md "Installing")
    make install-dag install-man-dag DESTDIR="${DEB_DIR}" PREFIX=/usr BINMODE=0755 MANCOMPRESS=yes
    cp LICENSE "${DEB_DIR}/usr/share/doc/dag/copyright" 2>/dev/null || true
    cp docs/dag.md "${DEB_DIR}/usr/share/doc/dag/README.md" 2>/dev/null || true
cp docs/dnsqps.md "${DEB_DIR}/usr/share/doc/dag/dnsqps.md" 2>/dev/null || true
cp docs/dnsherd.md "${DEB_DIR}/usr/share/doc/dag/dnsherd.md" 2>/dev/null || true

    cat <<EOF > "${DEB_DIR}/DEBIAN/control"
Package: dag
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libc6 (>= 2.34), libssl3t64 | libssl3, libidn2-0, zlib1g
Maintainer: Noel Minamino <NoelMinamino@users.noreply.github.com>
Description: DNS Anomaly Generator - High-performance DNS query tool and fuzzer
 DAG is a lightweight and powerful DNS testing and query inspection client.
 This package also holds dnsqps, a DNS query load generator, and dnsherd,
 which simulates many DNS clients.
EOF

    # The deb of 0.7.1 and before gave its files and directories to uid 1001.  dpkg replaces the files, but leaves a directory that exists as it is: the ones that
    # it made then are given back to root here, with the mode a package gives them (their owner could change it)
    cat <<'EOF' > "${DEB_DIR}/DEBIAN/postinst"
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    for d in /usr/share/doc /usr/share/doc/dag /usr/share/man /usr/share/man/man1 /usr/bin; do
        [ ! -d "$d" ] || [ -L "$d" ] || [ "$(stat -c %u "$d")" != 1001 ] || { chown -h root:root "$d" && chmod 0755 "$d"; }
    done
fi
EOF
    chmod -R go-w "${DEB_DIR}" && chmod 0755 "${DEB_DIR}" "${DEB_DIR}/DEBIAN/postinst"      # (mktemp -d made the directory 0700: it is the ./ of the package)
    dpkg-deb --root-owner-group --build "${DEB_DIR}" "${OUT_DIR}/dag_${VERSION}_${DEB_ARCH}.deb"
    rm -rf "${DEB_DIR}"
fi

# 3. Create RPM Package (.rpm)
if command -v rpmbuild >/dev/null 2>&1; then
    if ls "${OUT_DIR}"/dag-*.rpm >/dev/null 2>&1; then
        echo "==> RPM package already exists in ${OUT_DIR}, skipping rpmbuild..."
    else
        echo "==> Packaging RPM (.rpm) package via rpmbuild..."
        RPM_TOPDIR="$(mktemp -d -t dag-rpm-XXXXXX)"
        mkdir -p "${RPM_TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
        
        # Prepare source tarball for rpmbuild
        TAR_SRC_DIR="$(mktemp -d -t dag-src-XXXXXX)"
        mkdir -p "${TAR_SRC_DIR}/KariDNS-${VERSION}"
        cp -r * "${TAR_SRC_DIR}/KariDNS-${VERSION}/" 2>/dev/null || true
        tar -czf "${RPM_TOPDIR}/SOURCES/dag-${VERSION}.tar.gz" -C "${TAR_SRC_DIR}" "KariDNS-${VERSION}"
        rm -rf "${TAR_SRC_DIR}"

        rpmbuild --define "_topdir ${RPM_TOPDIR}" \
                 --define "version ${VERSION}" \
                 --target "${RPM_ARCH}" \
                 --nodeps \
                 -bb packaging/linux/dag.spec

        cp "${RPM_TOPDIR}"/RPMS/*/*.rpm "${OUT_DIR}/"
        rm -rf "${RPM_TOPDIR}"
    fi
fi

echo "==> Linux packages generated in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"/dag*
