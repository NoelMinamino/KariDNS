#!/bin/bash
set -e

# build_dmg.sh - Build macOS DMG and tar.gz for dag
# Usage: ./packaging/macos/build_dmg.sh [version] [output_dir]

VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
ARCH="$(uname -m)"

echo "==> Building dag binary for macOS (${ARCH}, version ${VERSION})..."

mkdir -p "${OUT_DIR}"
STAGE_DIR="$(mktemp -d -t dag-dmg-stage-XXXXXX)"

if [ ! -f dag ] || [ ! -f dnsqps ] || [ ! -f dnsswarm ]; then
    echo "==> Building dag binary for macOS (${ARCH}, version ${VERSION})..."
    ./configure --march=none --with-db-drivers=none
    make clean || true
    make VERSION="${VERSION}" dag dnsqps dnsswarm
else
    echo "==> Using existing dag binary for macOS (${ARCH}, version ${VERSION})..."
fi

cp dag dnsqps dnsswarm "${STAGE_DIR}/"


# 1. Create Standalone Binary Tarball
echo "==> Packaging tar.gz release for macOS ${ARCH}..."
TAR_STAGE="$(mktemp -d -t dag-tar-XXXXXX)"
mkdir -p "${TAR_STAGE}/dag-${VERSION}"
cp "${STAGE_DIR}/dag" "${TAR_STAGE}/dag-${VERSION}/"
cp LICENSE "${TAR_STAGE}/dag-${VERSION}/" 2>/dev/null || true
cp README.md "${TAR_STAGE}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dag.md "${TAR_STAGE}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dag_replay.md "${TAR_STAGE}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dnsqps.md "${TAR_STAGE}/dag-${VERSION}/" 2>/dev/null || true
cp docs/dnsswarm.md "${TAR_STAGE}/dag-${VERSION}/" 2>/dev/null || true
cp "${STAGE_DIR}/dnsqps" "${TAR_STAGE}/dag-${VERSION}/"
cp "${STAGE_DIR}/dnsswarm" "${TAR_STAGE}/dag-${VERSION}/"
cp man/dnsqps.1 "${TAR_STAGE}/dag-${VERSION}/"                   # dnsqps(1), generated from docs/dnsqps.md
cp man/dnsswarm.1 "${TAR_STAGE}/dag-${VERSION}/"
cp man/dag-replay.1 "${TAR_STAGE}/dag-${VERSION}/"             # dag --replay (from docs/dag_replay.md)
cp man/dag.1 "${TAR_STAGE}/dag-${VERSION}/"                    # the manual page (generated from docs/dag.md: make man)

# (the files are root's for whoever unpacks it as root, not of the user of the build machine: bsdtar of macOS)
tar --uid 0 --gid 0 --uname root --gname wheel -czf "${OUT_DIR}/dag-${VERSION}-macos-${ARCH}.tar.gz" -C "${TAR_STAGE}" "dag-${VERSION}"
rm -rf "${TAR_STAGE}"

# 2. Create DMG
echo "==> Packaging DMG for macOS ${ARCH}..."
DMG_STAGE="$(mktemp -d -t dag-dmg-root-XXXXXX)"
mkdir -p "${DMG_STAGE}/bin"
cp "${STAGE_DIR}/dag" "${DMG_STAGE}/bin/dag"
cp "${STAGE_DIR}/dnsqps" "${DMG_STAGE}/bin/dnsqps"
cp "${STAGE_DIR}/dnsswarm" "${DMG_STAGE}/bin/dnsswarm"
cp LICENSE "${DMG_STAGE}/" 2>/dev/null || true
cp README.md "${DMG_STAGE}/" 2>/dev/null || true
cp docs/dag.md "${DMG_STAGE}/" 2>/dev/null || true
cp docs/dag_replay.md "${DMG_STAGE}/" 2>/dev/null || true
cp docs/dnsqps.md "${DMG_STAGE}/" 2>/dev/null || true
cp docs/dnsswarm.md "${DMG_STAGE}/" 2>/dev/null || true
cp man/dag.1 "${DMG_STAGE}/"
cp man/dag-replay.1 "${DMG_STAGE}/"
cp man/dnsqps.1 "${DMG_STAGE}/"
cp man/dnsswarm.1 "${DMG_STAGE}/"

cat << 'EOF' > "${DMG_STAGE}/INSTALL.txt"
DAG (DNS Anomaly Generator) - Installation Guide

To install the `dag` command into your system:
  1. Open Terminal
  2. Copy the binary to /usr/local/bin:
     sudo cp /Volumes/DAG/bin/dag /usr/local/bin/
  3. Ensure it is executable:
     sudo cp /Volumes/DAG/bin/dnsqps /usr/local/bin/
     sudo cp /Volumes/DAG/bin/dnsswarm /usr/local/bin/
     sudo chmod +x /usr/local/bin/dag /usr/local/bin/dnsqps /usr/local/bin/dnsswarm
  4. The manual pages (man dag, man dag-replay, man dnsqps, man dnsswarm):
     sudo mkdir -p /usr/local/share/man/man1
     sudo cp /Volumes/DAG/dag.1 /usr/local/share/man/man1/
     sudo cp /Volumes/DAG/dag-replay.1 /usr/local/share/man/man1/
     sudo cp /Volumes/DAG/dnsqps.1 /usr/local/share/man/man1/
     sudo cp /Volumes/DAG/dnsswarm.1 /usr/local/share/man/man1/

To verify:
  dag www.google.com A @8.8.8.8
EOF

hdiutil create -volname "DAG" -srcfolder "${DMG_STAGE}" -ov -format UDZO "${OUT_DIR}/dag-${VERSION}-macos-${ARCH}.dmg"

# Cleanup
rm -rf "${STAGE_DIR}" "${DMG_STAGE}"

echo "==> macOS packages generated in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"/dag*
