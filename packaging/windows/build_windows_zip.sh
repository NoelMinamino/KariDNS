#!/bin/sh
# build_windows_zip.sh - Build and package dag for Windows (x86_64) into ZIP
set -e

VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"

mkdir -p "${OUT_DIR}"

echo "==> Building / packaging dag for Windows (x86_64, version ${VERSION})..."

# Find or build the dag, dnsqps and dnsherd binaries (MSYS2 UCRT64: dag.exe, dnsqps.exe and dnsherd.exe)
if [ -f "dag.exe" ] && [ -f "dnsqps.exe" ] && [ -f "dnsherd.exe" ]; then
    DAG_BIN="dag.exe"; QPS_BIN="dnsqps.exe"; HERD_BIN="dnsherd.exe"
elif [ -f "dag" ] && [ -f "dnsqps" ] && [ -f "dnsherd" ]; then
    DAG_BIN="dag"; QPS_BIN="dnsqps"; HERD_BIN="dnsherd"
else
    echo "==> Compiling dag, dnsqps and dnsherd..."
    ./configure --march=none --with-db-drivers=none
    make clean
    make VERSION="${VERSION}" dag dnsqps dnsherd
    if [ -f "dag.exe" ]; then
        DAG_BIN="dag.exe"; QPS_BIN="dnsqps.exe"; HERD_BIN="dnsherd.exe"
    else
        DAG_BIN="dag"; QPS_BIN="dnsqps"; HERD_BIN="dnsherd"
    fi
fi

# Prepare staging directory
STAGING_DIR="$(mktemp -d -t dag-win-XXXXXX 2>/dev/null || mktemp -d)"
PKG_DIR="${STAGING_DIR}/dag-${VERSION}-windows-x86_64"
mkdir -p "${PKG_DIR}"

cp "${DAG_BIN}" "${PKG_DIR}/dag.exe"
cp "${QPS_BIN}" "${PKG_DIR}/dnsqps.exe"
cp "${HERD_BIN}" "${PKG_DIR}/dnsherd.exe"
[ -f "README.md" ] && cp "README.md" "${PKG_DIR}/"
[ -f "LICENSE" ] && cp "LICENSE" "${PKG_DIR}/"
mkdir -p "${PKG_DIR}/docs"
[ -f "docs/dag.md" ] && cp "docs/dag.md" "${PKG_DIR}/docs/"
[ -f "docs/dag_replay.md" ] && cp "docs/dag_replay.md" "${PKG_DIR}/docs/"
[ -f "docs/dnsqps.md" ] && cp "docs/dnsqps.md" "${PKG_DIR}/docs/"
[ -f "docs/dnsherd.md" ] && cp "docs/dnsherd.md" "${PKG_DIR}/docs/"

# Auto-bundle non-system runtime DLLs if dynamically linked
if command -v ldd >/dev/null 2>&1; then
    for dll in $(for b in "${DAG_BIN}" "${QPS_BIN}" "${HERD_BIN}"; do ldd "$b" 2>/dev/null; done | grep -iE 'mingw|msys|ucrt|clang' | awk '{print $3}' | grep -v "^/c/Windows" | sort -u); do
        if [ -f "$dll" ]; then
            echo "==> Bundling dependent DLL: $dll"
            cp "$dll" "${PKG_DIR}/" 2>/dev/null || true
        fi
    done
fi

# The programs start from the folder that is packed, with the DLLs beside them
for b in dnsqps.exe dnsherd.exe; do
    "${PKG_DIR}/$b" --version || { echo "ERROR: $b of the package does not start" >&2; exit 1; }
done

ZIP_NAME="dag-${VERSION}-windows-x86_64.zip"

if command -v zip >/dev/null 2>&1; then
    (cd "${STAGING_DIR}" && zip -r -q "${ZIP_NAME}" "dag-${VERSION}-windows-x86_64")
    mv "${STAGING_DIR}/${ZIP_NAME}" "${OUT_DIR}/"
else
    # Fallback to python or tar/gzip if zip is unavailable
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "import shutil; shutil.make_archive('${OUT_DIR}/dag-${VERSION}-windows-x86_64', 'zip', '${STAGING_DIR}', 'dag-${VERSION}-windows-x86_64')"
    else
        tar -czf "${OUT_DIR}/dag-${VERSION}-windows-x86_64.tar.gz" -C "${STAGING_DIR}" "dag-${VERSION}-windows-x86_64"
    fi
fi

rm -rf "${STAGING_DIR}"

echo "==> Windows package created: ${OUT_DIR}/${ZIP_NAME}"
