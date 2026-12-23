#!/bin/sh
set -e

# build_webadmin_pkg.sh - Build the FreeBSD .pkg of karidns-webadmin (docs/karidns-webadmin.md)
# Usage: ./packaging/freebsd/build_webadmin_pkg.sh [version] [output_dir]
#
# karidns-webadmin is Node.js (no compiler): the program with its one npm dependency (pg, `npm ci --omit=dev --ignore-scripts`), the code it shares with
# karidns-signer (node/lib), the web interface (webadmin/ui), a wrapper in sbin, the rc script, a sample configuration, the manual page and the manuals,
# staged with `make install-webadmin install-man-webadmin install-docs-webadmin DESTDIR=<stage>` (the Makefile is the one list of what goes where;
# packaging/freebsd/pkg_files.sh makes the package list of the stage).  The package depends on node24 and creates the user and group karidns-webadmin.
# It needs karidns-zone and karicheck: from karidns-tools (build_tools_pkg.sh: the two programs alone, for a host without the server) or from the server
# package of the host (karidns-sqlite3, karidns-postgresql, karidns-db).  Each of the four provides both, and only one of them can be installed, so the
# package does not depend on karidns-tools by name (it could not be installed beside a server then): it `requires` the two provides for pkg's solver, and as `pkg add` of a file does not look at that, its pre-install script refuses to install without /usr/local/bin/karidns-zone and
# /usr/local/bin/karicheck.  The build host needs node24 and npm-node24.

VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
case "$VERSION" in -*) echo "build_webadmin_pkg.sh: usage: build_webadmin_pkg.sh [version] [output_dir]" >&2; exit 2 ;; esac
. packaging/freebsd/pkg_files.sh

ARCH=$(pkg_abi)
ABI_SUFFIX=$(echo "$ARCH" | tr ':' '-')

DEPS=""
for p in node24; do
    if ! pkg query '%n' "$p" >/dev/null 2>&1; then
        echo "ERROR: ${p} is not installed on the build host (pkg install node24 npm-node24)" >&2
        exit 1
    fi
    DEPS="${DEPS}${DEPS:+,
}    $p: { origin: \"$(pkg query '%o' "$p")\", version: \"$(pkg query '%v' "$p")\" }"
    echo "==> depends on ${p}-$(pkg query '%v' "$p")"
done

(cd webadmin && npm ci --omit=dev --ignore-scripts) || { echo "ERROR: npm ci in webadmin/ failed (pkg install npm-node24)" >&2; exit 1; }
STAGE_DIR="$(mktemp -d -t karidns-webadmin-stage)"
MANIFEST_DIR="$(mktemp -d -t karidns-webadmin-manifest)"
trap 'rm -rf "${STAGE_DIR}" "${MANIFEST_DIR}"' EXIT
mkdir -p "${OUT_DIR}"
echo "==> Staging with make install (DESTDIR=${STAGE_DIR})..."
pkg_stage "${STAGE_DIR}" install-webadmin install-man-webadmin install-docs-webadmin

echo "==> Generating +MANIFEST..."
printf '%s\n' "$DEPS" > "${MANIFEST_DIR}/deps.txt"
pkg_files "${STAGE_DIR}" > "${MANIFEST_DIR}/files.txt"
sed -e "s/__VERSION__/${VERSION}/g" -e "s/__ARCH__/${ARCH}/g" packaging/freebsd/MANIFEST.webadmin.in | tr -d '\r' | awk -v dd="${MANIFEST_DIR}/deps.txt" -v ff="${MANIFEST_DIR}/files.txt" '
    function put(f,   l) { while ((getline l < f) > 0) print l; close(f) }
    $0 == "__DEPS__" { put(dd); next }
    $0 == "__FILES__" { put(ff); next }
    { print }' > "${MANIFEST_DIR}/+MANIFEST"
rm -f "${MANIFEST_DIR}/deps.txt" "${MANIFEST_DIR}/files.txt"
echo "==> Creating FreeBSD pkg..."
pkg create -m "${MANIFEST_DIR}" -r "${STAGE_DIR}" -o "${OUT_DIR}"
if [ -f "${OUT_DIR}/karidns-webadmin-${VERSION}.pkg" ]; then
    mv "${OUT_DIR}/karidns-webadmin-${VERSION}.pkg" "${OUT_DIR}/karidns-webadmin-${VERSION}-${ABI_SUFFIX}.pkg"
fi
echo "==> Successfully created FreeBSD package in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/karidns-webadmin-${VERSION}"*.pkg*
