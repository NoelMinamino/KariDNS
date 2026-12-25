#!/bin/sh
set -e

# build_ctrl_pkg.sh - Build the FreeBSD .pkg karidns-ctrl: the remote control channel (docs/karidns-ctrl.md)
# Usage: ./packaging/freebsd/build_ctrl_pkg.sh [--openssl PREFIX] [--no-build] [version] [output_dir]
#
# karidns-ctrl needs an OpenSSL with ML-KEM and ML-DSA (3.5 or later).  FreeBSD 15 has it in the base system, and the package must use that one.  FreeBSD 14
# has 3.0: install the port security/openssl on the build host (by that name: another package is called openssl too) and give --openssl /usr/local; the package then depends on it.  Only karidns-ctrl uses it, so build
# the server packages before openssl is installed (build_pkg.sh refuses to link it).  karidns-ctrl-tx must not link any crypto library.
# The self-test has to pass on the build host.  --no-build packages the programs that are already built in the tree.
#
# The package makes the users karidns-ctrl and karidns-ctrl-tx and /var/db/karidns/ctrl.  It has no rc script: karidns starts the two programs.

usage() {
    awk 'NR >= 4 && /^#/ { print; next } NR >= 4 { exit }' "$0" | sed 's/^# \{0,1\}//'
}

SSL=""
BUILD=yes
while [ $# -gt 0 ]; do
    case "$1" in
        --openssl) [ $# -ge 2 ] || { echo "build_ctrl_pkg.sh: --openssl needs a prefix" >&2; exit 2; }; SSL=$2; shift 2 ;;
        --openssl=*) SSL="${1#--openssl=}"; shift ;;
        --no-build) BUILD=no; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) echo "build_ctrl_pkg.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
        *) break ;;
    esac
done
VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
. packaging/freebsd/pkg_files.sh

ARCH=$(pkg_abi)
ABI_SUFFIX=$(echo "$ARCH" | tr ':' '-')

if [ "$BUILD" = yes ]; then
    echo "==> Building karidns-ctrl for FreeBSD (${ARCH}, version ${VERSION}, OpenSSL: ${SSL:-base system})..."
    # --march=none: portable baseline ISA, not the build host CPU (as build_pkg.sh)
    ./configure --march=none --with-db-drivers=none
    rm -f karidns-ctrl karidns-ctrl-tx
    make VERSION="${VERSION}" CTRL_OPENSSL="${SSL}" karidns-ctrl karidns-ctrl-tx
fi
for b in karidns-ctrl karidns-ctrl-tx; do
    [ -x "$b" ] || { echo "ERROR: $b is not built" >&2; exit 1; }
done

# which libcrypto: found by what the program loads, not by what pkg-config says
LIB=$(ldd karidns-ctrl 2>/dev/null | awk '$1 ~ /^libcrypto\.so/ { print $3 }')
if [ -n "$SSL" ]; then
    case "$LIB" in "$SSL"/*) ;; *) echo "ERROR: karidns-ctrl loads ${LIB:-no libcrypto}, not one of ${SSL}" >&2; exit 1 ;; esac
else
    case "$LIB" in /lib/*|/usr/lib/*) ;; *) echo "ERROR: karidns-ctrl loads ${LIB:-no libcrypto}, not the one of the base system (pkg delete openssl, or --openssl PREFIX)" >&2; exit 1 ;; esac
fi
if ldd karidns-ctrl-tx 2>/dev/null | grep -qE 'lib(crypto|ssl)\.so'; then
    echo "ERROR: karidns-ctrl-tx links a crypto library; it must not" >&2
    exit 1
fi
./karidns-ctrl --self-test || { echo "ERROR: this OpenSSL cannot do it (on FreeBSD 14: pkg install security/openssl, and --openssl /usr/local)" >&2; exit 1; }

DEPS=""
if [ -n "$SSL" ]; then
    pkg=$(pkg which -q "$LIB") || { echo "ERROR: no package provides ${LIB}" >&2; exit 1; }
    DEPS="    $(pkg query '%n' "$pkg"): { origin: \"$(pkg query '%o' "$pkg")\", version: \"$(pkg query '%v' "$pkg")\" }"
    echo "==> ${LIB}: depends on ${pkg}"
fi

STAGE_DIR="$(mktemp -d -t karidns-ctrl-stage)"
MANIFEST_DIR="$(mktemp -d -t karidns-ctrl-manifest)"
trap 'rm -rf "${STAGE_DIR}" "${MANIFEST_DIR}"' EXIT
mkdir -p "${OUT_DIR}"
echo "==> Staging with make install (DESTDIR=${STAGE_DIR})..."
pkg_stage "${STAGE_DIR}" install-ctrl install-man-ctrl install-docs-ctrl

echo "==> Generating +MANIFEST..."
printf '%s\n' "$DEPS" > "${MANIFEST_DIR}/deps.txt"
pkg_files "${STAGE_DIR}" > "${MANIFEST_DIR}/files.txt"
sed -e "s/__VERSION__/${VERSION}/g" -e "s/__ARCH__/${ARCH}/g" packaging/freebsd/MANIFEST.ctrl.in | tr -d '\r' | awk -v dd="${MANIFEST_DIR}/deps.txt" -v ff="${MANIFEST_DIR}/files.txt" '
    function put(f,   l) { while ((getline l < f) > 0) print l; close(f) }
    $0 == "__DEPS__" { put(dd); next }
    $0 == "__FILES__" { put(ff); next }
    { print }' > "${MANIFEST_DIR}/+MANIFEST"
rm -f "${MANIFEST_DIR}/deps.txt" "${MANIFEST_DIR}/files.txt"
echo "==> Creating FreeBSD pkg..."
pkg create -m "${MANIFEST_DIR}" -r "${STAGE_DIR}" -o "${OUT_DIR}"
if [ -f "${OUT_DIR}/karidns-ctrl-${VERSION}.pkg" ]; then
    mv "${OUT_DIR}/karidns-ctrl-${VERSION}.pkg" "${OUT_DIR}/karidns-ctrl-${VERSION}-${ABI_SUFFIX}.pkg"
fi
echo "==> Successfully created FreeBSD package in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/karidns-ctrl-${VERSION}"*.pkg*
