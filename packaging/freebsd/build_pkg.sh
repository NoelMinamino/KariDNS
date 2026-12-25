#!/bin/sh
set -e

# build_pkg.sh - Build a FreeBSD .pkg package for KariDNS & tools
# Usage: ./packaging/freebsd/build_pkg.sh [--db none|sqlite3|postgresql|both] [--no-build] [version] [output_dir]
#
# The server and the tools are the same in every package; --db only decides whether karidns-dbloader (the database
# loader, docs/karidns-dbloader.md) and karidns-zone are built and installed, with which drivers, and which dependencies come with them
# (beta design 1.6):
#
#   --db none        (default)  karidns             no loader                      no database dependency
#   --db sqlite3                karidns-sqlite3     SQLite3 driver                 databases/sqlite3
#   --db postgresql             karidns-postgresql  PostgreSQL driver              databases/postgresqlNN-client (libpq)
#   --db both                   karidns-db          both drivers                   both
#
# The files are staged with `make install-... DESTDIR=<stage>` (the Makefile is the one list of what goes where) and the package lists what
# was staged, with its modes and the owner root:wheel (packaging/freebsd/pkg_files.sh).  The four packages hold the same files and conflict
# with each other: `pkg add` refuses the second one because of the overlap of the files (the manifest lists no `conflicts`: pkg 2.8 does not act on them and pkg 2.9 fails to register a package whose `conflicts` name one that is not installed); the database packages provide karidns-zone, which karidns-signer
# and karidns-webadmin require.  The packages create the user and group karidns (pre-install, no login, no home) and the directory
# /var/run/karidns (root:wheel 0755; /var/log/named is made by the rc script for the user of the configuration); the user is left when the package is removed
# (docs/distribution.md "The user karidns").  NN of postgresqlNN-client is the version of the package that provides the libpq the loader
# was linked against (found with ldd and pkg which); the build host decides, nothing is hard-coded.  Run once per package (each run rebuilds
# everything: `make clean`).  --no-build packages the binaries that are already built in the tree (tests/run_install_test.sh).

usage() {
    awk 'NR >= 4 && /^#/ { print; next } NR >= 4 { exit }' "$0" | sed 's/^# \{0,1\}//'
}

DB=none
BUILD=yes
while [ $# -gt 0 ]; do
    case "$1" in
        --db) DB="${2:-}"; shift 2 ;;
        --db=*) DB="${1#--db=}"; shift ;;
        --no-build) BUILD=no; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) echo "build_pkg.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
        *) break ;;
    esac
done
case "$DB" in
    none)       PKG_NAME=karidns;            DRIVERS="" ;;
    sqlite3)    PKG_NAME=karidns-sqlite3;    DRIVERS="sqlite3" ;;
    postgresql) PKG_NAME=karidns-postgresql; DRIVERS="postgresql" ;;
    both)       PKG_NAME=karidns-db;         DRIVERS="sqlite3 postgresql" ;;
    *) echo "build_pkg.sh: --db must be none, sqlite3, postgresql or both" >&2; exit 2 ;;
esac

VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
. packaging/freebsd/pkg_files.sh

ARCH=$(pkg_abi)
ABI_SUFFIX=$(echo "$ARCH" | tr ':' '-')

if [ "$BUILD" = yes ]; then
    echo "==> Building KariDNS binaries for FreeBSD (${ARCH}, version ${VERSION}, package ${PKG_NAME})..."
    # --march=none: portable baseline ISA, not the build host CPU (-march=native); the drivers are the package's (docs/building.md)
    ./configure --march=none --with-db-drivers="${DRIVERS:-none}"
    make clean
    make VERSION="${VERSION}" all
    if [ -n "$DRIVERS" ]; then
        make VERSION="${VERSION}" karidns-dbloader
        # karidns-zone (the importer and exporter, docs/karidns-zone.md) is linked with the same drivers
        make VERSION="${VERSION}" karidns-zone
    fi
else
    echo "==> Packaging the KariDNS binaries of the tree (${ARCH}, version ${VERSION}, package ${PKG_NAME}; --no-build)..."
    for b in karidns karidns-tls karictl karicheck karidns-signzone karidns-tapstat dnsqps dnsswarm dag $( [ -n "$DRIVERS" ] && echo karidns-dbloader karidns-zone ); do
        [ -x "$b" ] || { echo "ERROR: $b is not built (--no-build)" >&2; exit 1; }
    done
fi
if [ -n "$DRIVERS" ]; then
    # the loader must report exactly the drivers of the package (the server refuses a driver the loader does not have)
    GOT=$(./karidns-dbloader --drivers | tr '\n' ' ' | sed 's/ $//')
    if [ "$GOT" != "$DRIVERS" ]; then
        echo "ERROR: karidns-dbloader has the drivers '${GOT}', expected '${DRIVERS}'" >&2
        exit 1
    fi
    GOT=$(./karidns-zone --version | sed -n 's/.*(drivers: \(.*\))$/\1/p' | tr -d ',')
    if [ "$GOT" != "$DRIVERS" ]; then
        echo "ERROR: karidns-zone has the drivers '${GOT}', expected '${DRIVERS}'" >&2
        exit 1
    fi
fi

# The package must link the base system OpenSSL (/lib, /usr/lib): the ports
# OpenSSL (security/openssl, /usr/local/lib/libcrypto.so.NN) is not a declared
# dependency, so a package linked against it fails to install on hosts without
# it ("Missing shlib libcrypto.so.12"). Set ALLOW_PORTS_OPENSSL=1 to override.
if [ "${ALLOW_PORTS_OPENSSL:-0}" != "1" ]; then
    for b in karidns karidns-tls karictl karicheck karidns-signzone karidns-tapstat dnsqps dnsswarm dag $( [ -n "$DRIVERS" ] && echo karidns-dbloader karidns-zone ); do
        if ldd "$b" 2>/dev/null | grep -E 'lib(crypto|ssl)\.so' | grep -q '/usr/local/'; then
            echo "ERROR: $b links the ports OpenSSL:" >&2
            ldd "$b" | grep -E 'lib(crypto|ssl)\.so' >&2
            echo "Remove the openssl package (pkg delete openssl) and rebuild, or set ALLOW_PORTS_OPENSSL=1." >&2
            exit 1
        fi
    done
fi

# Runtime package dependencies, recorded in +MANIFEST so pkg can resolve them.
DEPS=""
add_dep() {                                 # add_dep NAME ORIGIN VERSION
    DEPS="${DEPS}${DEPS:+,
}    $1: { origin: \"$2\", version: \"$3\" }"
}
# dep_of LIBRARY-PATTERN BINARY: the package that provides the shared library BINARY is linked against
dep_of() {
    _lib=$(ldd "$2" 2>/dev/null | awk -v pat="$1" '$1 ~ pat { print $3; exit }')
    [ -n "$_lib" ] || return 1
    _pkg=$(pkg which -q "$_lib" 2>/dev/null) || return 1   # prints name-version
    [ -n "$_pkg" ] || return 1
    _name=$(pkg query '%n' "$_pkg" 2>/dev/null) || return 1
    DEP_NAME=$_name
    DEP_ORIGIN=$(pkg query '%o' "$_name")
    DEP_VERSION=$(pkg query '%v' "$_name")
    return 0
}
if ldd dag 2>/dev/null | grep -q 'libidn2\.so'; then
    IDN2_VER=$(pkg query '%v' libidn2 2>/dev/null || true)
    IDN2_ORIGIN=$(pkg query '%o' libidn2 2>/dev/null || echo dns/libidn2)
    if [ -n "$IDN2_VER" ]; then
        add_dep libidn2 "${IDN2_ORIGIN}" "${IDN2_VER}"
    fi
fi
for d in $DRIVERS; do
    case "$d" in
        sqlite3)    PAT='^libsqlite3\.so'; WHAT=SQLite3 ;;
        postgresql) PAT='^libpq\.so';      WHAT=PostgreSQL ;;
    esac
    if dep_of "$PAT" karidns-dbloader; then
        add_dep "$DEP_NAME" "$DEP_ORIGIN" "$DEP_VERSION"
        echo "==> ${WHAT} driver: depends on ${DEP_NAME}-${DEP_VERSION} (${DEP_ORIGIN})"
    else
        echo "ERROR: cannot find the package that provides the ${WHAT} library of karidns-dbloader" >&2
        exit 1
    fi
done

STAGE_DIR="$(mktemp -d -t karidns-pkg-stage)"
MANIFEST_DIR="$(mktemp -d -t karidns-pkg-manifest)"
trap 'rm -rf "${STAGE_DIR}" "${MANIFEST_DIR}"' EXIT
mkdir -p "${OUT_DIR}"

echo "==> Staging with make install (DESTDIR=${STAGE_DIR})..."
# the server, the tools and dag, their manual pages and manuals; with a loader, the database parts as well
TARGETS="install-server install-dag install-man-server install-man-dag install-docs-server install-docs-dag"
[ -z "$DRIVERS" ] || TARGETS="$TARGETS install-db install-man-db install-docs-db"
# shellcheck disable=SC2086
pkg_stage "${STAGE_DIR}" DB_DRIVERS="${DRIVERS}" $TARGETS

# metadata: no `conflicts` (pkg 2.9 fails to register one that names a package which is not installed, "NOT NULL constraint failed: pkg_conflicts.conflict_id"; the shared files keep the four packages apart); the database packages provide karidns-zone (karidns-signer and karidns-webadmin require it); every package provides karicheck and karidns-signzone (0.8: karidns-signer requires it)
PROVIDES="\"karicheck\", \"karidns-signzone\""
DB_DESC=""
if [ -n "$DRIVERS" ]; then
    PROVIDES="${PROVIDES}, \"karidns-zone\""
    DB_DESC="This package includes karidns-dbloader and karidns-zone with the driver(s): ${DRIVERS}."
fi

echo "==> Generating +MANIFEST..."
printf '%s\n' "$DEPS" | sed '/^$/d' > "${MANIFEST_DIR}/deps.txt"
pkg_files "${STAGE_DIR}" > "${MANIFEST_DIR}/files.txt"
printf '%s\n' "$DB_DESC" | sed '/^$/d' > "${MANIFEST_DIR}/dbdesc.txt"
sed -e "s/__VERSION__/${VERSION}/g" \
    -e "s/__ARCH__/${ARCH}/g" \
    -e "s/__NAME__/${PKG_NAME}/g" \
    -e "s/__PROVIDES__/${PROVIDES}/g" \
    packaging/freebsd/MANIFEST.in | tr -d '\r' | awk -v dd="${MANIFEST_DIR}/deps.txt" -v ff="${MANIFEST_DIR}/files.txt" -v dc="${MANIFEST_DIR}/dbdesc.txt" '
    function put(f,   l) { while ((getline l < f) > 0) print l; close(f) }
    $0 == "__DEPS__" { put(dd); next }
    $0 == "__FILES__" { put(ff); next }
    $0 == "__DB_DESC__" { put(dc); next }
    { print }' > "${MANIFEST_DIR}/+MANIFEST"

rm -f "${MANIFEST_DIR}"/deps.txt "${MANIFEST_DIR}"/files.txt "${MANIFEST_DIR}"/dbdesc.txt
echo "==> Creating FreeBSD pkg..."
pkg create -m "${MANIFEST_DIR}" -r "${STAGE_DIR}" -o "${OUT_DIR}"

# Rename pkg to include ABI suffix (e.g. karidns-1.0.0-FreeBSD-14-amd64.pkg / karidns-1.0.0-FreeBSD-15-amd64.pkg / karidns-1.0.0-FreeBSD-15-aarch64.pkg)
PKG_DEFAULT="${OUT_DIR}/${PKG_NAME}-${VERSION}.pkg"
PKG_TARGET="${OUT_DIR}/${PKG_NAME}-${VERSION}-${ABI_SUFFIX}.pkg"
if [ -f "$PKG_DEFAULT" ]; then
    mv "$PKG_DEFAULT" "$PKG_TARGET"
fi

echo "==> Successfully created FreeBSD package in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/${PKG_NAME}-${VERSION}"*.pkg*
