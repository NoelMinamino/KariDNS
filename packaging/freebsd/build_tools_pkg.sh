#!/bin/sh
set -e

# build_tools_pkg.sh - Build the FreeBSD .pkg karidns-tools: karidns-zone and karicheck with their manual pages, and nothing else
# Usage: ./packaging/freebsd/build_tools_pkg.sh [--db sqlite3|postgresql|both] [--no-build] [version] [output_dir]
#
# For a host that runs karidns-webadmin but not the server: the two programs the service runs, without karidns, the loader, a service or node24.  --db
# decides which database drivers karidns-zone has, and so which packages it depends on (default both).
#
# The package provides karidns-zone and karicheck, as the server packages with a database do (karidns-sqlite3, karidns-postgresql, karidns-db), so it
# satisfies what karidns-webadmin requires.  Install one of the four: they hold the same two files, and `pkg add` refuses the second because of the
# overlap (no `conflicts` in the manifest, for the reason given in build_pkg.sh).  The plain karidns package holds karicheck, so it does not go with this one either.
# karicheck checks zone files and configurations; `karicheck db` runs karidns-dbloader, which is not in this package.
# --no-build packages the binaries that are already built in the tree.  Without it everything is rebuilt (`make clean`).

usage() {
    awk 'NR >= 4 && /^#/ { print; next } NR >= 4 { exit }' "$0" | sed 's/^# \{0,1\}//'
}

DB=both
BUILD=yes
while [ $# -gt 0 ]; do
    case "$1" in
        --db) [ $# -ge 2 ] || { echo "build_tools_pkg.sh: --db needs a value" >&2; exit 2; }; DB=$2; shift 2 ;;
        --db=*) DB="${1#--db=}"; shift ;;
        --no-build) BUILD=no; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) echo "build_tools_pkg.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
        *) break ;;
    esac
done
case "$DB" in
    sqlite3|postgresql) DRIVERS=$DB ;;
    both) DRIVERS="sqlite3 postgresql" ;;
    *) echo "build_tools_pkg.sh: --db must be sqlite3, postgresql or both" >&2; exit 2 ;;
esac

VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
. packaging/freebsd/pkg_files.sh

ARCH=$(pkg_abi)
ABI_SUFFIX=$(echo "$ARCH" | tr ':' '-')
PROGRAMS="karidns-zone karicheck"

if [ "$BUILD" = yes ]; then
    echo "==> Building ${PROGRAMS} for FreeBSD (${ARCH}, version ${VERSION}, drivers: ${DRIVERS})..."
    # --march=none: portable baseline ISA, not the build host CPU (as build_pkg.sh)
    ./configure --march=none --with-db-drivers="${DRIVERS}"
    make clean
    # shellcheck disable=SC2086
    make VERSION="${VERSION}" $PROGRAMS
fi
for b in $PROGRAMS; do
    [ -x "$b" ] || { echo "ERROR: $b is not built" >&2; exit 1; }
    # the package must link the OpenSSL of the base system: the one of the ports is no dependency of it (build_pkg.sh)
    if [ "${ALLOW_PORTS_OPENSSL:-0}" != 1 ] && ldd "$b" 2>/dev/null | grep -E 'lib(crypto|ssl)\.so' | grep -q '/usr/local/'; then
        echo "ERROR: $b links the ports OpenSSL: remove the openssl package (pkg delete openssl) and rebuild, or set ALLOW_PORTS_OPENSSL=1." >&2
        exit 1
    fi
done
GOT=$(./karidns-zone --version | sed -n 's/.*(drivers: \(.*\))$/\1/p' | tr -d ',')
if [ "$GOT" != "$DRIVERS" ]; then
    echo "ERROR: karidns-zone has the drivers '${GOT}', expected '${DRIVERS}'" >&2
    exit 1
fi

# The dependencies: every package that provides a library the two programs are linked against (libsqlite3, libpq, libidn2, ...), found on the build host.
# Only the libraries the programs name themselves: what those need is the business of their packages.
DEPS=""
# shellcheck disable=SC2086
for lib in $(readelf -d $PROGRAMS | sed -n 's/.*(NEEDED).*\[\(.*\)\].*/\1/p;s/.*NEEDED  *Shared library: \[\(.*\)\].*/\1/p' | sort -u); do
    # shellcheck disable=SC2086
    path=$(ldd $PROGRAMS 2>/dev/null | awk -v l="$lib" '$1 == l { print $3; exit }')
    case "$path" in
        /usr/local/*) ;;
        /*) continue ;;
        *) echo "ERROR: the library ${lib} is not found on this host" >&2; exit 1 ;;
    esac
    pkg=$(pkg which -q "$path") || { echo "ERROR: no package provides ${path}" >&2; exit 1; }
    name=$(pkg query '%n' "$pkg")
    case "$DEPS" in *"    ${name}: {"*) continue ;; esac
    DEPS="${DEPS}${DEPS:+,
}    ${name}: { origin: \"$(pkg query '%o' "$pkg")\", version: \"$(pkg query '%v' "$pkg")\" }"
    echo "==> ${lib}: depends on ${pkg}"
done

STAGE_DIR="$(mktemp -d -t karidns-tools-stage)"
MANIFEST_DIR="$(mktemp -d -t karidns-tools-manifest)"
trap 'rm -rf "${STAGE_DIR}" "${MANIFEST_DIR}"' EXIT
mkdir -p "${OUT_DIR}"
echo "==> Staging (DESTDIR=${STAGE_DIR})..."
# (the installer behind `make install`; the Makefile has no target for these four files alone: install-server and install-db bring the server and the loader)
MANCOMPRESS=yes sh packaging/install.sh install "${STAGE_DIR}" \
    0555:karidns-zone:/usr/local/bin/karidns-zone 0555:karicheck:/usr/local/bin/karicheck \
    man:man/karidns-zone.8:/usr/local/share/man/man8/karidns-zone.8 man:man/karicheck.8:/usr/local/share/man/man8/karicheck.8

echo "==> Generating +MANIFEST..."
FILES=$(pkg_files "${STAGE_DIR}")
cat > "${MANIFEST_DIR}/+MANIFEST" <<EOM
name: "karidns-tools"
version: "${VERSION}"
origin: "dns/karidns-tools"
comment: "Zone database and configuration tools of KariDNS, without the server"
arch: "${ARCH}"
www: "https://github.com/NoelMinamino/KariDNS"
maintainer: "NoelMinamino@users.noreply.github.com"
prefix: "/usr/local"
licenselogic: "single"
licenses: [ "MIT" ]
desc: <<EOD
karidns-zone (import, export and change of the zones in a PowerDNS database; driver(s): ${DRIVERS}) and karicheck (the check of zone files and
configurations; karicheck db needs karidns-dbloader, which is not in this package) of KariDNS, for a host without the server: karidns-webadmin needs both
programs. It cannot be installed beside a server package (karidns, karidns-sqlite3, karidns-postgresql, karidns-db): they hold the same files.
EOD
categories: [ "dns", "net", "sysutils" ]
provides: [ "karidns-zone", "karicheck" ]
deps: {
${DEPS}
}
files: {
${FILES}
}
EOM
echo "==> Creating FreeBSD pkg..."
pkg create -m "${MANIFEST_DIR}" -r "${STAGE_DIR}" -o "${OUT_DIR}"
if [ -f "${OUT_DIR}/karidns-tools-${VERSION}.pkg" ]; then
    mv "${OUT_DIR}/karidns-tools-${VERSION}.pkg" "${OUT_DIR}/karidns-tools-${VERSION}-${ABI_SUFFIX}.pkg"
fi
echo "==> Successfully created FreeBSD package in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/karidns-tools-${VERSION}"*.pkg*
