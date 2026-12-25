#!/bin/sh
set -e

# build_ctrl_deb.sh - Build the Debian package karidns-ctrl: the client of the remote control channel (docs/distribution.md, 3.5)
# Usage: ./packaging/linux/build_ctrl_deb.sh [--no-build] [version] [output_dir]
#
# It holds the client commands of karidns-ctrl and the manual page.  The processes of a server (`serve`, karidns-ctrl-tx) are for FreeBSD.
#
# karidns-ctrl needs an OpenSSL with ML-KEM and ML-DSA, 3.5 or later: Debian 13 and Ubuntu 26.04 have it, Ubuntu 24.04 does not.  It asks for the algorithms at
# run time and links with 3.0 too, so it is built on Ubuntu 24.04 like the other packages (one file for all the systems; the C library is then old enough), and
# the dependency on libssl3t64 is written here: dpkg-shlibdeps cannot know it.  apt refuses the package on Ubuntu 24.04.
#
# The build host needs a C compiler, make, pkg-config, dpkg-dev, libssl-dev, zlib1g-dev and perl.  Nothing is installed on it and root is not needed.
# --no-build packages the karidns-ctrl that is in the tree.  Without it everything is rebuilt (`make clean`).

BUILD=yes
while [ $# -gt 0 ]; do
    case "$1" in
        --no-build) BUILD=no; shift ;;
        -h|--help) awk 'NR >= 4 && /^#/ { print; next } NR >= 4 { exit }' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "build_ctrl_deb.sh: unknown option $1" >&2; exit 2 ;;
        *) break ;;
    esac
done
VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
. packaging/linux/deb_common.sh

if [ "$BUILD" = yes ]; then
    echo "==> Building karidns-ctrl for ${ARCH}, version ${VERSION}..."
    # --march=none: portable baseline ISA, not the build host CPU
    ./configure --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/libexec --march=none --with-db-drivers=none
    make clean
    make -j"${JOBS:-2}" VERSION="${VERSION}" karidns-ctrl
fi
# (without --no-build in the version of the package; the libcrypto of the system, not one that CTRL_OPENSSL names)
GOT=$(./karidns-ctrl --version | sed 's/^karidns-ctrl \([^,]*\),.*/\1/')
[ "$GOT" = "$VERSION" ] || { echo "ERROR: karidns-ctrl is of version '${GOT}', the package of ${VERSION}" >&2; exit 1; }
if readelf -d karidns-ctrl | grep -qE 'R(UN)?PATH'; then echo "ERROR: karidns-ctrl was built with CTRL_OPENSSL: it would look for libcrypto on the build host" >&2; exit 1; fi

D=$W/debian/karidns-ctrl
MANCOMPRESS=yes sh packaging/install.sh install "$D" 0755:karidns-ctrl:/usr/bin/karidns-ctrl man:man/karidns-ctrl.8:/usr/share/man/man8/karidns-ctrl.8
strip --strip-unneeded "$D/usr/bin/karidns-ctrl"
DEPS=$(depends karidns-ctrl /usr/bin/karidns-ctrl | sed 's/libssl3t64\( ([^)]*)\)\{0,1\}/libssl3t64 (>= 3.5)/')
case $DEPS in *'libssl3t64 (>= 3.5)'*) ;; *) echo "ERROR: the dependency on libssl3t64 is not in '${DEPS}'" >&2; exit 1 ;; esac
finish karidns-ctrl "Depends: ${DEPS}" <<'EOD'
Description: remote control of KariDNS servers, the client
 karidns-ctrl controls KariDNS servers (on FreeBSD) from another host, over
 UDP. The keys are post-quantum: ML-DSA-87 signatures, and a key exchange of
 ML-KEM-1024 and P-384 together. Root on the server lets each host in once and
 decides what it may do. karidns-webadmin runs it when it manages several
 servers without a database.
 .
 It needs OpenSSL 3.5 or later, which Debian 13 and Ubuntu 26.04 have. The part
 for a server is in the FreeBSD package of this name.
EOD
echo "==> Successfully created the Debian package in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"/karidns-ctrl_"${VERSION}"_*.deb
