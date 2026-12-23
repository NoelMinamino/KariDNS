#!/bin/sh
set -e

# build_webadmin_deb.sh - Build the two Debian packages of a WebAdmin host: karidns-tools and karidns-webadmin (docs/distribution.md, 3.4)
# Usage: ./packaging/linux/build_webadmin_deb.sh [--no-build] [version] [output_dir]
#
# karidns-tools      karidns-zone (drivers sqlite3 and postgresql) and karicheck with their manual pages, and the SQL files of the database.  The libraries
#                    it depends on are found by dpkg-shlibdeps, so the packages are for the release they are built on (Ubuntu 24.04) and newer ones; the
#                    supported ones are Ubuntu 24.04, Ubuntu 26.04 and Debian 13 (docs/distribution.md 3.4).
# karidns-webadmin   the program with its one npm dependency (pg), the wrapper, the systemd unit, the configuration and the manuals.  It depends on
#                    karidns-tools of the same version or newer and on nodejs (>= 22.13), which Ubuntu 24.04 and Debian 13 do not have; Node.js is not in the package.
#
# The server is not here: it runs on FreeBSD only.  The build host needs a C compiler, make, pkg-config, dpkg-dev, libssl-dev, zlib1g-dev, libidn2-dev,
# libsqlite3-dev, libpq-dev, perl and npm.  Nothing is installed on it and root is not needed.
# --no-build packages the binaries that are already built in the tree (with the options of ./configure below).  Without it everything is rebuilt (`make clean`).

BUILD=yes
while [ $# -gt 0 ]; do
    case "$1" in
        --no-build) BUILD=no; shift ;;
        -h|--help) awk 'NR >= 4 && /^#/ { print; next } NR >= 4 { exit }' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "build_webadmin_deb.sh: unknown option $1" >&2; exit 2 ;;
        *) break ;;
    esac
done
VERSION_ARG="${1:-}"; . packaging/version.sh   # the file VERSION when no number is given
OUT_DIR="${2:-./dist}"
umask 022                                      # (Ubuntu gives people 0002: the directories of the packages would be writable by the group)
for c in dpkg-deb dpkg-shlibdeps npm; do command -v "$c" >/dev/null || { echo "ERROR: $c is not installed" >&2; exit 1; }; done
ARCH=$(dpkg --print-architecture)
# the time in the packages is that of the commit (of the file VERSION without git), so that the same tree gives the same packages: dpkg-deb gives no file a later one
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || stat -c %Y VERSION)}
export SOURCE_DATE_EPOCH
DRIVERS="sqlite3 postgresql"
PROGRAMS="karidns-zone karicheck"

if [ "$BUILD" = yes ]; then
    echo "==> Building ${PROGRAMS} for ${ARCH}, version ${VERSION}, drivers: ${DRIVERS}..."
    # --march=none: portable baseline ISA, not the build host CPU
    ./configure --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/libexec --march=none --with-db-drivers="${DRIVERS}" --with-idn2=yes
    make clean
    # shellcheck disable=SC2086
    make -j"${JOBS:-2}" VERSION="${VERSION}" $PROGRAMS
fi
GOT=$(./karidns-zone --version | sed -n 's/.*(drivers: \(.*\))$/\1/p' | tr -d ',')
[ "$GOT" = "$DRIVERS" ] || { echo "ERROR: karidns-zone has the drivers '${GOT}', expected '${DRIVERS}'" >&2; exit 1; }
grep -q '/etc/karidns.conf' karidns-zone && ! grep -q '/usr/local/etc' karidns-zone || { echo "ERROR: karidns-zone was not built with --sysconfdir=/etc" >&2; exit 1; }
(cd webadmin && npm ci --omit=dev --ignore-scripts) || { echo "ERROR: npm ci in webadmin/ failed" >&2; exit 1; }

W=$(mktemp -d "${TMPDIR:-/tmp}/karidns-deb.XXXXXX")
trap 'rm -rf "$W"' EXIT
mkdir -p "${OUT_DIR}"
L=packaging/linux/webadmin

# stage DIR TARGET...: make TARGET... with the paths of Debian (every directory is given: they are ?= in the Makefile)
stage() {
    _d=$1; _doc=$2; shift 2
    make DESTDIR="$_d" PREFIX=/usr SYSCONFDIR=/etc LIBEXECDIR=/usr/lib BINDIR=/usr/bin SBINDIR=/usr/sbin DATADIR=/usr/share/karidns DOCDIR="$_doc" \
        MANDIR=/usr/share/man BINMODE=0755 MANCOMPRESS=yes DB_DRIVERS="${DRIVERS}" "$@"
}
# finish PACKAGE FIELDS: the documents every package has, the control files, the package.  The description is standard input.
finish() {
    _p=$1; _d=$W/debian/$1
    install -D -m 0644 LICENSE "$_d/usr/share/doc/$_p/copyright"
    printf '%s (%s) unstable; urgency=medium\n\n  * The changes are in CHANGES.md of the source repository.\n\n -- Noel Minamino <NoelMinamino@users.noreply.github.com>  %s\n' \
        "$_p" "$VERSION" "$(date -u -R -d "@$SOURCE_DATE_EPOCH")" | gzip -9n > "$W/changelog.gz"
    install -m 0644 "$W/changelog.gz" "$_d/usr/share/doc/$_p/changelog.gz"
    find "$_d" -type f -perm 0444 -exec chmod 0644 {} +
    (cd "$_d" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum) > "$W/md5sums"
    install -D -m 0644 "$W/md5sums" "$_d/DEBIAN/md5sums"
    {
        printf 'Package: %s\nVersion: %s\nArchitecture: %s\nSection: net\nPriority: optional\n' "$_p" "$VERSION" "$ARCH"
        printf 'Installed-Size: %s\nMaintainer: Noel Minamino <NoelMinamino@users.noreply.github.com>\nHomepage: https://github.com/NoelMinamino/KariDNS\n' "$(du -sk --exclude=DEBIAN "$_d" | cut -f1)"
        printf '%s\n' "$2"
        cat
    } > "$_d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$_d" "${OUT_DIR}/${_p}_${VERSION}_${ARCH}.deb"
}

echo "==> karidns-tools..."
T=$W/debian/karidns-tools
stage "$T" /usr/share/doc/karidns-tools install-db-sql
MANCOMPRESS=yes sh packaging/install.sh install "$T" 0755:karidns-zone:/usr/bin/karidns-zone 0755:karicheck:/usr/bin/karicheck \
    man:man/karidns-zone.8:/usr/share/man/man8/karidns-zone.8 man:man/karicheck.8:/usr/share/man/man8/karicheck.8
strip --strip-unneeded "$T/usr/bin/karidns-zone" "$T/usr/bin/karicheck"
mkdir -p "$T/DEBIAN"      # (dpkg-shlibdeps knows the package by it)
printf 'Source: karidns\n\nPackage: karidns-tools\nArchitecture: any\n' > "$W/debian/control"      # (dpkg-shlibdeps reads one; it writes nothing with -O)
DEPS=$(cd "$W" && dpkg-shlibdeps -O debian/karidns-tools/usr/bin/karidns-zone debian/karidns-tools/usr/bin/karicheck | sed -n 's/^shlibs:Depends=//p')
[ -n "$DEPS" ] || { echo "ERROR: dpkg-shlibdeps found no dependency" >&2; exit 1; }
finish karidns-tools "Depends: ${DEPS}
Suggests: sqlite3, postgresql-client" <<'EOD'
Description: zone database and configuration tools of KariDNS, without the server
 karidns-zone imports, exports and changes the zones of a PowerDNS database
 (SQLite3 or PostgreSQL); karicheck checks zone files and configurations of
 the DNS server KariDNS. karidns-webadmin runs both. The SQL files of the
 database are in /usr/share/karidns/db.
 .
 The server runs on FreeBSD only, and so does "karicheck db", which needs its
 database loader.
EOD

echo "==> karidns-webadmin..."
A=$W/debian/karidns-webadmin
stage "$A" /usr/share/doc/karidns-webadmin install-webadmin-program install-man-webadmin install-docs-webadmin
install -D -m 0755 $L/karidns-webadmin "$A/usr/sbin/karidns-webadmin"
install -D -m 0644 $L/karidns-webadmin.service "$A/usr/lib/systemd/system/karidns-webadmin.service"
# the configuration: the sample of the repository with the paths of this package; the log goes to the journal through standard error
install -d "$A/etc/karidns"
sed -e 's#/usr/local/etc/karidns#/etc/karidns#g' -e 's#/usr/local/bin/#/usr/bin/#g' -e 's#/usr/local/libexec/#/usr/lib/#g' \
    -e 's#/var/db/karidns-webadmin#/var/lib/karidns-webadmin#g' -e 's#/var/db/karidns/#/var/lib/karidns-webadmin/#g' \
    -e 's#^\# \(.*\)  Copy this file to /etc/karidns/karidns-webadmin.conf and edit it\.#\# \1  Edit it, then: systemctl enable --now karidns-webadmin#' \
    -e 's#^\# Check it with:.*#\# Check it with:  sudo -u karidns-webadmin karidns-webadmin --check#' \
    -e 's#^\# stderr, or a syslog facility.*#&  stderr is the journal (journalctl -u karidns-webadmin).#' -e 's#^log = daemon$#log = stderr#' \
    karidns-webadmin.conf.sample > "$A/etc/karidns/karidns-webadmin.conf"
chmod 0644 "$A/etc/karidns/karidns-webadmin.conf"
if grep -nE '/usr/local|/var/db|^log = daemon|Copy this file' "$A/etc/karidns/karidns-webadmin.conf"; then echo "ERROR: the configuration still has what belongs to FreeBSD" >&2; exit 1; fi
mkdir -p "$A/DEBIAN"
echo /etc/karidns/karidns-webadmin.conf > "$A/DEBIAN/conffiles"; chmod 0644 "$A/DEBIAN/conffiles"
for s in postinst prerm postrm; do install -m 0755 "$L/$s" "$A/DEBIAN/$s"; done
finish karidns-webadmin "Depends: karidns-tools (>= ${VERSION}), nodejs (>= 22.13), adduser
Suggests: nginx, postgresql-client, sqlite3" <<'EOD'
Description: HTTP API and web interface for the zones of a KariDNS database
 Logins with TOTP or an OpenID Connect provider, users, groups and grants, the
 zones and their records, zone versions and rollback, and templates, for a
 PostgreSQL or SQLite3 database that KariDNS servers (on FreeBSD) serve.
 .
 It needs Node.js 22.13 or newer. Ubuntu 26.04 has it. Ubuntu 24.04 (18) and
 Debian 13 (20) do not: first install nodejs from NodeSource, or make a package
 of the official tarball (the manual page karidns-webadmin(8), "DEBIAN AND
 UBUNTU"). The service is not started before /etc/karidns/karidns-webadmin.conf
 is written.
EOD
echo "==> Successfully created Debian packages in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"/karidns-tools_"${VERSION}"_*.deb "${OUT_DIR}"/karidns-webadmin_"${VERSION}"_*.deb
