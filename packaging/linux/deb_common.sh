# deb_common.sh - what build_webadmin_deb.sh and build_ctrl_deb.sh share; read with `.` after VERSION and OUT_DIR are set.  It makes the work directory $W, which goes at the end.
umask 022                                      # (Ubuntu gives people 0002: the directories of the packages would be writable by the group)
for c in dpkg-deb dpkg-shlibdeps; do command -v "$c" >/dev/null || { echo "ERROR: $c is not installed" >&2; exit 1; }; done
ARCH=$(dpkg --print-architecture)
# the time in the packages is that of the commit (of the file VERSION without git), so that the same tree gives the same packages: dpkg-deb gives no file a later one
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || stat -c %Y VERSION)}
export SOURCE_DATE_EPOCH
W=$(mktemp -d "${TMPDIR:-/tmp}/karidns-deb.XXXXXX") || exit 1
trap 'rm -rf "$W"' EXIT
mkdir -p "${OUT_DIR}"

# depends PACKAGE PROGRAM...: the libraries that the staged programs need, as dpkg-shlibdeps finds them
depends() {
    _p=$1; shift
    mkdir -p "$W/debian/$_p/DEBIAN"            # (dpkg-shlibdeps knows the package by it)
    printf 'Source: karidns\n\nPackage: %s\nArchitecture: any\n' "$_p" > "$W/debian/control"      # (it reads one; it writes nothing with -O)
    for _f in "$@"; do set -- "$@" "debian/$_p$_f"; shift; done
    _d=$(cd "$W" && dpkg-shlibdeps -O "$@" | sed -n 's/^shlibs:Depends=//p')
    [ -n "$_d" ] || { echo "ERROR: dpkg-shlibdeps found no dependency" >&2; return 1; }
    echo "$_d"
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
