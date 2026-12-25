#!/bin/sh
# run_linux_pkg_owner_test.sh - who owns the files of the Linux packages: root, and nothing the group or others can write (release-build.yml).
#
#   sh tests/run_linux_pkg_owner_test.sh PACKAGE...        # .deb, .rpm, .tar.gz
#
# A package carries the owner of each file, and dpkg, rpm and tar run as root give the files that owner: a number of the build machine there is a user of the
# installing system, who could then change a program that root runs.  A .deb needs dpkg-deb, a .rpm needs rpm; a file that cannot be read is a failure.
set -u
[ $# -ge 1 ] || { echo "usage: run_linux_pkg_owner_test.sh PACKAGE..." >&2; exit 2; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_pkgown.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT TERM
FAILS=0; PASS=0
# list FILE: "MODE OWNER/GROUP NAME" for every file of the package, the numbers as the package holds them (rpm holds names)
list() {
    case $1 in
        *.deb) for part in --ctrl-tarfile --fsys-tarfile; do
                   dpkg-deb $part "$1" > "$T/part.tar" && tar --numeric-owner -tvf "$T/part.tar" || return 1
               done ;;
        *.tar.gz) tar --numeric-owner -tzvf "$1" > "$T/tgz" && awk '$2 !~ "/" { $2 = $3 "/" $4 } 1' "$T/tgz" ;;      # (bsdtar: the link count, then the two numbers)
        *.rpm) rpm -qp --qf '[%{FILEMODES:perms} %{FILEUSERNAME}/%{FILEGROUPNAME} %{FILENAMES}\n]' "$1" ;;
        *) echo "unknown kind of package" >&2; return 1 ;;
    esac
}
for p in "$@"; do
    if ! list "$p" > "$T/list" 2> "$T/err" || [ ! -s "$T/list" ]; then
        FAILS=$((FAILS + 1)); echo "  [FAIL] $p cannot be listed"; sed 's/^/         /' "$T/err" | head -5; continue
    fi
    case $p in *.rpm) want=root/root ;; *) want=0/0 ;; esac
    # (the mode of a symbolic link says nothing: it is lrwxrwxrwx)
    awk -v want="$want" '$2 != want || ($1 !~ /^l/ && (substr($1, 6, 1) == "w" || substr($1, 9, 1) == "w"))' "$T/list" > "$T/wrong"
    if [ -s "$T/wrong" ]; then
        FAILS=$((FAILS + 1)); echo "  [FAIL] ${p##*/}: $(wc -l < "$T/wrong") entries are not root's alone:"; sed 's/^/         /' "$T/wrong" | head -10
    else
        PASS=$((PASS + 1)); echo "  [ OK ] ${p##*/}: $(wc -l < "$T/list") entries, all of root, none that the group or others can write"
    fi
done
echo "=== run_linux_pkg_owner_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]
