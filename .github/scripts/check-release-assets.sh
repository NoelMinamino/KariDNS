#!/bin/sh
# check-release-assets.sh DIR - every file of a release can be read to its end, and none is missing (release.yml, before the draft is made).
#
# The macOS tarballs of 0.1.0 to 0.7.1 were now and then a mixture of two files (docs/RELEASING.md): their checksums were right, the archives were not.
set -u
D=${1:?usage: check-release-assets.sh DIR}
FAILS=0
bad() { echo "::error::$*"; FAILS=$((FAILS + 1)); }
for k in 'dag_*_amd64.deb' 'dag_*_arm64.deb' 'dag-*.x86_64.rpm' 'dag-*.aarch64.rpm' 'dag-*-linux-x86_64.tar.gz' 'dag-*-linux-aarch64.tar.gz' 'dag-*-macos-arm64.tar.gz' \
    'dag-*-macos-arm64.dmg' 'dag-*-windows-x86_64.zip' 'karidns-[0-9]*-FreeBSD-14-amd64.pkg' 'karidns-[0-9]*-FreeBSD-15-amd64.pkg'; do
    # shellcheck disable=SC2086
    n=$(cd "$D" && ls -d $k 2>/dev/null | wc -l)
    [ "$n" -eq 1 ] || bad "$n files $k, not 1"
done
for f in "$D"/*; do
    case $f in
        *.tar.gz) e=$(gzip -t "$f" 2>&1) && [ -z "$e" ] && tar -tzf "$f" > /dev/null || bad "${f##*/} is damaged: $e" ;;      # (gzip only warns of octets after the end)
        *.zip) unzip -tq "$f" > /dev/null || bad "${f##*/} is damaged" ;;
        *.deb) dpkg-deb --fsys-tarfile "$f" | tar -tf - > /dev/null || bad "${f##*/} is damaged" ;;
        *.dmg) [ "$(tail -c 512 "$f" | head -c 4)" = koly ] || bad "${f##*/} has no end block" ;;
        *) [ -s "$f" ] || bad "${f##*/} is empty" ;;
    esac
done
[ "$FAILS" -eq 0 ] && echo "check-release-assets: $(ls "$D" | wc -l) files, all whole"
[ "$FAILS" -eq 0 ]
