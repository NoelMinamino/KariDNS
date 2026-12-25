#!/bin/sh
# collect-release-assets.sh ART OUT VERSION - gather the files of a release and check them.  ART holds one directory per artifact of the build
# (actions/download-artifact), OUT (empty or new) gets the files to publish.  release-build.yml runs it at the end of every build, release.yml
# before the draft is made.  docs/RELEASING.md.
#
# It fails when two artifacts hold a file of one name, when a file of the list below is missing or a file not on the list is there, when a file does
# not pass the check of its kind, or when a tool for a check is not installed.  The files of the macOS 26 job are left out.
#
#   .tar.gz  gzip -t with no warning, and tar reads the list      .deb  tar reads the lists of the control and the data archive
#   .pkg     zstd -t, and tar reads the list                      .rpm  rpm -K --nosignature (the digests in the file)
#   .zip     unzip -t                                             .dmg  the SHA-256 that the macOS job wrote after hdiutil verify
#
# The macOS tarballs of 0.1.0 to 0.7.1 were now and then a mixture of two files (docs/RELEASING.md): their checksums were right, the archives were not.
set -u
USAGE='usage: collect-release-assets.sh ART OUT VERSION'
ART=${1:?$USAGE}; OUT=${2:?$USAGE}; V=${3:?$USAGE}; V=${V#v}
FAILS=0
bad() { echo "::error::$*"; FAILS=$((FAILS + 1)); }
for t in gzip tar zstd unzip dpkg-deb rpm sha256sum; do
    command -v "$t" > /dev/null 2>&1 || bad "$t is not installed: the files cannot be checked"
done
[ "$FAILS" -eq 0 ] || exit 1
mkdir -p "$OUT" || exit 1
[ -z "$(ls -A "$OUT")" ] || { bad "$OUT is not empty"; exit 1; }
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT

DMG_SUM=""
for d in "$ART"/*/; do
    case $d in */macos-macos-26-packages/) continue ;; esac      # the files of macOS 15 are published: they run on 15 and newer, those of 26 on 26 only
    for f in "$d"*; do
        [ -f "$f" ] || continue
        b=${f##*/}
        case $b in
            *.dmg.sha256) [ -z "$DMG_SUM" ] || bad "two artifacts hold $b"; DMG_SUM=$f; continue ;;      # (read below, not published)
        esac
        if [ -e "$OUT/$b" ]; then bad "two artifacts hold $b"; continue; fi
        cp "$f" "$OUT/$b" || bad "cannot copy $b"
    done
done

set -- "dag_${V}_amd64.deb" "dag_${V}_arm64.deb" "dag-$V-*.x86_64.rpm" "dag-$V-*.aarch64.rpm" "dag-$V-linux-x86_64.tar.gz" "dag-$V-linux-aarch64.tar.gz" \
    "dag-$V-macos-arm64.tar.gz" "dag-$V-macos-arm64.dmg" "dag-$V-windows-x86_64.zip"
for a in amd64 arm64; do set -- "$@" "karidns-tools_${V}_$a.deb" "karidns-webadmin_${V}_$a.deb" "karidns-ctrl_${V}_$a.deb"; done
for r in 14 15; do
    for p in karidns karidns-db karidns-sqlite3 karidns-postgresql karidns-signer karidns-webadmin karidns-tools karidns-ctrl; do set -- "$@" "$p-$V-FreeBSD-$r-amd64.pkg"; done
done
: > "$TMP/listed"
for k in "$@"; do
    n=0
    for f in "$OUT"/*; do
        # shellcheck disable=SC2254
        case ${f##*/} in $k) [ -f "$f" ] && { n=$((n + 1)); echo "${f##*/}" >> "$TMP/listed"; } ;; esac
    done
    [ "$n" -eq 1 ] || bad "$n files $k, not 1"
done

for f in "$OUT"/*; do
    [ -f "$f" ] || continue
    b=${f##*/}
    grep -qxF -- "$b" "$TMP/listed" || bad "$b is not a file of the list"
    case $b in
        *.tar.gz) e=$(gzip -t "$f" 2>&1) && [ -z "$e" ] && tar -tzf "$f" > /dev/null || bad "$b is damaged: $e" ;;      # (gzip only warns of octets after the end)
        *.pkg) zstd -tq "$f" && zstd -dcq "$f" | tar -tPf - > /dev/null || bad "$b is damaged" ;;      # (-P: the names in a .pkg are absolute)
        *.rpm) rpm -K --nosignature "$f" > "$TMP/rpm" 2>&1 || bad "$b is damaged: $(cat "$TMP/rpm")" ;;
        *.zip) unzip -tq "$f" > /dev/null || bad "$b is damaged" ;;
        *.deb)
            { dpkg-deb --ctrl-tarfile "$f" > "$TMP/tar" && tar -tf "$TMP/tar" > /dev/null &&
              dpkg-deb --fsys-tarfile "$f" > "$TMP/tar" && tar -tf "$TMP/tar" > /dev/null; } || bad "$b is damaged" ;;
        *.dmg)
            if [ -z "$DMG_SUM" ]; then bad "$b: the macOS job left no $b.sha256"
            elif [ "${DMG_SUM##*/}" != "$b.sha256" ]; then bad "$b: the checksum file is ${DMG_SUM##*/}"
            else
                want=$(tr -d ' \r\n' < "$DMG_SUM"); got=$(sha256sum < "$f"); got=${got%% *}
                [ -n "$want" ] && [ "$got" = "$want" ] || bad "$b is not the file that hdiutil verified (SHA-256 $got, not '$want')"
            fi ;;
        *) bad "$b: no check for this kind of file" ;;
    esac
done
[ "$FAILS" -eq 0 ] && echo "collect-release-assets: $(ls "$OUT" | wc -l | tr -d ' ') files of $V, all listed ones and each checked"
[ "$FAILS" -eq 0 ]
