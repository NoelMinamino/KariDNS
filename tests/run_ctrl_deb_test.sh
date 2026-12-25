#!/bin/sh
# run_ctrl_deb_test.sh - the Debian package karidns-ctrl (packaging/linux/build_ctrl_deb.sh): what is in it, and that it is installed, works and goes again.
#
#   KARIDNS_DEB_TEST=1 sh tests/run_ctrl_deb_test.sh DIR      # as root; DIR holds the .deb
#
# It changes the packages of the system it runs in: only in a throw-away one (a container: tests/run_ctrl_deb_container.sh; a chroot), when KARIDNS_DEB_TEST=1 says so.
# Where the archive has OpenSSL 3.5 (Debian 13, Ubuntu 26.04) the program has to pass its self-test there.  A handshake is sent to a port of this host on which
# nobody answers, as a user without rights.  Ubuntu 24.04 has 3.0: apt has to refuse the package, and the program, taken out of it, has to say what is missing.
# (No server: that is for FreeBSD.  tests/run_ctrl_test.sh is the test of both sides.)
set -u
{ [ "${KARIDNS_DEB_TEST:-}" = 1 ] && [ "$(id -u)" = 0 ]; } || { echo "SKIP: only as root in a throw-away Ubuntu or Debian system (KARIDNS_DEB_TEST=1)"; exit 0; }
[ $# -eq 1 ] || { echo "usage: run_ctrl_deb_test.sh DIR" >&2; exit 2; }
umask 022
export DEBIAN_FRONTEND=noninteractive
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; if [ $# -ge 2 ]; then printf '%s\n' "$2" | sed 's/^/         /' | head -30; fi; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', wanted '$3')"; fi; }
has() { if printf '%s\n' "$2" | grep -Eq -- "$3"; then ok "$1"; else bad "$1 (no /$3/)" "$2"; fi; }
done_() { echo; echo "=== run_ctrl_deb_test: $FAILS failed, $PASS passed ==="; [ "$FAILS" = 0 ]; exit $?; }
DEB=$(ls "$1"/karidns-ctrl_*_"$(dpkg --print-architecture)".deb 2> /dev/null | head -1)
[ -n "$DEB" ] || { bad "the package for $(dpkg --print-architecture) is not in $1"; done_; }
DEB=$(cd "$(dirname "$DEB")" && pwd)/$(basename "$DEB")
T=$(mktemp -d /tmp/karidns_ctrl_deb.XXXXXX) || exit 1
trap 'rm -rf "$T"' EXIT
trap 'exit 130' INT TERM
chmod 755 "$T"; mkdir "$T/x" "$T/home"; chown 65534:65534 "$T/home"
apti() { apt-get -o Acquire::Retries=3 install -y --no-install-recommends "$@"; }
as() { (cd / && setpriv --reuid=65534 --regid=65534 --clear-groups env HOME="$T/home" "$@"); }

echo "-- the package"
D=$(dpkg-deb -f "$DEB" Depends)
has "it depends on libssl3t64 (>= 3.5) and libc6" "$D" '^libc6 \([^)]*\), libssl3t64 \(>= 3\.5\)$'
dpkg-deb -x "$DEB" "$T/x"
same "the program, its page, the documents" "$(cd "$T/x" && find . ! -type d | LC_ALL=C sort | tr '\n' ' ')" \
    "./usr/bin/karidns-ctrl ./usr/share/doc/karidns-ctrl/changelog.gz ./usr/share/doc/karidns-ctrl/copyright ./usr/share/man/man8/karidns-ctrl.8.gz "
same "every file belongs to root, and nobody else can write it" "$(dpkg-deb -c "$DEB" | grep -cvE '^[-d]rw[x-]r-[x-]r-[x-] root/root ')" 0
same "no script of the package runs as root" "$(dpkg-deb --ctrl-tarfile "$DEB" | tar -tf - | grep -cE '(pre|post)(inst|rm)')" 0
has "the manual page" "$(gzip -dc "$T/x/usr/share/man/man8/karidns-ctrl.8.gz" 2>&1 | head -40)" '^\.TH KARIDNS.*CTRL 8'

HAVE=$(apt-cache policy libssl3t64 2> /dev/null | sed -n 's/^  Candidate: //p')
if ! dpkg --compare-versions "${HAVE:-0}" ge 3.5; then
    echo "-- a system without OpenSSL 3.5 (libssl3t64 ${HAVE:-is not there})"
    if apti "$DEB" > "$T/apt.out" 2>&1; then bad "apt-get installs it"; else has "apt-get refuses it and names the reason" "$(cat "$T/apt.out")" 'libssl3t64 \(>= 3\.5\)'; fi
    same "...nothing is installed" "$(dpkg-query -W -f '${db:Status-Status}' karidns-ctrl 2> /dev/null | grep -c '^installed')" 0
    apti libssl3t64 > "$T/apt.out" 2>&1 || bad "libssl3t64" "$(tail -5 "$T/apt.out")"
    R=$("$T/x/usr/bin/karidns-ctrl" --self-test 2>&1); RC=$?
    has "the program says what is missing (status $RC)" "$RC $R" '^[1-9].*OpenSSL 3\.5 or later is needed'
    done_
fi

echo "-- the installation (libssl3t64 $HAVE)"
if apti "$DEB" > "$T/apt.out" 2>&1; then ok "apt-get install"; else bad "apt-get install" "$(tail -15 "$T/apt.out")"; done_; fi
has "--version: that of the package, and OpenSSL 3.5 or later" "$(karidns-ctrl --version)" "^karidns-ctrl $(dpkg-deb -f "$DEB" Version), OpenSSL (3\\.([5-9]|[1-9][0-9])|[4-9])"
R=$(as karidns-ctrl --self-test 2>&1); same "--self-test: every algorithm" "$? ${R%%:*}" "0 self-test passed"
R=$(as karidns-ctrl keygen --name web1 --pubkey-out "$T/home/k.pub" 2>&1); RC=$?
F=$(printf '%s\n' "$R" | sed -n 's/.*--expect-fingerprint \([0-9a-f]\{32\}\)$/\1/p')
has "keygen makes the key of this host" "$RC $F" '^0 [0-9a-f]{32}$'
same "...which only its user can read" "$(stat -c '%a' "$T/home/.karidns-ctrl") $(stat -c '%a' "$T/home/.karidns-ctrl/client.key")" "700 600"
same "...and keeps it" "$(as karidns-ctrl keygen --name web1 2>&1 | grep -c "$F")" "$(printf '%s\n' "$R" | grep -c "$F")"
R=$(as karidns-ctrl serve 2>&1); has "serve is not for this system" "$? $R" '^2 .*runs on FreeBSD only'
R=$(echo '{"id":"1","op":"hello"}' | as karidns-ctrl call --server nobody 2>&1); has "a server that is not known: status 2" "$? $R" '^2 '
# a handshake on the wire: a server that is not there, with a key that is one (made here in another directory)
as karidns-ctrl keygen --name other --state-dir "$T/home/other" --pubkey-out "$T/home/other.pub" > /dev/null 2>&1
printf '{"v":1,"name":"ns1","addr":"127.0.0.1:9","pk":"%s","locator":"00112233445566778899aabbccddeeff","key_fpr":"%s","approved":true}' "$(base64 -w 0 "$T/home/other.pub")" "$F" > "$T/profile"
R=$(echo '{"id":"1","op":"hello"}' | as karidns-ctrl call --profile-fd 7 --timeout 3 7< "$T/profile" 2>&1); RC=$?
has "a handshake is made and sent, and nobody answers: status 9" "$RC $(printf '%s' "$R" | tr '\n' ' ')" '^9 .*"no-answer"'

echo "-- again, and gone"
if apti --reinstall "$DEB" > "$T/apt.out" 2>&1; then ok "the same package over it"; else bad "the same package over it" "$(tail -15 "$T/apt.out")"; fi
if apt-get purge -y karidns-ctrl > "$T/apt.out" 2>&1; then ok "apt-get purge"; else bad "apt-get purge" "$(tail -15 "$T/apt.out")"; fi
same "...nothing of it is left" "$(ls -d /usr/bin/karidns-ctrl /usr/share/man/man8/karidns-ctrl.8.gz /usr/share/doc/karidns-ctrl 2> /dev/null | wc -l)" 0
same "...and the key of the user stays" "$(ls "$T/home/.karidns-ctrl/client.key" 2> /dev/null | wc -l)" 1
done_
