#!/bin/sh
# run_upgrade_conf_test.sh - configurations of 0.7 through karicheck of this tree: what docs/UPGRADING.md and CHANGES.md say happens to them.
#
# Needs ./karicheck only.  With KARI_OLD_TREE=/path (a built tree of the previous release) every case is also given to its karicheck, which must
# accept it: each is a configuration an operator can be running at the time of the upgrade.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
KC=${KARICHECK:-$ROOT/karicheck}
OLD=${KARI_OLD_TREE:-}
[ -x "$KC" ] || { echo "SKIP: $KC is not built"; exit 0; }
[ -z "$OLD" ] || [ -x "$OLD/karicheck" ] || { echo "SKIP: $OLD/karicheck is not built"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_upg_c.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
trap "exit 130" INT TERM

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 30\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' > "$T/z.zone"
printf '#!/bin/sh\ncat > /dev/null\n' > "$T/prog.sh"; chmod 755 "$T/prog.sh"
KEY='key "k" { algorithm hmac-sha256; secret "dXBncmFkZXVwZ3JhZGV1cGdyYWRldXBncmFkZXVwZ3I="; };'
O="directory \"$T\"; listen-on port 5353 { 127.0.0.1; };"
zone() { echo "zone \"a.test\" { type primary; file \"z.zone\"; $1 };"; }

# t LABEL STATUS PATTERN TEXT : karicheck of this tree ends with STATUS; its output has PATTERN (empty: no [ERROR] and no [WARNING] line)
t() {
    printf '%s\n' "$4" > "$T/k.conf"
    if [ -n "$OLD" ]; then
        _o=$("$OLD/karicheck" conf "$T/k.conf" 2>&1) || { bad "$1: the previous release refuses it" "$_o"; return; }
    fi
    _o=$("$KC" conf "$T/k.conf" 2>&1); _s=$?
    if [ "$_s" != "$2" ]; then bad "$1: exit status $_s, expected $2" "$_o"; return; fi
    if [ -n "$3" ]; then printf '%s\n' "$_o" | grep -q -- "$3" || { bad "$1: no line with '$3'" "$_o"; return; }
    else printf '%s\n' "$_o" | grep -qE '\[(ERROR|WARNING)\]' && { bad "$1: a message was not expected" "$_o"; return; }; fi
    ok "$1"
}

t "response-padding: a warning" 0 "'response-padding' is a BIND option that KariDNS does not implement" "options { $O response-padding { any; } block-size 468; };
$(zone '')"
t "transfers-out 0 (no limit now): accepted" 0 "" "options { $O transfers-out 0; };
$(zone '')"
t "two allow-transfer in one zone: an error that names the zone" 1 "zone 'a.test.' allow-transfer: is written twice" "options { $O };
$(zone 'allow-transfer { 127.0.0.1; }; allow-transfer { none; };')"
t "two allow-update in one zone: an error that names the zone" 1 "zone 'a.test.' allow-update: is written twice" "options { $O };
$(zone 'allow-update { none; }; allow-update { 127.0.0.1; };')"
t "an empty match list: accepted (it matches nobody now)" 0 "" "options { $O };
view \"e\" { match-clients { }; $(zone '') };
view \"r\" { $(zone '') };"
t "none in front of an element, !none: accepted (their meaning changed)" 0 "" "options { $O };
$(zone 'allow-transfer { none; 127.0.0.1; };')"
t "a list with !none: accepted (it lets everybody in now)" 0 "" "options { $O };
$(zone 'allow-transfer { !none; };')"
t "an empty allow-transfer beside tsig-key: accepted (nobody now)" 0 "" "$KEY
options { $O };
$(zone 'allow-transfer { }; tsig-key "k";')"
# program zones (CHANGES.md 0.8.0): guarded mode is the default and refuses the configuration of 0.7
t "a program zone without program-user: refused" 1 "program-user is not set: program-zone-mode guarded" "options { $O user \"nobody\"; allow-program-zones yes; };
zone \"p.test\" { type program; program \"$T/prog.sh\"; };"
t "a program zone that runs as options { user }: refused" 1 "is the user karidns runs as" "options { $O user \"nobody\"; allow-program-zones yes; };
zone \"p.test\" { type program; program \"$T/prog.sh\"; program-user \"nobody\"; };"

echo
echo "=== run_upgrade_conf_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]
