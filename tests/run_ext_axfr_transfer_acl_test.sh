#!/bin/sh
# run_ext_axfr_transfer_acl_test.sh - the settings that a secondary receives (Extended AXFR version 3) keep every condition of the primary's
# allow-transfer: real servers, real transfers, and every client is asked at both.  (All lists by chance: test_config_directives.)
#
#   1. zones of karidns.conf: the zone's tsig-key with a list in the zone (a primary, and a secondary that serves further secondaries) and in options;
#      address or key; a zone shared with a view that has a list of its own there
#   2. an allow-transfer in the secondary's own zone statement wins over the received one; the tsig-key of the secondary, with which it fetches the zone, is no
#      part of a received list, also after a restart with the copy of the zone store
#   3. a secondary that has no key of a name in the list refuses everybody (and says so)
#   4. zones of a database (root, SQLite3): the list and acl-ceiling, acl-ceiling-match all
# OLD_PRIMARY / OLD_SECONDARY: another karidns for one side
set -u
. "$(dirname "$0")/lib_proc.sh"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-$ROOT/karidns}
P=${OLD_PRIMARY:-$KARIDNS}; S=${OLD_SECONDARY:-$KARIDNS}
for b in "$P" "$S" ./dag ./karictl; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_xacl.XXXXXX") || exit 1
chmod 755 "$T"
ADDED=""
stop() { kari_kill_conf "$T/p.conf" "$T/m.conf" "$T/s.conf"; }
cleanup() { stop; for ip in $ADDED; do ifconfig lo0 inet "$ip" -alias 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -16 | sed 's/^/         /'; }
PP=$(kari_port 0 $((37000 + $$ % 2000))); PM=$((PP + 1)); PS=$((PP + 2))
K=$(openssl rand -base64 32); J=$(openssl rand -base64 32); F=$(openssl rand -base64 32)
KEYS="key \"k\" { algorithm hmac-sha256; secret \"$K\"; };
key \"j\" { algorithm hmac-sha256; secret \"$J\"; };
key \"f\" { algorithm hmac-sha256; secret \"$F\"; };"
USER_OPT=""; ADDRS="127.0.0.1"
if [ "$(id -u)" = "0" ]; then
    USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
    if ifconfig lo0 2>/dev/null | grep -q "inet 127.0.0.6 " || [ "$(uname -s)" = "Linux" ]; then ADDRS="$ADDRS 127.0.0.6"
    elif ifconfig lo0 inet 127.0.0.6 netmask 255.255.255.255 alias 2>/dev/null; then ADDED=127.0.0.6; ADDRS="$ADDRS 127.0.0.6"; fi
else
    echo "  [SKIP] the client 127.0.0.6 and the zones of a database need root"
fi

STORE="zone-store none;"
head_of() { printf 'options { port %s; bind-address { 127.0.0.1; }; pid-file "none"; %s %s %s };\n%s\n' "$1" "$STORE" "$USER_OPT" "$2" "$3"; }
may() {       # may PORT ZONE ADDRESS KEY: "yes" when the client gets the zone
    case "$4" in k) set -- "$1" "$2" "$3" -y "hmac-sha256:k:$K" ;; j) set -- "$1" "$2" "$3" -y "hmac-sha256:j:$J" ;; f) set -- "$1" "$2" "$3" -y "hmac-sha256:f:$F" ;; *) set -- "$1" "$2" "$3" ;; esac
    port=$1; zone=$2; addr=$3; shift 3
    R=$(./dag @127.0.0.1 -p "$port" -b "$addr" "$zone" AXFR +nohexdump +tries=1 +time=5 "$@" 2>&1)
    if printf '%s\n' "$R" | grep -q "192\.0\.2\.10"; then echo yes; elif printf '%s\n' "$R" | grep -q "Transfer failed" && ! printf '%s\n' "$R" | grep -qi "timed out\|refused\.$\|connection"; then echo no; else echo "?"; fi
}
table() {     # table PORT ZONE: who gets the zone
    for a in $ADDRS; do for k in - k j f; do printf '%s/%s=%s ' "$a" "$k" "$(may "$1" "$2" "$a" "$k")"; done; done
}
has_zone() { i=0; while kari_poll i 150; do ./dag @127.0.0.1 -p "$1" "$2" SOA +short +nohexdump +tries=1 +time=2 2>/dev/null | grep -q hostmaster && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
alike() {     # alike DESC PORT PORT ZONE: the same decision for every client, and it is not the same for all of them
    has_zone "$3" "$4" || { bad "$1: the secondary has no $4" "$(tail -5 "$T/s.log")"; return; }
    A=$(table "$2" "$4"); B=$(table "$3" "$4")
    case "$A" in *"?"*) bad "$1: no answer from the primary" "$A"; return ;; *=yes*) ;; *) bad "$1: the primary lets nobody in" "$A"; return ;; esac
    if [ "$A" = "$B" ]; then ok "$1: $A"; else bad "$1" "primary:   $A
secondary: $B"; fi
}
for z in both opt either fetch1 fetch2 relay view own nokey d1 d2 d3 d4; do
    printf '$TTL 300\n@ IN SOA ns1 hostmaster 1 3600 900 604800 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n' > "$T/$z.zone"
done
chmod 644 "$T"/*.zone
slave() { printf 'zone "%s.test" { type slave; masters { 127.0.0.1 port %s key "%s"; }; %s };\n' "$1" "$2" "$3" "$4"; }

echo "=== 1-3. zones of karidns.conf ==="
{ head_of "$PP" "allow-transfer { 127.0.0.1; };" "$KEYS"
  printf 'zone "both.test" { type master; file "%s/both.zone"; tsig-key "k"; allow-transfer { 127.0.0.1; }; };\n' "$T"
  printf 'zone "opt.test" { type master; file "%s/opt.zone"; tsig-key "k"; };\n' "$T"
  printf 'zone "either.test" { type master; file "%s/either.zone"; allow-transfer { 127.0.0.6; key "k"; }; };\n' "$T"
  printf 'zone "fetch1.test" { type master; file "%s/fetch1.zone"; allow-transfer { 127.0.0.1; key "k"; }; };\n' "$T"
  printf 'zone "fetch2.test" { type master; file "%s/fetch2.zone"; allow-transfer { 127.0.0.1; }; };\n' "$T"
  printf 'zone "relay.test" { type master; file "%s/relay.zone"; allow-transfer { any; }; };\n' "$T"
  printf 'zone "own.test" { type master; file "%s/own.zone"; allow-transfer { any; }; };\n' "$T"
  printf 'zone "nokey.test" { type master; file "%s/nokey.zone"; allow-transfer { 127.0.0.1; key "other"; }; };\n' "$T"
  printf 'key "other" { algorithm hmac-sha256; secret "%s"; };\n' "$J"; } > "$T/p.conf"
{ head_of "$PM" "" "$KEYS"
  echo 'view "v1" { match-clients { !key "j"; any; };'
  printf 'zone "relay.test" { type slave; masters { 127.0.0.1 port %s; }; tsig-key "k"; allow-transfer { 127.0.0.1; }; };\n' "$PP"
  printf 'zone "view.test" { type master; file "%s/view.zone"; allow-transfer { any; }; };\n};\n' "$T"
  echo 'view "v2" { match-clients { any; }; in-view-settings view; zone "view.test" { in-view "v1"; allow-transfer { key "j"; }; }; };'; } > "$T/m.conf"
mkdir "$T/store"; [ "$(id -u)" = "0" ] && chown nobody "$T/store"; chmod 700 "$T/store"; STORE="zone-store \"$T/store\";"
{ head_of "$PS" "allow-transfer { any; };" "$KEYS"
  for z in fetch1 fetch2; do printf 'zone "%s.test" { type slave; masters { 127.0.0.1 port %s; }; tsig-key "f"; };\n' "$z" "$PP"; done
  slave both "$PP" k ""; slave opt "$PP" k ""; slave either "$PP" k ""; slave relay "$PM" k ""; slave view "$PM" j ""
  slave own "$PP" k 'allow-transfer { key "j"; };'; slave nokey "$PP" k "";
  printf 'control-channel { socket "%s/ctl.sock"; algorithm hmac-sha256; secret "%s"; };\n' "$T" "$K"; } > "$T/s.conf"
printf 'socket "%s/ctl.sock";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T" "$K" > "$T/karictl.conf"
STORE="zone-store none;"
chmod 644 "$T"/[pms].conf; chmod 600 "$T/karictl.conf"
"$P" -f "$T/p.conf" > "$T/p.log" 2>&1 &
kari_wait_tcp_port "$PP" 15 || { bad "the primary does not start" "$(tail -5 "$T/p.log")"; exit 1; }
"$P" -f "$T/m.conf" > "$T/m.log" 2>&1 &
kari_wait_tcp_port "$PM" 15 && has_zone "$PM" relay.test || { bad "the server in the middle does not start" "$(tail -5 "$T/m.log")"; exit 1; }
"$S" -f "$T/s.conf" > "$T/s.log" 2>&1 &
alike "tsig-key and the zone's list" "$PP" "$PS" both.test
alike "tsig-key and the list of options" "$PP" "$PS" opt.test
alike "an address or a key" "$PP" "$PS" either.test
alike "a secondary with a tsig-key as the primary of the next one" "$PM" "$PS" relay.test
alike "a secondary with a tsig-key: an address or a key" "$PP" "$PS" fetch1.test
alike "a secondary with a tsig-key: an address" "$PP" "$PS" fetch2.test
F1=$(table "$PS" fetch1.test); F2=$(table "$PS" fetch2.test)
has_zone "$PS" view.test
B=$(table "$PS" view.test)
case "$B" in *"/-=yes"*|*"/k=yes"*|*"/j=no"*|*"?"*) bad "a zone shared with a view: the list of the view of the transfer" "$B" ;; *) ok "a zone shared with a view: the list of the view of the transfer: $B" ;; esac
has_zone "$PS" own.test
B=$(table "$PS" own.test)
case "$B" in *"/-=yes"*|*"/k=yes"*|*"/j=no"*|*"?"*) bad "the secondary's own allow-transfer wins" "$B" ;; *) ok "the secondary's own allow-transfer wins: $B" ;; esac
has_zone "$PS" nokey.test
B=$(table "$PS" nokey.test)
case "$B" in *=yes*|*"?"*) bad "a key that the secondary does not have: nobody" "$B" ;; *) ok "a key that the secondary does not have: nobody" ;; esac
# (a zone is served before its copy is in the store: a kill -9 before that leaves none; probably what one CI run saw, 52075788629)
stored() { ./karictl -t 5 -f "$T/karictl.conf" zonestatus "$1" 2>&1; }
for z in fetch1 fetch2; do
    i=0; until stored $z.test | grep -q "^Store: copy serial 1,"; do i=$((i + 1)); kari_poll i 300 || { bad "the zone store got no copy of $z.test" "$(stored $z.test)"; break; }; sleep 0.2; done
done
kari_kill_conf "$T/s.conf" "$T/p.conf"
"$S" -f "$T/s.conf" > "$T/s2.log" 2>&1 &
has_zone "$PS" fetch1.test && has_zone "$PS" fetch2.test || bad "the copies of the zone store are not served after a restart" "$(grep -iE "store|cop(y|ies)" "$T/s2.log" | head -12)"
[ "$F1/$F2" = "$(table "$PS" fetch1.test)/$(table "$PS" fetch2.test)" ] && ok "the same after a restart without the primary" || bad "another decision after a restart" "$F1/$F2
$(table "$PS" fetch1.test)/$(table "$PS" fetch2.test)"
grep -q "names the TSIG key 'other', which is not defined here" "$T/s.log" && ok "the log names the key" || bad "the log does not name the key" "$(grep -i nokey "$T/s.log" | tail -4)"
stop

echo "=== 4. zones of a database ==="
if [ "$(id -u)" != "0" ] || ! command -v sqlite3 >/dev/null 2>&1 || [ ! -x ./karidns-dbloader ] || ! ./karidns-dbloader --drivers | grep -qx sqlite3 || [ ! -x ./tests/db/zone2sql ]; then
    echo "  [SKIP] needs root, sqlite3, karidns-dbloader with SQLite3 and tests/db/zone2sql"
else
    LOADER=${OLD_LOADER:-./karidns-dbloader}
    cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
    mkdir "$T/db"
    sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null; sqlite3 "$T/db/z.db" < db/karidns_ext.sqlite3.sql > /dev/null
    for z in d1 d2 d3 d4; do ./tests/db/zone2sql --dialect sqlite3 --zone "$z.test" "$T/$z.zone" 2> "$T/z2s.err" | sqlite3 "$T/db/z.db" || bad "zone2sql $z" "$(cat "$T/z2s.err")"; done
    meta() { sqlite3 "$T/db/z.db" "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, '$2', '$3' FROM domains WHERE name = '$1.test'"; }
    dbrun() {     # dbrun CEILING MORE ZONES: a primary with that ceiling and a secondary
        { head_of "$PP" "database { driver sqlite3; database-file \"$T/db/z.db\"; loader-user \"nobody\"; loader-path \"$T/karidns-dbloader\"; acl-ceiling { $1 }; $2 };" "$KEYS"; } > "$T/p.conf"
        { head_of "$PS" "allow-transfer { any; };" "$KEYS"; for z in $3; do slave "$z" "$PP" k ""; done; } > "$T/s.conf"
        chmod 644 "$T"/*.conf
        "$P" -f "$T/p.conf" > "$T/p.log" 2>&1 &
        for z in $3; do has_zone "$PP" "$z.test" || bad "the primary has no $z.test" "$(tail -5 "$T/p.log")"; done
        "$S" -f "$T/s.conf" > "$T/s.log" 2>&1 &
    }
    sqlite3 "$T/db/z.db" "INSERT INTO karidns_profiles (name, settings) VALUES ('pair', 'allow-transfer { 127.0.0.1; key \"k\"; };')"
    meta d1 X-KARIDNS-PROFILE pair                                                            # an address and the key
    meta d2 ALLOW-AXFR-FROM 127.0.0.1; meta d2 TSIG-ALLOW-AXFR k                              # either of them
    meta d3 ALLOW-AXFR-FROM 127.0.0.1; meta d4 TSIG-ALLOW-AXFR k
    chown -R nobody "$T/db"
    for c in '192.0.2.0/24; key "k";|' '127.0.0.1;|' '127.0.0.0/8; key "k";|acl-ceiling-match all;' '127.0.0.1; key "k"; key "j";|acl-ceiling-match all;'; do
        dbrun "${c%|*}" "${c#*|}" "d1 d2 d3 d4"
        for z in "d1:address and key" "d2:address or key" "d3:an address" "d4:a key"; do alike "${z#*:}, acl-ceiling { ${c%|*} } ${c#*|}" "$PP" "$PS" "${z%%:*}.test"; done
        stop
    done
fi

echo
echo "$PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]
