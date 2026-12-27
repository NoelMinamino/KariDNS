#!/bin/sh
# run_ext_axfr_tag_answers_test.sh - a secondary gives every client the records that the primary gives it, with the tag definitions of the primary's
# karidns.conf (Extended AXFR version 3, docs/karidns.md "The settings of the primary").
#
# The first definition that covers a client decides, so the definitions of tags that no record has count too.
#
#   1. zones with random location-tags / ecs-tags: the answers of both servers for clients of several addresses (loopback aliases as root, else 127.0.0.1)
#      and for many ECS addresses; the SCOPE that the secondary gives holds
#   2. the tag of a record is defined nowhere in the primary's file: nobody sees the record, also when the secondary defines the tag
#   3. IXFR (one zone): a change of records goes by IXFR; a changed definition, a record with a tag that was not used before, and a restart of the primary with
#      another file each give the secondary the new definitions with the next serial; afterwards changes go by IXFR again
#   4. a changed definition without a new serial does not reach the secondary until `karictl retransfer`
#   5. a zone of a database (root, SQLite3) whose records have tags that karidns.conf defines
# OLD_PRIMARY / OLD_SECONDARY: another karidns for one side (part 1 only)
set -u
. "$(dirname "$0")/lib_proc.sh"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
BIN_DIR="${BIN_DIR:-$ROOT}"
KARIDNS=${KARIDNS:-$BIN_DIR/karidns}
KARICTL=${KARICTL:-$BIN_DIR/karictl}
for b in "$KARIDNS" "$KARICTL"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
TOOL="perl $ROOT/tests/ext_axfr_tags.pl"
ZONES=${ZONES:-60}
SEED=${SEED:-$$}

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_xtags.XXXXXX") || exit 1
chmod 755 "$T"
ADDED=""
stop() { kari_kill_conf "$T/p.conf" "$T/s.conf"; }
cleanup() { stop; for ip in $ADDED; do ifconfig lo0 inet "$ip" -alias 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -16 | sed 's/^/         /'; }
PP=$(kari_port 0 $((35000 + $$ % 2000))); PS=$((PP + 1))
SECRET=$(openssl rand -base64 32)
USER_OPT=""
CLIENTS="127.0.0.1"
if [ "$(id -u)" = "0" ]; then
    USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
    for ip in 127.0.0.2 127.0.0.77 127.0.3.4 127.9.9.9; do
        if ifconfig lo0 2>/dev/null | grep -q "inet $ip "; then CLIENTS="$CLIENTS $ip"
        elif ifconfig lo0 inet "$ip" netmask 255.255.255.255 alias 2>/dev/null; then ADDED="$ADDED $ip"; CLIENTS="$CLIENTS $ip"; fi
    done
else
    echo "  [SKIP] clients other than 127.0.0.1 (loopback aliases need root)"
fi

head_of() {      # head_of PORT SOCKET MORE-OPTIONS
    printf 'options { port %s; bind-address { 127.0.0.1; }; pid-file "none"; zone-store none; ecs-enable yes; %s %s };\n' "$1" "$USER_OPT" "$3"
    printf 'control-channel { socket "%s"; algorithm hmac-sha256; secret "%s"; };\nlogging { channel c { stderr; severity info; }; category xfer-out { c; }; category xfer-in { c; }; };\n' "$2" "$SECRET"
}
ctl() { C=$1; shift; cp "$T/$C.conf" "$T/$C.ctl.conf"; chmod 600 "$T/$C.ctl.conf"; "$KARICTL" -f "$T/$C.ctl.conf" "$@" 2>&1; }
start() { "$2" -f "$T/$1.conf" >> "$T/$1.log" 2>&1 & }
ask() { $TOOL ask "$@" 2>&1; }
serial() { "$BIN_DIR/dag" @127.0.0.1 -p "$1" "$2" soa +short +nohexdump +tries=2 +time=2 2>/dev/null | awk '{ print $3 }'; }
wait_serial() { i=0; while kari_poll i 200; do [ "$(serial "$PS" "$1")" = "$2" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }

echo "=== 1. random definitions (SEED=$SEED ZONES=$ZONES, clients $CLIENTS) ==="
$TOOL gen "$T" "$ZONES" "$SEED" > "$T/defs" || exit 1
chmod 644 "$T"/*.zone
head_of "$PP" "$T/p.sock" "" > "$T/p.conf"
head_of "$PS" "$T/s.sock" "" > "$T/s.conf"
while read -r n defs; do
    printf 'zone "z%s.test" { type master; file "%s/z%s.zone"; allow-transfer { 127.0.0.1; }; ecs-trusted-resolvers { 127.0.0.0/8; }; %s };\n' "$n" "$T" "$n" "$defs" >> "$T/p.conf"
    printf 'zone "z%s.test" { type slave; masters { 127.0.0.1 port %s; }; };\n' "$n" "$PP" >> "$T/s.conf"
done < "$T/defs"
chmod 644 "$T"/*.conf
start p "${OLD_PRIMARY:-$KARIDNS}"
kari_wait_tcp_port "$PP" 15 || { bad "the primary does not start" "$(tail -5 "$T/p.log")"; exit 1; }
start s "${OLD_SECONDARY:-$KARIDNS}"
n=1
while [ "$n" -le "$ZONES" ]; do wait_serial "z$n.test" 1 || { bad "the secondary has no z$n.test" "$(tail -5 "$T/s.log")"; break; }; n=$((n + 1)); done
OUT=$($TOOL compare "$PP" "$PS" "$ZONES" "$SEED" $CLIENTS 2>&1); RC=$?
[ $RC -eq 0 ] && ok "$OUT" || bad "the secondary answers as the primary does" "$OUT"
stop
if [ -n "${OLD_PRIMARY:-}${OLD_SECONDARY:-}" ]; then echo "$PASS passed, $FAILS failed"; [ $FAILS -eq 0 ]; exit $?; fi

# one zone t.test, 127.0.0.1 is the client; the definitions are in options
zone() {      # zone SERIAL LINES
    printf '$TTL 300\n@ IN SOA ns1 host %s 3600 900 604800 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n%s\n' "$1" "$2" > "$T/t.new"
    chmod 644 "$T/t.new"; mv "$T/t.new" "$T/t.zone"
}
pconf() {     # pconf DEFINITIONS
    { head_of "$PP" "$T/p.sock" "$1"
      printf 'zone "t.test" { type master; file "%s/t.zone"; allow-transfer { 127.0.0.1; }; also-notify { 127.0.0.1 port %s; }; };\n' "$T" "$PS"; } > "$T/p.conf"
    chmod 644 "$T/p.conf"
}
sconf() { { head_of "$PS" "$T/s.sock" "$1"; printf 'zone "t.test" { type slave; masters { 127.0.0.1 port %s; }; };\n' "$PP"; } > "$T/s.conf"; chmod 644 "$T/s.conf"; }
both() {      # both DESC WANT: the records of www.t.test at the primary and at the secondary
    A=$(ask "$PP" 127.0.0.1 www.t.test); B=$(ask "$PS" 127.0.0.1 www.t.test)
    if [ "$A" = "0: $2" ] && [ "$B" = "0: $2" ]; then ok "$1"; else bad "$1 (expected $2)" "primary: $A
secondary: $B"; fi
}
sent() { grep -c "'t.test/IN': $1 started" "$T/p.log"; }      # transfers of that kind that the primary has started
step() {      # step DESC IXFR|full SERIAL WANT: the secondary has the serial, got it that way, and both servers answer WANT
    wait_serial t.test "$3" || { bad "$1: the secondary does not get serial $3" "$(tail -4 "$T/s.log")"; return; }
    IX=$(sent IXFR)
    if [ "$2" = IXFR ]; then [ "$IX" -gt "$IX0" ] && ok "$1: by IXFR" || bad "$1: not by IXFR" "$(tail -4 "$T/p.log")"
    else [ "$IX" -eq "$IX0" ] && ok "$1: the whole zone" || bad "$1: by IXFR, which has no definitions" "$(tail -4 "$T/p.log")"; fi
    IX0=$IX
    both "$1: the answers" "$4"
}
WIDE='$LOCATION wide
www IN A 192.0.2.99
$LOCATION none'

echo "=== 2. a tag that the primary's file does not define ==="
zone 1 "$WIDE"
for defs in 'tag "other" { 192.0.2.0/24; };' 'tag "empty" { }; tag "other" { 192.0.2.0/24; };' 'tag "empty" { };'; do
pconf "location-tags { $defs };"
sconf 'location-tags { tag "wide" { 127.0.0.0/8; }; };'
start p "$KARIDNS"; kari_wait_tcp_port "$PP" 15; start s "$KARIDNS"
wait_serial t.test 1 || bad "the secondary has no t.test" "$(tail -5 "$T/s.log")"
both "nobody sees the record, whatever the secondary defines (the primary: $defs)" "192.0.2.10"
stop
done

echo "=== 3. IXFR and changes of the definitions ==="
HIDE='location-tags { tag "narrow" { 127.0.0.1/32; }; tag "wide" { 127.0.0.0/8; }; tag "late" { 127.0.0.0/16; }; };'
SHOW='location-tags { tag "narrow" { 127.0.0.2/32; }; tag "wide" { 127.0.0.0/8; }; tag "late" { 127.0.0.0/16; }; };'
SWAP='location-tags { tag "late" { 127.0.0.0/16; }; tag "wide" { 127.0.0.0/8; }; tag "far" { 10.0.0.0/8; }; };'
: > "$T/p.log"; : > "$T/s.log"
zone 1 "$WIDE"; pconf "$SHOW"; sconf ""
start p "$KARIDNS"; kari_wait_tcp_port "$PP" 15; start s "$KARIDNS"
wait_serial t.test 1 || bad "the secondary has no t.test" "$(tail -5 "$T/s.log")"
both "at the start" "192.0.2.10 192.0.2.99"
IX0=$(sent IXFR)
publish() { zone "$1" "$2"; ctl p reload t.test > /dev/null; }
publish 2 "$WIDE
a IN A 192.0.2.2"
step "the first change after a start of the primary" full 2 "192.0.2.10 192.0.2.99"
publish 3 "$WIDE
a IN A 192.0.2.3"
step "a change of records" IXFR 3 "192.0.2.10 192.0.2.99"
pconf "$HIDE"; ctl p reload > /dev/null
i=0; while kari_poll i 100; do [ "$(ask "$PP" 127.0.0.1 www.t.test)" = "0: 192.0.2.10" ] && break; sleep 0.1; i=$((i + 1)); done
publish 4 "$WIDE
a IN A 192.0.2.4"
step "a definition that takes the client away, and a new serial" full 4 "192.0.2.10"
publish 5 "$WIDE
a IN A 192.0.2.5"
step "the next change of records" IXFR 5 "192.0.2.10"
pconf "$SWAP"; ctl p reload > /dev/null
publish 6 "$WIDE
a IN A 192.0.2.6"
step "other definitions again" full 6 "192.0.2.10"
publish 7 "$WIDE
a IN A 192.0.2.7"
step "a change of records" IXFR 7 "192.0.2.10"
publish 8 "$WIDE
\$LOCATION late
www IN A 192.0.2.88
\$LOCATION none"
step "the first record of a tag whose definition the secondary has" IXFR 8 "192.0.2.10 192.0.2.88"
publish 9 "$WIDE
\$LOCATION far
www IN A 192.0.2.77
\$LOCATION none"
step "the first record of a tag whose definition it does not have" full 9 "192.0.2.10"
publish 10 "a IN A 192.0.2.9"
step "no record has a tag any more" IXFR 10 "192.0.2.10"
publish 11 "$WIDE"
step "the first record with a tag" full 11 "192.0.2.10"
kari_kill_conf "$T/p.conf"
pconf "$SHOW"; zone 12 "$WIDE"
start p "$KARIDNS"; kari_wait_tcp_port "$PP" 15
ctl s retransfer t.test > /dev/null; wait_serial t.test 12
IX0=$(sent IXFR)
both "the primary started with another file" "192.0.2.10 192.0.2.99"
kari_kill_conf "$T/p.conf"
pconf "$HIDE"
start p "$KARIDNS"; kari_wait_tcp_port "$PP" 15
publish 13 "$WIDE"
step "a restart with a changed file under the same serial, then a new serial" full 13 "192.0.2.10"

echo "=== 4. a changed definition without a new serial ==="
pconf "$SHOW"; ctl p reload > /dev/null
i=0; while kari_poll i 100; do [ "$(ask "$PP" 127.0.0.1 www.t.test)" = "0: 192.0.2.10 192.0.2.99" ] && break; sleep 0.1; i=$((i + 1)); done
B=$(ask "$PS" 127.0.0.1 www.t.test)
[ "$B" = "0: 192.0.2.10" ] && ok "the secondary keeps the definitions that it has" || bad "the secondary has another answer than before" "$B"
ctl s retransfer t.test > /dev/null
i=0; while kari_poll i 100; do [ "$(ask "$PS" 127.0.0.1 www.t.test)" = "0: 192.0.2.10 192.0.2.99" ] && break; sleep 0.1; i=$((i + 1)); done
both "karictl retransfer brings the new ones" "192.0.2.10 192.0.2.99"

echo "=== 5. a zone of a database with the definitions of karidns.conf ==="
if [ "$(id -u)" != "0" ] || ! command -v sqlite3 >/dev/null 2>&1 || [ ! -x "$BIN_DIR/karidns-dbloader" ] || ! "$BIN_DIR/karidns-dbloader" --drivers | grep -qx sqlite3 || [ ! -x "$BIN_DIR/tests/db/zone2sql" ]; then
    echo "  [SKIP] needs root, sqlite3, karidns-dbloader with SQLite3 and tests/db/zone2sql"
else
    stop
    cp "$BIN_DIR/karidns-dbloader" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
    mkdir "$T/db"; zone 20 "$WIDE"
    sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null; sqlite3 "$T/db/z.db" < db/karidns_ext.sqlite3.sql > /dev/null
    "$BIN_DIR/tests/db/zone2sql" --dialect sqlite3 --zone t.test "$T/t.zone" 2> "$T/z2s.err" | sqlite3 "$T/db/z.db" || bad "zone2sql" "$(cat "$T/z2s.err")"
    sqlite3 "$T/db/z.db" "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains"
    chown -R nobody "$T/db"
    head_of "$PP" "$T/p.sock" "$HIDE database { driver sqlite3; database-file \"$T/db/z.db\"; loader-user \"nobody\"; loader-path \"$T/karidns-dbloader\"; acl-ceiling { 127.0.0.0/8; }; };" > "$T/p.conf"
    chmod 644 "$T/p.conf"; sconf ""; : > "$T/s.log"
    start p "$KARIDNS"; kari_wait_tcp_port "$PP" 15
    i=0; while kari_poll i 200; do [ "$(serial "$PP" t.test)" = 20 ] && break; sleep 0.1; i=$((i + 1)); done
    start s "$KARIDNS"
    wait_serial t.test 20 || bad "the secondary has no t.test" "$(tail -5 "$T/s.log")"
    both "a client that an earlier definition takes away" "192.0.2.10"
fi

echo
echo "$PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]
