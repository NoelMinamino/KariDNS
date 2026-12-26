#!/bin/sh
# run_rcache_chain_test.sh - a cached CNAME / DNAME chain and the zones it does not lead into yet (real karidns, real loader, SQLite3).
#
# The answer to a name whose CNAME leads out of its zone holds the chain as far as this server can follow it.  Which zone holds the target is not in the
# key of the shared response cache, so a cached chain must not be served to a query for which it would go on:
#   1  a zone comes from the database after the answer was cached (its target is outside the zone, or below the zone's apex), without and with the zone store
#   2  a zone comes with `karictl reconfig` while queries for the chain arrive: the new configuration is in force before the new zones are (perform_config_reload_wait())
#   3  a zone that two views share (in-view, additional-from-auth no): only one of them has the zone of the target
# and an answer that nothing can change is still a hit (the counter of karictl observatory).
# Needs root (the loader runs as nobody).  SKIP without karidns, dag, karictl, karidns-dbloader (SQLite3), sqlite3 or perl.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_chain.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
stop_srv() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
cleanup() { rm -f "$T/asking"; stop_srv; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
CTL="control-channel { socket \"$T/ctl.sock\"; secret \"$SECRET\"; };"
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" || exit 1

start_srv() {      # start_srv NAME: with $T/k.conf; ready when NAME is answered
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    SRV=$!
    i=0; while kari_poll i 300 && [ -z "$(ans "$1")" ]; do sleep 0.1; i=$((i + 1)); done
    [ -n "$(ans "$1")" ] || { fail "the server does not answer $1"; tail -20 "$T/srv.log"; }
}
# ans NAME [DAG-ARGS]: the answer section on one line (type and data of every RR)
ans() { _n=$1; shift; ./dag @127.0.0.1 -p "$PORT" +norec +noall +answer +nohexdump +time=2 "$@" "$_n" A 2>/dev/null | awk '!/^;/ && NF > 4 { printf "%s%s %s", s, $4, $5; s = " | " }'; }
warm() { for _w in 1 2 3; do ans "$@" > /dev/null; done; }
wait_ans() { i=0; while kari_poll i 300 && ! ans "$1" | grep -q "$2"; do sleep 0.1; i=$((i + 1)); done; ans "$1" | grep -q "$2"; }
check() {          # check TEXT EXPECTED NAME [DAG-ARGS]
    _t=$1; _e=$2; shift 2
    _g=$(ans "$@")
    [ "$_g" = "$_e" ] && pass "$_t" || fail "$_t: got '$_g', not '$_e'"
}
hits() { $KCTL observatory a.test 2>/dev/null | grep -i "hits" | grep -o '[0-9][0-9]*' | head -1; }

soa='@ IN SOA ns1 host 1 3600 600 86400 300
@ IN NS ns1
ns1 IN A 192.0.2.53'
printf '$TTL 300\n%s\n%s\n' "$soa" '@ IN A 192.0.2.80
www IN CNAME a.test.
out IN CNAME host.late.test.
below IN CNAME host.kid.a.test.
host.kid IN A 192.0.2.1
dn IN DNAME late.test.
*.wild IN CNAME host.late.test.' > "$T/a.zone"
printf '$TTL 300\n%s\nhost IN A 192.0.2.99\n' "$soa" > "$T/late.zone"

db_part() {        # db_part TEXT (DB_STORE: with the zone store)
    echo "== 1: a zone comes from the database ($1)"
    rm -rf "$T/db"; mkdir "$T/db"
    sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    add_zone other.test
    chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
    cat > "$T/k.conf" <<EOF
options { user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; $(store_stmt "$T") auto-reload yes; poll-interval 1; }; };
$CTL
zone "a.test" { type master; file "$T/a.zone"; };
EOF
    start_srv www.a.test
    wait_ans host.other.test 192.0.2.99 || fail "the first database zone is not served"
    for n in out.a.test below.a.test host.dn.a.test x.wild.a.test; do warm $n; done
    check "before: the chain ends at the target that no zone holds" "CNAME host.late.test." out.a.test
    check "before: the target below the apex is in the zone itself" "CNAME host.kid.a.test. | A 192.0.2.1" below.a.test
    h0=$(hits); warm www.a.test; warm out.a.test; h1=$(hits)
    [ -n "$h0" ] && [ $((h1 - h0)) -ge 5 ] && pass "chains that nothing changed are hits (${h0} -> ${h1})" || fail "hits ${h0:-?} -> ${h1:-?} for 6 queries"
    add_zone late.test kid.a.test
    wait_ans host.late.test 192.0.2.99 && wait_ans host.kid.a.test 192.0.2.99 || fail "the new database zones are not served"
    check "a CNAME out of the zone goes on into the new zone" "CNAME host.late.test. | A 192.0.2.99" out.a.test
    check "a CNAME below the apex goes on into the new zone" "CNAME host.kid.a.test. | A 192.0.2.99" below.a.test
    check "a DNAME goes on into the new zone" "DNAME late.test. | CNAME host.late.test. | A 192.0.2.99" host.dn.a.test
    check "a wildcard CNAME goes on into the new zone" "CNAME host.late.test. | A 192.0.2.99" x.wild.a.test
    stop_srv
}
add_zone() {
    for z in "$@"; do sqlite3 "$T/db/z.db" <<SQL
.timeout 10000
BEGIN;
INSERT INTO domains (name, type) VALUES ('$z', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = '$z';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name, 300, 0, 0 FROM domains WHERE name = '$z';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.' || name, 'A', '192.0.2.53', 300, 0, 0 FROM domains WHERE name = '$z';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'host.' || name, 'A', '192.0.2.99', 300, 0, 0 FROM domains WHERE name = '$z';
COMMIT;
SQL
    done > /dev/null
}
DB_STORE=; db_part "store none"
DB_STORE=on; db_part "with the zone store"

echo "== 2: karictl reconfig while the chain is asked for"
base="options { user \"nobody\"; pid-file \"none\"; listen-on { 127.0.0.1; }; port $PORT; };
$CTL
zone \"a.test\" { type master; file \"$T/a.zone\"; };"
echo "$base" > "$T/k.conf"
start_srv www.a.test
warm out.a.test
mkdir "$T/m"
{ echo "$base"; echo "zone \"late.test\" { type master; file \"$T/late.zone\"; };"
  j=0; while [ $j -lt 2000 ]; do cp "$T/late.zone" "$T/m/$j"; echo "zone \"m$j.test\" { type master; file \"$T/m/$j\"; };"; j=$((j + 1)); done; } > "$T/k.new"
cat "$T/k.new" > "$T/k.conf"
: > "$T/asking"
perl -MIO::Socket::INET -e '
  my ($port, $flag) = @ARGV; my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port, Proto => "udp") or die;
  my $q = pack("nnnnnn", 7, 0, 1, 0, 0, 0) . "\3out\1a\4test\0" . pack("nn", 1, 1); my $n = 0;
  while (-e $flag) { $s->send($q); my $r; my $v = ""; vec($v, fileno($s), 1) = 1; $s->recv($r, 4096) if select($v, undef, undef, 0.2); $n++ }
  print "$n queries while the configuration was read\n"' "$PORT" "$T/asking" > "$T/asked" &
ASK=$!
$KCTL reconfig > "$T/reconfig.out" 2>&1 || fail "reconfig: $(cat "$T/reconfig.out")"
wait_ans host.late.test 192.0.2.99 || fail "the new zone of the configuration is not served"
rm -f "$T/asking"; wait "$ASK"; echo "  $(cat "$T/asked")"
check "the chain goes on into the new zone after the reconfiguration" "CNAME host.late.test. | A 192.0.2.99" out.a.test
stop_srv

echo "== 3: a zone shared by in-view, and a target that one view has"
cat > "$T/k.conf" <<EOF
options { user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; additional-from-auth no; };
$CTL
key "k1" { algorithm hmac-sha256; secret "$SECRET"; };
view "v1" { match-clients { !key "k1"; any; }; zone "a.test" { type master; file "$T/a.zone"; }; };
view "v2" { match-clients { key "k1"; }; zone "a.test" { in-view "v1"; }; zone "late.test" { type master; file "$T/late.zone"; }; };
EOF
start_srv www.a.test
Y="hmac-sha256:k1:$SECRET"
check "v1 has no zone of the target" "" host.late.test
check "v2 has it" "A 192.0.2.99" host.late.test -y "$Y"
warm out.a.test
check "v2 gets its whole chain after v1 asked" "CNAME host.late.test. | A 192.0.2.99" out.a.test -y "$Y"
check "v1 gets nothing of v2's zone after v2 asked" "CNAME host.late.test." out.a.test
warm x.wild.a.test -y "$Y"
check "v1 gets nothing of v2's zone when v2 asked first" "CNAME host.late.test." x.wild.a.test
stop_srv

echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
