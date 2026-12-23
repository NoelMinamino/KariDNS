#!/bin/sh
# run_db_view_order_test.sh [sqlite3|postgresql] - a reconfig gives the views other numbers (or a view another database) while the loader works: a query gets the data of its own view.
#
# The streams name a view by its number in the CONFIG.  The loader takes a CONFIG of the first stream between two loads only, so for the time of a load a request with a new number was read
# with the old views, and an answer to a request of before was installed under the new ones: clients of the view ext got the data of int, and where the two databases gave the zone the same id
# nothing put it right.  Now the CONFIG goes out on the fetch stream too, and the requests that are out are made again when the views change.
#
# Views: int (clients 127.0.0.1, s<i>.test A 10.1.0.<i>), ext (clients ::1, A 192.0.2.<i>), big (no clients).  Every zone has the same id, name and serial in each database, so only the address tells
# where an answer comes from.  A load or a read is held with a lock on the database (SQLite3: an exclusive transaction, for which the loader waits 5 s; PostgreSQL: ACCESS EXCLUSIVE on its table domains):
#   A  a load is going (big is locked), int and ext change places: zones read in that time, and after the load
#   R  `karictl reload ZONE VIEW force` behind the new CONFIG, while the loader is at another one-zone reload
#   B  a zone of int is being read (int is locked), int and ext change places: the answer belongs to the request
#   D  a zone is being read and its view leaves: the loader is not started again, the other view is answered
#   F  a zone is being read and its view gets another database-file / database-schema under the same number
#   T  a zone is being read and two reconfigs follow each other
#   L  a zone is being read, the loader is killed and the views change before the next one is up
#   C  with the store, during the first fill: zones that no pass has listed yet, looked up by name
#   G  the same with one database for both views and karidns_domain_views: a zone of int only is refused to the clients of ext
#   U  with the store: int gets another database, whose zones have the ids and the version stamps of the first one (karidns_ext gives every zone that is there the same stamp): every zone of int is
#      read once, those of the other view are not
#   S  with the store, during a load: int gets another database and the one of before again.  What was read in between (a body, or that the zone is not there) must not stay in the records, which
#      have the version stamps of the first database: a zone with an old image, one that was never read, and one that the other database has too (as H)
#   P  a read waits between the request and the database while int and ext change places: it belongs to the old places; the loader must not note the zone as in memory for ext (as H)
#   H  with the store: the bodies of the fill are being read when the views change (needs the loader with the test switches, ./karidns-dbloader-evict; left out without it)
# No root needed (as root the loader runs as nobody, or as the PostgreSQL user); needs sqlite3 or a PostgreSQL server (tests/db/pg_lib.sh), and ::1.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
DRV=${1:-sqlite3}
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" "$LOADER" ./karictl ./dag; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
"$LOADER" --drivers | grep -qx "$DRV" || { echo "SKIP: $LOADER has no $DRV driver"; exit 0; }
[ "$DRV" != sqlite3 ] || command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
ifconfig lo0 2>/dev/null | grep -q 'inet6 ::1' || ip -6 addr show dev lo 2>/dev/null | grep -q '::1' || { echo "SKIP: no ::1 on the loopback interface"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_vieworder.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; HP=""
[ "$DRV" = postgresql ] && . "$ROOT/tests/db/pg_lib.sh"
cleanup() {
    set +e
    exec 8>&-
    [ -n "$HP" ] && kill "$HP" 2>/dev/null
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    kari_kill_conf "$T/k.conf"
    [ "$DRV" = postgresql ] && pg_cleanup
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
NZ=40
PORT=$(kari_port 0 $((21000 + $$ % 15000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
ME=$(id -un); LUSER=$ME
[ "$(id -u)" = 0 ] && { ME=nobody; LUSER=nobody; }

# ---- the databases: int, int2, ext, big
rows() {    # rows ADDRESS-PREFIX FALSE: s1..s<NZ>.test, id = number, serial 1
    echo "BEGIN;
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < $NZ) INSERT INTO domains (id, name, type) SELECT i, 's' || i || '.test', 'NATIVE' FROM n;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, $2 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.example.test.', 300, 0, $2 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'A', '$1.' || id, 300, 0, $2 FROM domains;
COMMIT;"
}
schema() { [ "$1" = shared ] && echo public || echo "v_$1"; }      # (PostgreSQL: a schema for each; options { } has no database-schema)
mkdb() {    # mkdb NAME ADDRESS-PREFIX
    if [ "$DRV" = sqlite3 ]; then
        { cat tests/db/pdns_schema.sqlite3.sql; rows "$2" 0; cat db/karidns_ext.sqlite3.sql; } | sqlite3 "$T/db/$1.db" > /dev/null
    else
        { echo "CREATE SCHEMA IF NOT EXISTS $(schema "$1"); SET search_path TO $(schema "$1");"; cat tests/db/pdns_schema.pgsql.sql; rows "$2" false; cat db/karidns_ext.pgsql.sql; } > "$T/db/$1.sql"
        chmod 644 "$T/db/$1.sql"
        pf "$T/db/$1.sql" > /dev/null
    fi || { fail "cannot make the database $1"; exit 1; }
}
sql() {     # sql NAME STATEMENT
    if [ "$DRV" = sqlite3 ]; then sqlite3 "$T/db/$1.db" ".timeout 5000" "$2"; else pq "SET search_path TO $(schema "$1"); $2"; fi
}
# hold NAME: the loader cannot read this database until release
hold() {
    rm -f "$T/hold.f" "$T/hold.out"; mkfifo "$T/hold.f"
    if [ "$DRV" = sqlite3 ]; then sqlite3 "$T/db/$1.db" < "$T/hold.f" > "$T/hold.out" 2>&1 & HP=$!
    else psql -X -q -At "$PGC" < "$T/hold.f" > "$T/hold.out" 2>&1 & HP=$!; fi
    exec 8> "$T/hold.f"
    if [ "$DRV" = sqlite3 ]; then printf '.timeout 20000\nPRAGMA locking_mode = EXCLUSIVE;\nBEGIN EXCLUSIVE;\n' >&8      # (the locking mode: a WAL database lets readers go on otherwise)
    else printf 'BEGIN;\nLOCK TABLE v_%s.domains IN ACCESS EXCLUSIVE MODE;\n' "$1" >&8; fi
    echo "SELECT 'held';" >&8
    kari_wait_log "$T/hold.out" '^held' 30 || { fail "cannot lock the database $1: $(cat "$T/hold.out")"; return 1; }
}
release() {
    if [ "$DRV" = sqlite3 ]; then printf 'COMMIT;\n.quit\n' >&8; else printf 'COMMIT;\n\\q\n' >&8; fi
    exec 8>&-
    wait "$HP"; HP=""
}

mkdir "$T/db"
if [ "$DRV" = postgresql ]; then
    pg_setup vieworder || exit 0
    [ -n "$PG_AS" ] && LUSER=$PG_AS
    pg_conninfo_file "$T/ci"
    BASE="driver postgresql; conninfo-file \"$T/ci\";"
    db_of() { echo "database-schema \"v_$1\";"; }
else
    BASE="driver sqlite3; database-file \"$T/db/shared.db\";"
    db_of() { echo "database-file \"$T/db/$1.db\";"; }
fi
mkdb int 10.1.0; mkdb int2 10.2.0; mkdb ext 192.0.2; mkdb big 198.51.100; mkdb shared 10.1.0; mkdb part 10.3.0; mkdb empty 10.4.0
sql part "DELETE FROM records WHERE domain_id = 1; DELETE FROM domains WHERE id = 1"
sql empty "DELETE FROM records; DELETE FROM domains"      # (no body is read from it, so the loader keeps no connection to it and it can be locked at any time)
sql shared "INSERT INTO karidns_domain_views (domain_id, view_name) SELECT id, 'int' FROM domains WHERE id % 2 = 1"
[ "$(id -u)" = 0 ] && [ "$DRV" = sqlite3 ] && chown -R nobody "$T/db"
mkdir "$T/sw"; [ "$(id -u)" = 0 ] && chown "$LUSER" "$T/sw"      # (the loader makes pause.on there)

install_loader() {      # install_loader FILE ["A=1 B=2"]: the supervisor clears the environment, so the switches are set by a script
    cp "$1" "$T/ldr.real"; chmod 755 "$T/ldr.real"
    if [ -n "${2:-}" ]; then printf '#!/bin/sh\nexport %s\nexec %s "$@"\n' "$2" "$T/ldr.real" > "$T/ldr"; else cp "$1" "$T/ldr"; fi
    chmod 755 "$T/ldr"
}
cat > "$T/ctl.conf" <<EOC
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOC
chmod 600 "$T/ctl.conf"
KC="./karictl -c $T/ctl.conf"
view() {
    case "$1" in
    int)  echo "view \"int\" { match-clients { 127.0.0.1; }; $(db_of int) };" ;;
    int2) echo "view \"int\" { match-clients { 127.0.0.1; }; $(db_of int2) };" ;;
    part) echo "view \"int\" { match-clients { 127.0.0.1; }; $(db_of part) };" ;;
    ext)  echo "view \"ext\" { match-clients { ::1; }; $(db_of ext) };" ;;
    sint) echo "view \"int\" { match-clients { 127.0.0.1; }; };" ;;        # (the database of options { }: karidns_domain_views says which zones are this view's)
    sext) echo "view \"ext\" { match-clients { ::1; }; };" ;;
    empty) echo "view \"empty\" { match-clients { none; }; $(db_of empty) };" ;;
    big)  echo "view \"big\" { match-clients { none; }; $(db_of big) };" ;;
    log)  echo "logging { channel \"d\" { stderr; severity dynamic; }; category default { \"d\"; }; category database { \"d\"; }; };" ;;      # (the debug lines)
    none) echo "view \"none\" { match-clients { none; }; database none; };" ;;
    esac
}
conf() {    # conf "DATABASE OPTIONS" VIEW...
    _o=$1; shift
    { cat <<EOC
options {
    user "$ME"; pid-file "none"; listen-on { 127.0.0.1; }; listen-on-v6 { ::1; }; port $PORT; notify no;
    database { $BASE loader-user "$LUSER"; loader-path "$T/ldr"; park-timeout 4000; $_o };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOC
      for _v in "$@"; do view "$_v"; done; } > "$T/k.new"
    mv "$T/k.new" "$T/k.conf"
}
LOG="$T/srv.log"
start() { : > "$LOG"; "$KARIDNS" -c "$T/k.conf" -f >> "$LOG" 2>&1 8>&- & SRV=$!; }
stop() {
    kill -TERM "$SRV" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kari_kill_tree "$SRV"; wait "$SRV" 2>/dev/null; SRV=""
    rm -rf "$T/store"
}
nlog() { grep -c -- "$1" "$LOG"; }
started() { kari_wait_log "$LOG" "Backend result for batch 1:" 60 || { fail "no first load"; tail -5 "$LOG"; }; }
until_ok() {    # until_ok SECONDS COMMAND...
    _s=$1; shift; i=0
    while kari_poll i $((_s * 10)) $((_s + 60)); do "$@" && return 0; sleep 0.1; i=$((i + 1)); done
    return 1
}
in_flight() { $KC dbstatus 2>/dev/null | grep -q '^fetchq: in_flight=[1-9]'; }
ldr_up() { $KC dbstatus 2>/dev/null | grep -q '^lookup of names.*ready=yes'; }
kv() { $KC -t 5 store -k 2>/dev/null | sed -n "s/^$1=//p"; }
filled() { [ "$(kv store.zones.stored)" = $((3 * NZ)) ]; }
addr() { case "$1" in int) echo 127.0.0.1;; ext) echo ::1;; esac; }
one() { ./dag "@$(addr "$1")" -p "$PORT" "$2" A +short +nohexdump +time=1 +tries=1 2>/dev/null 8>&- | grep -E '^[0-9.]+$' | head -1; }
ask() {     # ask VIEW ZONE: the first answer (a query whose park-timeout ran out is asked again, as a resolver does)
    k=0; while [ $k -lt 25 ]; do a=$(one "$1" "$2"); [ -n "$a" ] && { echo "$a"; return; }; k=$((k + 1)); done; echo none; }
status() { ./dag "@$(addr "$1")" -p "$PORT" "$2" A +nohexdump +time=5 +tries=3 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
net() { case "$1" in int) echo 10.1.0;; int2) echo 10.2.0;; ext) echo 192.0.2;; esac; }
# right TEXT VIEW DATABASE FIRST LAST: the clients of VIEW get the data of DATABASE for these zones
right() {
    bad=""; n=$4
    while [ $n -le $5 ]; do a=$(ask "$2" s$n.test); [ "$a" = "$(net "$3").$n" ] || bad="$bad s$n:$a"; n=$((n + 1)); done
    [ -z "$bad" ] && pass "$1" || fail "$1: want $(net "$3").x, got$bad"
}
TOOK='the database sources changed; comparing'
# window N: the loader is still at the load it was held in (N: the times it had taken a CONFIG before)
window() { [ "$(nlog "$TOOK")" = "$1" ]; }
try() {     # try CASE: again when the loader was not held for long enough (the host was busy)
    for t in 1 2 3; do
        "$1" && return
        echo "  (the loader went on before the queries were asked: once more)"
        release 2>/dev/null; stop
    done
    fail "$1: the loader was never held for long enough"
}
NOST="store none; memory-limit 64m;"

case_A() {
    conf "$NOST" int ext big; start; started
    hold big || return 0
    $KC reload > /dev/null; c=$(nlog "$TOOK")
    conf "$NOST" ext int big; $KC reconfig > /dev/null
    o=""; for n in 1 2 3; do o="$o $(one ext s$n.test) $(one int s1$n.test)"; done
    window "$c" || return 1
    release
    [ "$o" = " 192.0.2.1 10.1.0.11 192.0.2.2 10.1.0.12 192.0.2.3 10.1.0.13" ] && pass "A: during the load each view gets its own data" || fail "A: during the load, ext and int in turn: $o"
    kari_wait_log "$LOG" "$TOOK" 60 $((c + 1)) || fail "A: the loader did not take the CONFIG"
    right "A: after the load, ext" ext ext 1 20
    right "A: after the load, int" int int 1 20
    stop
}
case_R() {
    conf "$NOST" int ext big; start; started
    right "R: ext before" ext ext 5 5
    sql ext "UPDATE records SET content = '192.0.2.105' WHERE name = 's5.test' AND type = 'A'"
    hold int || return 0
    $KC reload s20.test int force > /dev/null 2>&1 8>&- & R0=$!
    until_ok 5 grep -q 'reload s20.test int force' "$LOG"; c=$(nlog "$TOOK")
    conf "$NOST" ext int big; $KC reconfig > /dev/null
    $KC reload s5.test ext force > "$T/reload.out" 2>&1 8>&- & R=$!
    until_ok 5 grep -q 'reload s5.test ext force' "$LOG"
    window "$c" || { wait $R $R0; sql ext "UPDATE records SET content = '192.0.2.5' WHERE name = 's5.test' AND type = 'A'"; return 1; }
    release; wait $R $R0
    a=$(ask ext s5.test); b=$(ask int s5.test)
    [ "$a" = 192.0.2.105 ] && [ "$b" = 10.1.0.5 ] && grep -q 'view ext): applied' "$T/reload.out" && pass "R: karictl reload ZONE VIEW force reads the database of that view" || fail "R: ext $a (want 192.0.2.105), int $b (want 10.1.0.5): $(cat "$T/reload.out")"
    sql ext "UPDATE records SET content = '192.0.2.5' WHERE name = 's5.test' AND type = 'A'"
    stop
}
# a zone of int is asked for and the loader reads it: int is locked
reading() {
    hold int || return 1
    one int "$1" > /dev/null
    until_ok 10 in_flight || fail "$1 is not being read"
}
case_B() {
    conf "$NOST" int ext big; start; started
    reading s1.test
    conf "$NOST" ext int big; $KC reconfig > /dev/null
    release
    right "B: the view the zone was asked for" int int 1 1
    right "B: the view that has the number now" ext ext 1 1
    stop
}
case_D() {
    conf "$NOST" ext int big; start; started
    reading s1.test
    conf "$NOST" ext; $KC reconfig > /dev/null
    release
    right "D: the view that stays" ext ext 1 5
    [ "$(nlog 'loader fetch stream connected')" = 1 ] && ! grep -q 'protocol error' "$LOG" && pass "D: the loader goes on" || { fail "D: the loader was started again:"; grep -E 'protocol error|fetch stream' "$LOG" | tail -5 | cut -c1-200; }
    stop
}
case_F() {
    conf "$NOST" int ext big; start; started
    reading s1.test
    conf "$NOST" int2 ext big; $KC reconfig > /dev/null
    release
    right "F: the new database of the view" int int2 1 5
    stop
}
case_T() {
    conf "$NOST" int ext big; start; started
    reading s1.test
    conf "$NOST" none big int ext; $KC reconfig > /dev/null
    conf "$NOST" ext int big; $KC reconfig > /dev/null
    release
    right "T: int after two reconfigs" int int 1 5
    right "T: ext after two reconfigs" ext ext 1 5
    stop
}
case_L() {
    conf "$NOST" int ext big; start; started
    reading s1.test
    p=$(sed -n 's/.*\[DB\] loader connected: pid \([0-9]*\),.*/\1/p' "$LOG")
    [ -n "$p" ] && kill -KILL "$p" || fail "L: no loader to kill"
    conf "$NOST" none ext int big; $KC reconfig > /dev/null
    release
    right "L: int with the next loader" int int 1 5
    right "L: ext with the next loader" ext ext 1 5
    stop
}
STORE="store \"$T/store\";"
case_C() {
    hold big || return 0
    conf "$STORE" big int ext; start
    until_ok 30 ldr_up || fail "C: the loader is not up"
    c=$(nlog "$TOOK")
    conf "$STORE" big ext int; $KC reconfig > /dev/null
    o=""; for n in 1 2 3; do o="$o $(one ext s$n.test) $(one int s1$n.test)"; done
    window "$c" && ! grep -q 'Backend result for batch 1:' "$LOG" || return 1
    release
    [ "$o" = " 192.0.2.1 10.1.0.11 192.0.2.2 10.1.0.12 192.0.2.3 10.1.0.13" ] && pass "C: zones looked up by name during the first fill" || fail "C: zones looked up by name during the first fill, ext and int in turn: $o"
    until_ok 60 filled || fail "C: $(kv store.zones.stored) of $((3 * NZ)) zones stored"
    right "C: ext after the fill" ext ext 1 20
    right "C: int after the fill" int int 1 20
    stop
}
case_G() {
    hold big || return 0
    conf "$STORE" big sint sext; start
    until_ok 30 ldr_up || fail "G: the loader is not up"
    c=$(nlog "$TOOK")
    conf "$STORE" big sext sint; $KC reconfig > /dev/null
    s=$(status ext s3.test); a=$(one int s5.test)
    window "$c" && ! grep -q 'Backend result for batch 1:' "$LOG" || return 1
    release
    [ "$s" = REFUSED ] && [ "$a" = 10.1.0.5 ] && pass "G: a zone mapped to int: REFUSED for ext, answered for int" || fail "G: a zone mapped to int: ext $s (want REFUSED), int '$a' (want 10.1.0.5)"
    stop
}
case_H() {
    : > "$T/sw/pause"; rm -f "$T/sw/pause.on"
    hold big || return 0
    conf "$STORE" int ext big; start
    until_ok 30 test -e "$T/sw/pause.on" || fail "H: no body of the fill is being read"
    i=0; while kari_poll i 600 && [ "$(kv store.zones.known)" != $((2 * NZ)) ]; do sleep 0.05; i=$((i + 1)); done
    c=$(nlog "$TOOK")
    conf "$STORE" ext int big; $KC reconfig > /dev/null
    rm -f "$T/sw/pause"
    i=0; while kari_poll i 600 && window "$c" && [ "$(kv store.zones.stored)" != $((2 * NZ)) ]; do sleep 0.05; i=$((i + 1)); done
    release
    until_ok 60 filled && pass "H: the fill stores every zone" || fail "H: $(kv store.zones.stored) of $((3 * NZ)) zones stored"
    right "H: ext from the store" ext ext 1 $NZ
    right "H: int from the store" int int 1 $NZ
    stop
}

case_U() {
    conf "$STORE" int big; start; started
    until_ok 60 eval '[ "$(kv store.zones.stored)" = $((2 * NZ)) ]' || fail "U: $(kv store.zones.stored) of $((2 * NZ)) zones stored"
    right "U: the first database" int int 1 5
    c=$(nlog "$TOOK"); n0=$(kv store.recon.bodies.fetched)
    conf "$STORE" int2 big; $KC reconfig > /dev/null
    kari_wait_log "$LOG" "$TOOK" 60 $((c + 1)) || fail "U: the loader did not take the CONFIG"
    until_ok 30 eval '[ $(($(kv store.recon.bodies.fetched) - n0)) -ge $NZ ]'      # (the old images serve until the bodies are here)
    right "U: the zones of the new database, with the ids and the version stamps of the old one" int int2 1 $NZ
    n1=$(kv store.recon.bodies.fetched)
    [ $((n1 - n0)) -le $NZ ] && pass "U: the zones of the other view are not read again" || fail "U: $((n1 - n0)) bodies read for the $NZ zones of int"
    stop
}
seta() { sql int "UPDATE records SET content = '$2' WHERE name = '$1.test' AND type = 'A'"; }
no41() { sql int "DELETE FROM records WHERE domain_id = 41; DELETE FROM domains WHERE id = 41"; }
read_b() { [ "$(kv store.zones.rejected)" = 2 ] && [ "$(one int s2.test)" = 10.3.0.2 ]; }
gets() { [ "$(one int "$1.test")" = "$2" ]; }
case_S() {
    rm -f "$T/sw/pause" "$T/sw/pause.on"
    no41; seta s1 10.1.0.1; seta s2 10.1.0.2
    conf "$STORE" int empty; start
    until_ok 60 eval '[ "$(kv store.zones.stored)" = $NZ ]' || fail "S: $(kv store.zones.stored) of $NZ zones stored"
    until_ok 60 grep -q 'Backend result for batch 1:' "$LOG"
    : > "$T/sw/pause"
    seta s1 10.1.0.101; seta s2 10.1.0.102
    if [ "$DRV" = postgresql ]; then f=false; else f=0; fi
    sql int "INSERT INTO domains (id, name, type) VALUES (41, 's41.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (41, 's41.test', 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, $f);
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (41, 's41.test', 'NS', 'ns1.example.test.', 300, 0, $f);
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (41, 's41.test', 'A', '10.1.0.41', 300, 0, $f);"
    $KC reload > /dev/null
    until_ok 20 eval '[ "$(kv store.zones.known)" = 1 ]' && until_ok 20 test -e "$T/sw/pause.on" || fail "S: the changes were not listed, or are not being read"
    hold empty || return 0
    $KC reload > /dev/null; c=$(nlog "$TOOK")
    conf "$STORE" part empty; $KC reconfig > /dev/null
    rm -f "$T/sw/pause"
    until_ok 4 read_b; rb=$?
    o="$(kv store.zones.rejected) refused, s2 $(one int s2.test)"
    conf "$STORE" int empty; $KC reconfig > /dev/null
    window "$c" && [ $rb = 0 ] || { echo "  (S: the other database during the load: $o; want 2 refused, s2 10.3.0.2)"; return 1; }
    release
    pass "S: the other database is read during the load"
    until_ok 60 eval '[ "$(kv store.zones.known)" = 0 ]' && pass "S: the zone without an image is filled, with no query for it" || fail "S: $(kv store.zones.known) zone(s) without an image (want 0: nobody asked for s41.test)"
    until_ok 20 eval '[ "$(kv store.zones.rejected)" = 0 ]' && pass "S: no zone stays refused" || fail "S: $(kv store.zones.rejected) zone(s) refused (want 0)"
    until_ok 20 gets s1 10.1.0.101 && pass "S: a zone with an old image, not in the other database" || fail "S: s1.test: $(ask int s1.test) (want 10.1.0.101)"
    until_ok 20 gets s41 10.1.0.41 && pass "S: a zone without an image, not in the other database" || fail "S: s41.test: $(ask int s41.test) (want 10.1.0.41)"
    until_ok 20 gets s2 10.1.0.102 && pass "S: a zone that the other database has too" || fail "S: s2.test: $(ask int s2.test) (want 10.1.0.102)"
    stop
    no41; seta s1 10.1.0.1; seta s2 10.1.0.2
}
serial() { sql ext "UPDATE records SET content = 'ns1.example.test. host.example.test. $1 3600 600 86400 300' WHERE name = 's7.test' AND type = 'SOA'"; }
case_P() {
    rm -f "$T/sw/pause" "$T/sw/pause.on"
    conf "$NOST" log int ext big; start; started
    $KC trace 2 > /dev/null
    : > "$T/sw/pause"
    one int s7.test > /dev/null
    until_ok 10 test -e "$T/sw/pause.on" || fail "P: s7.test is not being read"
    conf "$NOST" log ext int big; $KC reconfig > /dev/null
    until_ok 10 eval '[ "$(nlog "fetch stream: CONFIG generation")" -ge 1 ]' || fail "P: the fetch stream did not take the CONFIG"
    rm -f "$T/sw/pause"
    right "P: the view the zone was asked for" int int 7 7
    serial 2; $KC reload > /dev/null
    until_ok 30 grep -q "zone 's7.test' .*: sent, serial 2," "$LOG" || fail "P: the change of s7.test in ext was not sent"
    grep "zone 's7.test' .*: sent, serial 2," "$LOG" | grep -q ', summary' && pass "P: the loader knows that ext does not have the zone in memory" || fail "P: the loader takes the zone for one that ext has in memory: $(grep "zone 's7.test' .*: sent, serial 2," "$LOG" | cut -c1-200)"
    serial 1
    stop
}

install_loader "$LOADER"
echo "== $DRV: a load is going, the views change"
try case_A
try case_R
echo "== a zone is being read, the views change"
case_B; case_D; case_F; case_T; case_L
echo "== the zone store: the first fill is going, the views change"
try case_C
try case_G
case_U
SWL=""
for l in "$LOADER" ./karidns-dbloader-evict; do
    [ -z "$SWL" ] && [ -x "$l" ] && grep -q KARIDNS_TEST_FETCH_PAUSE "$l" && "$l" --drivers | grep -qx "$DRV" && SWL=$l
done
if [ -n "$SWL" ]; then
    install_loader "$SWL" "KARIDNS_TEST_FETCH_PAUSE=$T/sw/pause ASAN_OPTIONS=detect_leaks=0"
    case_H
    try case_S
    case_P
else
    echo "  (H, S and P left out: no loader with the test switches, make karidns-dbloader-evict)"
fi
echo
echo "run_db_view_order_test ($DRV): $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
