#!/bin/sh
# run_db_k6_starting_pg_test.sh - 0.8 K6: the state of the initial load of the database ("starting", then "ready") with the PostgreSQL driver.  tests/run_db_k6_starting_test.sh has the
# same state machine with SQLite3 and the cases that need a database file to move (the zone store with the database away, not-ready-answer servfail); the state is the Backend's
# and does not depend on the driver, so this is the short version, with what is PostgreSQL's own: a database that cannot be reached (the conninfo names a database that is not there) and
# comes later (the conninfo file is rewritten; the loader reads it at every connect).
#
# Phase A, `store none`, the database cannot be reached: `database: starting` (karictl status), `state: starting` (dbstatus), karidns_db_starting 1, one begin line; a query for a name that
#   no zone covers is not answered and counted (the engine's gate, Q1); `karictl reload` neither ends nor restarts the state (the loader answers it with a startup batch that says a view could
#   not be read: KDB_BEF_VIEW_ERR); one `still starting after 2 s` line; the database comes: ready, one end line whose count of queries is karidns_db_start_dropped_total, REFUSED again.
# Phase B, the zone store, an empty store, the database there: one begin line, one end line after `initial load complete`, `state: ready`, the Prometheus and JSON outputs.
# Needs root (the loader runs as the unprivileged PostgreSQL user).  SKIP otherwise, and when PostgreSQL is not reachable (tests/db/pg_lib.sh: KARIDNS_TEST_PG, KARIDNS_TEST_PG_USER), the
# loader has no PostgreSQL driver, the server has no test switches (make evict), or a binary is missing.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
has_srv_knob() { [ -x "$1" ] && grep -q KARIDNS_TEST_START_WARN_S "$1" 2>/dev/null; }
if [ -z "${KARIDNS:-}" ]; then
    if has_srv_knob ./karidns; then KARIDNS=./karidns; else KARIDNS=./karidns-evict; fi
fi
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" "$LOADER" ./karictl ./dag; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
has_srv_knob "$KARIDNS" || { echo "SKIP: $KARIDNS has no test switches (make evict)"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx postgresql || { echo "SKIP: $LOADER has no PostgreSQL driver (make karidns-dbloader DB_DRIVERS=\"sqlite3 postgresql\")"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

NZ=${K6_ZONES:-300}
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_k6pg.XXXXXX") || exit 1
chmod 755 "$T"
. "$ROOT/tests/db/pg_lib.sh"
SRV=""
stop_srv() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
cleanup() {
    stop_srv
    pg_cleanup
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
pg_setup k6 || exit 0
[ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
pg_conninfo_file "$T/ci.good"
printf 'dbname=karidns_test_k6_nodb_%s\n' "$$" > "$T/ci.bad"
chown "$PG_AS" "$T/ci.bad"; chmod 600 "$T/ci.bad"
cp -p "$T/ci.bad" "$T/ci"
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KA="./karictl -c $T/karictl.conf"
LOG="$T/srv.log"
pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "cannot create the schema"; exit 1; }
pq "INSERT INTO domains (name, type) SELECT 'z' || i || '.test', 'NATIVE' FROM generate_series(1, $NZ) i;
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
      SELECT d.id, d.name, 'SOA', 'ns1.' || d.name || '. host.' || d.name || '. 1 3600 600 86400 300', 300, 0, false FROM domains d;
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, d.name, 'NS', 'ns1.' || d.name || '.', 300, 0, false FROM domains d;
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'www.' || d.name, 'A', '192.0.2.80', 300, 0, false FROM domains d;
    ANALYZE domains; ANALYZE records" > /dev/null || { fail "cannot fill the database"; exit 1; }
# 0.8 A10 with K6: a catalog producer and a member (the catalog is made by the loader of the start that ends the state)
pq "INSERT INTO domains (name, type) VALUES ('cat.test', 'PRODUCER'), ('k6m.test', 'MASTER');
    UPDATE domains SET catalog = 'cat.test' WHERE name = 'k6m.test';
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || '. host.' || name || '. 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name IN ('cat.test', 'k6m.test');
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid.', 300, 0, false FROM domains WHERE name = 'cat.test'" > /dev/null || { fail "cannot add the catalog"; exit 1; }

conf() {   # conf "extra database statements"
    cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify no;
    database { driver postgresql; conninfo-file "$T/ci"; loader-user "$PG_AS"; loader-path "$T/karidns-dbloader"; acl-ceiling { 127.0.0.1; };
               park-timeout 4000; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
}
start_srv() {
    : > "$LOG"
    env KARIDNS_TEST_START_WARN_S=2 "$KARIDNS" -c "$T/k.conf" -f > "$LOG" 2>&1 &
    SRV=$!
}
waitfor() { w=$1; shift; i=0; while kari_poll i $((w * 10)) $((w + 60)); do "$@" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
ctl_up() { $KA status > /dev/null 2>&1; }
st_has() { $KA status 2>/dev/null | grep -q "$1"; }
db_has() { $KA dbstatus 2>/dev/null | grep -q "$1"; }
dagq() { ./dag @127.0.0.1 -p "$PORT" "$1" "${2:-A}" +nohexdump +time=10 +tries=1 ${3:-} 2>&1; }
status_of() { sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
nlog() { grep -c "$1" "$LOG"; }
prom() { $KA stats 2>/dev/null | sed -n "s/^$1 //p" | head -1; }
served() { dagq www.z3.test A +time=1 | grep -q 'status: NOERROR'; }
say_state() { echo "    status: $($KA status 2>&1 | grep -E '^database:' | head -1); dbstatus: $($KA dbstatus 2>&1 | grep -E '^state:' | head -2 | tr '\n' ' ')"; }

echo "######## A. store none, the database cannot be reached at the start (PostgreSQL)"
conf "store none;"
start_srv
waitfor 60 ctl_up || { fail "the control channel did not answer"; tail -20 "$LOG"; }
waitfor 30 st_has '^database: starting for' && pass "karictl status: $($KA status 2>&1 | grep '^database:')" || { fail "status does not say starting"; say_state; }
waitfor 10 db_has '^state: starting since' && pass "karictl dbstatus has 'state: starting'" || fail "dbstatus has no 'state: starting' line"
[ "$(prom karidns_db_starting)" = 1 ] && pass "karictl stats: karidns_db_starting 1" || fail "karidns_db_starting is '$(prom karidns_db_starting)'"
[ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && pass "one begin line" || fail "begin lines: $(nlog '\[DB\] starting: the database zones')"
NQ=4
k=0; NOANS=0
while [ $k -lt $NQ ]; do dagq "nx$k.test" SOA +time=1 > /dev/null; [ "$?" = 9 ] && NOANS=$((NOANS + 1)); k=$((k + 1)); done
[ "$NOANS" = "$NQ" ] && pass "a name no zone covers is not answered while the start lasts ($NOANS of $NQ)" || fail "$((NQ - NOANS)) of $NQ queries were answered"
[ "$(prom karidns_db_start_dropped_total)" -ge "$NQ" ] 2>/dev/null && pass "counted: karidns_db_start_dropped_total $(prom karidns_db_start_dropped_total)" || fail "karidns_db_start_dropped_total $(prom karidns_db_start_dropped_total)"
$KA reload > /dev/null 2>&1
sleep 1
st_has '^database: starting for' && [ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && pass "karictl reload while it lasts neither ends nor restarts the state" || { fail "after the reload:"; say_state; }
waitfor 20 grep -q '\[DB\] (db.starting) still starting after 2 s' "$LOG" && [ "$(nlog 'still starting after')" = 1 ] && pass "one 'still starting after 2 s' line" || fail "the warning lines: $(nlog 'still starting after')"
cp -p "$T/ci.good" "$T/ci"
waitfor 90 st_has '^database: ready' && pass "the database came: ready" || { fail "the state did not end"; say_state; tail -15 "$LOG"; }
[ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "one end line: $(grep '\[DB\] starting ended after' "$LOG" | sed 's/.*\[DB\]/[DB]/' | cut -c1-160)" || fail "end lines: $(nlog '\[DB\] starting ended after')"
EN=$(sed -n 's/.*\[DB\] starting ended after .*, \([0-9]*\) queries not answered during the start.*/\1/p' "$LOG" | head -1)
SD=$(prom karidns_db_start_dropped_total)
[ -n "$EN" ] && [ "$EN" = "$SD" ] && [ "$EN" -ge "$NQ" ] && pass "the end line counts $EN queries = karidns_db_start_dropped_total $SD" || fail "end line says '$EN', karidns_db_start_dropped_total is '$SD'"
waitfor 30 served && pass "the zones of the database are answered" || fail "www.z3.test is not answered"
waitfor 20 sh -c "./dag @127.0.0.1 -p $PORT version.cat.test TXT +short +time=1 +tries=1 2>/dev/null | grep -q '\"2\"'" && pass "A10: the catalog zone that the loader makes from the database is served once the state ended" || fail "version.cat.test is not answered"
dagq nx1.test SOA | status_of | grep -q REFUSED && pass "a name no zone covers is REFUSED again" || fail "nx1.test after the start: $(dagq nx1.test SOA | status_of)"
stop_srv

echo
echo "######## B. the zone store, an empty store, $NZ zones (PostgreSQL)"
conf "store \"$T/store\";"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 120 st_has '^database: ready' && pass "ready: $($KA status 2>&1 | grep '^database:' | cut -c1-200)" || { fail "the state did not end"; say_state; tail -10 "$LOG"; }
[ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && [ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "one begin line and one end line: $(grep '\[DB\] starting ended after' "$LOG" | sed 's/.*\[DB\]/[DB]/' | cut -c1-200)" || fail "begin $(nlog '\[DB\] starting: the database zones') end $(nlog '\[DB\] starting ended after')"
LC=$(grep -n 'initial load complete' "$LOG" | head -1 | cut -d: -f1); EL=$(grep -n '\[DB\] starting ended after' "$LOG" | head -1 | cut -d: -f1); BL=$(grep -n '\[DB\] starting: the database' "$LOG" | head -1 | cut -d: -f1)
[ -n "$LC" ] && [ -n "$EL" ] && [ -n "$BL" ] && [ "$BL" -lt "$LC" ] && [ "$LC" -lt "$EL" ] && pass "the lines come in order: begin, initial load complete, end" || fail "order: begin $BL, initial load complete $LC, end $EL"
db_has '^state: ready (the start took' && pass "karictl dbstatus: $($KA dbstatus 2>&1 | grep '^state:' | head -1 | cut -c1-140)" || fail "dbstatus has no 'state: ready' line"
[ "$(prom karidns_db_starting)" = 0 ] && [ -n "$(prom karidns_db_start_seconds)" ] && pass "karictl stats: karidns_db_starting 0, karidns_db_start_seconds $(prom karidns_db_start_seconds), karidns_db_zones_unread $(prom karidns_db_zones_unread)" || fail "the Prometheus output"
$KA stats -f json 2>/dev/null | grep -q '"db_state":"ready","db_start_ms":[0-9]*,"db_zones_unread":[0-9]*,"db_start_dropped":[0-9]*' && pass "karictl stats -f json has db_state, db_start_ms, db_zones_unread, db_start_dropped" || fail "the JSON output"
waitfor 30 served && pass "the zones are answered" || fail "www.z3.test is not answered"
$KA reload > /dev/null 2>&1
sleep 1
[ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && st_has '^database: ready' && pass "karictl reload after the start does not begin it again" || fail "after the reload: $(nlog '\[DB\] starting: the database zones') begin lines"
stop_srv

echo
echo "run_db_k6_starting_pg_test: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
