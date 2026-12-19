#!/bin/sh
# run_db_k6_starting_test.sh - 0.8 K6: the state of the initial load of the database ("starting", then "ready"), with the SQLite3 driver.  The same checks with the PostgreSQL driver:
# tests/run_db_k6_starting_pg_test.sh.
#
# Phase A, `store none`, the database file is not there at the start (a loader that cannot read its database never ends its startup batch):
#   - `karictl status` says `database: starting`, `karictl dbstatus` has a `state: starting` line, `karictl stats` has karidns_db_starting 1 and (-f json) "db_state":"starting";
#   - the begin line is written once: `[DB] starting: the database zones are being loaded ...`;
#   - an ordinary query for a name that no zone covers is not answered (dag exit 9) and counted (karidns_not_ready_dropped_total, karidns_db_start_dropped_total): Q1, the engine does not
#     REFUSE a name whose zone may not have come yet; a zone transfer question for it is not dropped; a reload while it lasts neither ends nor restarts the state;
#   - once, and once only, `[DB] still starting after 2 s: ...` (KARIDNS_TEST_START_WARN_S=2);
#   - the database comes (the file moved in): one end line, `[DB] starting ended after N s: ... K queries not answered during the start` with K = karidns_db_start_dropped_total (and at least
#     the queries the test sent); `database: ready`; a name with no zone is REFUSED again; a loader that restarts (killed) and a reload do not begin the state again (still one begin line).
# Phase B, the same with `not-ready-answer servfail`: the query gets SERVFAIL + EDE 14 (not counted), the begin line names SERVFAIL, REFUSED after the start.
# Phase C, the zone store with every zone in it (a run before), the database away at the start (K6.3): the zones that are stored are answered at once, a name no zone covers is REFUSED at
#   once (the store protocol: every name is known, so the gate is off), the state stays `starting` (the loader's startup batch has not ended: nothing else says the database is read) and the
#   one WARNING says that no view waits for the first pass; when the database comes the state ends.
# Phase D, the zone store, an empty store and a database of KZ zones: exactly one begin line and one end line (the end line after `initial load complete`), `state: ready` in dbstatus, the
#   Prometheus and JSON outputs of karictl stats, and `karictl reload` does not begin the state again.
# Needs root (the loader runs as nobody), sqlite3, perl, ./dag, ./karictl, the server and the loader.  SKIP otherwise (and without KARIDNS_TEST_START_WARN_S in the server: make evict).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

DRIVER=sqlite3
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
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_k6.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    set +e
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    kari_kill_conf "$T/a.conf"
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PA=$(kari_port 0 $((23000 + $$ % 15000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
NZ=${K6_ZONES:-6}
KZ=${K6_FILL_ZONES:-2000}

command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }

install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/a.ctl.conf" <<EOF
socket "$T/a.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/a.ctl.conf"
KA="./karictl -c $T/a.ctl.conf"
# the database is a directory that is moved away and back
mkdb() {   # mkdb DIR ZONES
    mkdir "$1"
    sh tests/db/gen_sqlite3_zones.sh "$1/z.db" "$2" 7 > "$T/gen.log" 2>&1 || { echo "gen failed"; cat "$T/gen.log"; exit 1; }
    chown -R nobody "$1"; chmod 700 "$1"; chmod 600 "$1/z.db"*
}
DBSTMT() { echo "driver sqlite3; database-file \"$1/z.db\";"; }
conf() {   # conf DBDIR "extra database statements" ["extra options statements"]
    cat > "$T/a.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PA; notify no; allow-transfer { 127.0.0.1; }; send-extended-errors yes; ${3:-}
    database { $(DBSTMT "$1") loader-user "nobody"; loader-path "$T/karidns-dbloader"; acl-ceiling { 127.0.0.1; };
               park-timeout 5000; $2 };
};
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOF
}
start_srv() {
    : > "$T/a.log"
    env KARIDNS_TEST_START_WARN_S=2 "$KARIDNS" -c "$T/a.conf" -f > "$T/a.log" 2>&1 &
    SRV=$!
}
NSTOP=0
stop_srv() {
    NSTOP=$((NSTOP + 1)); cp "$T/a.log" "$T/a.$NSTOP.log" 2>/dev/null        # (KEEP=1: the log of every phase)
    kill -TERM "$SRV" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
waitfor() { w=$1; shift; i=0; while [ $i -lt $((w * 10)) ]; do "$@" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
ctl_up() { $KA status > /dev/null 2>&1; }
st_has() { $KA status 2>/dev/null | grep -q "$1"; }
db_has() { $KA dbstatus 2>/dev/null | grep -q "$1"; }
dagq() { ./dag @127.0.0.1 -p "$PA" "$1" "${2:-A}" +nohexdump +time=1 +tries=1 2>&1; }
status_of() { sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
nlog() { grep -c "$1" "$T/a.log"; }
prom() { $KA stats 2>/dev/null | sed -n "s/^$1 //p" | head -1; }
served() { dagq www.z3.test A | grep -q 'status: NOERROR'; }
say_state() { echo "    status: $($KA status 2>&1 | grep -E '^database:' | head -1); dbstatus: $($KA dbstatus 2>&1 | grep -E '^state:' | head -2 | tr '\n' ' ')"; }

# ------------------------------------------------------------------------------------------------------------------------------------------------------------
echo "######## A. store none, the database is not there at the start: starting, the engine's gate (Q1), the warning, then ready"
mkdb "$T/dbA" "$NZ"
mv "$T/dbA" "$T/dbA.gone"
conf "$T/dbA" "store none;"
start_srv
waitfor 60 ctl_up || { fail "the control channel did not answer"; tail -20 "$T/a.log"; }
waitfor 30 st_has '^database: starting for' && pass "karictl status: $($KA status 2>&1 | grep '^database:')" || { fail "status does not say starting"; say_state; }
waitfor 10 db_has '^state: starting since' && pass "karictl dbstatus: $($KA dbstatus 2>&1 | grep '^state:' | head -1 | cut -c1-160)" || fail "dbstatus has no 'state: starting' line"
[ "$(prom karidns_db_starting)" = 1 ] && pass "karictl stats: karidns_db_starting 1" || fail "karidns_db_starting is '$(prom karidns_db_starting)'"
$KA stats -f json 2>/dev/null | grep -q '"db_state":"starting"' && pass 'karictl stats -f json: "db_state":"starting"' || fail "no db_state starting in the JSON"
[ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && pass "one begin line: $(grep '\[DB\] starting: the database' "$T/a.log" | sed 's/.*\[DB\]/[DB]/' | cut -c1-170)" || fail "begin lines: $(nlog '\[DB\] starting: the database zones')"
D0=$(prom karidns_db_start_dropped_total); D0=${D0:-0}
NQ=5
k=0; NOANS=0
while [ $k -lt $NQ ]; do
    dagq "nx$k.test" SOA > "$T/q.$k.out"; rc=$?
    [ "$rc" = 9 ] && NOANS=$((NOANS + 1)) || { echo "  an answer: $(grep -E 'status:' "$T/q.$k.out" | head -1)"; }
    k=$((k + 1))
done
[ "$NOANS" = "$NQ" ] && pass "a name no zone covers is not answered while the start lasts ($NOANS of $NQ: dag exit 9)" || fail "$((NQ - NOANS)) of $NQ queries were answered"
D1=$(prom karidns_db_start_dropped_total); D1=${D1:-0}
[ "$((D1 - D0))" -ge "$NQ" ] 2>/dev/null && pass "counted: karidns_db_start_dropped_total $D0 -> $D1, karidns_not_ready_dropped_total $(prom karidns_not_ready_dropped_total)" || fail "karidns_db_start_dropped_total $D0 -> $D1"
./dag @127.0.0.1 -p "$PA" nx9.test AXFR +nohexdump +time=2 +tries=1 > "$T/x.out" 2>&1
grep -q 'status: REFUSED\|Transfer failed\|REFUSED' "$T/x.out" && pass "a zone transfer question is not dropped (answered REFUSED)" || { fail "AXFR of a name with no zone:"; head -8 "$T/x.out" | sed 's/^/    /'; }
$KA reload > /dev/null 2>&1
sleep 0.5
st_has '^database: starting for' && [ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && pass "karictl reload while it lasts neither ends nor restarts the state" || { fail "after the reload:"; say_state; }
waitfor 20 grep -q '\[DB\] still starting after 2 s' "$T/a.log" && pass "the warning: $(grep 'still starting after' "$T/a.log" | head -1 | sed 's/.*\[DB\]/[DB]/' | cut -c1-230)" || fail "no 'still starting after 2 s' line"
sleep 3
[ "$(nlog 'still starting after')" = 1 ] && pass "the warning is written once" || fail "the warning was written $(nlog 'still starting after') times"
mv "$T/dbA.gone" "$T/dbA"
waitfor 90 st_has '^database: ready' && pass "the database came: $($KA status 2>&1 | grep '^database:' | cut -c1-200)" || { fail "the state did not end"; say_state; tail -15 "$T/a.log"; }
[ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "one end line: $(grep '\[DB\] starting ended after' "$T/a.log" | sed 's/.*\[DB\]/[DB]/' | cut -c1-200)" || fail "end lines: $(nlog '\[DB\] starting ended after')"
EN=$(sed -n 's/.*\[DB\] starting ended after .*, \([0-9]*\) queries not answered during the start.*/\1/p' "$T/a.log" | head -1)
SD=$(prom karidns_db_start_dropped_total)
[ -n "$EN" ] && [ "$EN" = "$SD" ] && [ "$EN" -ge "$NQ" ] && pass "the end line counts $EN queries = karidns_db_start_dropped_total $SD (at least the $NQ sent)" || fail "end line says '$EN', karidns_db_start_dropped_total is '$SD'"
LC=$(grep -n 'initial load complete' "$T/a.log" | head -1 | cut -d: -f1); EL=$(grep -n '\[DB\] starting ended after' "$T/a.log" | head -1 | cut -d: -f1)
[ -n "$LC" ] && [ -n "$EL" ] && [ "$LC" -lt "$EL" ] && pass "the end line follows 'initial load complete' (which keeps its form: $(grep 'initial load complete' "$T/a.log" | head -1 | sed 's/.*\[DB\]/[DB]/' | cut -c1-90))" || fail "order of the lines: initial load complete $LC, end $EL"
[ "$(prom karidns_db_starting)" = 0 ] && pass "karictl stats: karidns_db_starting 0, karidns_db_start_seconds $(prom karidns_db_start_seconds)" || fail "karidns_db_starting is '$(prom karidns_db_starting)'"
$KA stats -f json 2>/dev/null | grep -q '"db_state":"ready"' && pass 'karictl stats -f json: "db_state":"ready"' || fail "no db_state ready in the JSON"
db_has '^state: ready (the start took' && pass "karictl dbstatus: $($KA dbstatus 2>&1 | grep '^state:' | head -1 | cut -c1-140)" || fail "dbstatus has no 'state: ready' line"
waitfor 20 served && pass "the zones of the database are answered" || fail "www.z3.test is not answered"
dagq nx1.test SOA | status_of | grep -q REFUSED && pass "a name no zone covers is REFUSED again (EDE 20)" || fail "nx1.test after the start: $(dagq nx1.test SOA | status_of)"
$KA reload > /dev/null 2>&1
sleep 1
LP=$(pgrep -f "karidns-dbloader" | head -3 | tr '\n' ' ')
for p in $(pgrep -f "$T/karidns-dbloader" 2>/dev/null); do kill -KILL "$p" 2>/dev/null; done      # (the loader of this test only: its path is in $T)
waitfor 30 sh -c "$KA dbstatus 2>/dev/null | grep -q 'loader: connected'" || fail "the loader did not come back"
sleep 1
st_has '^database: ready' && [ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && [ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "a reload and a loader that was killed do not begin the state again (one begin, one end line)" || { fail "the state after a reload and a loader restart:"; say_state; }
stop_srv

echo
echo "######## B. not-ready-answer servfail: SERVFAIL + EDE 14 while it starts, not counted"
mv "$T/dbA" "$T/dbA.gone"
conf "$T/dbA" "store none;" "not-ready-answer servfail;"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 30 st_has '^database: starting for' && pass "starting" || { fail "status does not say starting"; say_state; }
grep -q '\[DB\] starting: .*SERVFAIL' "$T/a.log" && pass "the begin line names SERVFAIL" || fail "the begin line: $(grep '\[DB\] starting:' "$T/a.log" | cut -c1-200)"
ok=0
for i in 1 2 3 4 5 6; do dagq nx1.test SOA > "$T/q3.out"; grep -q 'status: SERVFAIL' "$T/q3.out" && { ok=1; break; }; sleep 0.3; done
[ "$ok" = 1 ] && grep -q 'EDE: 14' "$T/q3.out" && pass "the query gets SERVFAIL + EDE 14" || { fail "servfail while starting:"; grep -E 'status:|EDE|reached' "$T/q3.out" | sed 's/^/    /'; }
[ "$(prom karidns_db_start_dropped_total)" = 0 ] && pass "a SERVFAIL answer is not counted as dropped" || fail "karidns_db_start_dropped_total $(prom karidns_db_start_dropped_total)"
mv "$T/dbA.gone" "$T/dbA"
waitfor 90 st_has '^database: ready' && pass "ready" || { fail "the state did not end"; say_state; }
dagq nx1.test SOA | status_of | grep -q REFUSED && pass "REFUSED after the start" || fail "nx1.test after the start: $(dagq nx1.test SOA | status_of)"
stop_srv

echo
echo "######## C. the zone store holds every zone, the database is away at the start: the stored zones answer, the state stays starting (K6.3)"
mkdb "$T/dbC" "$NZ"
conf "$T/dbC" "store \"$T/store\";"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 60 st_has '^database: ready' && pass "a first run fills the store: ready" || { fail "the first run did not become ready"; say_state; tail -10 "$T/a.log"; }
waitfor 60 sh -c "[ \"\$($KA store -k 2>/dev/null | sed -n 's/^store.zones.stored=//p' | head -1)\" -ge $NZ ] 2>/dev/null" && pass "the store holds the $NZ zones" || fail "the store holds $($KA store -k 2>/dev/null | sed -n 's/^store.zones.stored=//p' | head -1) zones"
stop_srv
mv "$T/dbC" "$T/dbC.gone"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 30 served && pass "a stored zone is answered at once while the database is away" || fail "www.z3.test is not answered from the store"
dagq nx1.test SOA | status_of | grep -q REFUSED && pass "a name no zone covers is REFUSED (the store knows every name: no gate, no drop)" || fail "nx1.test with a populated store: $(dagq nx1.test SOA | status_of)"
waitfor 20 grep -q '\[DB\] still starting after 2 s' "$T/a.log" && pass "the one warning: $(grep 'still starting after' "$T/a.log" | head -1 | sed 's/.*\[DB\]/[DB]/' | cut -c1-200)" || fail "no 'still starting after 2 s' line"
grep 'still starting after' "$T/a.log" | grep -q ', 0 view(s) wait for the first pass' && pass "it says that no view waits for the first pass of the store" || fail "the warning does not say it: $(grep 'still starting after' "$T/a.log" | cut -c1-250)"
st_has '^database: starting for' && pass "the state stays starting until the loader's startup batch ends: $($KA status 2>&1 | grep '^database:' | cut -c1-120)" || { fail "the state"; say_state; }
mv "$T/dbC.gone" "$T/dbC"
waitfor 90 st_has '^database: ready' && pass "the database is back: ready" || { fail "the state did not end"; say_state; }
[ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "one end line" || fail "end lines: $(nlog '\[DB\] starting ended after')"
stop_srv

# ------------------------------------------------------------------------------------------------------------------------------------------------------------
echo
echo "######## D. the zone store, an empty store, $KZ zones ($DRIVER): one begin line, one end line"
mkdb "$T/dbD" "$KZ"
conf "$T/dbD" "store \"$T/storeD\";"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 120 st_has '^database: ready' && pass "ready: $($KA status 2>&1 | grep '^database:' | cut -c1-220)" || { fail "the state did not end"; say_state; tail -10 "$T/a.log"; }
[ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && [ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "one begin line and one end line: $(grep '\[DB\] starting ended after' "$T/a.log" | sed 's/.*\[DB\]/[DB]/' | cut -c1-210)" || fail "begin $(nlog '\[DB\] starting: the database zones') end $(nlog '\[DB\] starting ended after')"
LC=$(grep -n 'initial load complete' "$T/a.log" | head -1 | cut -d: -f1); EL=$(grep -n '\[DB\] starting ended after' "$T/a.log" | head -1 | cut -d: -f1); BL=$(grep -n '\[DB\] starting: the database' "$T/a.log" | head -1 | cut -d: -f1)
[ -n "$LC" ] && [ -n "$EL" ] && [ -n "$BL" ] && [ "$BL" -lt "$LC" ] && [ "$LC" -lt "$EL" ] && pass "the lines come in order: begin, initial load complete, end" || fail "order: begin $BL, initial load complete $LC, end $EL"
db_has '^state: ready (the start took' && pass "karictl dbstatus: $($KA dbstatus 2>&1 | grep '^state:' | head -1 | cut -c1-140)" || fail "dbstatus has no 'state: ready' line"
[ "$(prom karidns_db_starting)" = 0 ] && [ -n "$(prom karidns_db_start_seconds)" ] && pass "karictl stats: karidns_db_starting 0, karidns_db_start_seconds $(prom karidns_db_start_seconds), karidns_db_zones_unread $(prom karidns_db_zones_unread), karidns_db_start_dropped_total $(prom karidns_db_start_dropped_total)" || fail "the Prometheus output"
$KA stats -f json 2>/dev/null | grep -q '"db_state":"ready","db_start_ms":[0-9]*,"db_zones_unread":[0-9]*,"db_start_dropped":[0-9]*' && pass "karictl stats -f json has db_state, db_start_ms, db_zones_unread, db_start_dropped" || fail "the JSON output"
waitfor 30 served && pass "the zones are answered" || fail "www.z3.test is not answered"
$KA reload > /dev/null 2>&1
sleep 1
[ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && st_has '^database: ready' && pass "karictl reload after the start does not begin it again" || fail "after the reload: $(nlog '\[DB\] starting: the database zones') begin lines"
stop_srv

echo
echo "run_db_k6_starting_test ($DRIVER): $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
