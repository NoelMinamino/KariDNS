#!/bin/sh
# run_db_k6_starting_test.sh - 0.8 K6: the state of the initial load of the database ("starting", then "ready"), with the SQLite3 driver.  The same checks with the PostgreSQL driver:
# tests/run_db_k6_starting_pg_test.sh.
#
# Phase A, `store none`, the database file is not there at the start (a loader that cannot read its database never ends its startup batch):
#   - `karictl status` says `database: starting`, `karictl dbstatus` has a `state: starting` line, `karictl stats` has karidns_db_starting 1 and (-f json) "db_state":"starting";
#   - the begin line is written once: `[DB] starting: the database zones are being loaded ...`;
#   - an ordinary query for a name that no zone covers is not answered (dag exit 9) and counted (karidns_not_ready_dropped_total, karidns_db_start_dropped_total): Q1, the engine does not
#     REFUSE a name whose zone may not have come yet; a zone transfer question for it is not dropped; a reload while it lasts neither ends nor restarts the state;
#   - once, and once only, `[DB] (db.starting) still starting after 2 s: ...` (KARIDNS_TEST_START_WARN_S=2);
#   - the database comes (the file moved in): one end line, `[DB] starting ended after N s: ... K queries not answered during the start` with K = karidns_db_start_dropped_total (and at least
#     the queries the test sent); `database: ready`; a name with no zone is REFUSED again; a loader that restarts (killed) and a reload do not begin the state again (still one begin line).
# Phase B, the same with `not-ready-answer servfail`: the query gets SERVFAIL + EDE 14 (not counted), the begin line names SERVFAIL, REFUSED after the start.
# Phase C, the zone store and the database away at the start (K6.3, D2): C1, an empty store (a first run) stays `starting` (nothing says the database was read: the WARNING says a view waits for the
#   first pass of the store), the database comes: ready, the store holds every zone; C2, the store holds every view and the database is away again: `ready` at once, the stored zones are answered, a name no
#   zone covers is REFUSED (the store knows every name, no gate), one begin and one end line, no `still starting` warning, and the loader's line about the database that cannot be read says the outage.
# Phase D, the zone store, an empty store and a database of KZ zones: exactly one begin line and one end line (the end line after `initial load complete`), `state: ready` in dbstatus, the
#   Prometheus and JSON outputs of karictl stats, and `karictl reload` does not begin the state again.
# Phase E, `store none`, three views (D1): vb's database cannot be read, va's can, vn has "database none;" (loopback aliases 127.0.0.2/3/4 as the clients of the views): va answers REFUSED for a name no zone
#   covers although the state is still `starting`, vb is not answered (dag exit 9, counted), vn is REFUSED, class ANY in vb is a FORMERR, an UPDATE for vb is answered; the database of vb comes: ready.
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
    for ip in ${EADDED:-}; do [ "$ip" = skip ] || ifconfig lo0 inet "$ip" -alias 2>/dev/null; done
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0; EADDED=""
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
waitfor() { w=$1; shift; i=0; while kari_poll i $((w * 10)) $((w + 60)); do "$@" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
ctl_up() { $KA status > /dev/null 2>&1; }
st_has() { $KA status 2>/dev/null | grep -q "$1"; }
db_has() { $KA dbstatus 2>/dev/null | grep -q "$1"; }
dagq() { ./dag @127.0.0.1 -p "$PA" "$1" "${2:-A}" +nohexdump +time=10 +tries=1 ${3:-} 2>&1; }
status_of() { sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
nlog() { grep -c "$1" "$T/a.log"; }
prom() { $KA stats 2>/dev/null | sed -n "s/^$1 //p" | head -1; }
served() { dagq www.z3.test A +time=1 | grep -q 'status: NOERROR'; }
say_state() { echo "    status: $($KA status 2>&1 | grep -E '^database:' | head -1); dbstatus: $($KA dbstatus 2>&1 | grep -E '^state:' | head -2 | tr '\n' ' ')"; }

# ------------------------------------------------------------------------------------------------------------------------------------------------------------
echo "######## A. store none, the database is not there at the start: starting, the engine's gate (Q1), the warning, then ready"
mkdb "$T/dbA" "$NZ"
# 0.8 A10 with K6: the database has a catalog producer and a member; the catalog is made by the loader of the start that ended the state, and the producer's reads are no reason for `starting` to last
sqlite3 "$T/dbA/z.db" "INSERT INTO domains (name, type) VALUES ('cat.test', 'PRODUCER'), ('k6m.test', 'MASTER');
UPDATE domains SET catalog = 'cat.test' WHERE name = 'k6m.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name IN ('cat.test', 'k6m.test');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid.', 300, 0, 0 FROM domains WHERE name = 'cat.test'"
chown -R nobody "$T/dbA"; chmod 600 "$T/dbA/z.db"*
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
    dagq "nx$k.test" SOA +time=1 > "$T/q.$k.out"; rc=$?
    [ "$rc" = 9 ] && NOANS=$((NOANS + 1)) || { echo "  an answer: $(grep -E 'status:' "$T/q.$k.out" | head -1)"; }
    k=$((k + 1))
done
[ "$NOANS" = "$NQ" ] && pass "a name no zone covers is not answered while the start lasts ($NOANS of $NQ: dag exit 9)" || fail "$((NQ - NOANS)) of $NQ queries were answered"
D1=$(prom karidns_db_start_dropped_total); D1=${D1:-0}
[ "$((D1 - D0))" -ge "$NQ" ] 2>/dev/null && pass "counted: karidns_db_start_dropped_total $D0 -> $D1, karidns_not_ready_dropped_total $(prom karidns_not_ready_dropped_total)" || fail "karidns_db_start_dropped_total $D0 -> $D1"
./dag @127.0.0.1 -p "$PA" nx9.test AXFR +nohexdump +time=10 +tries=1 > "$T/x.out" 2>&1
grep -q 'status: REFUSED\|Transfer failed\|REFUSED' "$T/x.out" && pass "a zone transfer question is not dropped (answered REFUSED)" || { fail "AXFR of a name with no zone:"; head -8 "$T/x.out" | sed 's/^/    /'; }
$KA reload > /dev/null 2>&1
sleep 0.5
st_has '^database: starting for' && [ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && pass "karictl reload while it lasts neither ends nor restarts the state" || { fail "after the reload:"; say_state; }
waitfor 20 grep -q '\[DB\] (db.starting) still starting after 2 s' "$T/a.log" && pass "the warning: $(grep 'still starting after' "$T/a.log" | head -1 | sed 's/.*\[DB\]/[DB]/' | cut -c1-230)" || fail "no 'still starting after 2 s' line"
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
waitfor 20 sh -c "./dag @127.0.0.1 -p $PA version.cat.test TXT +short +time=1 +tries=1 2>/dev/null | grep -q '\"2\"'" && pass "A10: the catalog zone that the loader makes from the database is served once the state ended" || fail "version.cat.test is not answered: $(dagq version.cat.test TXT | grep -E 'status:' | head -1)"
dagq nx1.test SOA | status_of | grep -q REFUSED && pass "a name no zone covers is REFUSED again (EDE 20)" || fail "nx1.test after the start: $(dagq nx1.test SOA | status_of)"
$KA reload > /dev/null 2>&1
sleep 1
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
for i in 1 2 3 4 5 6; do dagq nx1.test SOA +time=1 > "$T/q3.out"; grep -q 'status: SERVFAIL' "$T/q3.out" && { ok=1; break; }; sleep 0.3; done
[ "$ok" = 1 ] && grep -q 'EDE: 14' "$T/q3.out" && pass "the query gets SERVFAIL + EDE 14" || { fail "servfail while starting:"; grep -E 'status:|EDE|reached' "$T/q3.out" | sed 's/^/    /'; }
[ "$(prom karidns_db_start_dropped_total)" = 0 ] && pass "a SERVFAIL answer is not counted as dropped" || fail "karidns_db_start_dropped_total $(prom karidns_db_start_dropped_total)"
mv "$T/dbA.gone" "$T/dbA"
waitfor 90 st_has '^database: ready' && pass "ready" || { fail "the state did not end"; say_state; }
dagq nx1.test SOA | status_of | grep -q REFUSED && pass "REFUSED after the start" || fail "nx1.test after the start: $(dagq nx1.test SOA | status_of)"
stop_srv

echo
echo "######## C. the zone store, the database away at the start (K6.3, D2): C1 an empty store stays starting; C2 a store that holds every view is ready at once"
mkdb "$T/dbC" "$NZ"
mv "$T/dbC" "$T/dbC.gone"
conf "$T/dbC" "store \"$T/store\";"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 30 st_has '^database: starting for' && pass "C1: an empty store and no database: starting ($($KA status 2>&1 | grep '^database:' | cut -c1-120))" || { fail "C1: the state"; say_state; }
waitfor 20 grep -q '\[DB\] (db.starting) still starting after 2 s' "$T/a.log" && pass "C1: the one warning: $(grep 'still starting after' "$T/a.log" | head -1 | sed 's/.*\[DB\]/[DB]/' | cut -c1-200)" || fail "C1: no 'still starting after 2 s' line"
grep 'still starting after' "$T/a.log" | grep -q ', [1-9][0-9]* view(s) wait for the first pass' && pass "C1: it says a view waits for the first pass of the store" || fail "C1: the warning: $(grep 'still starting after' "$T/a.log" | cut -c1-250)"
sleep 1
st_has '^database: starting for' && pass "C1: still starting (nothing says the database was read)" || { fail "C1: the state after the warning"; say_state; }
mv "$T/dbC.gone" "$T/dbC"
waitfor 90 st_has '^database: ready' && pass "C1: the database came: ready" || { fail "C1: the state did not end"; say_state; tail -10 "$T/a.log"; }
[ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "C1: one end line" || fail "C1: end lines: $(nlog '\[DB\] starting ended after')"
waitfor 60 sh -c "[ \"\$($KA store -k 2>/dev/null | sed -n 's/^store.zones.stored=//p' | head -1)\" -ge $NZ ] 2>/dev/null" && pass "C1: the store holds the $NZ zones" || fail "C1: the store holds $($KA store -k 2>/dev/null | sed -n 's/^store.zones.stored=//p' | head -1) zones"
stop_srv
mv "$T/dbC" "$T/dbC.gone"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 30 st_has '^database: ready' && pass "C2: a store that holds every view and no database: ready at once ($($KA status 2>&1 | grep '^database:' | cut -c1-100))" || { fail "C2: the state"; say_state; }
waitfor 30 served && pass "C2: a stored zone is answered while the database is away" || fail "C2: www.z3.test is not answered from the store"
dagq nx1.test SOA | status_of | grep -q REFUSED && pass "C2: a name no zone covers is REFUSED (the store knows every name: no gate, no drop)" || fail "C2: nx1.test with a populated store: $(dagq nx1.test SOA | status_of)"
[ "$(nlog '\[DB\] starting: the database zones are being loaded')" = 1 ] && [ "$(nlog '\[DB\] starting ended after')" = 1 ] && pass "C2: one begin line, one end line" || fail "C2: begin $(nlog '\[DB\] starting: the database zones') end $(nlog '\[DB\] starting ended after')"
waitfor 20 grep -q "could not be read" "$T/a.log" && pass "C2: the unreadable database is still said: $(grep 'could not be read' "$T/a.log" | head -1 | sed 's/.*\(view\)/\1/' | cut -c1-140)" || fail "C2: no line about the database that cannot be read"
sleep 2.5
[ "$(nlog 'still starting after')" = 0 ] && pass "C2: no 'still starting' warning (the state is ready)" || fail "C2: the warning was written"
st_has '^database: ready' && pass "C2: still ready" || { fail "C2: the state"; say_state; }
stop_srv
mv "$T/dbC.gone" "$T/dbC"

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
echo
echo "######## E. store none, three views (D1): the database of one view cannot be read, the other views answer; a view with \"database none;\", UPDATE and a class other than IN are not dropped"
EADDED=""
for ip in 127.0.0.2 127.0.0.3 127.0.0.4; do
    ifconfig lo0 2>/dev/null | grep -q "inet $ip " && continue
    if ifconfig lo0 inet "$ip/32" alias 2>/dev/null; then EADDED="$EADDED $ip"; else echo "  [SKIP] phase E: cannot add the loopback alias $ip"; EADDED="skip"; break; fi
done
if [ "$EADDED" != skip ]; then
    mkdb "$T/dbEa" "$NZ"
    mkdb "$T/dbEb" "$NZ"
    mv "$T/dbEb" "$T/dbEb.gone"
    cat > "$T/a.conf" <<EOC
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PA; notify no; allow-transfer { 127.0.0.1; }; send-extended-errors yes;
    database { driver sqlite3; database-file "$T/dbEa/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; acl-ceiling { 127.0.0.1; };
               park-timeout 5000; store none; };
};
view "va" { match-clients { 127.0.0.2; }; database-file "$T/dbEa/z.db"; };
view "vb" { match-clients { 127.0.0.3; }; database-file "$T/dbEb/z.db"; };
view "vn" { match-clients { 127.0.0.4; }; database none; };
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOC
    start_srv
    waitfor 60 ctl_up || fail "the control channel did not answer"
    vq() { ./dag @127.0.0.1 -p "$PA" -b "$1" "$2" "${3:-A}" +nohexdump +time=10 +tries=1 ${4:-} 2>&1; }
    # the view va was read in the startup batch that said vb could not be: it answers (REFUSED for a name it does not have), vb is silent
    ok=0; i=0
    while kari_poll i 300; do vq 127.0.0.2 nx1.test SOA +time=1 | status_of | grep -q REFUSED && { ok=1; break; }; sleep 0.1; i=$((i + 1)); done
    [ "$ok" = 1 ] && pass "E: the view whose database was read answers REFUSED for a name no zone covers" || { fail "E: view va stays silent"; say_state; tail -12 "$T/a.log"; }
    st_has '^database: starting for' && pass "E: the state is still starting (the database of vb was not read): $($KA status 2>&1 | grep '^database:' | cut -c1-90)" || { fail "E: the state"; say_state; }
    vq 127.0.0.2 www.z3.test A | grep -q 'status: NOERROR' && pass "E: a zone of va is answered" || fail "E: www.z3.test in va"
    E0=$(prom karidns_db_start_dropped_total); E0=${E0:-0}
    vq 127.0.0.3 nx1.test SOA +time=1 > "$T/e.vb.out"; rc=$?
    { [ "$rc" = 9 ] && ! grep -q 'status:' "$T/e.vb.out"; } && pass "E: the view whose database cannot be read is not answered (dag exit 9)" || { fail "E: vb: exit $rc $(grep 'status:' "$T/e.vb.out" | head -1)"; }
    E1=$(prom karidns_db_start_dropped_total); E1=${E1:-0}
    [ "$((E1 - E0))" -ge 1 ] 2>/dev/null && pass "E: and counted: karidns_db_start_dropped_total $E0 -> $E1" || fail "E: karidns_db_start_dropped_total $E0 -> $E1"
    vq 127.0.0.4 nx1.test SOA | status_of | grep -q REFUSED && pass "E: a view with database none is REFUSED (never silent)" || fail "E: vn: $(vq 127.0.0.4 nx1.test SOA | status_of)"

    cat > "$T/upd.pl" <<'EOP'
use strict; use warnings; use IO::Socket::INET;
my ($src, $port, $opcode, $qclass) = @ARGV;      # a raw question: opcode 5 = UPDATE (type SOA), 0 = QUERY
my $s = IO::Socket::INET->new(Proto => 'udp', LocalAddr => $src, PeerAddr => "127.0.0.1:$port") or die "socket: $!";
my $name = join('', map { chr(length($_)) . $_ } split(/\./, 'nx1.test')) . "\0";
my $pkt = pack('nnnnnn', 0x5151, $opcode << 11, 1, 0, 0, 0) . $name . pack('nn', 6, $qclass);
$s->send($pkt);
my $rin = ''; vec($rin, fileno($s), 1) = 1;
my $r = $rin;
if (select($r, undef, undef, 10) > 0) { my $buf; $s->recv($buf, 4096); printf("answered rcode=%d opcode=%d\n", ord(substr($buf, 3, 1)) & 15, (ord(substr($buf, 2, 1)) >> 3) & 15); exit 0; }
print "no answer\n"; exit 9;
EOP
    perl "$T/upd.pl" 127.0.0.3 "$PA" 5 1 > "$T/upd.out" 2>&1 && grep -q '^answered' "$T/upd.out" && pass "E: an UPDATE for the silent view is answered ($(cat "$T/upd.out"))" || fail "E: UPDATE in vb: $(cat "$T/upd.out")"
    perl "$T/upd.pl" 127.0.0.3 "$PA" 0 255 > "$T/any.out" 2>&1 && grep -q 'rcode=1 ' "$T/any.out" && pass "E: class ANY in the silent view is a FORMERR, not dropped" || fail "E: class ANY in vb: $(cat "$T/any.out")"
    mv "$T/dbEb.gone" "$T/dbEb"
    waitfor 90 st_has '^database: ready' && pass "E: the database of vb came: ready" || { fail "E: the state did not end"; say_state; tail -12 "$T/a.log"; }
    vq 127.0.0.3 nx1.test SOA | status_of | grep -q REFUSED && pass "E: vb is REFUSED for a name no zone covers after the start" || fail "E: vb after the start: $(vq 127.0.0.3 nx1.test SOA | status_of)"
    vq 127.0.0.3 www.z3.test A | grep -q 'status: NOERROR' && pass "E: a zone of vb is answered" || fail "E: www.z3.test in vb"
    stop_srv
fi
for ip in $EADDED; do [ "$ip" = skip ] || ifconfig lo0 inet "$ip" -alias 2>/dev/null; done


echo "run_db_k6_starting_test ($DRIVER): $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
