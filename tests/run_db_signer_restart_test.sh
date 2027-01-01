#!/bin/sh
# run_db_signer_restart_test.sh - signer-wait across restarts and under memory-limit (0.7, P3 paths (c) and (d)), SQLite3 (SIGNER_DB=pg: PostgreSQL,
# tests/run_db_signer_restart_pg_test.sh).
#
# A zone with the domainmetadata X-KARIDNS-SIGNER=1 and a row in karidns_signer_state (what karidns-signer writes when it has signed the zone: signed_serial,
# signed_at) is changed by somebody else; the change waits for the signer.  Every part runs without the zone store (`store none;`) and with it.  Checked:
#   R1  (d) a restart of the server: with the store the signed version (the image) keeps serving after the start, the zone is named as waiting again and a
#       WARNING says so, until the signer has signed it (its state row) and asked for the reload; without the store there is no signed version after the
#       start: the zone is served as it is and that is said (the WARNING of signer-wait, store.recon.signer.unsigned / the dbstatus line).
#       Before 0.7 (d) the start of the loader released every hold: the store served the unsigned version after the restart.
#   R2  (d) a restart of the loader alone (the supervisor starts it again): the Backend keeps the signed version (in memory, or its image) and the zone waits
#       again, in both modes.  Before (d) the new loader's full comparison sent the unsigned version (store none) or released the hold (store).
#   R3  the signer's metadata is removed while the server is down: the zone does not wait any more, its version is read as it is after the start.
#   R5  (store only) the zone changes while the server is down and the change log loses the rows after the Backend's cursor (a gap): the start lists every
#       zone (a manifest pass).  The signed version (the image) keeps serving and the zone waits.  Before the fix the Backend dropped KDB_EF_HOLD of the
#       MANIFEST entries (dns_db_recon.c rt_page()): the pass fetched and served the version the signer had not signed.
#   R6  (store only) the same while the server runs: the zone changes and the rows of the change leave the change log in the same transaction, so the auto
#       batch finds a gap and lists every zone.  The zone the signer works on keeps its signed version and waits.  Before the fix the loader held in a pass
#       only the zones of a start (karidns_dbloader.c store_view()): the entry went out without KDB_EF_HOLD.
#   R7  (store only) the server runs; a gap makes a pass, and the pass waits (KARIDNS_TEST_SIGW_PAUSE) after it read the signer's state: the zone is edited then, so
#       the wait set does not name it.  The pass reads the signer's state again, in a new snapshot, for every zone of a page (dbloader st_pend_flush()): the signed
#       version keeps serving.
#   R7b (store only) a writer's transaction that edits the zone is opened before the loader starts again and commits while the start waits after it read the
#       signer's state: the start's drain reads the edit; its entry is put off and held (no clock: a transaction of any age).
#   R10 (store only) the signer signs a new version and asks for its reload; while the fetch of that body waits (KARIDNS_TEST_FETCH_PAUSE), somebody edits the zone:
#       the body read is the edit, which the signer has not signed.  It must not replace the signed version (ZONE_BEGIN KDB_ZF_SIGNER_WAIT, db_store_fetch_hold()).
#   R11 (store only) `karictl reload <zone> force` of a zone that waits for the signer reads the version in the database as it is (the operator's override): the mark of
#       the fetched body does not hold it again (db_store_fetch_forced_take()).
#   R7, R7b and R10 need a loader built with the test switches (KARIDNS_TEST_EVICT: make karidns-dbloader-evict); they SKIP without one.
#   R8  (store only) a zone newly marked for the signer, with no state row of the signer, waits because a drain held its change (the metadata rule); a gap pass does
#       not release it (the pass holds what is on the list of the waiting zones and is still the signer's).
#   R9  (PostgreSQL, store only) more than 64 zones in karidns_reload_requests at once make a diff of every zone; the zone that still waits for the signer stays held.
#   R12 (0.7) a writer's transaction begins before a signature and commits after it with the SOA serial unchanged: its changed_at is not after signed_at, but
#       the generation moved past signed_generation, so the edit waits while the server runs and after a restart (store: the signed version keeps serving).
#       Before the fix the time rule took the edit for older than the signature: while the server ran the drain held it (the metadata rule), but every
#       start named no zone as waiting and served the edit (store: instead of the signed image).
#   R4  a signer that keeps a zone waiting is said: KARIDNS_SIGNER_STUCK_MS (a wrapper of the loader sets it) makes the hourly WARNING come after 2 s.
#   C1  (c) `store none` + memory-limit: a big zone of the signer whose change waits stays in memory while a sweep over 200 other zones takes everything
#       else out (dbstatus "held there", "held in memory now: 1 zone(s)", the WARNING that the holds keep the zones above memory-limit) and every zone of the
#       sweep is still answered (the held bytes do not hold the fetches back).  Before (c) the zone was taken out and the next query read the unsigned version.
#       The WARNING is checked after memory-limit is lowered below the held zone (karictl reconfig): the sweep alone does not reach above the limit on a slow build.
#
# Needs root (the server starts as root and drops to nobody, the loader is root-owned).  SKIP otherwise and when a binary or the database is missing.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
SIGNER_DB=${SIGNER_DB:-sqlite3}
NAME=run_db_signer_restart_test
[ "$SIGNER_DB" = pg ] && NAME=run_db_signer_restart_pg_test

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER" ./tests/db/zone2sql; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }
if [ "$SIGNER_DB" = pg ]; then
    "$LOADER" --drivers | grep -qx postgresql || { echo "SKIP: $LOADER has no PostgreSQL driver"; exit 0; }
else
    command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
    "$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_sigrst.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; SRV2=""
stop_server() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
if [ "$SIGNER_DB" = pg ]; then . "$ROOT/tests/db/pg_lib.sh"; fi
cleanup() {
    stop_server
    [ -n "$SRV2" ] && { kill -TERM "$SRV2"; wait "$SRV2"; } 2>/dev/null
    [ "$SIGNER_DB" = pg ] && pg_cleanup
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
if [ "$SIGNER_DB" = pg ]; then
    pg_setup sigrst || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
fi

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
mkdir "$T/z" "$T/db"; chmod 755 "$T/z"; chown nobody "$T/db"; chmod 777 "$T/db"
DB="$T/db/s.db"

# ---- the database, either driver
if [ "$SIGNER_DB" = pg ]; then
    PGOPTIONS="$PGOPTIONS -c synchronous_commit=off"; export PGOPTIONS
    sq() { pq "$1" > /dev/null; }
    sqv() { pq "$1"; }
    newdb() { pq "DROP SCHEMA public CASCADE; CREATE SCHEMA public" > /dev/null; pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null; }
    zsql() { ./tests/db/zone2sql --dialect pgsql "$T/z/$1.zone" 2>/dev/null; }
    sqf() { pf "$1" > /dev/null; }
    loadz() { ./tests/db/zone2sql --dialect pgsql "$T/z/$1.zone" > "$T/z/$1.sql" 2>/dev/null && pf "$T/z/$1.sql" > /dev/null; }
    NOW="extract(epoch FROM now())::bigint"
    TS() { printf 'to_timestamp(%s)' "$1"; }
    SERIES() { printf 'SELECT generate_series(0, %s) AS i' "$(($1 - 1))"; }
    pg_conninfo_file "$T/ci"
    DBSTMT() { printf 'driver postgresql; conninfo-file "%s"; loader-user "%s";' "$T/ci" "$PG_AS"; }
else
    # (no fsync() for the writes of the test: it is about the time between a change and its signature, see start_server())
    NOSYNC="PRAGMA synchronous=OFF"
    sq() { sqlite3 -cmd ".timeout 10000" -cmd "$NOSYNC" "$DB" "$1"; chmod 666 "$DB"* 2>/dev/null; }
    sqv() { sqlite3 -cmd ".timeout 10000" "$DB" "$1"; }
    newdb() { rm -f "$DB" "$DB-wal" "$DB-shm"; sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null; sqlite3 "$DB" < db/karidns_ext.sqlite3.sql; chmod 666 "$DB"; }
    zsql() { ./tests/db/zone2sql --dialect sqlite3 "$T/z/$1.zone" 2>/dev/null; }
    sqf() { { echo "$NOSYNC;"; cat "$1"; } | sqlite3 -bail -cmd ".timeout 10000" "$DB"; chmod 666 "$DB"*; }
    loadz() { ./tests/db/zone2sql --dialect sqlite3 "$T/z/$1.zone" 2>/dev/null | sqlite3 -cmd ".timeout 10000" -cmd "$NOSYNC" "$DB"; chmod 666 "$DB"*; }
    NOW="CAST(strftime('%s','now') AS INTEGER)"
    TS() { printf '%s' "$1"; }
    SERIES() { printf 'WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < %s) SELECT i FROM n' "$(($1 - 1))"; }
    DBSTMT() { printf 'driver sqlite3; database-file "%s"; loader-user "nobody";' "$DB"; }
fi
zonefile() {   # zonefile NAME SERIAL WWW-ADDRESS
    cat > "$T/z/$1.zone" <<EOF
\$ORIGIN $1.
\$TTL 300
@ SOA ns1.$1. host.$1. $2 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
www A $3
EOF
}
mkzone() {   # mkzone NAME SERIAL WWW-ADDRESS
    zonefile "$1" "$2" "$3"
    loadz "$1"
}
# a zone of the signer, signed by it: the metadata and its state row (the serial it wrote, signed a second from now)
addsigner() {   # addsigner NAME SERIAL ADDRESS
    mkzone "$1" "$2" "$3"
    sq "$(meta_sql "$1")"
    signed "$1" "$2"
}
meta_sql() { printf "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-SIGNER', '1' FROM domains WHERE name = '%s'" "$1"; }
state_sql() {   # state_sql NAME SERIAL SECONDS
    printf "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) SELECT d.id, %s, %s,
          (SELECT z.generation FROM karidns_zone_state z WHERE z.domain_id = d.id) FROM domains d WHERE d.name = '%s'" "$(TS "$NOW + $3")" "$2" "$1"
}
signed() {   # signed NAME SERIAL [SECONDS]: what the signer writes after it has signed the zone (signed_at SECONDS from now, default 1; 0.7: the generation it left)
    sq "BEGIN; DELETE FROM karidns_signer_state WHERE domain_id = (SELECT id FROM domains WHERE name = '$1'); $(state_sql "$1" "$2" "${3:-1}"); COMMIT"
}
# a zone of the signer that somebody has changed after the signature, all of it in ONE transaction: the loader, which runs, never sees the signed version (with a transaction for each step it can read that one
# on a slow machine, and then rightly holds the change: CI, PR #562)
addsigner_changed() {   # addsigner_changed NAME SERIAL ADDRESS NEW-SERIAL NEW-ADDRESS
    zonefile "$1" "$2" "$3"
    { echo "BEGIN;"; zsql "$1" | grep -vx -e "BEGIN;" -e "COMMIT;"; echo "$(meta_sql "$1");"; echo "$(state_sql "$1" "$2" 1);"; change_sql "$1" "$2" "$4" "$5"; echo "COMMIT;"; } > "$T/z/$1.one.sql"
    sqf "$T/z/$1.one.sql"
}
# a gap in the change log, in one transaction with the statements given (if any): two rows of another zone are written and every row but the last goes, so the log
# starts at least two rows above the cursor (SQLite3) and has a first row above 1 with nothing left below the cursor (PostgreSQL), whatever number of rows a change wrote
TOUCH="UPDATE records SET ttl = ttl WHERE name = 'plain.test' AND type = 'SOA';"
gap_now() { sq "BEGIN; ${1:-} $TOUCH $TOUCH DELETE FROM karidns_changes WHERE seq < (SELECT max(seq) FROM karidns_changes); COMMIT"; }
# a writer's transaction: BEGIN and the SQL now, COMMIT when $T/go exists (in the background; LW is its process)
long_writer() {
    rm -f "$T/go"
    if [ "$SIGNER_DB" = pg ]; then
        { echo "BEGIN;"; echo "$1"; while [ ! -e "$T/go" ]; do sleep 0.1; done; echo "COMMIT;"; } | psql -X -q -v ON_ERROR_STOP=1 "$PGC" -f - > "$T/lw.out" 2>&1 &
    else
        { echo "BEGIN;"; echo "$1"; while [ ! -e "$T/go" ]; do sleep 0.1; done; echo "COMMIT;"; } | sqlite3 -cmd ".timeout 10000" "$DB" > "$T/lw.out" 2>&1 &
    fi
    LW=$!
}
cur_serial() { sqv "SELECT content FROM records WHERE name = '$1' AND type = 'SOA'" | awk '{ print $3 }'; }
change_sql() {   # change_sql NAME OLD-SERIAL NEW-SERIAL ADDRESS: the statements of change()
    printf "UPDATE records SET content = '%s' WHERE name = 'www.%s' AND type = 'A'; UPDATE records SET content = replace(content, ' %s 3600', ' %s 3600') WHERE type = 'SOA' AND name = '%s';" "$4" "$1" "$2" "$3" "$1"
}
change() {   # change NAME OLD-SERIAL NEW-SERIAL ADDRESS: somebody else changes the zone (the signer has not signed it)
    sq "BEGIN; $(change_sql "$1" "$2" "$3" "$4") COMMIT"
}
# the loader, behind a wrapper (the supervisor clears the environment): KARIDNS_SIGNER_STUCK_MS makes the warning of a signer that keeps zones waiting come after 2 s
install -o root -g wheel -m 755 "$LOADER" "$T/kdl" 2>/dev/null || { cp "$LOADER" "$T/kdl"; chown 0:0 "$T/kdl"; chmod 755 "$T/kdl"; }
PAUSE="$T/db/pause"
FPAUSE="$T/db/fpause"
FHOLD="$T/db/fhold"
# the pauses of R7, R7b and R10 are switches of the test builds of the loader (KARIDNS_TEST_EVICT)
has_pause() { grep -q KARIDNS_TEST_FETCH_PAUSE "$1" 2>/dev/null; }
if ! has_pause "$LOADER" && [ "$LOADER" = ./karidns-dbloader ] && has_pause ./karidns-dbloader-evict; then
    LOADER=./karidns-dbloader-evict
    install -o root -g wheel -m 755 "$LOADER" "$T/kdl" 2>/dev/null || { cp "$LOADER" "$T/kdl"; chown 0:0 "$T/kdl"; chmod 755 "$T/kdl"; }
fi
PAUSE_OK=0; has_pause "$LOADER" && PAUSE_OK=1
SKIPS=0
skip() { SKIPS=$((SKIPS + 1)); echo "  [SKIP] $1"; }
printf '#!/bin/sh\nKARIDNS_SIGNER_STUCK_MS=%s; export KARIDNS_SIGNER_STUCK_MS\nKARIDNS_TEST_SIGW_PAUSE=%s; export KARIDNS_TEST_SIGW_PAUSE\nKARIDNS_TEST_FETCH_PAUSE=%s; export KARIDNS_TEST_FETCH_PAUSE\nKARIDNS_TEST_FETCH_HOLD=%s; export KARIDNS_TEST_FETCH_HOLD\nexec %s "$@"\n' "${STUCK_MS:-2000}" "$PAUSE" "$FPAUSE" "$FHOLD" "$T/kdl" > "$T/karidns-dbloader"
chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
conf() {   # conf "DATABASE-OPTIONS"
    cat > "$T/s.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT;
    database { $(DBSTMT) loader-path "$T/karidns-dbloader"; $(store_stmt "$T") db-reload-timeout 10; auto-reload yes; poll-interval 1; coalesce 300; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
}
LOG="$T/srv.log"
# The seconds that a zone waits, or is behind, are what these tests are about, and an fsync() beside other jobs was seen to take 15 s: the server makes none (slow_fsync.c), nor does the database for the writes of the
# test.  SIGRST_FSYNC_MS: the milliseconds that each one of the server takes longer instead (to see what a slow disk does)
PRELOAD=""
if command -v cc > /dev/null 2>&1 && cc -shared -fPIC -o "$T/slow_fsync.so" tests/slow_fsync.c > /dev/null 2>&1; then
    perl -e 'print pack("i2", $ARGV[0], 0)' -- "${SIGRST_FSYNC_MS:--1}" > "$T/fsync.ms"; chmod 644 "$T/fsync.ms"
    PRELOAD="env SLOW_FSYNC=$T/fsync.ms LD_PRELOAD=$T/slow_fsync.so"
fi
start_server() {
    : > "$LOG"
    $PRELOAD "$KARIDNS" -c "$T/s.conf" -f > "$LOG" 2>&1 &
    SRV=$!
    if kari_wait_log "$LOG" "\[DB\] initial load complete" 30; then pass "the startup batch is complete"; else fail "no 'initial load complete' line"; sed 's/^/         /' "$LOG" | tail -20; fi
}
qa() { ./dag @127.0.0.1 -p $PORT "$1" A +short +nohexdump +time=${2:-10} +tries=1 2>/dev/null; }
wait_ans() {   # wait_ans NAME EXPECTED SECONDS
    i=0
    while kari_poll i $(($3 * 10)) $(($3 + 60)); do
        [ "$(qa "$1" 1)" = "$2" ] && return 0
        sleep 0.1; i=$((i + 1))
    done
    return 1
}
# the answer stays EXPECTED for SECONDS (a check that something does NOT happen keeps its window)
# (a query that no answer came to while the loopback queue of the host dropped packets (a flood of another job) says nothing about the version that is served: asked again, twice in a call at most)
stays_ans() {   # stays_ans NAME EXPECTED SECONDS
    i=0; again=0
    while kari_poll i $(($3 * 5)) $(($3 + 60)); do
        nq=$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null || echo 0)
        got=$(qa "$1")
        case "$got" in
        ""|*"timed out"*)
            nq2=$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null || echo 0)
            if [ $again -lt 2 ] && [ "$nq2" != "$nq" ]; then again=$((again + 1)); echo "  [note] $1: no answer, and net.inet.ip.intr_queue_drops went from $nq to $nq2: asked again"; continue; fi ;;
        esac
        [ "$got" = "$2" ] || { echo "         (got '$got' after $((i / 5)) s)"; return 1; }
        sleep 0.2; i=$((i + 1))
    done
    return 0
}
dbst() { $KCTL -t 5 dbstatus "$@" 2>&1; }
wait_dbst() {   # wait_dbst PATTERN SECONDS [ZONE]
    i=0
    while kari_poll i $(($2 * 10)) $(($2 + 60)); do dbst ${3:-} | grep -q -- "$1" && return 0; sleep 0.1; i=$((i + 1)); done
    return 1
}
sfk() { $KCTL store -k 2>/dev/null | sed -n "s/^$1=//p" | head -1; }
lcount() { grep -c -- "$1" "$LOG" 2>/dev/null || true; }
wait_lcount() {   # wait_lcount PATTERN N SECONDS: the log has at least N lines of PATTERN
    i=0
    while kari_poll i $(($3 * 10)) $(($3 + 60)); do [ "$(lcount "$1")" -ge "$2" ] && return 0; sleep 0.1; i=$((i + 1)); done
    return 1
}
loader_pid() { pgrep -f "^$T/kdl " | head -1; }

run_mode() {   # run_mode on|none
    DB_STORE=$1; export DB_STORE
    rm -rf "$T/store"
    echo "== store $1: R1 a restart of the server with a zone that waits for the signer"
    newdb
    mkzone plain.test 10 192.0.2.10
    addsigner sg.test 1 192.0.2.20
    conf ""
    start_server
    wait_ans www.sg.test 192.0.2.20 10 && pass "the signed version is served" || fail "sg.test is not served (got '$(qa www.sg.test)')"
    change sg.test 1 2 192.0.2.21
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "the change waits for the signer" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
    stays_ans www.sg.test 192.0.2.20 2 && pass "...and the signed version keeps serving" || fail "the unsigned change is served before the restart"
    stop_server
    start_server
    if [ "$1" = on ]; then
        wait_ans www.sg.test 192.0.2.20 5 && stays_ans www.sg.test 192.0.2.20 4 && pass "store: after the restart the signed version (the image) keeps serving" || fail "store: after the restart the version the signer has not signed is served"
        wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "store: the zone waits again after the restart (the loader read the signer's state)" || { fail "store: dbstatus does not name sg.test after the restart"; dbst | sed 's/^/         /'; }
        kari_wait_log "$LOG" "still wait for karidns-signer after the start" 5 && pass "store: a WARNING says that a zone still waits after the start" || { fail "store: no WARNING after the start"; grep -i signer "$LOG" | tail -5 | sed 's/^/         /'; }
        n=$(sfk store.recon.signer.carried); [ "${n:-0}" -ge 1 ] 2>/dev/null && pass "store: store.recon.signer.carried=$n" || fail "store: store.recon.signer.carried='$n'"
    else
        wait_ans www.sg.test 192.0.2.21 10 && pass "no store: nothing signed is here after the restart: the version is served as it is" || fail "no store: got '$(qa www.sg.test)' after the restart"
        kari_wait_log "$LOG" "zone 'sg\.test\.' .*signer-wait: .*a version the signer has not signed yet" 5 && pass "no store: ...and a WARNING says so" || { fail "no store: no WARNING about the unsigned version"; grep -i signer "$LOG" | tail -5 | sed 's/^/         /'; }
        wait_dbst "version(s) served that the signer has not signed yet" 60 && pass "no store: the dbstatus summary counts it" || { fail "no store: no signer-wait line in dbstatus"; dbst | grep -i signer | sed 's/^/         /'; }
    fi
    kari_wait_log "$LOG" "of karidns-signer have a version in the database that the signer has not signed yet" 5 && pass "the loader says at its start which zones wait" || fail "no loader line about the waiting zones"
    signed sg.test 2
    $KCTL reload sg.test > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.21 10 && pass "the signer has signed it and asked for the reload: the new version is served" || fail "after the signer's reload: got '$(qa www.sg.test)'"
    none_waits 10 && pass "...and nothing waits" || { fail "the zone still waits after the reload"; dbst | sed 's/^/         /'; }

    echo "== store $1: R2 a restart of the loader alone"
    change sg.test 2 3 192.0.2.22
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "the next change waits" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
    LP=$(loader_pid)
    NC=$(lcount "\[DB\] loader connected")
    NI=$(lcount "\[DB\] initial load complete")
    if [ -n "$LP" ] && kill -TERM "$LP" 2>/dev/null; then pass "the loader (pid $LP) was stopped; the supervisor starts it again"; else fail "no loader process to stop"; fi
    wait_lcount "\[DB\] loader connected" $((NC + 1)) 20 && wait_lcount "\[DB\] initial load complete" $((NI + 1)) 20 && pass "a new loader connected and its first batch is complete" || { fail "no new loader"; tail -20 "$LOG" | sed 's/^/         /'; }
    stays_ans www.sg.test 192.0.2.21 4 && pass "the signed version keeps serving after the loader's restart" || fail "the loader's restart served the version the signer has not signed"
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and the zone waits again" || { fail "sg.test does not wait after the loader's restart"; dbst | sed 's/^/         /'; }
    [ "$1" = none ] && { dbst sg.test | grep -q "the version in memory (held there) keeps serving" && pass "no store: dbstatus sg.test: held in memory" || { fail "no store: dbstatus sg.test"; dbst sg.test | sed 's/^/         /'; }; }
    echo "== store $1: R4 a signer that keeps a zone waiting is said"
    kari_wait_log "$LOG" "\[DB\] (db.signer.stuck) .* zone(s) have waited for karidns-signer for more than 2 s (the longest: sg.test" 10 && pass "a WARNING names the zone that waits too long" || { fail "no WARNING about the signer that keeps sg.test waiting"; grep -i signer "$LOG" | tail -5 | sed 's/^/         /'; }
    signed sg.test 3
    $KCTL reload sg.test > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.22 10 && pass "signed and reloaded: the new version is served" || fail "after the reload: got '$(qa www.sg.test)'"

    echo "== store $1: R12 a writer's transaction begins before a signature and commits after it, the SOA serial unchanged (0.7, signed_generation)"
    # The writer's BEGIN comes first (PostgreSQL: its now(), the changed_at of its rows, is taken there; SQLite3: no statement yet, so no lock), then the signature
    # (the state row; signed_at two seconds on: the signer's clock at the end of the run, plus one), then the writer's edit and its COMMIT.  By the times the edit
    # is older than the signature; by the generation it is newer.  Before the fix the running server held the edit (its drain holds every change of a signer
    # zone), but a start read the signer's state by the times, named no zone as waiting and served the edit (store: instead of the signed image).
    rm -f "$T/go" "$T/go1"
    : > "$T/lw.out"
    {
        echo "BEGIN;"
        [ "$SIGNER_DB" = pg ] && echo "SELECT 'lw-begun';"
        while [ ! -e "$T/go1" ]; do sleep 0.1; done
        echo "UPDATE records SET content = '192.0.2.29' WHERE name = 'www.sg.test' AND type = 'A';"
        while [ ! -e "$T/go" ]; do sleep 0.1; done
        echo "COMMIT;"
    } | if [ "$SIGNER_DB" = pg ]; then psql -X -q -v ON_ERROR_STOP=1 "$PGC" -f - > "$T/lw.out" 2>&1; else sqlite3 -cmd ".timeout 10000" "$DB" > "$T/lw.out" 2>&1; fi &
    LW=$!
    if [ "$SIGNER_DB" = pg ]; then
        i=0; while [ $i -lt 300 ] && ! grep -q lw-begun "$T/lw.out"; do sleep 0.1; i=$((i + 1)); done
    else
        sleep 0.3
    fi
    signed sg.test 3 2
    : > "$T/go1"; sleep 0.5; : > "$T/go"
    wait "$LW" && pass "the writer committed its edit after the signature" || { fail "the writer failed"; sed 's/^/         /' "$T/lw.out"; }
    [ "$(sqv "SELECT count(*) FROM karidns_signer_state s WHERE (SELECT max(c.changed_at) FROM karidns_changes c WHERE c.domain_id = s.domain_id) <= $( [ "$SIGNER_DB" = pg ] && echo "extract(epoch FROM s.signed_at)" || echo "s.signed_at")")" = 1 ] \
        && pass "...its changed_at is not after signed_at (the time rule takes it for older than the signature)" || fail "the edit's changed_at is after signed_at: the case is not made"
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "the edit waits for the signer while the server runs" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
    stays_ans www.sg.test 192.0.2.22 2 && pass "...and the signed version keeps serving" || fail "the edit the signer has not signed is served"
    stop_server
    start_server
    kari_wait_log "$LOG" "of karidns-signer have a version in the database that the signer has not signed yet" 5 && pass "after a restart the loader names the zone as waiting (its generation is not signed_generation)" || fail "no loader line about the waiting zone after the restart"
    if [ "$1" = on ]; then
        wait_ans www.sg.test 192.0.2.22 5 && stays_ans www.sg.test 192.0.2.22 3 && pass "store: after the restart the signed version (the image) keeps serving" || fail "store: after the restart the edit the signer has not signed is served"
        wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "store: ...and the zone waits again" || { fail "store: sg.test does not wait after the restart"; dbst | sed 's/^/         /'; }
    fi
    signed sg.test 3
    $KCTL reload sg.test > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.29 10 && pass "signed (the generation of the edit) and reloaded: the edit is served" || fail "after the reload: got '$(qa www.sg.test)'"
    none_waits 10 && pass "...and nothing waits" || { fail "the zone still waits after the reload"; dbst | sed 's/^/         /'; }

    echo "== store $1: R3 the signer's metadata is removed while the server is down"
    change sg.test 3 4 192.0.2.23
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "a change waits" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
    stop_server
    sq "DELETE FROM domainmetadata WHERE kind = 'X-KARIDNS-SIGNER' AND domain_id = (SELECT id FROM domains WHERE name = 'sg.test')"
    start_server
    wait_ans www.sg.test 192.0.2.23 10 && pass "no longer the signer's: its version is read as it is after the start" || { fail "the zone that lost the signer's metadata is still held (got '$(qa www.sg.test)')"; dbst sg.test | sed 's/^/         /'; }
    none_waits 10 && pass "...and nothing waits" || { fail "the zone still waits"; dbst | sed 's/^/         /'; }
    stop_server
    [ "$1" = on ] || return 0

    echo "== store $1: R5 a change while the server is down, and the change log has a gap: the start lists every zone (a manifest pass)"
    sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-SIGNER', '1' FROM domains WHERE name = 'sg.test'"
    signed sg.test 4
    start_server
    wait_ans www.sg.test 192.0.2.23 10 && pass "the signer's zone is served (signed at serial 4)" || fail "sg.test is not served (got '$(qa www.sg.test)')"
    stop_server
    change sg.test 4 5 192.0.2.24
    gap_now                                                                                    # (rows after the Backend's cursor were pruned: a gap)
    start_server
    kari_wait_log "$LOG" "a manifest pass starts" 10 && pass "the gap makes the loader list every zone" || { fail "no manifest pass after the gap"; grep "\[DB\]" "$LOG" | tail -8 | sed 's/^/         /'; }
    # before the fix the MANIFEST entry lost KDB_EF_HOLD in the Backend (rt_page()): the version the signer has not signed was fetched and served
    wait_ans www.sg.test 192.0.2.23 5 && stays_ans www.sg.test 192.0.2.23 4 && pass "the pass keeps the signed version (the image) serving" || fail "the pass served the version the signer has not signed (got '$(qa www.sg.test)')"
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and the zone waits for the signer" || { fail "sg.test does not wait after the pass"; dbst | sed 's/^/         /'; }
    signed sg.test 5
    $KCTL reload sg.test > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.24 10 && pass "signed and reloaded: the new version is served" || fail "after the reload: got '$(qa www.sg.test)'"

    echo "== store $1: R6 the server runs; the zone changes and the change log loses those rows at once (a gap): the auto batch lists every zone"
    NP=$(lcount "a manifest pass starts")
    # (one transaction: the loader never sees the rows of the change, only the gap they leave)
    gap_now "UPDATE records SET content = '192.0.2.25' WHERE name = 'www.sg.test' AND type = 'A'; UPDATE records SET content = replace(content, ' 5 3600', ' 6 3600') WHERE type = 'SOA' AND name = 'sg.test';"
    wait_lcount "a manifest pass starts" $((NP + 1)) 15 && pass "the gap makes the running loader list every zone" || { fail "no manifest pass after the gap"; grep "\[DB\]" "$LOG" | tail -8 | sed 's/^/         /'; }
    # before the fix the loader held only the zones of the start (x->st.w) in a pass: the zone the signer was working on went out without KDB_EF_HOLD and was served unsigned
    stays_ans www.sg.test 192.0.2.24 4 && pass "the pass keeps the signed version serving while the signer works on the zone" || fail "the pass served the version the signer has not signed (got '$(qa www.sg.test)')"
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and the zone waits for the signer" || { fail "sg.test does not wait after the pass"; dbst | sed 's/^/         /'; }
    signed sg.test 6
    $KCTL reload sg.test > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.25 10 && pass "signed and reloaded: the new version is served" || fail "after the reload: got '$(qa www.sg.test)'"
    none_waits 10 && pass "...and nothing waits" || { fail "the zone still waits after the reload"; dbst | sed 's/^/         /'; }

    echo "== store $1: R7 a zone of the signer is edited while a pass runs, after the pass read the signer's state"
    if [ $PAUSE_OK = 1 ]; then
    NP=$(lcount "a manifest pass starts")
    rm -f "$PAUSE.on"; : > "$PAUSE"; chmod 666 "$PAUSE"
    gap_now
    i=0; while [ $i -lt 300 ] && [ ! -e "$PAUSE.on" ]; do sleep 0.1; i=$((i + 1)); done
    [ -e "$PAUSE.on" ] && pass "the pass waits after it read the signer's state" || fail "the pass did not reach the test pause"
    change sg.test 6 7 192.0.2.26
    rm -f "$PAUSE"
    wait_lcount "a manifest pass starts" $((NP + 1)) 15 && pass "...and lists every zone" || { fail "no manifest pass"; grep "\[DB\]" "$LOG" | tail -8 | sed 's/^/         /'; }
    # before the fix the entry went out without KDB_EF_HOLD (the wait set was read before the edit), the Backend read the version, and the drain's hold was refused
    stays_ans www.sg.test 192.0.2.25 4 && pass "the zone written after the signer's state was read keeps its signed version" || fail "the pass served the version the signer has not signed (got '$(qa www.sg.test)')"
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and waits for the signer" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
    signed sg.test 7
    $KCTL reload sg.test > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.26 10 && pass "signed and reloaded: the new version is served" || fail "after the reload: got '$(qa www.sg.test)'"

    echo "== store $1: R7b a writer's transaction opened before the loader starts again commits after the start read the signer's state"
    S=$(cur_serial sg.test); A=$(qa www.sg.test)
    long_writer "$(change_sql sg.test "$S" $((S + 1)) 192.0.2.60)"
    sleep 0.5
    rm -f "$PAUSE.on"; : > "$PAUSE"; chmod 666 "$PAUSE"
    NC=$(lcount "\[DB\] loader connected")
    LP=$(loader_pid)
    [ -n "$LP" ] && kill -TERM "$LP" 2>/dev/null
    i=0; while [ $i -lt 300 ] && [ ! -e "$PAUSE.on" ]; do sleep 0.1; i=$((i + 1)); done
    [ -e "$PAUSE.on" ] && pass "the new loader waits after it read the signer's state" || fail "the start did not reach the test pause"
    : > "$T/go"; wait "$LW" 2>/dev/null
    [ "$SIGNER_DB" = pg ] || chmod 666 "$DB"* 2>/dev/null
    [ "$(cur_serial sg.test)" = $((S + 1)) ] && pass "the writer committed during the pause" || { fail "the writer did not commit"; cat "$T/lw.out" | sed 's/^/         /'; }
    rm -f "$PAUSE"
    wait_lcount "\[DB\] loader connected" $((NC + 1)) 20 || fail "no new loader"
    # before the fix the start's drain sent the edit without KDB_EF_HOLD (the wait set was read before the commit): the Backend read the version the signer had not signed
    stays_ans www.sg.test "$A" 5 && pass "the edit of the long transaction does not replace the signed version" || fail "the start served the version the signer has not signed (got '$(qa www.sg.test)')"
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and the zone waits" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
    signed sg.test $((S + 1))
    $KCTL reload sg.test > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.60 10 && pass "signed and reloaded: the new version is served" || fail "after the reload: got '$(qa www.sg.test)'"
    else
        skip "R7, R7b: the loader has no test pauses (make karidns-dbloader-evict)"
    fi

    echo "== store $1: R8 a zone newly marked for the signer (no state row) waits by the metadata rule; a gap pass keeps it held"
    mkzone nz.test 1 192.0.2.40
    wait_ans www.nz.test 192.0.2.40 10 && pass "nz.test is served" || fail "nz.test is not served (got '$(qa www.nz.test)')"
    sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-SIGNER', '1' FROM domains WHERE name = 'nz.test'"
    change nz.test 1 2 192.0.2.41
    wait_dbst "^    waiting for the signer: 1 zone(s): nz.test$" 60 && pass "its change waits for the signer (a drain held it)" || { fail "nz.test does not wait"; dbst | sed 's/^/         /'; }
    NP=$(lcount "a manifest pass starts")
    gap_now
    wait_lcount "a manifest pass starts" $((NP + 1)) 15 && pass "a gap makes a pass" || { fail "no manifest pass"; grep "\[DB\]" "$LOG" | tail -8 | sed 's/^/         /'; }
    # before the fix the pass held only the zones of the wait set (signer state rows): the entry of nz.test went out without the hold and released it
    stays_ans www.nz.test 192.0.2.40 4 && pass "the pass keeps the zone on the list held" || fail "the pass released the zone (got '$(qa www.nz.test)')"
    wait_dbst "^    waiting for the signer: 1 zone(s): nz.test$" 60 && pass "...and it still waits" || { fail "nz.test does not wait after the pass"; dbst | sed 's/^/         /'; }
    sq "DELETE FROM domainmetadata WHERE kind = 'X-KARIDNS-SIGNER' AND domain_id = (SELECT id FROM domains WHERE name = 'nz.test')"
    wait_ans www.nz.test 192.0.2.41 10 && pass "no longer the signer's: its version is read" || fail "nz.test stays held (got '$(qa www.nz.test)')"

    if [ "$SIGNER_DB" = pg ]; then
        echo "== store $1: R9 more than 64 zones in karidns_reload_requests at once: the zone that waits for the signer stays held"
        S=$(cur_serial sg.test); A=$(qa www.sg.test)
        change sg.test "$S" $((S + 1)) 192.0.2.27
        wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "sg.test waits" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
        sq "INSERT INTO karidns_reload_requests (zone) SELECT 'r' || i || '.example.test' FROM generate_series(1, 70) AS i"
        kari_wait_log "$LOG" "more than 64 zones in the reload requests" 15 && pass "the requests overflowed: a diff of every zone" || { fail "no overflow line"; grep "\[DB\]" "$LOG" | tail -8 | sed 's/^/         /'; }
        # before the fix the diff released every waiting zone (st_sigw_release(all)): the version the signer had not signed was served
        stays_ans www.sg.test "$A" 4 && pass "the zone the signer has not signed stays held" || fail "the overflow released it (got '$(qa www.sg.test)')"
        wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and still waits" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
        signed sg.test $((S + 1))
        $KCTL reload sg.test > /dev/null 2>&1
        wait_ans www.sg.test 192.0.2.27 10 && pass "signed and reloaded: the new version is served" || fail "after the reload: got '$(qa www.sg.test)'"
    fi

    echo "== store $1: R10 the body of a reload is fetched after somebody edited the zone the signer has just signed"
    if [ $PAUSE_OK = 1 ]; then
        S=$(cur_serial sg.test); A=$(qa www.sg.test)
        none_waits 10 || { fail "something waits before R10"; dbst | sed 's/^/         /'; }
        rm -f "$FPAUSE.on"; : > "$FPAUSE"; chmod 666 "$FPAUSE"
        change sg.test "$S" $((S + 1)) 192.0.2.70
        signed sg.test $((S + 1))
        $KCTL reload sg.test > "$T/r10.out" 2>&1 &
        RP=$!
        i=0; while [ $i -lt 300 ] && [ ! -e "$FPAUSE.on" ]; do sleep 0.1; i=$((i + 1)); done
        [ -e "$FPAUSE.on" ] && pass "the fetch of the signed version waits" || fail "no fetch reached the test pause"
        change sg.test $((S + 1)) $((S + 2)) 192.0.2.71
        rm -f "$FPAUSE"
        wait "$RP" 2>/dev/null
        grep -q "held for the signer" "$T/r10.out" && pass "the reload request says the zone is held for the signer" || { fail "the answer of the reload: $(cat "$T/r10.out")"; }
        # before the fix the body read was the edit, and the Backend installed it (its stamp check sees the record of the reload): the unsigned edit was served
        stays_ans www.sg.test "$A" 5 && pass "the edit read by the fetch does not replace the signed version" || fail "the fetch installed the version the signer has not signed (got '$(qa www.sg.test)')"
        wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and the zone waits" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
        signed sg.test $((S + 2))
        $KCTL reload sg.test > /dev/null 2>&1
        wait_ans www.sg.test 192.0.2.71 10 && pass "signed and reloaded: the edit is served" || fail "after the reload: got '$(qa www.sg.test)'"
    else
        skip "R10: the loader has no test pauses (make karidns-dbloader-evict)"
    fi

    echo "== store $1: R11 reload <zone> force of a zone that waits for the signer reads the version as it is"
    S=$(cur_serial sg.test); A=$(qa www.sg.test)
    change sg.test "$S" $((S + 1)) 192.0.2.80
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "the edit waits for the signer" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
    stays_ans www.sg.test "$A" 2 && pass "...and the signed version serves" || fail "the edit was served before the force (got '$(qa www.sg.test)')"
    OUT=$($KCTL reload sg.test force 2>&1)
    # before the fix the fetched body carried the signer-wait mark and the Backend held the zone again: the answer said unchanged and the signed version kept serving
    wait_ans www.sg.test 192.0.2.80 10 && pass "force: the version in the database is served ($(echo "$OUT" | head -1))" || fail "force did not read the version as it is (got '$(qa www.sg.test)'; $OUT)"
    echo "$OUT" | grep -q "applied" && pass "...and the request says applied" || fail "the answer of the forced reload: $OUT"
    signed sg.test $((S + 1))
    stop_server
}

# SIGNER_HOLD=on (run_db_signer_hold_test.sh, run_db_signer_hold_pg_test.sh): a reload of one zone and the signer (0.8); H1 to H6 instead of R1 to C1
ask() {   # ask ZONE: a reload of the zone without `force`: karictl, or (PostgreSQL) a row of karidns_reload_requests as the signer writes it
    if [ "$SIGNER_DB" = pg ]; then sq "INSERT INTO karidns_reload_requests (zone) VALUES ('$1')"; else OUT=$($KCTL reload "$1" 2>&1); fi
}
srow() { sqv "SELECT ok || '|' || replace(failed_zones, chr(10), '~') FROM karidns_server_status"; }      # (PostgreSQL)
wait_row() { i=0; while kari_poll i $(($2 * 10)) $(($2 + 60)); do srow | grep -q -- "$1" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
none_waits() { i=0; while kari_poll i $(($1 * 10)) $(($1 + 60)); do dbst | grep -q "waiting for the signer" || return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
never_ok() {   # never_ok SECONDS: the row of the server does not say that the last request is done (0.8: the server has not the version it asked for)
    i=0
    while kari_poll i $(($1 * 5)) $(($1 + 60)); do
        [ "$(sqv "SELECT count(*) FROM karidns_server_status WHERE ok AND generation >= (SELECT max(generation) FROM karidns_reload_requests)")" = 0 ] || return 1
        sleep 0.2; i=$((i + 1))
    done
}
stop_reads() {   # stop_reads FILE: the bodies that the loader reads for the server wait from now on ($FPAUSE: before the read, $FHOLD: when they have been read)
    rm -f "$1.on"; : > "$1"; chmod 666 "$1"
}
wait_read() { i=0; while [ $i -lt 300 ] && [ ! -e "$1.on" ]; do sleep 0.1; i=$((i + 1)); done; [ -e "$1.on" ] && pass "the body of the zone is on its way ($2)" || fail "no read reached the test pause ($2)"; }
next_sg() {   # next_sg ADDRESS: somebody changes sg.test, and the signer signs it
    S=$(cur_serial sg.test); change sg.test "$S" $((S + 1)) "$1"; signed sg.test $((S + 1))
}
# 0.8: a reload is done when the server has the version, not when it has taken note of it: with bodies that are slow, are refused, or are of a version that is not signed
run_bodies() {
    DB_STORE=on; export DB_STORE
    rm -rf "$T/store"
    echo "== bodies: a reload is done when the server has the version"
    if [ $PAUSE_OK != 1 ]; then skip "the loader has no test pauses (make karidns-dbloader-evict)"; return; fi
    newdb
    mkzone plain.test 10 192.0.2.10
    addsigner sg.test 1 192.0.2.20
    n=0; while [ $n -lt 70 ]; do mkzone "m$n.test" 1 192.0.2.40; n=$((n + 1)); done
    conf ""; start_server
    wait_ans www.sg.test 192.0.2.20 10 && wait_ans www.m69.test 192.0.2.40 30 && pass "the zones are served" || fail "the zones are not served"

    if [ "$SIGNER_DB" != pg ]; then                        # karictl is what the signer has: its answer is the end of the reload
        echo "== bodies, karictl: P0 a slow body"
        stop_reads "$FHOLD"; next_sg 192.0.2.50
        $KCTL reload sg.test > "$T/kc.out" 2>&1 & K=$!
        wait_read "$FHOLD" P0
        sleep 3
        [ ! -s "$T/kc.out" ] && kill -0 $K 2>/dev/null && pass "karictl reload does not answer before the body is here" || fail "karictl reload answered: $(cat "$T/kc.out")"
        rm -f "$FHOLD"; wait $K
        grep -q "^OK zone sg.test.*applied" "$T/kc.out" && [ "$(qa www.sg.test)" = 192.0.2.50 ] && pass "...then it says applied, and the version is served" || fail "karictl reload: '$(cat "$T/kc.out")', served '$(qa www.sg.test)'"
        echo "== bodies, karictl: P6 the body of the version before is being read when the reload comes"
        stop_reads "$FHOLD"; next_sg 192.0.2.48
        i=0; while [ $i -lt 200 ] && [ ! -e "$FHOLD.on" ]; do sleep 0.1; i=$((i + 1)); done      # (the loader has seen the signature by itself)
        next_sg 192.0.2.50; sleep 1
        $KCTL reload sg.test > "$T/kc.out" 2>&1 & K=$!
        sleep 2; rm -f "$FHOLD"; wait $K
        grep -q "^OK zone sg.test" "$T/kc.out" && [ "$(qa www.sg.test)" = 192.0.2.50 ] && pass "karictl reload waits for the version that was asked for: $(cat "$T/kc.out")" || fail "karictl reload: '$(cat "$T/kc.out")', served '$(qa www.sg.test)'"
        for p in "P1 $FPAUSE before" "P2 $FHOLD after"; do
            set -- $p
            echo "== bodies, karictl: $1 a change $3 the body is read"
            A=$(qa www.sg.test); stop_reads "$2"; next_sg 192.0.2.51
            $KCTL reload sg.test > "$T/kc.out" 2>&1 & K=$!
            wait_read "$2" "$1"
            S=$(cur_serial sg.test); change sg.test "$S" $((S + 1)) 192.0.2.52
            wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 5
            rm -f "$2"; wait $K
            V=$(qa www.sg.test)
            if grep -q "applied, serial $S" "$T/kc.out"; then [ "$V" = 192.0.2.51 ]; else grep -q "held for the signer\|^ERROR" "$T/kc.out" && [ "$V" = "$A" ]; fi \
                && pass "karictl reload says what is served ($V): $(cat "$T/kc.out")" || fail "karictl reload: '$(cat "$T/kc.out")', served '$V'"
            signed sg.test $((S + 1))
            wait_ans www.sg.test 192.0.2.52 10 && pass "...and the change is served when it is signed" || fail "served: '$(qa www.sg.test)'"
        done
        echo "== bodies, karictl: P3 the version is refused"
        sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'TSIG-ALLOW-AXFR', 'nokey' FROM domains WHERE name = 'plain.test'"
        OUT=$($KCTL reload plain.test 2>&1)
        printf '%s\n' "$OUT" | grep -q "^ERROR.*plain.test" && pass "karictl reload says so: $OUT" || fail "karictl reload of a refused version: '$OUT'"
        sq "DELETE FROM domainmetadata WHERE kind = 'TSIG-ALLOW-AXFR'"
        for how in "in its place" "as another file"; do
            echo "== bodies, karictl: a backup of the database is put $how while the server runs"
            next_sg 192.0.2.58; $KCTL reload sg.test > /dev/null 2>&1
            wait_ans www.sg.test 192.0.2.58 10 || fail "before the backup: '$(qa www.sg.test)'"
            rm -f "$T/db/backup"; sqlite3 "$DB" ".backup $T/db/backup"; chmod 666 "$T/db/backup"
            for a in 61 62 63; do next_sg 192.0.2.$a; $KCTL reload sg.test > /dev/null 2>&1; done
            wait_ans www.sg.test 192.0.2.63 10 || fail "after the backup: '$(qa www.sg.test)'"
            if [ "$how" = "in its place" ]; then sqlite3 -cmd ".timeout 10000" "$DB" ".restore $T/db/backup"; else rm -f "$DB-wal" "$DB-shm"; mv "$T/db/backup" "$DB"; fi
            chmod 666 "$DB"* 2>/dev/null
            OUT=$($KCTL reload sg.test 2>&1); V=$(qa www.sg.test)
            printf '%s\n' "$OUT" | grep -q "^OK zone sg.test.*applied" && [ "$V" = 192.0.2.58 ] && pass "karictl reload says applied, and the version of the backup is served" || fail "'$OUT', served '$V'"
            next_sg 192.0.2.65; OUT=$($KCTL reload sg.test 2>&1); V=$(qa www.sg.test)
            printf '%s\n' "$OUT" | grep -q "^OK zone sg.test.*applied" && [ "$V" = 192.0.2.65 ] && pass "...and the next one" || fail "'$OUT', served '$V'"
        done
        stop_server
        return
    fi

    echo "== bodies: P0 a slow body"
    stop_reads "$FHOLD"; next_sg 192.0.2.50; ask sg.test
    wait_read "$FHOLD" P0
    wait_row "^false|pending: sg.test.$" 10 && pass "karidns_server_status: pending" || fail "karidns_server_status: '$(srow)'"
    never_ok 8 && pass "...for as long as the body is not here" || fail "the row says ok, and the server has '$(qa www.sg.test)'"
    ask nozone.test
    sleep 2
    [ "$(srow)" = "false|pending: sg.test." ] && pass "...it alone, after the request of a zone that no database has" || fail "karidns_server_status: '$(srow)'"
    rm -f "$FHOLD"
    wait_row "^true|$" 10 && [ "$(qa www.sg.test)" = 192.0.2.50 ] && pass "...and ok when it is served" || fail "'$(srow)', served '$(qa www.sg.test)'"

    for p in "P1 $FPAUSE before" "P2 $FHOLD after"; do
        set -- $p
        echo "== bodies: $1 a change $3 the body is read"
        A=$(qa www.sg.test); stop_reads "$2"; next_sg 192.0.2.51; ask sg.test
        wait_read "$2" "$1"
        S=$(cur_serial sg.test); change sg.test "$S" $((S + 1)) 192.0.2.52
        never_ok 5 && pass "the row does not say ok while the body is not here" || fail "the row says ok, and the server has '$(qa www.sg.test)'"
        rm -f "$2"
        i=0; while kari_poll i 100 60; do case "$(qa www.sg.test)/$(srow)" in "$A/false|held: sg.test."|"192.0.2.51/true|") break ;; esac; sleep 0.1; i=$((i + 1)); done
        case "$(qa www.sg.test)/$(srow)" in "$A/false|held: sg.test."|"192.0.2.51/true|") pass "the row says what is served: $(qa www.sg.test), '$(srow)'" ;; *) fail "served '$(qa www.sg.test)' (before: $A), the row: '$(srow)'" ;; esac
        signed sg.test $((S + 1))
        wait_ans www.sg.test 192.0.2.52 10 && wait_row "^true|$" 10 && pass "...and ok when the change is signed and served" || fail "'$(srow)', served '$(qa www.sg.test)'"
    done

    echo "== bodies: P5 66 other zones are requested between the request and the change"
    A=$(qa www.sg.test); stop_reads "$FHOLD"; next_sg 192.0.2.53; ask sg.test
    wait_read "$FHOLD" P5
    sq "INSERT INTO karidns_reload_requests (zone) SELECT 'm' || i || '.test' FROM ($(SERIES 66)) s"
    sleep 2
    S=$(cur_serial sg.test); change sg.test "$S" $((S + 1)) 192.0.2.54
    never_ok 4 && pass "the row does not say ok" || fail "the row says ok, and the server has '$(qa www.sg.test)'"
    rm -f "$FHOLD"
    wait_row "^false|held: sg.test.$" 20 && [ "$(qa www.sg.test)" = "$A" ] && pass "...then it names sg.test alone, which is held" || fail "'$(srow)', served '$(qa www.sg.test)'"
    signed sg.test $((S + 1))
    wait_row "^true|$" 10 && [ "$(qa www.sg.test)" = 192.0.2.54 ] && pass "...until it is signed" || fail "'$(srow)', served '$(qa www.sg.test)'"

    echo "== bodies: P3 the version is refused"
    sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'TSIG-ALLOW-AXFR', 'nokey' FROM domains WHERE name = 'plain.test'"
    ask plain.test
    wait_row "^false|plain.test.: ." 10 && pass "the row says why: '$(srow)'" || fail "karidns_server_status: '$(srow)'"
    ask m1.test; sleep 2
    srow | grep -q "^false|plain.test.: ." && pass "...also after the request of another zone" || fail "karidns_server_status: '$(srow)'"
    sq "DELETE FROM domainmetadata WHERE kind = 'TSIG-ALLOW-AXFR'"; ask plain.test
    wait_row "^true|$" 10 && pass "...and ok when it is mended" || fail "karidns_server_status: '$(srow)'"

    echo "== bodies: the loader, then the server, are started again while a body is on its way"
    stop_reads "$FHOLD"; next_sg 192.0.2.55; ask sg.test
    wait_read "$FHOLD" "the loader is killed"
    L=$(loader_pid); [ -n "$L" ] && kill -9 "$L"
    never_ok 6 && pass "the row does not say ok" || fail "the row says ok, and the server has '$(qa www.sg.test)'"
    wait_row "^false|pending: sg.test.$" 15 && pass "the new loader names the zone" || fail "karidns_server_status: '$(srow)'"
    rm -f "$FHOLD"
    wait_row "^true|$" 15 && [ "$(qa www.sg.test)" = 192.0.2.55 ] && pass "...until it is served" || fail "'$(srow)', served '$(qa www.sg.test)'"
    stop_server; next_sg 192.0.2.56; ask sg.test
    stop_reads "$FHOLD"; start_server
    wait_row "^false|pending: sg.test.$" 15 && never_ok 4 && pass "a server that starts names the zone it has an older version of" || fail "karidns_server_status: '$(srow)'"
    rm -f "$FHOLD"
    wait_row "^true|$" 15 && [ "$(qa www.sg.test)" = 192.0.2.56 ] && pass "...until it is served" || fail "'$(srow)', served '$(qa www.sg.test)'"

    echo "== bodies: every zone is requested, and a zone is deleted meanwhile"
    stop_reads "$FHOLD"
    sq "UPDATE records SET content = '192.0.2.42' WHERE type = 'A' AND name LIKE 'www.m%.test'"
    sq "INSERT INTO karidns_reload_requests DEFAULT VALUES"
    wait_read "$FHOLD" "every zone"
    wait_row "^false|.*pending: m[0-9]*.test.*pending: \.\.\. and [0-9]* more$" 15 && never_ok 3 && pass "the row names the zones that are not here, as many as it has room for" || fail "karidns_server_status: '$(srow)'"
    ask m0.test; sleep 2
    srow | grep -q "^false|pending: m0.test." && pass "...the one that is asked for by name first" || fail "karidns_server_status: '$(srow)'"
    sq "DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'm5.test')"; sq "DELETE FROM domains WHERE name = 'm5.test'"
    rm -f "$FHOLD"
    wait_row "^true|$" 30 && [ "$(qa www.m0.test)$(qa www.m69.test)" = 192.0.2.42192.0.2.42 ] && pass "...and ok when all are here" || fail "'$(srow)', served '$(qa www.m0.test)' '$(qa www.m69.test)'"
    stop_server

    echo "== bodies: two servers on the database, the first with two views of it"
    sq "DELETE FROM karidns_server_status"
    PORT2=$(kari_port 1 $((PORT + 1)))
    sed -e "s#\"$T/store\"#\"$T/store2\"#" -e "s#ctl\.sock#ctl2.sock#" -e "s#port $PORT;#port $PORT2;#" -e "s#loader-path \"[^\"]*\"#loader-path \"$T/kdl\"#" -e 's#database {#database { server-id "two";#' "$T/s.conf" > "$T/s2.conf"
    sed -i.bak 's#database {#database { server-id "one";#' "$T/s.conf"
    printf 'view "a" { match-clients { 127.0.0.9; }; };\nview "b" { match-clients { any; }; };\n' >> "$T/s.conf"
    rm -rf "$T/store"; start_server
    "$KARIDNS" -c "$T/s2.conf" -f > "$T/srv2.log" 2>&1 & SRV2=$!
    kari_wait_log "$T/srv2.log" "\[DB\] initial load complete" 30
    wait_ans www.sg.test 192.0.2.56 20
    rows() { sqv "SELECT string_agg(server_id || '|' || ok || '|' || replace(failed_zones, chr(10), '~'), ' ' ORDER BY server_id) FROM karidns_server_status WHERE generation = (SELECT max(generation) FROM karidns_reload_requests)"; }
    wait_rows() { i=0; while kari_poll i $(($2 * 10)) $(($2 + 60)); do [ "$(rows)" = "$1" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
    wait_rows "one|true| two|true|" 20 && pass "both report that they have every zone" || fail "the rows: '$(rows)'"
    stop_reads "$FHOLD"; next_sg 192.0.2.57; ask sg.test
    wait_read "$FHOLD" "of the first server"
    wait_rows "one|false|pending: sg.test.~pending: sg.test. two|true|" 15 && pass "one has the version in neither view, the other has it" || fail "the rows: '$(rows)'"
    rm -f "$FHOLD"
    wait_rows "one|true| two|true|" 15 && [ "$(qa www.sg.test)" = 192.0.2.57 ] && pass "...then both have it" || fail "the rows: '$(rows)', served '$(qa www.sg.test)'"
    kill -TERM $SRV2; wait $SRV2 2>/dev/null; SRV2=""
    stop_server

    conf ""; rm -rf "$T/store"; sq "DELETE FROM karidns_server_status"; start_server
    ask sg.test; wait_row "^true|$" 20 && [ "$(qa www.sg.test)" = 192.0.2.57 ] || fail "before the restores: '$(srow)', '$(qa www.sg.test)'"
    for how in "into the same database" "into a new one"; do
        echo "== bodies: the database is restored from a backup $how while the server runs"
        ask sg.test; wait_row "^true|$" 20
        pg_dump -Fc -f "$T/db/backup" "$PGC" || fail "pg_dump"
        B=$(cur_serial sg.test); G=$(sqv "SELECT max(generation) FROM karidns_reload_requests")
        for a in 61 62 63; do next_sg 192.0.2.$a; ask sg.test; done
        wait_ans www.sg.test 192.0.2.63 10 && wait_row "^true|$" 10 && pass "three requests later" || fail "'$(srow)', served '$(qa www.sg.test)'"
        stop_reads "$FHOLD"; next_sg 192.0.2.64; ask sg.test
        wait_read "$FHOLD" "the database is restored"
        if [ "$how" = "into a new one" ]; then
            psql -X -q -d "$PGMAINT" -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$PGDB'" -c "DROP DATABASE $PGDB WITH (FORCE)" -c "CREATE DATABASE $PGDB" > /dev/null 2> "$T/restore.err" || fail "$(cat "$T/restore.err")"
            pg_restore -d "$PGC" "$T/db/backup" 2> "$T/restore.err" || fail "pg_restore: $(tail -2 "$T/restore.err")"
        else
            pg_restore --clean --if-exists --single-transaction -d "$PGC" "$T/db/backup" 2> "$T/restore.err" || fail "pg_restore: $(tail -2 "$T/restore.err")"
        fi
        [ "$(cur_serial sg.test)" = "$B" ] && [ "$(sqv "SELECT max(generation) FROM karidns_reload_requests")" = "$G" ] && pass "the backup is back (request $G)" || fail "serial $(cur_serial sg.test), not $B"
        # (the body of before arrives now: the row of this server is written again, and must not say that a request is done that nobody has made yet)
        rm -f "$FHOLD"; sleep 3; stop_reads "$FHOLD"
        next_sg 192.0.2.65; ask sg.test
        never_ok 6 && pass "the row does not say that request $((G + 1)) is done" || fail "the row says ok ('$(sqv "SELECT generation || '|' || ok FROM karidns_server_status")'), and the server has '$(qa www.sg.test)'"
        rm -f "$FHOLD"
        wait_ans www.sg.test 192.0.2.65 40 && wait_row "^true|$" 20 && pass "...until it is served" || fail "'$(srow)', served '$(qa www.sg.test)'"
        [ "$(sqv "SELECT generation FROM karidns_server_status")" = $((G + 1)) ] && pass "...with its own number" || fail "generation $(sqv "SELECT generation FROM karidns_server_status"), not $((G + 1))"
        [ "$(lcount "the database does not have the request")" -ge 1 ] && pass "the log says so" || fail "nothing in the log"
    done
    stop_server
}
run_hold() {   # run_hold on|none
    DB_STORE=$1; export DB_STORE
    rm -rf "$T/store"
    echo "== store $1: H1 a reload of one zone holds the version that waits for the signer"
    newdb
    mkzone plain.test 10 192.0.2.10
    addsigner sg.test 1 192.0.2.20
    conf ""
    start_server
    wait_ans www.sg.test 192.0.2.20 10 && pass "the signed version is served" || fail "sg.test is not served (got '$(qa www.sg.test)')"
    change sg.test 1 2 192.0.2.21
    ask sg.test                                             # (at once: the poll of the loader may not have seen the change yet)
    stays_ans www.sg.test 192.0.2.20 5 && pass "changed, not signed, reloaded: the signed version keeps serving" || fail "a reload served the version the signer has not signed"
    OUT=$($KCTL reload sg.test 2>&1); RC=$?
    printf '%s\n' "$OUT" | grep -q "^OK zone sg.test.*: held for the signer: .*reload <zone> force reads it as it is" && [ $RC -eq 0 ] && pass "karictl reload says so: $OUT" || fail "karictl reload: rc $RC '$OUT'"
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "...and dbstatus names the zone" || { fail "dbstatus does not name sg.test"; dbst | sed 's/^/         /'; }
    # (PostgreSQL) the row of this server says it: a zone that is held is not applied, and the row is written anew when it has been read
    if [ "$SIGNER_DB" = pg ]; then
        wait_row "^false|held: sg.test.$" 10 && pass "karidns_server_status: held, not ok" || fail "karidns_server_status: '$(srow)'"
        change plain.test 10 11 192.0.2.12; ask plain.test
        wait_ans www.plain.test 192.0.2.12 10; sleep 1
        [ "$(srow)" = "false|held: sg.test." ] && pass "...also after the reload of another zone" || fail "karidns_server_status after another reload: '$(srow)'"
        change plain.test 11 10 192.0.2.10; ask plain.test
    fi
    OUT=$($KCTL reload 2>&1)
    printf '%s\n' "$OUT" | grep -q "^OK.*; 1 zone(s) held for the signer" && pass "karictl reload (every zone): $OUT" || fail "karictl reload: '$OUT'"
    stays_ans www.sg.test 192.0.2.20 3 && pass "...and it is held" || fail "a reload of every zone served the version the signer has not signed"
    kari_wait_log "$LOG" "(db.signer.stuck) .*1 zone(s) have waited for karidns-signer .*has not signed their latest version" 20 && pass "the WARNING of a signer that does not sign comes for it too" || fail "no db.signer.stuck"
    grep -q "(db.signer.stuck) .*served from an old version" "$LOG" && fail "...and one says that the signer signs it" || pass "...and only that one"

    echo "== store $1: H2 the signer writes its state, and no reload comes after it"
    signed sg.test 2
    wait_ans www.sg.test 192.0.2.21 10 && pass "the loader looks at the held zone again: the signed version is served" || fail "a signed zone stays held (got '$(qa www.sg.test)')"
    none_waits 10 && pass "...and nothing waits" || { fail "the zone still waits"; dbst | sed 's/^/         /'; }
    [ "$SIGNER_DB" = pg ] && { wait_row "^true|$" 10 && pass "karidns_server_status: ok again" || fail "karidns_server_status: '$(srow)'"; }

    echo "== store $1: H3 force"
    change sg.test 2 3 192.0.2.22
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "another change waits" || fail "sg.test does not wait"
    $KCTL reload sg.test force > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.22 10 && pass "karictl reload sg.test force serves it as it is" || fail "force: got '$(qa www.sg.test)'"
    signed sg.test 3
    sleep 2
    change sg.test 3 4 192.0.2.24
    wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 || fail "sg.test does not wait"
    $KCTL reload -force > /dev/null 2>&1
    wait_ans www.sg.test 192.0.2.24 10 && pass "karictl reload -force serves it as it is" || fail "reload -force: got '$(qa www.sg.test)'"
    signed sg.test 4
    if [ "$SIGNER_DB" = pg ]; then                          # a request of every zone
        sleep 2
        change sg.test 4 5 192.0.2.25
        sq "INSERT INTO karidns_reload_requests DEFAULT VALUES"
        wait_row "^false|held: sg.test.$" 10 && pass "a request of every zone holds it, and the row says so" || fail "karidns_server_status: '$(srow)'"
        [ "$(qa www.sg.test)" = 192.0.2.24 ] && pass "...the signed version is served" || fail "a request of every zone served '$(qa www.sg.test)'"
        sq "INSERT INTO karidns_reload_requests (zone, force) VALUES ('sg.test', true)"
        wait_ans www.sg.test 192.0.2.25 10 && wait_row "^true|$" 10 && pass "a request with force reads it, and the row is ok" || fail "a request with force: '$(qa www.sg.test)', '$(srow)'"
        signed sg.test 5
        if [ "$1" = on ]; then                             # a start: the server has the version before in its store, and says so
            sleep 2
            change sg.test 5 6 192.0.2.26
            wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 || fail "sg.test does not wait"
            [ "$(srow)" = "true|" ] && pass "a change that no request asked for is not in the row" || fail "karidns_server_status: '$(srow)'"
            stop_server; start_server
            wait_row "^false|held: sg.test.$" 15 && pass "a server that is started again names the zone it holds" || fail "karidns_server_status after a start: '$(srow)'"
            signed sg.test 6
            wait_ans www.sg.test 192.0.2.26 10 && wait_row "^true|$" 10 && pass "...until the signer has signed it" || fail "after the signature: '$(qa www.sg.test)', '$(srow)'"
        fi
    fi

    echo "== store $1: H4 other zones: one that is not the signer's, one the signer has never signed (no state), one that is new here"
    change plain.test 10 11 192.0.2.11
    ask plain.test
    wait_ans www.plain.test 192.0.2.11 10 && pass "a zone that is not the signer's is read" || fail "plain.test: got '$(qa www.plain.test)'"
    addsigner_changed new.test 1 192.0.2.30 2 192.0.2.31
    ask new.test
    wait_ans www.new.test 192.0.2.31 10 && pass "a zone that is new here is served as it is" || fail "new.test: got '$(qa www.new.test)'"
    signed new.test 2
    sq "DELETE FROM karidns_signer_state WHERE domain_id = (SELECT id FROM domains WHERE name = 'new.test')"
    change new.test 2 3 192.0.2.32
    wait_dbst "^    waiting for the signer: 1 zone(s): new.test$" 60 || fail "new.test does not wait"
    OUT=$($KCTL reload new.test 2>&1)
    printf '%s\n' "$OUT" | grep -q "held for the signer" && stays_ans www.new.test 192.0.2.31 2 && pass "a zone without a row in karidns_signer_state is held when its change has been listed" || fail "new.test without a state: got '$(qa www.new.test)' ($OUT)"
    $KCTL reload new.test force > /dev/null 2>&1
    wait_ans www.new.test 192.0.2.32 10 && pass "...and force reads it" || fail "new.test, force: got '$(qa www.new.test)'"

    echo "== store $1: H5 many zones are signed, no reload comes"
    n=0; while [ $n -lt 70 ]; do addsigner "m$n.test" 1 192.0.2.40; n=$((n + 1)); done
    # (each of them: a zone whose body has not been read is new here, and its change is not held)
    bad=""; n=0; while [ $n -lt 70 ] && [ ${#bad} -lt 9 ]; do wait_ans "www.m$n.test" 192.0.2.40 30 || bad="$bad m$n"; n=$((n + 1)); done
    [ -z "$bad" ] && pass "70 zones are served" || fail "not served:$bad (and maybe more)"
    sleep 3
    sq "UPDATE records SET content = '192.0.2.41' WHERE type = 'A' AND name LIKE 'www.m%.test'"
    wait_dbst "waiting for the signer: 70 zone(s)" 60 && pass "their change waits" || { fail "the 70 zones do not wait"; dbst | grep waiting | sed 's/^/         /'; }
    sq "UPDATE karidns_signer_state SET signed_generation = (SELECT generation FROM karidns_zone_state z WHERE z.domain_id = karidns_signer_state.domain_id)"
    wait_dbst "waiting for the signer" 1; i=0
    while kari_poll i 300 && dbst | grep -q "waiting for the signer"; do sleep 0.1; i=$((i + 1)); done
    bad=""; n=0; while [ $n -lt 70 ] && [ ${#bad} -lt 9 ]; do wait_ans "www.m$n.test" 192.0.2.41 10 || bad="$bad m$n"; n=$((n + 1)); done
    [ -z "$bad" ] && pass "all 70 are served" || fail "not served:$bad (and maybe more)"
    stop_server

    if [ "$1" = on ]; then
        echo "== store $1: H8 a zone that is signed and changed again each time before the server has read it: the old version is served, and a WARNING says so"
        if [ $PAUSE_OK = 1 ]; then
            cp "$T/karidns-dbloader" "$T/wrap.2s"
            perl -pi -e 's/STUCK_MS=\d+/STUCK_MS=6000/' "$T/karidns-dbloader"
            conf ""; start_server
            none_waits 10 || fail "something waits before H8"
            S=$(cur_serial sg.test); A=$(qa www.sg.test); c=0; bad=0
            change sg.test "$S" $((S + 1)) 192.0.2.100; S=$((S + 1))
            while [ $c -lt 60 ] && ! grep -q "(db.signer.stuck)" "$LOG"; do      # (the zone never waits for 6 s in one go: the signer signs it at once)
                c=$((c + 1))
                rm -f "$FPAUSE.on"; : > "$FPAUSE"; chmod 666 "$FPAUSE"
                signed sg.test "$S"
                ( ask sg.test ) > /dev/null 2>&1 &
                i=0; while [ $i -lt 100 ] && [ ! -e "$FPAUSE.on" ]; do sleep 0.1; i=$((i + 1)); done
                [ -e "$FPAUSE.on" ] || bad=$((bad + 1))
                change sg.test "$S" $((S + 1)) "192.0.2.$((100 + c))"; S=$((S + 1))
                rm -f "$FHOLD.on"; : > "$FHOLD"; chmod 666 "$FHOLD"         # (the next signature comes after the body was read: only then it is the changed one)
                rm -f "$FPAUSE"
                i=0; while [ $i -lt 100 ] && [ ! -e "$FHOLD.on" ]; do sleep 0.1; i=$((i + 1)); done
                [ -e "$FHOLD.on" ] || bad=$((bad + 1))
                rm -f "$FHOLD"
                wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 10 || bad=$((bad + 1))
            done
            [ $bad = 0 ] && pass "$c times signed, and changed again before the signed version was read" || fail "$bad of $c rounds were not as wanted"
            grep -q "(db.signer.stuck) .*: 1 zone(s) have been served from an old version for more than 6 s (the longest: sg.test, .*karidns-signer signs them" "$LOG" && pass "the WARNING says that the server cannot follow" ||
                { fail "no WARNING about the zone the server cannot follow"; grep "signer" "$LOG" | tail -5 | sed 's/^/         /'; }
            grep -q "(db.signer.stuck) .* have waited for karidns-signer" "$LOG" && fail "a WARNING says that the signer does not sign" || pass "...and none says that the signer does not sign"
            [ "$(qa www.sg.test)" = "$A" ] && pass "the version from before is served" || fail "served: '$(qa www.sg.test)', not $A"
            signed sg.test "$S"; ask sg.test
            wait_ans www.sg.test "192.0.2.$((100 + c))" 10 && none_waits 10 && pass "signed and not changed: the newest version is served" || fail "after the last signature: '$(qa www.sg.test)'"
            # as many changes, each of them read before the next, for more than twice that time, then a change after a long rest: no WARNING
            n0=$(lcount "(db.signer.stuck)"); t0=$(date +%s); c=0; bad=0
            while [ $(($(date +%s) - t0)) -lt 16 ] && [ $c -lt 100 ]; do
                c=$((c + 1))
                change sg.test "$S" $((S + 1)) "192.0.2.$((c % 90 + 1))"; S=$((S + 1))
                wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 10 || bad=$((bad + 1))
                signed sg.test "$S"; ask sg.test
                wait_ans www.sg.test "192.0.2.$((c % 90 + 1))" 10 || bad=$((bad + 1))
            done
            sleep 7
            change sg.test "$S" $((S + 1)) 192.0.2.99; S=$((S + 1))
            wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 10 || bad=$((bad + 1))
            sleep 2
            [ $bad = 0 ] && [ "$(lcount "(db.signer.stuck)")" = "$n0" ] && pass "$c changes that were read one by one, and one after a rest of 7 s: no WARNING" ||
                { fail "$bad failures in $c changes, $(($(lcount "(db.signer.stuck)") - n0)) WARNING(s) for a zone whose changes are served"; grep "db.signer.stuck" "$LOG" | tail -3 | sed 's/^/         /'; }
            signed sg.test "$S"; ask sg.test
            wait_ans www.sg.test 192.0.2.99 10 || fail "after H8: '$(qa www.sg.test)'"
            if [ "$SIGNER_DB" != pg ]; then                  # (SQLite3 gives the greatest id out again, and the generations of the new zone begin anew)
                bad=""
                mkzone gone.test 1 192.0.2.50                 # (the signer's only later: its first wait is the one of the change, with a high generation)
                wait_ans www.gone.test 192.0.2.50 10 || bad="$bad gone.test-new"
                sq "UPDATE karidns_zone_state SET generation = generation + 1000 WHERE domain_id = (SELECT id FROM domains WHERE name = 'gone.test')"
                signed gone.test 1
                sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-SIGNER', '1' FROM domains WHERE name = 'gone.test'"
                signed gone.test 1
                ID=$(sqv "SELECT id FROM domains WHERE name = 'gone.test'")
                change gone.test 1 2 192.0.2.51
                wait_dbst "^    waiting for the signer: 1 zone(s): gone.test$" 10 || bad="$bad gone.test-held"
                signed gone.test 2; ask gone.test
                wait_ans www.gone.test 192.0.2.51 10 || bad="$bad gone.test-signed"
                sq "DELETE FROM records WHERE domain_id = $ID; DELETE FROM domainmetadata WHERE domain_id = $ID; DELETE FROM karidns_signer_state WHERE domain_id = $ID; DELETE FROM domains WHERE id = $ID"
                i=0; while [ $i -lt 100 ] && [ "$(qa www.gone.test 1)" = 192.0.2.51 ]; do sleep 0.1; i=$((i + 1)); done
                addsigner heir.test 1 192.0.2.60
                [ "$(sqv "SELECT id FROM domains WHERE name = 'heir.test'")" = "$ID" ] || bad="$bad another-id"
                wait_ans www.heir.test 192.0.2.60 10 || bad="$bad heir.test-new"
                change heir.test 1 2 192.0.2.61
                wait_dbst "^    waiting for the signer: 1 zone(s): heir.test$" 10 || bad="$bad heir.test-held"
                sleep 5
                [ -z "$bad" ] && ! grep -q "(db.signer.stuck) .*served from an old version.*heir.test" "$LOG" && pass "a new zone with the id of a deleted one does not inherit its time" ||
                    { fail "a new zone with the id of a deleted one ($bad)"; grep "db.signer.stuck" "$LOG" | tail -2 | sed 's/^/         /'; }
                signed heir.test 2; ask heir.test
                wait_ans www.heir.test 192.0.2.61 10 || fail "heir.test: '$(qa www.heir.test)'"
            fi
            stop_server
            cp "$T/wrap.2s" "$T/karidns-dbloader"
        else
            skip "H8: the loader has no test pauses (make karidns-dbloader-evict)"
        fi
    fi

    if [ "$1" = on ] && [ "$SIGNER_DB" = pg ]; then
        echo "== store $1: H7 somebody changes the zone after the request was applied and before its body is read"
        if [ $PAUSE_OK = 1 ]; then
            conf ""; start_server
            none_waits 10 || fail "something waits before H7"
            S=$(cur_serial sg.test); A=$(qa www.sg.test)
            rm -f "$FPAUSE.on"; : > "$FPAUSE"; chmod 666 "$FPAUSE"
            change sg.test "$S" $((S + 1)) 192.0.2.90
            signed sg.test $((S + 1))
            ask sg.test
            i=0; while [ $i -lt 300 ] && [ ! -e "$FPAUSE.on" ]; do sleep 0.1; i=$((i + 1)); done
            [ -e "$FPAUSE.on" ] && pass "the fetch of the signed version waits" || fail "no fetch reached the test pause"
            change sg.test $((S + 1)) $((S + 2)) 192.0.2.91
            rm -f "$FPAUSE"
            wait_row "^false|held: sg.test.$" 15 && pass "the row of the server names the zone, whose body was held" || fail "karidns_server_status: '$(srow)' (served: '$(qa www.sg.test)')"
            [ "$(qa www.sg.test)" = "$A" ] && pass "...and the signed version is served" || fail "served: '$(qa www.sg.test)', not $A"
            signed sg.test $((S + 2))
            wait_ans www.sg.test 192.0.2.91 10 && wait_row "^true|$" 10 && pass "...until the signer has signed the change" || fail "after the signature: '$(qa www.sg.test)', '$(srow)'"
            stop_server
        else
            skip "H7: the loader has no test pauses (make karidns-dbloader-evict)"
        fi
    fi

    if [ "$1" = none ]; then
        echo "== store $1: H6 auto-reload no: nothing looks at a held zone again, so a reload reads it as it is, as before 0.8"
        conf ""; perl -pi -e 's/auto-reload yes;/auto-reload no;/' "$T/s.conf"
        start_server
        s=$(cur_serial sg.test); change sg.test "$s" $((s + 1)) 192.0.2.23
        ask sg.test
        wait_ans www.sg.test 192.0.2.23 10 && pass "the reload reads the version that waits" || fail "auto-reload no: got '$(qa www.sg.test)'"
        stop_server
    fi
}
if [ "${SIGNER_HOLD:-}" = on ]; then
    NAME=run_db_signer_hold_test; [ "$SIGNER_DB" = pg ] && NAME=run_db_signer_hold_pg_test
    run_hold none
    run_hold on
    run_bodies
else
run_mode none
run_mode on

# ================================================================ C1: store none + memory-limit
echo "== C1 (c): store none + memory-limit, a zone of the signer whose change waits stays in memory"
DB_STORE=; export DB_STORE
NZ=200; NH=150; NS=12000
newdb
if [ "$SIGNER_DB" = pg ]; then sq "INSERT INTO domains (name, type) SELECT 'z' || lpad(i::text, 4, '0') || '.test', 'NATIVE' FROM ($(SERIES $NZ)) s"
else sq "INSERT INTO domains (name, type) SELECT printf('z%04d.test', i), 'NATIVE' FROM ($(SERIES $NZ)) s"; fi
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, $( [ "$SIGNER_DB" = pg ] && echo false || echo 0 ) FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name, 300, 0, $( [ "$SIGNER_DB" = pg ] && echo false || echo 0 ) FROM domains"
if [ "$SIGNER_DB" = pg ]; then
    sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'h' || k.i || '.' || d.name, 'A',
        '10.' || ((substr(d.name, 2, 4)::int % 200) + 1) || '.' || (k.i / 200) || '.' || (k.i % 200 + 1), 300, 0, false FROM domains d, ($(SERIES $NH)) k"
else
    sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'h' || k.i || '.' || d.name, 'A',
        printf('10.%d.%d.%d', (CAST(substr(d.name, 2, 4) AS INTEGER) % 200) + 1, k.i / 200, k.i % 200 + 1), 300, 0, 0 FROM domains d, ($(SERIES $NH)) k"
fi
addsigner sg.test 1 192.0.2.20
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'b' || k.i || '.sg.test', 'A', '198.51.100.' || (k.i % 250 + 1), 300, 0, $( [ "$SIGNER_DB" = pg ] && echo false || echo 0 ) FROM domains d, ($(SERIES $NS)) k WHERE d.name = 'sg.test'"
n=$(sqv "SELECT count(*) FROM domains")
[ "$n" -eq $((NZ + 1)) ] 2>/dev/null && pass "$n zones in the database" || fail "the database has '$n' zones, want $((NZ + 1))"
signed sg.test 1
conf "memory-limit 2m; fetch-rate 5000; park-timeout 4000;"
start_server
wait_ans www.sg.test 192.0.2.20 10 && pass "the signer's zone is in memory and served" || fail "sg.test is not served (got '$(qa www.sg.test)')"
wait_dbst "status applied$" 10 sg.test && pass "dbstatus sg.test: its data is in memory" || { fail "sg.test is not in memory"; dbst sg.test | sed "s/^/         /"; }
change sg.test 1 2 192.0.2.21
wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "its change waits for the signer" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
wait_dbst "the version in memory (held there) keeps serving" 10 sg.test && pass "dbstatus sg.test: the version in memory is held there" || { fail "dbstatus sg.test"; dbst sg.test | sed 's/^/         /'; }
for pass_no in 1 2; do
    SW=$(perl tests/db/cache_stress.pl 127.0.0.1 "$PORT" $NZ $NH sweep 2> "$T/sweep.err")
    echo "$SW" | grep -q "wrong=0" && echo "$SW" | grep -q "ok=$NZ " && pass "sweep $pass_no over $NZ zones: every zone answers ($SW)" || { fail "sweep $pass_no: $SW"; head -3 "$T/sweep.err"; }
done
EV=$(dbst | sed -n 's/^residency: .* evictions=\([0-9]*\).*/\1/p' | head -1)
[ "${EV:-0}" -gt 0 ] 2>/dev/null && pass "memory-limit took zones out of memory (evictions=$EV)" || fail "no evictions (evictions='$EV')"
stays_ans www.sg.test 192.0.2.20 2 && pass "the signer's zone kept its signed version in memory (not taken out and read again unsigned)" || fail "the signer's zone was taken out and read as it is"
wait_dbst "held in memory now: 1 zone(s)" 10 && pass "dbstatus: one zone held in memory, counted against memory-limit" || { fail "dbstatus does not count the held zone"; dbst | grep -i "signer-wait" | sed 's/^/         /'; }
# The WARNING is said when the zones in memory are above memory-limit while a zone is held.  Under a 2 MB limit the cache manager keeps them under it (the
# other zones go first), and whether a round of the sweep finds them above it is a matter of timing (a slow coverage build never did): the limit is lowered
# below the size of the held zone instead (karictl reconfig: the cache manager reads it at once), so the held zone alone keeps them above it.
conf "memory-limit 1m; fetch-rate 5000; park-timeout 4000;"
OUT=$($KCTL reconfig 2>&1) && pass "memory-limit lowered to 1 MB, below the held zone ($OUT)" || fail "karictl reconfig: $OUT"
if kari_wait_log "$LOG" "signer-wait: the database zones (.*) are above memory-limit (.*) and 1 zone(s) of karidns-signer" 20; then
    pass "a WARNING says that the held zone keeps the zones above memory-limit"
else
    fail "no WARNING about memory-limit"
    dbst | grep -E "^cache:|^residency:|^signer-wait:" | sed 's/^/         /'
    grep -i "memory-limit\|signer-wait" "$LOG" | tail -5 | sed 's/^/         /'
fi
stays_ans www.sg.test 192.0.2.20 1 && pass "...and the held zone keeps its signed version under the lower limit" || fail "the held zone was let go under the lower limit"
signed sg.test 2
$KCTL reload sg.test > /dev/null 2>&1
wait_ans www.sg.test 192.0.2.21 10 && pass "signed and reloaded: the new version is served" || fail "after the reload: got '$(qa www.sg.test)'"
wait_dbst "held in memory now: 0 zone(s)" 15 && pass "...and nothing is held in memory any more" || { fail "the hold stays after the reload"; dbst | grep -i "signer-wait" | sed 's/^/         /'; }
stop_server
fi

if grep -q "killed by signal\|AddressSanitizer\|ThreadSanitizer" "$LOG"; then fail "a process crashed"; grep -E "killed by signal|Sanitizer|#[0-9] " "$LOG" | head -12 | sed 's/^/         /'; fi
echo
SK=""; [ "$SKIPS" -gt 0 ] && SK=" ($SKIPS part(s) skipped)"
if [ "$FAILS" -eq 0 ]; then echo "=== $NAME: all $PASS checks passed$SK ==="; exit 0; fi
echo "=== $NAME: $FAILS check(s) FAILED ($PASS passed) ==="
exit 1
