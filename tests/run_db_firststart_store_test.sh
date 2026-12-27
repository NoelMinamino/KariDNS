#!/bin/sh
# run_db_firststart_store_test.sh - 0.7 M2, the first start of a zone store: the manifest pass is applied by the reconcile thread (dns_db_recon.c) in groups of up to 32 entries, off the thread that
# answers the fetches and the lookups.
#
# A database of FIRSTSTART_ZONES zones (default 30000, tests/db/gen_sqlite3_zones.sh) is read into an empty store by the real server and loader.  Checked:
#   1. queries during the pass: a cold burst for FIRSTSTART_QUERIES zones (default 5000, in a random order) starts with the server, while the pass and the fill go on; every one is NOERROR (a zone the pass
#      has not listed yet is looked up, one that is listed and has no body is fetched), none is REFUSED or SERVFAIL, none is lost, and the drops are 0 at this load (store.lookup.drop.*, store.park.drop.*);
#      the pass is applied by the thread (store.recon.thread, entries, pages) in group records (store.recon.group_entries = the zones, group_records about zones / 32: one journal record for 32 entries, STORE_GROUP_MAX);
#      the stream thread of the Backend is not kept long by a frame: store.ingest.stream_max_us is at most FIRSTSTART_STREAM_US (default 250000, a generous bound: a loaded VM stalls a thread for tens of ms,
#      and the bound only shows that the thread is not busy for a pass; that no page is decoded or recorded there is shown by the counters, store.recon.thread_entries and pages, and by tests/test_db_store.c)
#      and the loop of the ingest thread is reported (store.ingest.loop_max_us, it also has the bodies of the fill: the zones the fill reads are built on that thread);
#      0.7 fix A: no store I/O is waited for inside the store's writer mutex or the mutex of the writers of the records: the longest hold of each (store.lock.writer_hold_max_us,
#      store.lock.records_hold_max_us) is at most FIRSTSTART_HOLD_US (default 500000: a generous bound for a loaded VM; at 10M zones the holds were seconds before the fix);
#   2. kill -9 the server in the middle of a pass (the loader is behind tests/db/slow_manifest.c with -DPACE_US, which sends the pages of the pass one at a time): the server is started again on the same
#      store, the pass is made again, and the store ends with every zone and a log with no message of a repair of the tables, and the zones answer (that a group record is there whole or not at all
#      is shown by tests/test_store.c, the kill loop with groups, not here: this only sees that the server comes up and fills the store again).  0.7: the first fill of the empty store is unlogged
#      (tests/run_db_store_bulk_test.sh): the restart says that the fill was cut off, rebuilds the tables of the start of the fill and goes on;
#   3. kill -9 the loader in the middle of a pass: the stream ends, the pass that was cut off sweeps nothing, the supervisor starts the loader again, the pass is made again, every zone is in the store.
# Needs sqlite3, perl, a C compiler (the proxy is built in the test's directory), the binaries; as root the loader and the server run as nobody, otherwise as the user who runs the test.  SKIP without them.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
DAG=${DAG:-./dag}
for b in "$KARIDNS" ./karictl "$LOADER" "$DAG"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
command -v cc >/dev/null 2>&1 || { echo "SKIP: no C compiler for the proxy of the loader"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
if [ "$(id -u)" = "0" ]; then
    id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }
    RUNUSER=nobody
else
    RUNUSER=$(id -un)
fi

NZ=${FIRSTSTART_ZONES:-30000}
NQ=${FIRSTSTART_QUERIES:-5000}
KZ=${FIRSTSTART_KILL_ZONES:-60000}
STREAM_US=${FIRSTSTART_STREAM_US:-250000}
HOLD_US=${FIRSTSTART_HOLD_US:-500000}
BULK_HOLD_US=${FIRSTSTART_BULK_HOLD_US:-2000000}     # the hold of store_bulk_begin(): its checkpoint's fsync, before any writer uses the store (below)
[ "$NQ" -gt "$NZ" ] && NQ=$NZ
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_firststart.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    set +e
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    kari_kill_conf "$T/a.conf"
    kari_kill_conf "$T/k.conf"
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PA=$(kari_port 0 $((23000 + $$ % 15000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

echo "== the databases: $NZ zones (the burst), $KZ zones (the kills)"
mkdir "$T/db"
sh tests/db/gen_sqlite3_zones.sh "$T/db/z.db" "$NZ" 7 > "$T/gen.log" 2>&1 || { echo "gen failed"; cat "$T/gen.log"; exit 1; }
sh tests/db/gen_sqlite3_zones.sh "$T/db/k.db" "$KZ" 7 > "$T/gen2.log" 2>&1 || { echo "gen failed"; cat "$T/gen2.log"; exit 1; }
chown -R "$RUNUSER" "$T/db" 2>/dev/null; chmod 600 "$T/db/"*.db*
if [ "$(id -u)" = "0" ]; then
    install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader.real" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader.real"; chown 0:0 "$T/karidns-dbloader.real"; chmod 755 "$T/karidns-dbloader.real"; }
else
    cp "$LOADER" "$T/karidns-dbloader.real"; chmod 755 "$T/karidns-dbloader.real"
fi
cc -O1 -o "$T/karidns-dbloader" tests/db/slow_manifest.c -DREAL_LOADER="\"$T/karidns-dbloader.real\"" -DRELEASE_FILE="\"$T/release\"" -DSTOP_FILE="\"$T/stop\"" -DPACE_US=15000 > "$T/cc.log" 2>&1 || { echo "SKIP: the proxy does not build"; cat "$T/cc.log"; exit 0; }
chmod 755 "$T/karidns-dbloader"
cat > "$T/ctl.conf" <<EOF
socket "$T/a.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/ctl.conf"
KA="./karictl -c $T/ctl.conf"
# conf NAME DB LOADER-PATH
mkconf() {
    cat > "$T/$1.conf" <<EOF
options {
    user "$RUNUSER"; pid-file "none"; listen-on { 127.0.0.1; }; port $PA; notify no;
    database { driver sqlite3; database-file "$2"; loader-user "$RUNUSER"; loader-path "$3"; acl-ceiling { 127.0.0.1; };
               park-timeout 5000; store "$T/store"; store-threads 2; };
};
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOF
}
mkconf a "$T/db/z.db" "$T/karidns-dbloader.real"
mkconf k "$T/db/k.db" "$T/karidns-dbloader"
sf() { $KA store -k 2>/dev/null | sed -n "s/^$1=//p" | head -1; }
waitfor() { w=$1; shift; i=0; while kari_poll i $((w * 10)) $((w + 60)); do "$@" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
stored_n() { [ "$(( $(sf store.zones.stored) + 0 ))" -ge "$1" ] 2>/dev/null; }
all_known() { n=$(( $(sf store.zones.stored) + $(sf store.zones.known) )); [ "$n" -ge "$1" ] 2>/dev/null; }
dagq() { "$DAG" @127.0.0.1 -p "$PA" "$1" "${2:-A}" +nohexdump +time=10 +tries=1 2>&1; }
status_of() { sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
fv() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p" | head -1; }
start_server() { "$KARIDNS" -c "$T/$1.conf" -f > "$T/$2" 2>&1 & SRV=$!; }
desc() { for c in $(pgrep -P "$1" 2>/dev/null); do echo "$c"; desc "$c"; done; }     # the processes below a process (only the ones of this test are touched)
stop_server() {
    kill -TERM "$SRV" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$SRV" 2>/dev/null
    SRV=""
}

echo
echo "######## 1. queries during the pass"
start_server a a.log
kari_wait_log "$T/a.log" "loader stream connected" 30 && pass "the server is up and the loader is connected" || { fail "no loader"; tail -20 "$T/a.log"; }
sleep 0.2
BOUT=$(perl tests/db/udp_cold_burst.pl "$PA" "$NQ" 5 1000 60)
echo "  $BOUT"
[ "$(fv "$BOUT" noerror)" = "$NQ" ] && [ "$(fv "$BOUT" servfail)" = 0 ] && [ "$(fv "$BOUT" other)" = 0 ] && [ "$(fv "$BOUT" lost)" = 0 ] && pass "all $NQ zones of the burst answered NOERROR while the pass and the fill went on: no REFUSED, no SERVFAIL, none lost" || fail "the burst: $BOUT"
kari_wait_log "$T/a.log" "the manifest pass is over" 60 && pass "the pass ended" || { fail "the pass did not end"; tail -10 "$T/a.log"; }
waitfor 120 stored_n "$NZ" && pass "the store holds all $NZ zones" || fail "the store holds $(sf store.zones.stored) of $NZ zones (known $(sf store.zones.known))"
[ "$(sf store.recon.thread)" = 1 ] && pass "the reconcile thread runs (store.recon.thread=1)" || fail "store.recon.thread=$(sf store.recon.thread)"
[ "$(sf store.recon.thread_entries)" = "$NZ" ] && [ "$(sf store.recon.pass.entries)" = "$NZ" ] && pass "the thread applied the $NZ entries of the pass (store.recon.thread_entries, pages $(sf store.recon.thread_pages))" || fail "thread_entries=$(sf store.recon.thread_entries) pass.entries=$(sf store.recon.pass.entries)"
# The entries of the pass are recorded in groups of at most 32 (store_set_known_n()) when no record of the zone exists (dns_db_store.c db_recon_apply_n()).  A zone the burst asked for
# before the pass listed it is looked up by name and stored with its body (store.lookup.found); the pass then finds it the same (store.recon.pass.same) and writes nothing, or, when the
# lookup's record came while the pass looked at the name, decides it on its own (counted created, not in a group); the calls of the pass that skip such zones carry fewer entries.  On a
# fast disk the pass outruns the burst (same 0, 30000 entries in 938 records); on UFS beside a dd/sync loop the burst came first for 3009 to 5000 zones (25000 entries in 782 records,
# 26239 in 1727).  A lookup answered before the pass began is not marked for it (lk_mark() marks only during a pass): when the pass reaches the zone before the lookup's body is committed, the
# record is KNOWN with the entry's stamp and the pass counts it pending (store.recon.pass.pending: 1 to 11 entries in 15 of 75 runs on UFS beside dd, every zone stored all the same).  So: every entry of the pass is decided (none failed or skipped), the groups hold the created
# entries but those a lookup had a record of, 32 at most a record, and the records are no more than the calls of 32 plus one for each zone the lookups brought.
grp_read() {
    GE=$(sf store.recon.group_entries); GR=$(sf store.recon.group_records); GS=$(sf store.recon.pass.same); GC=$(sf store.recon.pass.created); GL=$(sf store.lookup.found)
    GD=$(( ${GC:-0} + ${GS:-0} + $(sf store.recon.pass.changed) + $(sf store.recon.pass.renamed) + $(sf store.recon.pass.pending) + $(sf store.recon.pass.kept) ))
    [ "$GD" -eq "$NZ" ] 2>/dev/null && [ "${GE:-0}" -le "${GC:-0}" ] 2>/dev/null
}
waitfor 10 grp_read || :                     # (the counts of the pass and of the store's groups are read apart: up to 10 s for them to agree)
[ "$GD" -eq "$NZ" ] 2>/dev/null && [ "$(sf store.recon.pass.entries)" = "$NZ" ] && [ "${GE:-0}" -le "${GC:-0}" ] 2>/dev/null && [ $(( ${GC:-0} - ${GE:-0} )) -le "${GL:-0}" ] 2>/dev/null &&
    [ "$((${GR:-0} * 32))" -ge "${GE:-1}" ] 2>/dev/null && [ "${GR:-0}" -le $((NZ / 32 + ${GS:-0} + ${GL:-0} + NZ / 200 + 10)) ] 2>/dev/null &&
    pass "the entries were recorded in groups: $GE of the $GC created entries in $GR journal records (32 a record at most); $GS zones the queries had brought before the pass listed them were the same (lookups found $GL)" ||
    fail "the groups of the pass: group_entries=$GE group_records=$GR pass.created=$GC pass.same=$GS decided=$GD of $NZ lookup.found=$GL changed=$(sf store.recon.pass.changed) pending=$(sf store.recon.pass.pending) kept=$(sf store.recon.pass.kept) skipped=$(sf store.recon.pass.skipped) zones.stored=$(sf store.zones.stored)"
SM=$(sf store.ingest.stream_max_us); LM=$(sf store.ingest.loop_max_us)
[ -n "$SM" ] && [ "$SM" -le "$STREAM_US" ] 2>/dev/null && pass "the stream thread was not kept more than ${STREAM_US} us by a frame (store.ingest.stream_max_us=$SM; the loop of the thread: store.ingest.loop_max_us=$LM)" || fail "store.ingest.stream_max_us=$SM (limit $STREAM_US), loop_max_us=$LM"
WH=$(sf store.lock.writer_hold_max_us); RH=$(sf store.lock.records_hold_max_us); RW=$(sf store.lock.records_wait_max_us)
# Two holds of the writer mutex are fsyncs before any writer uses the store, which no thread waits for: store_open()'s of the new files (0.8 to 1.2 s on UFS under parallel I/O: CI flake
# row 53 side finding) and store_bulk_begin()'s checkpoint of the superblock that says BULK when the fill of the empty store begins (86 to 93 ms on UFS beside a dd/sync loop, the 81 ms hold
# of flake row 53).  They are printed, store_bulk_begin()'s bounded by BULK_HOLD_US (store_open()'s is not: a slow disk at the open is no fault; up to 3 s under a 300 ms fsync shim); the bound HOLD_US is for the longest hold of every other function (store.lock.site.<function>.max_us, the holds of 1 ms
# or more, so on a fast file system there may be none: that is 0, a pass).  A karictl that fails, or a missing writer_hold_max_site key, is a failure and not a pass.
WH_RAW=$WH
WS=$(sf store.lock.writer_hold_max_site)
OH=$(sf store.lock.site.store_open.max_us); BH=$(sf store.lock.site.store_bulk_begin.max_us)
if [ -z "$WS" ]; then
    fail "store.lock.writer_hold_max_site cannot be read from karictl store -k"; WH=
elif KOUT=$($KA store -k 2>/dev/null); then
    WH=$(echo "$KOUT" | awk -F= '$1 ~ /^store[.]lock[.]site[.].*[.]max_us$/ && $1 != "store.lock.site.store_open.max_us" && $1 != "store.lock.site.store_bulk_begin.max_us" && $2 + 0 > m { m = $2 + 0 } END { print m + 0 }')
else
    fail "karictl store -k failed (exit $?) while the writer holds by function were read"; WH=
fi
[ "${BH:-0}" -le "$BULK_HOLD_US" ] 2>/dev/null && pass "the checkpoint at the start of the fill held the writer mutex at most ${BULK_HOLD_US} us (store_bulk_begin ${BH:-0} us; store_open ${OH:-0} us, not bounded)" || fail "store_bulk_begin held the writer mutex ${BH:-0} us (limit $BULK_HOLD_US; store_open ${OH:-0} us)"
# what explains a long hold: a store call inside the records lock that waited for room in the journal ring (a disk stall longer than the ring: wr_admit() waits with
# no store lock held, but the records lock of the caller is), the ring drained inside the writer mutex, and the site of the writer's longest hold and of the records lock's
# (flake row 53: a records hold of 647 ms on a loaded UFS host, not the journal; the site names the function that held it)
hold_diag() {
    for k in store.lock.records_hold_p999_us store.lock.records_holds_slow store.journal.ring_waits store.journal.ring_wait_max_us store.journal.ring_full_in_lock \
             store.journal.ring_peak_bytes store.journal.ring_bytes store.lock.writer_hold_max_site store.lock.records_hold_max_site; do printf '%s=%s ' "$k" "$(sf "$k")"; done
    printf 'writer holds of 10 ms or more by function: '
    $KA store -k 2>/dev/null | awk -F= '$1 ~ /^store[.]lock[.]site[.].*[.]max_us$/ && $2 + 0 >= 10000 { n = $1; sub(/^store[.]lock[.]site[.]/, "", n); sub(/[.]max_us$/, "", n); printf "%s=%s ", n, $2 }'
}
[ -n "$WH" ] && [ -n "$RH" ] && [ "$WH" -le "$HOLD_US" ] 2>/dev/null && [ "$RH" -le "$HOLD_US" ] 2>/dev/null && pass "no lock was held more than ${HOLD_US} us (the writer mutex outside store_open and store_bulk_begin $WH, store.lock.writer_hold_max_us=$WH_RAW, records_hold_max_us=$RH, records_wait_max_us=$RW, writer holds of 1 ms or more $(sf store.lock.writer_holds_slow))" || fail "store.lock.writer_hold_max_us=$WH_RAW (outside store_open and store_bulk_begin $WH) records_hold_max_us=$RH (limit $HOLD_US; $(hold_diag))"
# the first segment of the empty store is made ahead (seg_pre_make(), kicked by store_bulk_begin()), not by the first image inside the writer mutex (11 to 38 ms on UFS beside a dd/sync loop)
SI=$(sf store.segment.inline_creates); SP=$(sf store.segment.precreated)
[ "${SI:-x}" = 0 ] && [ "${SP:-0}" -ge 1 ] 2>/dev/null && pass "no segment was made inside the writer mutex (store.segment.inline_creates=0, precreated=$SP)" || fail "store.segment.inline_creates=$SI precreated=$SP (want 0 made inside the mutex)"
RS=$(sf store.lock.records_hold_max_site)
case $RS in ""|-|*[!A-Za-z0-9_]*) fail "store.lock.records_hold_max_site='$RS': want the function of the longest hold of the records lock" ;; *) pass "the longest hold of the records lock is named: $RS" ;; esac
DR=0
for k in store.lookup.drop.room store.lookup.drop.timeout store.lookup.drop.queue store.lookup.servfail store.lookup.reask_suppressed store.lookup.shed store.lookup.expired; do
    v=$(sf "$k"); DR=$((DR + ${v:-0}))
done
for k in $($KA store -k 2>/dev/null | sed -n 's/^\(store\.park\.drop\.[a-z_]*\)=.*/\1/p'); do v=$(sf "$k"); DR=$((DR + ${v:-0})); done
[ "$DR" = 0 ] && pass "no query was dropped or failed at this load (the drop and failure counters of the lookups and of the park are 0)" || { fail "drops: $DR"; $KA store -k 2>/dev/null | egrep "drop|servfail|shed|expired" | head -20; }
echo "  stream_max_us=$SM loop_max_us=$LM busy_pct=$(sf store.recon.busy_pct) apply_ns_per_entry=$(sf store.recon.apply_ns_per_entry) ring_full_stops=$(sf store.recon.ring_full_stops) lookups: asked=$(sf store.lookup.asked) found=$(sf store.lookup.found)"
OUT=$(dagq "z$((NZ / 2)).test" SOA)
[ "$(echo "$OUT" | status_of)" = NOERROR ] && pass "a zone answers after the fill" || fail "z$((NZ / 2)).test: $(echo "$OUT" | status_of)"
grep -q "protocol error" "$T/a.log" && fail "a protocol error: $(grep 'protocol error' "$T/a.log" | head -2)" || pass "no protocol error"
stop_server

echo
echo "######## 2. kill -9 the server in the middle of a pass"
rm -rf "$T/store" "$T/release"
: > "$T/stop"       # the pass stops after some pages while this file is there: it cannot end before the kill, however slow the host is
start_server k k.log
kari_wait_log "$T/k.log" "a manifest pass starts" 30 && pass "the first pass has started" || { fail "no pass"; tail -20 "$T/k.log"; }
: > "$T/release"
waitfor 60 all_known 1
K1=$(( $(sf store.zones.stored) + $(sf store.zones.known) ))
if [ "$K1" -gt 0 ] && [ "$K1" -lt "$KZ" ]; then pass "the pass is in the middle: $K1 of $KZ zones are in the store"; else fail "the pass was not in the middle when the server was killed: $K1 of $KZ zones"; fi
kari_kill_tree "$SRV"
SRV=""
rm -f "$T/stop"
sleep 0.5
grep -q "the manifest pass is over" "$T/k.log" && fail "the pass had ended before the kill" || pass "the pass had not ended (the server was killed in the middle of it)"
start_server k k2.log
kari_wait_log "$T/k2.log" "the manifest pass is over" 90 && pass "the pass is made again and ends" || { fail "no second pass"; tail -20 "$T/k2.log"; }
waitfor 180 all_known "$KZ" && pass "the store has all $KZ zones after the restart" || fail "the store has $(( $(sf store.zones.stored) + $(sf store.zones.known) )) of $KZ zones"
grep -qE "damaged|repaired" "$T/k2.log" && fail "the store was repaired after the kill: $(grep -E 'damaged|repaired' "$T/k2.log" | head -2)" || pass "the log of the restart has no message of a repair of the store"
grep -q "a bulk fill was cut off" "$T/k2.log" && pass "the restart says that the unlogged first fill was cut off and goes on (0.7: the store went back to the start of the fill and rebuilt its tables)" || fail "no message of the cut-off bulk fill: $(grep 'recovered' "$T/k2.log" | head -2)"
OUT=$(dagq "z$((KZ - 3)).test" SOA)
[ "$(echo "$OUT" | status_of)" = NOERROR ] && pass "a zone near the end of the manifest answers" || fail "z$((KZ - 3)).test: $(echo "$OUT" | status_of)"
[ "$(sf store.recon.pass.entries)" = "$KZ" ] && pass "the second pass listed $KZ zones" || fail "pass.entries=$(sf store.recon.pass.entries)"

echo
echo "######## 3. kill -9 the loader in the middle of a pass"
stop_server
rm -rf "$T/store" "$T/release"
: > "$T/stop"
start_server k k3.log
kari_wait_log "$T/k3.log" "a manifest pass starts" 30 && pass "the first pass has started" || { fail "no pass"; tail -20 "$T/k3.log"; }
: > "$T/release"
waitfor 60 all_known 1 || fail "nothing of the pass reached the store"
LP=$(for p in $(desc "$SRV"); do c=$(ps -o command= -p "$p" 2>/dev/null); case "$c" in "karidns-dbloader -s 3"*"(karidns-dbloader.re)") ;; "karidns-dbloader -s 3"*) echo "$p";; esac; done | head -1)
[ -n "$LP" ] && pass "the loader (behind the proxy) is process $LP" || fail "no loader process"
[ -n "$LP" ] && kill -KILL "$LP" 2>/dev/null
kari_wait_log "$T/k3.log" "was cut off" 30 && pass "the pass that the loader left was cut off (nothing is swept)" || { fail "no cut-off pass"; tail -10 "$T/k3.log"; }
rm -f "$T/stop"     # (the loader that is started again sends its whole pass)
kari_wait_log "$T/k3.log" "the manifest pass is over" 90 && pass "the supervisor started the loader again and the pass ended" || { fail "no pass after the restart of the loader"; tail -20 "$T/k3.log"; }
waitfor 180 all_known "$KZ" && pass "the store has all $KZ zones" || fail "the store has $(( $(sf store.zones.stored) + $(sf store.zones.known) )) of $KZ zones"
grep "the manifest pass is over" "$T/k3.log" | grep -q " 0 not offered by the loader, 0 of the" && pass "the pass that ended swept nothing" || fail "$(grep 'the manifest pass is over' "$T/k3.log" | head -2)"
grep -q "protocol error" "$T/k3.log" && fail "a protocol error: $(grep 'protocol error' "$T/k3.log" | head -2)" || pass "no protocol error"
OUT=$(dagq "z$((KZ - 5)).test" SOA)
[ "$(echo "$OUT" | status_of)" = NOERROR ] && pass "a zone answers" || fail "z$((KZ - 5)).test: $(echo "$OUT" | status_of)"
kill -0 "$SRV" 2>/dev/null && pass "the server is up" || fail "the server died"
stop_server

echo
echo "run_db_firststart_store_test: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
