#!/bin/sh
# run_db_cold_page_test.sh - 0.7 store: a query worker never waits for a page of the store's tables (the cold names of a store larger than memory).
#
# A worker's first lookup of a query reads the tables in the no-fault mode (dns_store.h store_reader_nofault()): a page that is not resident ends the lookup, the worker parks the query by
# its name and hands the name to a store thread, which walks it and wakes the query.  On a test host the tables fit in memory, so karidns-evict takes COLD_PCT % of the pages a lookup looks at
# for not resident (KARIDNS_TEST_COLD_PCT) and makes each walk wait COLD_WALK_US (KARIDNS_TEST_COLD_WALK_US): with 2 store threads the walks have a known ceiling (about 1000 a second).
# Checked, with distinct names (each asked once, a 1 s client time-out):
#   - below the ceiling (0.5x, 0.9x): every query answered in time, names were handed off and walked, nothing dropped (store.attach.shed, store.cold_page.stale), no SERVFAIL;
#   - a burst (3x for 2 s) and then 0.5x: the 0.5x after it is answered (an overload leaves nothing behind that keeps dropping);
#   - no starvation: after 10x, the names of the overload are answered at 0.5x;
#   - TCP (dag +tcp) and names that no zone has (REFUSED) go through the same hand-off; no zone is read from the database (store.cold.fetch);
#   - TCP, 3 queries in one write whose names are too long to hand off (their text has more than 255 characters), every page cold: the worker looks each up itself and waits for the disk, and
#     the answers before it do not wait too (a segment each, looked at with tcpdump);
#   - the shipped defaults with the real mincore(2): every query answered, nothing dropped.
# A failed phase prints the counters of that phase (shed_admit, attach_shed, park time-outs, walks against hand-offs, admit paused / stale), so that a chance failure says where the queries went.
# Needs root (the loader runs as nobody), sqlite3, karidns-evict, the loader, dnsqps, dag.  SKIP without them.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
# the server with the test knobs: ./karidns when it has them (the instrumented build of `make coverage`, -DKARIDNS_TEST_EVICT), else ./karidns-evict (make evict)
has_knob() { [ -x "$1" ] && grep -q KARIDNS_TEST_COLD_WALK_US "$1" 2>/dev/null; }
if [ -n "${KARIDNS:-}" ]; then :; elif has_knob ./karidns; then KARIDNS=./karidns; else KARIDNS=./karidns-evict; fi
has_knob "$KARIDNS" || { echo "SKIP: $KARIDNS has no test knobs (make evict)"; exit 0; }
LOADER=${LOADER:-./karidns-dbloader}
DQ=./dnsqps
for b in "$KARIDNS" ./karictl "$LOADER" ./dag; do
    [ -x "$b" ] || { echo "SKIP: $b is not built (make evict karidns-dbloader dag)"; exit 0; }
done
[ -x "$DQ" ] || kari_make dnsqps >/dev/null 2>&1 || { echo "SKIP: no dnsqps"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

NZ=${COLD_ZONES:-40000}     # (the steps below ask about 36000 distinct names)
RRS=${COLD_RRS:-7}
PCT=${COLD_PCT:-50}
WALK_US=${COLD_WALK_US:-2000}
CEIL=${COLD_CEIL:-1000}          # the walks' ceiling: 2 store threads, WALK_US each (about; the lookups that meet no cold page are not handed off)
SECS=${COLD_SECS:-4}
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_coldpg.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    set +e
    kari_kill_tree ${_ks_pid:-}                     # (tcpdump: kari_tcp_segments)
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

echo "== the database: $NZ zones of $RRS records"
mkdir "$T/db"
sh tests/db/gen_sqlite3_zones.sh "$T/db/z.db" "$NZ" "$RRS" > "$T/gen.log" 2>&1 || { echo "gen failed"; cat "$T/gen.log"; exit 1; }
chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/a.ctl.conf" <<EOF
socket "$T/a.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/a.ctl.conf"
KA="./karictl -c $T/a.ctl.conf"
conf() {   # conf "extra database statements"
    cat > "$T/a.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PA; notify no; tcp-connection-reuse yes;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; acl-ceiling { 127.0.0.1; };
               store "$T/store"; store-mode copy; $1 };
};
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOF
}
start_srv() {   # start_srv [ENV=VALUE ...]
    : > "$T/a.log"
    env "$@" "$KARIDNS" -c "$T/a.conf" -f > "$T/a.log" 2>&1 &
    SRV=$!
    i=0
    while kari_poll i 1800 210 && ! grep -q "\[DB\] initial load complete" "$T/a.log" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    grep -q "\[DB\] initial load complete" "$T/a.log" && pass "the startup batch is complete" || { fail "no 'initial load complete'"; tail -20 "$T/a.log"; }
}
stop_srv() {
    kill -TERM "$SRV" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
sf() { $KA store -k 2>/dev/null | sed -n "s/^$1=//p" | head -1; }
waitfor() { w=$1; shift; i=0; while kari_poll i $((w * 10)) $((w + 60)); do "$@" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
stored_all() { [ "$(sf store.zones.stored)" -ge "$NZ" ] 2>/dev/null; }
queue_empty() { [ "$(sf store.attach.queued)" = 0 ]; }
jv() { sed -n "s/.*\"$2\":\([0-9.]*\).*/\1/p" "$1" | head -1; }
ipf() { $KA ipcstats 2>/dev/null | sed -n "s/^$1=//p" | head -1; }
snap() {
    for k in cold_page.handed_off cold_page.stale cold_page.walks cold_page.shed_admit cold_page.dead cold_page.rejoin attach.shed park.drop.timeout cold.fetch; do eval "$1_$(echo $k | tr . _)=\$(sf store.$k)"; done
    eval "$1_admit_paused=\$(ipf ipc.worker.admit.paused) $1_admit_stale=\$(ipf ipc.worker.admit.dropped_stale)"
}
d() { eval "echo \$((\${$2_$3:-0} - \${$1_$3:-0}))"; }
# what a phase between the snaps A and B dropped, and where (flake 137): queries refused at the cold admission, dead / rejoined cold hand-offs,
# walks shed, park time-outs, the walks against the names handed off, and the reply admission's pauses and stale drops
diag() { echo "shed_admit=$(d $1 $2 cold_page_shed_admit) dead=$(d $1 $2 cold_page_dead) rejoin=$(d $1 $2 cold_page_rejoin) attach_shed=$(d $1 $2 attach_shed) park_timeout=$(d $1 $2 park_drop_timeout) walks=$(d $1 $2 cold_page_walks) handed_off=$(d $1 $2 cold_page_handed_off) admit_paused=$(d $1 $2 admit_paused) admit_stale=$(d $1 $2 admit_stale)"; }

echo "== the first fill"
conf "memory-limit 4g;"
start_srv
waitfor 600 stored_all && pass "the store holds all $NZ zones" || fail "the store holds $(sf store.zones.stored) of $NZ zones"
stop_srv

# every zone once, in a random order; each step takes the next names (a name is asked once: every lookup is a first one)
awk -v n="$NZ" 'BEGIN { srand(5); for (i = 1; i <= n; i++) printf "%f www.z%d.test A\n", rand(), i }' | sort -n | cut -d" " -f2- > "$T/all.txt"
OFF=1
# load NAME RATE SECS [FILE]: dnsqps at RATE for SECS with the next RATE*SECS names (or FILE), the result in $T/NAME.json; RS SENT COMP LATE SRVF are set
load() {
    n=$1; r=$2; s=$3
    if [ $# -ge 4 ]; then cp "$4" "$T/$n.q"; else N=$((r * s)); tail -n +$OFF "$T/all.txt" | head -n $N > "$T/$n.q"; OFF=$((OFF + N)); fi
    "$DQ" -s 127.0.0.1 -p "$PA" -d "$T/$n.q" -n 1 -Q "$r" -t 1 -T 2 -c 4 --json > "$T/$n.json" 2> "$T/$n.err" || { cat "$T/$n.err"; fail "dnsqps: exit status $?"; }
    RS=$(jv "$T/$n.json" run_s); SENT=$(jv "$T/$n.json" sent); COMP=$(jv "$T/$n.json" completed); LATE=$(jv "$T/$n.json" unmatched)
    SRVF=$(sed -n 's/.*"SERVFAIL":\([0-9]*\).*/\1/p' "$T/$n.json"); SRVF=${SRVF:-0}
    echo "    $n: rate $r for ${RS:-?} s: sent ${SENT:-?}, answered in time ${COMP:-?}, late ${LATE:-?}, SERVFAIL $SRVF"
}

echo "== cold pages: $PCT % of the pages a lookup looks at are not resident, a walk takes $WALK_US us, 2 store threads (ceiling about $CEIL a second)"
conf "memory-limit 2m; store-hot-list no; store-threads 2;"
start_srv KARIDNS_TEST_COLD_PCT="$PCT" KARIDNS_TEST_COLD_WALK_US="$WALK_US"
snap S0
for step in "half $((CEIL / 2))" "near $((CEIL * 9 / 10))"; do
    set -- $step
    snap A; load "$1" "$2" "$SECS"; waitfor 30 queue_empty; snap B
    st="handed_off=$(d A B cold_page_handed_off) walks=$(d A B cold_page_walks) shed=$(d A B attach_shed) stale=$(d A B cold_page_stale)"
    dg=$(diag A B)
    [ "${SENT:-0}" -gt 0 ] && [ "${COMP:-0}" = "$SENT" ] && [ "${LATE:-1}" = 0 ] && pass "$1 ($2 a second): every query answered in time ($st)" || fail "$1 ($2 a second): $COMP of $SENT answered in time, $LATE late ($dg)"
    [ "$(d A B cold_page_handed_off)" -gt 0 ] && [ "$(d A B cold_page_walks)" -gt 0 ] && pass "$1: names were handed off and walked" || fail "$1: no hand-off ($st)"
    [ "$(d A B attach_shed)" = 0 ] && [ "$(d A B cold_page_stale)" = 0 ] && [ "$(d A B cold_page_shed_admit)" = 0 ] && pass "$1: nothing dropped below the ceiling (no walk shed, no query refused at admission)" || fail "$1: dropped below the ceiling ($dg)"
    [ "$SRVF" = 0 ] || fail "$1: $SRVF SERVFAIL"
done

echo "== a burst (3x for 2 s), then 0.5x"
snap Z; load burst $((CEIL * 3)) 2
snap A; load after $((CEIL / 2)) "$SECS"; snap B
echo "    the burst: $(diag Z A)"
echo "    after it:  $(diag A B)"
[ "${COMP:-0}" -ge $((SENT * 98 / 100)) ] && pass "after the burst: $COMP of $SENT answered in time (the overload left nothing behind)" || fail "after the burst: $COMP of $SENT answered in time, $LATE late (this phase: $(diag A B); the burst: $(diag Z A))"
waitfor 30 queue_empty

echo "== no starvation: 10x, then the same names at 0.5x"
snap A; load over $((CEIL * 10)) 2; snap B
echo "    10x: $(diag A B)"
[ "$(d A B cold_page_shed_admit)" -gt 0 ] && pass "10x: cold queries above what the store threads keep in time are dropped at once (shed_admit $(d A B cold_page_shed_admit))" || fail "10x: no cold query was dropped at admission (shed_admit 0, $(diag A B))"
OVERQ="$T/over.q"
echo "    over: shed so far $(sf store.attach.shed), queued $(sf store.attach.queued)"
waitfor 30 queue_empty && pass "the queue is empty after the overload" || fail "the queue holds $(sf store.attach.queued) slots 30 s after the overload"
head -n $((CEIL / 2 * SECS)) "$OVERQ" > "$T/again.src"
snap A; load again $((CEIL / 2)) "$SECS" "$T/again.src"; snap B
[ "${SENT:-0}" -gt 0 ] && [ "${COMP:-0}" = "$SENT" ] && [ "${LATE:-1}" = 0 ] && pass "the names of the overload are answered at 0.5x ($COMP of $SENT)" || fail "the names of the overload at 0.5x: $COMP of $SENT answered in time, $LATE late ($(diag A B))"

echo "== TCP and names that no zone has"
ok=0; bad=""
for i in 101 202 303 404 505 606 707 808 909 1001; do
    out=$(./dag @127.0.0.1 -p "$PA" +tcp +nohexdump +time=10 +tries=1 "www.z$((NZ - i)).test" A 2>&1)
    echo "$out" | grep -q "status: NOERROR" && ok=$((ok + 1)) || bad="$bad z$((NZ - i))"
done
[ "$ok" = 10 ] && pass "TCP: 10 of 10 cold names answered NOERROR" || fail "TCP: $ok of 10 answered NOERROR (not:$bad)"
ok=0
for i in 1 2 3 4 5; do
    ./dag @127.0.0.1 -p "$PA" +nohexdump +time=10 +tries=1 "nx$i.nozone.test" A 2>&1 | grep -q "status: REFUSED" && ok=$((ok + 1))
done
[ "$ok" = 5 ] && pass "names that no zone has are REFUSED (5 of 5), not dropped or SERVFAIL" || fail "names that no zone has: $ok of 5 REFUSED"
snap S1
[ "$(d S0 S1 cold_fetch)" = 0 ] && pass "no stored zone was read from the database (store.cold.fetch)" || fail "stored zones were read from the database: store.cold.fetch +$(d S0 S1 cold_fetch)"
grep -c "SERVFAIL" "$T"/*.json 2>/dev/null | grep -v ":0$" | grep -q . && fail "SERVFAIL in a load: $(grep -l SERVFAIL "$T"/*.json)" || pass "no SERVFAIL in any load"
stop_srv

echo "== TCP: names that cannot be handed off, every page cold: an answer does not wait for the lookup behind it"
conf "store-hot-list no; store-threads 2;"
start_srv KARIDNS_TEST_COLD_PCT=100
./dag @127.0.0.1 -p "$PA" +tcp +nohexdump +time=10 +tries=1 www.z1.test A 2>&1 | grep -q "status: NOERROR" && pass "the zone is in memory" || fail "www.z1.test is not answered"
L=$(perl -e 'print "\001" x 60'); H0=$(sf store.cold_page.handed_off)
kari_tcp_segments "$PA" "$T" perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PA" pipeline "a.$L.$L.z1.test" "b.$L.$L.z1.test" "c.$L.$L.z1.test" > "$T/probe.out" 2>&1; r=$?
if [ $r = 2 ]; then echo "  SKIP: no tcpdump here: the segments of three answers"
else
    [ "$(grep -c 'rcode=3 an=0' "$T/probe.out")" = 3 ] && [ "$(grep -c . "$T/segments")" = 3 ] && [ "$(sort -u "$T/segments" | wc -l | tr -d ' ')" = 1 ] && pass "three answers in a segment each" ||
        fail "three names that cannot be handed off: segments of '$(tr '\n' ' ' < "$T/segments")' octets; $(tr '\n' ' ' < "$T/probe.out")"
    [ "$(sf store.cold_page.handed_off)" = "$H0" ] && pass "none of them was handed off" || fail "a name was handed off ($H0, $(sf store.cold_page.handed_off))"
fi
stop_srv

echo "== the shipped defaults, the real mincore(2)"
conf ""
start_srv
snap A; load real $((CEIL / 2)) "$SECS"; waitfor 30 queue_empty; snap B
[ "${SENT:-0}" -gt 0 ] && [ "${COMP:-0}" = "$SENT" ] && [ "${LATE:-1}" = 0 ] && [ "$(d A B attach_shed)" = 0 ] && pass "every query answered in time, nothing dropped (handed off $(d A B cold_page_handed_off): the pages a host keeps in memory)" || fail "defaults: $COMP of $SENT answered in time, $LATE late, shed $(d A B attach_shed)"
echo "    store.cold_page: mincore $(sf store.cold_page.mincore), cached $(sf store.cold_page.cached), not resident $(sf store.cold_page.not_resident); index bitmap: seeded $(sf store.cold_page.res_ix_seeded), swept $(sf store.cold_page.res_ix_swept), found $(sf store.cold_page.res_ix_found), gone $(sf store.cold_page.res_ix_gone), recorded $(sf store.cold_page.res_ix_recorded); images: hit $(sf store.cold_page.res_hit), miss $(sf store.cold_page.res_miss), dropped $(sf store.cold_page.res_dropped)"
stop_srv

echo
echo "run_db_cold_page_test: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
