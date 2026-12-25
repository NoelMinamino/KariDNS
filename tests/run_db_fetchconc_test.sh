#!/bin/sh
# run_db_fetchconc_test.sh - the fetches in flight (database { fetch-concurrency }) and the loader's pool of fetch workers (D1a), with the real karidns, the real
# karidns-dbloader and SQLite3.
#
#   - dbstatus shows the limit: loader-threads x 16 (at least 16) when fetch-concurrency is not set, the value when it is
#   - fetch-rate: unlimited is the default (0.7 P-A: dbstatus says so); a rate that is set makes the requests over it wait, not fail
#   - fetch-concurrency 2: a burst of queries for zones that are out of memory is all answered (0.7 P-B): the requests over the limit wait in the ingest thread's queue
#     (fetchq: queued / waited), at most 2 are in flight (the limit is the one in the configuration, not a constant), nothing is shed
#   - the default with loader-threads 4: the same burst, and every answer is the right one (the zones of the workers do not mix on the fetch stream)
#   - dbstatus "fetchq:" (0.7 B2 W3): all fields, peak under fetch-concurrency 2, the histogram, and a UDP burst with park-max 2 (park_full)
#   - 0.7 B2 W5 / P-B, the places of fetch-concurrency (taken by the ingest thread when it makes a request): `places=` of the fetchq: line is 0 at rest after every burst
#     (every path gives its place back), `queued=` too (nothing waits for ever), and a round of TCP queries over zones that the cache manager keeps taking out is answered right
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

NZ=400
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_fetchconc.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
stop_srv() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
cleanup() { stop_srv; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
STORE=${DB_STORE:-off}                              # on: the zone store is the directory (run_db_fetchconc_store_test.sh): the queries for zones out of memory are attaches, not fetches
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

mkdir "$T/db"
sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
sqlite3 "$T/db/z.db" <<SQL
WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < $((NZ - 1)))
INSERT INTO domains (name, type) SELECT printf('c%04d.test', i), 'NATIVE' FROM n;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
  SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 900, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name, 3600, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.' || name, 'A', '192.0.2.53', 600, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
  SELECT id, 'www.' || name, 'A', printf('192.0.2.%d', (CAST(substr(name, 2, 4) AS INTEGER) % 200) + 1), 300, 0, 0 FROM domains;
-- ... and 100 more addresses in each zone, so that the zones together are well over 1 MB (the stress at the end runs with memory-limit 1M)
WITH RECURSIVE m(j) AS (SELECT 0 UNION ALL SELECT j + 1 FROM m WHERE j < 99)
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
  SELECT d.id, 'h' || m.j || '.' || d.name, 'A', '10.0.' || (m.j % 250 + 1) || '.1', 300, 0, 0 FROM domains d, m;
SQL
chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
FRATE="fetch-rate 5000;"   # the fetch-rate statement of conf(); FRATE="" leaves it out (the default: unlimited)
conf() {   # conf "EXTRA database statements" [MEMORY-LIMIT]
    cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify no;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; $(store_stmt "$T") ${FRATE-fetch-rate 5000;} park-timeout 4000;
               acl-ceiling { 127.0.0.1; }; memory-limit ${2:-64m}; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
}
start_srv() {
    : > "$T/srv.log"
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    SRV=$!
    i=0
    while [ $i -lt 1800 ] && ! grep -q "\[DB\] initial load complete" "$T/srv.log" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    grep -q "\[DB\] initial load complete" "$T/srv.log" && pass "the startup batch is complete ($((i / 10)) s)" || { fail "no 'initial load complete' after $((i / 10)) s"; tail -20 "$T/srv.log"; }
    store_prefill
    sleep 1
}
conc() { $KCTL dbstatus 2>/dev/null | grep '^fetch:' | sed -n 's/.* concurrency=\([0-9]*\).*/\1/p' | tail -1; }
q_one() { ./dag @127.0.0.1 -p "$PORT" "$1" A +short +nohexdump +time=${2:-10} +tries=1 2>/dev/null | head -1; }
shed() { $KCTL -t 5 dbstatus 2>/dev/null | sed -n 's/.* shed=\([0-9]*\) .*/\1/p' | tail -1; }
rate() { $KCTL dbstatus 2>/dev/null | grep '^fetch:' | sed -n 's/.* rate=\([^ ]*\) .*/\1/p' | tail -1; }
rbr() { $KCTL dbstatus 2>/dev/null | grep '^fetch:' | sed -n 's/.* refused_by_rate=\([0-9]*\).*/\1/p' | tail -1; }
fq() { $KCTL -t 5 dbstatus 2>/dev/null | grep '^fetchq:' | tr ' ' '\n' | sed -n "s/^$1=\([0-9]*\).*/\1/p" | head -1; }   # a number of the fetchq: line
sattach() { $KCTL store -k 2>/dev/null | sed -n 's/^store\.attach\.count=//p'; }       # zones attached from the store since the start
fq_hist() { $KCTL dbstatus 2>/dev/null | grep '^fetchq:' | tr ' ' '\n' | sed -n 's/^hist=//p' | tr ',' ' ' | awk '{ print $1 + $2 + $3 + $4 + $5 }'; }   # fetches installed, all buckets
udp_burst() {   # udp_burst N: one query for www.<zone> of N zones, all sent at once over one UDP socket (no pause: more fetches are wanted than the table holds)
    perl -MIO::Socket::INET -e 'my ($port, $n) = @ARGV; my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => "udp") or die;
        for my $i (0 .. $n - 1) { $s->send(pack("nnnnnn", $i + 1, 0x0100, 1, 0, 0, 0) . join("", map { chr(length $_) . $_ } ("www", sprintf("c%04d", $i), "test")) . chr(0) . pack("nn", 1, 1)); }
        select(undef, undef, undef, 0.2)' "$PORT" "$1"
}
settle() {   # wait until no fetch is in flight (at most 15 s)
    i=0; while n=$(fq in_flight); [ "$n" != "0" ] && kari_poll i 300; do sleep 0.1; i=$((i + 1)); done   # (the value that ended the loop: a late query starts another fetch)
    [ "$n" = "0" ] || { fail "fetches still in flight after 15 s: '$n'"; return 1; }
}
wq_sum() { $KCTL ipcstats 2>/dev/null | sed -n 's/^ipcworker\.[0-9]*\.queries=//p' | awk '{ s += $1 } END { print s + 0 }'; }   # queries read by the workers
iqd() { sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null || echo 0; }   # datagrams the loopback netisr IP queue dropped, host-wide
burst() {   # burst OUTFILE: one query for www.<zone> of every zone, 60 at a time; "name answer" per line
    # (0.7 #402 / flake 122: workers cap park wait at PARK_ANSWER_BUDGET_MS (800 ms) and drop late parked queries while the fetch finishes;
    # under TSan / slow CI VMs a 60-way burst can exceed 800 ms for a few zones, so retry like the fetch-rate 20 section below)
    perl -e 'for $i (0..'"$((NZ - 1))"') { printf "www.c%04d.test\n", $i }' > "$T/names"
    _bw0=$(wq_sum); _bi0=$(iqd)
    xargs -P 60 -n 1 sh -c 'echo "$0 $(./dag @127.0.0.1 -p '"$PORT"' "$0" A +short +nohexdump +time=2 +tries=4 2>/dev/null | grep -v "^;;" | head -1)"' < "$T/names" | sort > "$1"
    BURST_INFO="the workers read $(( $(wq_sum) - _bw0 )) queries during the burst of $NZ (up to 4 tries each), net.inet.ip.intr_queue_drops +$(( $(iqd) - _bi0 ))"
}
# burst_diag OUT EXPECTED: what tells a query lost in the kernel (fewer read by the workers than sent, the netisr queue dropped some) from one the
# server read and did not answer (CI flake row 101 / 122: prints fetch / fetchq counters including park_timeout, per-zone status and IPC diag)
burst_diag() {
    echo "  $BURST_INFO"
    echo "  [dbstatus] $($KCTL dbstatus 2>/dev/null | grep -E '^fetch:|^fetchq:' | tr '\n' ' ')"
    kari_lost_diag "$KCTL" "$PORT" $(diff "$2" "$1" | sed -n 's/^> www\.\(c[0-9]*\.test\) .*/\1/p' | head -10)
    kari_ipc_diag "$KCTL" "$T/srv.log"
}
perl -e 'for $i (0..'"$((NZ - 1))"') { printf "www.c%04d.test 192.0.2.%d\n", $i, $i % 200 + 1 }' | sort > "$T/expected"

echo "== the default: loader-threads x 16"
conf "loader-threads 3;"
start_srv
if [ "$STORE" = on ]; then
    # the first start filled the store: the background fetch of the bodies has its own limit (0.7 first-fill latency: 128 for each worker of the fill, loader-threads - 1, at least 256: here 256; outside fetch-concurrency, whose places are the queries'): the most fetches it had in flight
    FP=$(cat "$T/fill.peak" 2>/dev/null)
    [ -n "$FP" ] && [ "$FP" -ge 1 ] && [ "$FP" -le 256 ] && pass "the fill of the store (the background fetch of the bodies) had at most $FP fetches in flight (its own limit is 256)" || fail "the fill had '$FP' fetches in flight (want 1..256)"
fi
[ "$(conc)" = "48" ] && pass "loader-threads 3: dbstatus shows concurrency=48" || fail "concurrency: '$(conc)'"
stop_srv
FRATE=""
conf ""
start_srv
[ "$(conc)" = "16" ] && pass "loader-threads 1: dbstatus shows concurrency=16 (the least)" || fail "concurrency: '$(conc)'"
[ "$(rate)" = "unlimited" ] && pass "no fetch-rate: dbstatus shows rate=unlimited (0.7 P-A)" || fail "rate: '$(rate)' without fetch-rate"
stop_srv
FRATE="fetch-rate unlimited;"
conf ""
start_srv
[ "$(rate)" = "unlimited" ] && pass "fetch-rate unlimited: rate=unlimited" || fail "rate: '$(rate)' with fetch-rate unlimited"
stop_srv
FRATE="fetch-rate 0;"
conf ""
start_srv
[ "$(rate)" = "unlimited" ] && pass "fetch-rate 0: rate=unlimited" || fail "rate: '$(rate)' with fetch-rate 0"
stop_srv
FRATE="fetch-rate 5000;"

echo "== fetch-concurrency 2: a burst of $NZ queries for zones out of memory is all answered (the requests over the limit wait)"
conf "loader-threads 4; fetch-concurrency 2;"
start_srv
[ "$(conc)" = "2" ] && pass "dbstatus shows concurrency=2" || fail "concurrency: '$(conc)'"
burst "$T/out2"
S2=$(shed)
[ "${S2:-0}" = "0" ] && pass "nothing was shed (0.7 P-B: a request over the limit waits, it is not refused)" || fail "shed=$S2 with fetch-concurrency 2"
if [ "$STORE" = on ]; then
    # a query for a stored zone is an attach (a read of the store on a store thread): the loader is not asked, so no fetch place is taken and nothing waits for one
    [ "$(fq waited)" = 0 ] && [ "$(sattach)" -ge "$NZ" ] 2>/dev/null && pass "no request waited for a fetch place: the zones were attached from the store ($(sattach) attaches)" || fail "waited='$(fq waited)', attaches '$(sattach)'"
else
    [ "$(fq waited)" -gt 0 ] 2>/dev/null && [ "$(fq queue_peak)" -ge 1 ] 2>/dev/null && pass "requests waited ($(fq waited), at most $(fq queue_peak) at once): the limit is the one in the configuration" || fail "nothing waited with fetch-concurrency 2: waited='$(fq waited)' queue_peak='$(fq queue_peak)'"
fi
if cmp -s "$T/out2" "$T/expected"; then pass "all $NZ queries were answered, and with the right address"; else fail "wrong or missing answers: $(diff "$T/expected" "$T/out2" | head -5 | tr '\n' ' ')"; burst_diag "$T/out2" "$T/expected"; fi
settle
FQ=$($KCTL dbstatus 2>/dev/null | grep '^fetchq:')
case "$FQ" in
    "fetchq: in_flight="*" places="*" peak="*" table_full="*" ring_dropped="*" park_full="*" park_timeout="*" loader_busy="*" ingest_busy="*"% hist="*,*,*,*,*" queued="*" queue_peak="*" waited="*" queue_dropped="*" queue_full="*) pass "dbstatus has the fetchq: line with all its fields" ;;
    *) fail "no complete fetchq: line: '$FQ'" ;;
esac
if [ "$STORE" = on ]; then
    [ "$(fq peak)" = 0 ] && pass "fetchq: peak=0 (the loader was asked for nothing)" || fail "fetchq: peak='$(fq peak)' with the zones stored"
else
    [ "$(fq peak)" -ge 1 ] 2>/dev/null && [ "$(fq peak)" -le 2 ] && pass "fetchq: peak=$(fq peak) (never more than fetch-concurrency 2 in flight)" || fail "fetchq: peak='$(fq peak)' with fetch-concurrency 2"
fi
[ "$(fq in_flight)" = "0" ] && pass "fetchq: in_flight=0 after the burst" || fail "fetchq: in_flight='$(fq in_flight)'"
[ "$(fq places)" = "0" ] && [ "$(fq queued)" = "0" ] && pass "fetchq: places=0 and queued=0 after the burst (every place is back, nothing waits)" || fail "fetchq: places='$(fq places)' queued='$(fq queued)' after the burst"
[ "$(fq queue_dropped)" = "0" ] && [ "$(fq queue_full)" = "0" ] && pass "fetchq: nothing was dropped at its deadline or refused for a full queue" || fail "fetchq: queue_dropped='$(fq queue_dropped)' queue_full='$(fq queue_full)'"
if [ "$STORE" = on ]; then
    [ "$(fq_hist)" = 0 ] && pass "fetchq: hist is empty (no fetch)" || fail "fetchq: hist=$(fq_hist) with the zones stored"
else
    [ "$(fq_hist)" -gt 0 ] 2>/dev/null && pass "fetchq: the fetches that were installed are in hist ($(fq_hist))" || fail "fetchq: hist is empty"
fi
stop_srv

echo "== the default with loader-threads 4: nothing is shed, the answers are the right ones"
conf "loader-threads 4;"
start_srv
[ "$(conc)" = "64" ] && pass "dbstatus shows concurrency=64" || fail "concurrency: '$(conc)'"
burst "$T/out"
S1=$(shed)
[ "${S1:-0}" = "0" ] && pass "nothing was shed" || fail "shed=$S1"
settle
if [ "$STORE" = on ]; then
    [ "$(sattach)" -ge "$NZ" ] 2>/dev/null && [ "$(fq_hist)" = 0 ] && pass "the $NZ zones were attached from the store ($(sattach) attaches) and none was fetched" || fail "attaches '$(sattach)', hist $(fq_hist)"
    [ "$(fq in_flight)" = "0" ] && pass "fetchq: in_flight=0 at rest" || fail "fetchq: in_flight='$(fq in_flight)'"
else
    [ "$(fq_hist)" -ge "$NZ" ] 2>/dev/null && pass "fetchq: hist counts the $NZ fetches ($(fq_hist)), peak=$(fq peak)" || fail "fetchq: hist=$(fq_hist) after $NZ fetches"
    [ "$(fq peak)" -ge 1 ] 2>/dev/null && [ "$(fq in_flight)" = "0" ] && pass "fetchq: peak>=1 and in_flight=0 at rest" || fail "fetchq: peak='$(fq peak)' in_flight='$(fq in_flight)'"
fi
[ "$(fq places)" = "0" ] && [ "$(fq queued)" = "0" ] && pass "fetchq: places=0 and queued=0 at rest" || fail "fetchq: places='$(fq places)' queued='$(fq queued)' at rest"
[ "$(fq loader_busy)" = "0" ] && [ "$(fq park_full)" = "0" ] && pass "fetchq: no busy reply, no full park table in a normal burst" || fail "fetchq: loader_busy='$(fq loader_busy)' park_full='$(fq park_full)'"
if cmp -s "$T/out" "$T/expected"; then pass "all $NZ answers are the right ones (the zones of the loader's workers did not mix)"; else fail "wrong or missing answers: $(diff "$T/expected" "$T/out" | head -5 | tr '\n' ' ')"; burst_diag "$T/out" "$T/expected"; fi
grep -q "fetch worker\|protocol error" "$T/srv.log" && fail "the log mentions a worker or a protocol error: $(grep 'fetch worker\|protocol error' "$T/srv.log" | head -2)" || pass "no worker or protocol error in the log"
grep -q "AddressSanitizer\|runtime error:\|ThreadSanitizer" "$T/srv.log" 2>/dev/null && fail "sanitizer report in the server log" || pass "no sanitizer report in the server log"
stop_srv

# (0.7 #402: a parked query is answered within 800 ms or not at all; the zones over the rate come later than that, so their first query is dropped,
# while the read it asked for waits for the bucket (park-timeout 4000): the client's next try, a second later, is answered from memory; dag prints a
# ";; communications error" line for each try that timed out)
echo "== fetch-rate 20: a burst of 40 queries for zones out of memory is answered (the ones over the rate at the client's next try), the reads over the rate wait"
FRATE="fetch-rate 20;"
conf "loader-threads 1;"
start_srv
[ "$(rate)" = "20/s" ] && pass "dbstatus shows rate=20/s" || fail "rate: '$(rate)'"
perl -e 'for $i (0..39) { printf "www.c%04d.test\n", $i }' > "$T/names"
T0=$(date +%s)
xargs -P 40 -n 1 sh -c 'echo "$0 $(./dag @127.0.0.1 -p '"$PORT"' "$0" A +short +nohexdump +time=1 +tries=4 2>/dev/null | grep -v "^;;" | head -1)"' < "$T/names" | sort > "$T/outr"
T1=$(date +%s)
head -40 "$T/expected" > "$T/expected40"
if cmp -s "$T/outr" "$T/expected40"; then pass "all 40 queries were answered, with the right address, in $((T1 - T0)) s"; else fail "wrong or missing answers: $(diff "$T/expected40" "$T/outr" | head -5 | tr '\n' ' ')"; fi
[ "$(rbr)" = "0" ] && [ "$(shed)" = "0" ] && pass "refused_by_rate=0 and shed=0: the requests over the rate waited for the bucket" || fail "refused_by_rate='$(rbr)' shed='$(shed)'"
if [ "$STORE" = on ]; then
    [ "$(fq waited)" = 0 ] && pass "fetchq: nothing waited (fetch-rate protects the loader; an attach reads the store)" || fail "fetchq: waited='$(fq waited)' with the zones stored"
else
    [ "$(fq waited)" -gt 0 ] 2>/dev/null && pass "fetchq: the requests over the rate waited (waited=$(fq waited))" || fail "fetchq: waited='$(fq waited)': nothing waited at a rate of 20 for 40 zones"
fi
settle
[ "$(fq queued)" = "0" ] && [ "$(fq places)" = "0" ] && pass "fetchq: queued=0 and places=0 afterwards" || fail "fetchq: queued='$(fq queued)' places='$(fq places)'"
stop_srv
FRATE="fetch-rate 5000;"

# An overload that the fetch path shows: one burst of UDP packets (more queries than the loader reads while it works through them), loader-threads 1, and a table of
# two parked queries per worker (park-max 2): the queries that find it full are answered "not ready" at once (park_full: true overload), the requests of the others wait for
# a place of fetch-concurrency (16).  table_full and loader_busy cannot be forced from here: with memory-limit, fetch-concurrency (at most the 256 places of the table)
# stops the requests first, and the loader's queue of 256 is never beaten by the Backend's 256 in flight.  Their fields are checked for presence (above) and by test_db_fetch.
echo "== an overload: a burst of $NZ queries over one socket with park-max 2 fills the table of parked queries"
conf "loader-threads 1; park-max 2;"
start_srv
udp_burst "$NZ"
settle
echo "  (park_full=$(fq park_full) park_timeout=$(fq park_timeout) ring_dropped=$(fq ring_dropped) table_full=$(fq table_full) loader_busy=$(fq loader_busy) peak=$(fq peak) hist=$(fq_hist) shed=$(shed) queue_peak=$(fq queue_peak) waited=$(fq waited))"
if [ "$STORE" = on ]; then
    # 0.7 fix 7: with the page cache of the fill kept, a worker attaches the zone of a stored image itself and parks nothing: the table is full only for the queries that it could not (its pages were not mapped)
    WOK=$($KCTL store -k 2>/dev/null | sed -n 's/^store.attach.worker.ok=//p')
    { [ "$(fq park_full)" -gt 0 ] || [ "${WOK:-0}" -gt 0 ]; } 2>/dev/null && pass "fetchq: park_full=$(fq park_full), worker attaches=${WOK:-0}: the queries were attached on the workers or found the table of parked queries full" || fail "fetchq: park_full='$(fq park_full)' worker attaches='${WOK:-0}' after the burst"
else
    [ "$(fq park_full)" -gt 0 ] 2>/dev/null && pass "fetchq: park_full=$(fq park_full): queries found the table of parked queries full" || fail "fetchq: park_full='$(fq park_full)' after the burst"
fi
if [ "$STORE" = on ]; then
    [ "$(sattach)" -ge 1 ] 2>/dev/null && pass "fetchq: the queries that got through were attaches ($(sattach)), peak=$(fq peak)" || fail "fetchq: attaches '$(sattach)' peak='$(fq peak)' hist='$(fq_hist)'"
else
    [ "$(fq peak)" -ge 1 ] 2>/dev/null && [ "$(fq_hist)" -gt 0 ] 2>/dev/null && pass "fetchq: peak=$(fq peak), the fetches that went through are in hist ($(fq_hist))" || fail "fetchq: peak='$(fq peak)' hist='$(fq_hist)'"
fi
[ "$(fq in_flight)" = "0" ] && pass "fetchq: in_flight=0 once the burst is over" || fail "fetchq: in_flight='$(fq in_flight)'"
[ "$(fq places)" = "0" ] && pass "fetchq: places=0 once the burst is over (park_full and ring drops gave their places back)" || fail "fetchq: places='$(fq places)' once the burst is over"
i=0; while kari_poll i 300 && [ "$(q_one www.c0001.test 1)" != "192.0.2.2" ]; do sleep 0.1; i=$((i + 1)); done
[ "$(q_one www.c0001.test)" = "192.0.2.2" ] && pass "the server answers after the overload" || fail "no answer after the overload"
stop_srv

# A stress of the loader's pool of fetch workers: the zones do not fit memory-limit, so the cache manager takes zones out while the bursts ask for them again (each
# one a new fetch for a worker), and reloads of the main loop run next to the workers.  Short (FETCHCONC_STRESS_ROUNDS, default 3); tests/run_rcu_tsan_test.sh runs
# the test with the TSan builds of the server and of the loader.
echo "== stress: bursts over the pool of fetch workers while zones are taken out of memory and the loader reloads"
conf "loader-threads 4;" 1m
start_srv
RND=${FETCHCONC_STRESS_ROUNDS:-3}
r=0; WRONG=0; RIGHT=0; TOTAL=0
while [ $r -lt "$RND" ]; do
    ( $KCTL reload > /dev/null 2>&1; $KCTL reload > /dev/null 2>&1 ) &
    RLP=$!
    perl -e 'for $i (0..'"$((NZ - 1))"') { printf "www.c%04d.test\n", ($i * 7 + '"$r"') % '"$NZ"' }' > "$T/names"
    xargs -P 12 -n 1 sh -c 'echo "$0 $(./dag @127.0.0.1 -p '"$PORT"' "$0" A +short +nohexdump +time=15 +tries=1 2>/dev/null | head -1)"' < "$T/names" | sort > "$T/outs"
    wait "$RLP"
    # under this load a query may be shed or time out (SERVFAIL, no address): that is allowed; an address of another zone is not
    join "$T/expected" "$T/outs" > "$T/joined"
    WRONG=$((WRONG + $(awk 'NF == 3 && $3 != $2 { n++ } END { print n + 0 }' "$T/joined")))
    RIGHT=$((RIGHT + $(awk 'NF == 3 && $3 == $2 { n++ } END { print n + 0 }' "$T/joined")))
    TOTAL=$((TOTAL + NZ))
    r=$((r + 1))
done
echo "  $RIGHT of $TOTAL queries got their address, $WRONG got another one"
[ "$WRONG" -eq 0 ] && pass "no query got the address of another zone (zones in flight on four workers, taken out and read again)" || fail "$WRONG answers with the data of another zone"
[ "$RIGHT" -ge $((TOTAL / 4)) ] && pass "a good part of the queries was answered ($RIGHT of $TOTAL) although the zones do not fit memory-limit" || fail "only $RIGHT of $TOTAL queries were answered"
# the same over TCP: the connection of a query is parked, and the worker takes its place at the gate as for UDP (12 connections at a time; the cache manager keeps taking zones out)
perl -e 'for $i (0..'"$((NZ - 1))"') { printf "www.c%04d.test\n", ($i * 11 + 5) % '"$NZ"' }' > "$T/names"
xargs -P 12 -n 1 sh -c 'echo "$0 $(./dag @127.0.0.1 -p '"$PORT"' "$0" A +short +nohexdump +tcp +time=15 +tries=1 2>/dev/null | head -1)"' < "$T/names" | sort > "$T/outs"
join "$T/expected" "$T/outs" > "$T/joined"
TWRONG=$(awk 'NF == 3 && $3 != $2 { n++ } END { print n + 0 }' "$T/joined")
TRIGHT=$(awk 'NF == 3 && $3 == $2 { n++ } END { print n + 0 }' "$T/joined")
echo "  TCP: $TRIGHT of $NZ queries got their address, $TWRONG got another one"
[ "$TWRONG" -eq 0 ] && pass "TCP: no query got the address of another zone" || fail "TCP: $TWRONG answers with the data of another zone"
[ "$TRIGHT" -ge $((NZ / 4)) ] && pass "TCP: a good part of the queries was answered ($TRIGHT of $NZ)" || fail "TCP: only $TRIGHT of $NZ queries were answered"
settle
[ "$(fq in_flight)" = "0" ] && [ "$(fq places)" = "0" ] && pass "fetchq: in_flight=0 and places=0 after the UDP and TCP bursts and the reloads" || fail "fetchq: in_flight='$(fq in_flight)' places='$(fq places)' after the stress"
EVS=$($KCTL dbstatus 2>/dev/null | grep '^cache:' | head -1 | sed -n 's/.* evictions=\([0-9]*\).*/\1/p')
[ "${EVS:-0}" -gt 0 ] && pass "the cache manager took zones out during the bursts ($EVS evictions): the workers had zones to read again" || fail "no evictions: the stress did not churn the cache"
i=0; while kari_poll i 300 && [ "$(q_one www.c0001.test 1)" != "192.0.2.2" ]; do sleep 0.1; i=$((i + 1)); done
[ "$(q_one www.c0001.test)" = "192.0.2.2" ] && pass "the server goes on answering" || fail "no answer after the stress"
grep -q "fetch worker\|protocol error" "$T/srv.log" && fail "the log mentions a worker or a protocol error: $(grep 'fetch worker\|protocol error' "$T/srv.log" | head -2)" || pass "no worker or protocol error in the log"
grep -q "AddressSanitizer\|runtime error:\|ThreadSanitizer" "$T/srv.log" 2>/dev/null && fail "sanitizer report in the server log" || pass "no sanitizer report in the server log"
stop_srv

echo
echo "$PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
