#!/bin/sh
# run_db_firstfill_latency_test.sh - 0.7 first-fill latency: while a first fill runs, every query is answered within 1 s, and none is answered SERVFAIL.
#
# Phase 1, for loader-threads 1 (the small server: one worker, which the fill and the queries share) and loader-threads 4: a database of FFL_ZONES zones (default 200000,
# tests/db/gen_sqlite3_zones.sh), an empty store, and a slow database (the test loader waits FFL_DELAY_MS before every read of its fetch pool, KARIDNS_TEST_FETCH_DELAY_MS, as a
# statement of PostgreSQL costs).  From the moment the server answers its control channel until the store holds every zone, tools/dnsqps sends three loads in slices of
# FFL_SLICE seconds, each slice with fresh names and a time-out of one second:
#   known: z<i>.test SOA, i uniform over every zone (most are not filled yet: read for the query, or attached when the fill has stored them)
#   late:  z<i>.test SOA, i in the last tenth (zones the first pass lists last: looked up by name while it runs)
#   nx:    nx<i>.test SOA (no such zone: REFUSED)
# A fill whose queries were lost or late while other processes took the CPUs of the host (host_cpu_taken: seen in the samples of that time) says nothing about the server: it is made again, up to 3 times in all, and
# the last one counts whatever the host does.
# It fails on any query lost at 1 s (but for those that the host's loopback queue dropped: lost_by_host), on any SERVFAIL, and on any store.park.drop.* / store.lookup.drop.* (the server's own count of what it did not answer).  The time from the start
# of the server to the first answer (the sockets are made before the fill, item 4 of the plan) is printed, not gated.  After the fill: the zones of a read of the fill
# ("fetch reads ... zones a read", the loader's line) with no query load, at least 32 (W5: the fill reads whole IN statements, not 2 zones a statement).
# Phase 2, a database that cannot be read (W3): five zones, `store none`, a zone taken out of memory (karictl evict) and the database file moved away: an ordinary query for it is not
# answered (dag: no answer), counted (store.park.drop.failed); an AXFR of a zone that is out of memory gets SERVFAIL + EDE 14 (transfers are not ordinary queries); one WARNING line
# in a window says how many queries were not answered (KARIDNS_TEST_DBDOWN_LOG_S=2), not one line a query.
# Phase 5 (0.7 plan A), the fill alone with bulk checkpoints every 500 ms (KARIDNS_TEST_STORE_BULK_MS): a checkpoint with no attach waiting does not hold the fill (store.checkpoint.count > 0,
# store.ingest.fill_throttled_ms and .fill_throttled_ck_ms 0; before plan A every checkpoint held it), and store.ingest.fgp.* is reported.
# Phase 6 (0.7 plan A C8), background attaches (CNAMEs of a front zone into stored zones) during a slow fill with bulk checkpoints: store.ingest.fill_throttled_ck_ms and
# store.checkpoint.slow_bytes do not grow; queries that park for zones the fill has not reached raise store.ingest.fill_throttled_ms; store.attach.fg_drift stays 0.
# Phase 3, a flood of queries stalls the fill (loader-threads 1) while bodies of the fill expire (KARIDNS_TEST_FETCH_TIMEOUT_MS=1500): a stall of the queries'
# (store.ingest.fill_stalled_windows), not a failure.  Phase 4, the fill's reads fail (the test loader's KARIDNS_TEST_FILL_FAIL=1): store.ingest.fill_failed_windows, not a stall.
# Phase 7 (flake 103), phase 1's loads for FFL_STALL_S s of a loader-threads 1 fill while every mincore(2) of the server is held 1.5 s every 4 s (KARIDNS_TEST_MINCORE_STALL_MS): the
# workers read the residency bitmaps and never wait for it: nothing lost, nothing late.
# Needs root (the loader runs as nobody), sqlite3, perl, ./dag, ./dnsqps, ./karictl, the server and the loader with the test switches (./karidns and ./karidns-dbloader of `make coverage`,
# else ./karidns-evict and ./karidns-dbloader-evict: make evict karidns-dbloader-evict).  SKIP without them.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
has_srv_knob() { [ -x "$1" ] && grep -q KARIDNS_TEST_DBDOWN_LOG_S "$1" 2>/dev/null; }
has_ldr_knob() { [ -x "$1" ] && grep -q KARIDNS_TEST_FETCH_DELAY_MS "$1" 2>/dev/null; }
if [ -z "${KARIDNS:-}" ]; then
    if has_srv_knob ./karidns; then KARIDNS=./karidns; else KARIDNS=./karidns-evict; fi
fi
if [ -z "${LOADER:-}" ]; then
    if has_ldr_knob ./karidns-dbloader; then LOADER=./karidns-dbloader; else LOADER=./karidns-dbloader-evict; fi
fi
for b in "$KARIDNS" "$LOADER" ./karictl ./dag ./dnsqps; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
has_srv_knob "$KARIDNS" || { echo "SKIP: $KARIDNS has no test switches (make evict)"; exit 0; }
has_ldr_knob "$LOADER" || { echo "SKIP: $LOADER has no test switches (make karidns-dbloader-evict)"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

NZ=${FFL_ZONES:-200000}
DELAY=${FFL_DELAY_MS:-5}
SLICE=${FFL_SLICE:-5}
MAXS=${FFL_MAX_S:-600}                       # the longest a fill may take before the test gives up on it
Q_KNOWN=${FFL_QPS_KNOWN:-500}
Q_LATE=${FFL_QPS_LATE:-100}
Q_NX=${FFL_QPS_NX:-50}
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_ffl.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
QPIDS=""
cleanup() {
    set +e
    for p in $QPIDS; do kill "$p" 2>/dev/null; done
    for p in ${DIAG_PIDS:-} ${DIAG_DT:-} ${PAIRS_PIDS:-}; do kill "$p" 2>/dev/null; done
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    [ -n "${ARC_MAX0:-}" ] && sysctl vfs.zfs.arc.max="$ARC_MAX0" > /dev/null 2>&1      # (host_room lowered it: the host's value back)
    # (dtrace's modules stay loaded: on a busy FreeBSD 15.1 host `kldunload dtraceall` with no consumer panicked the kernel, a double fault in a call of
    #  dtrace.ko`dtrace_trap, the trap hook, once its text was gone)
    kari_kill_conf "$T/a.conf"
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
# a query was lost, or late: the fill is made again when the host had no CPU for the server then (fill_run), else it is a failure
lossfail() { if [ -n "$AGAIN" ]; then echo "  [ -- ] $1"; else fail "$1"; fi; }
PA=$(kari_port 0 $((23000 + $$ % 15000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"      # (the evict command leaks what it takes out of memory on purpose)

PHASES=${FFL_PHASES:-1 7 5 6 3 4 2}          # (1: the fills, 7: the fill while mincore is held, 5: checkpoints with no query, 6: background attaches, 3: a flood that stalls the fill, 4: the fill's reads fail, 2: the database that cannot be read)
mkdir "$T/db"
case " $PHASES " in *" 1 "*|*" 3 "*|*" 4 "*|*" 5 "*|*" 6 "*|*" 7 "*)
    echo "== the database: $NZ zones, the loader waits $DELAY ms before every read of its fetch pool"
    sh tests/db/gen_sqlite3_zones.sh "$T/db/z.db" "$NZ" 11 > "$T/gen.log" 2>&1 || { echo "gen failed"; cat "$T/gen.log"; exit 1; }
    chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
    # Room in $T for what the phases write next to the database, the most any one phase has on disk at once: the store of a fill (about as large as the
    # database) or, in phase 6, its copy of the database with the CNAME rows (about 1.15 times as large) and the store of the zones it waits for (P6N of
    # NZ), and in both the store's own reserve for its cleaner (128 MiB, below which it stops storing images and goes degraded: "no room for zone images",
    # the fill then stops short of the end) and 32 MiB of slack.  A 1 GiB tmpfs /tmp holds the default 200000 zones with that; a smaller one makes the
    # phases stall at some count, which is not a defect of the store.  Phase 6 removes its copy when it is over.
    db_kb=$(du -sk "$T/db" | awk '{ print $1 }')
    free_kb=$(df -k "$T" | awk 'NR == 2 { print $4 }')
    need_kb=$((db_kb + 163840))
    case " $PHASES " in *" 6 "*)
        p6n=$((NZ / 5 < 4000 ? NZ / 5 : 4000))
        need6_kb=$((db_kb * 115 / 100 + db_kb * p6n / NZ + 163840))
        [ "$need6_kb" -gt "$need_kb" ] && need_kb=$need6_kb ;;
    esac
    if [ -n "$free_kb" ] && [ "$free_kb" -lt "$need_kb" ] 2>/dev/null; then
        fail "no room in $T for the phases $PHASES: $((free_kb / 1024)) MB free, $((need_kb / 1024)) MB needed (database $((db_kb / 1024)) MB, its store or copy, 160 MB reserve); TMPDIR names a larger file system, or FFL_ZONES fewer zones"
        echo
        echo "run_db_firstfill_latency_test: $PASS passed, $FAILS failed"
        exit 1
    fi
;; esac
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader.real" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader.real"; chown 0:0 "$T/karidns-dbloader.real"; chmod 755 "$T/karidns-dbloader.real"; }
# the supervisor starts the loader with a cleared environment: a script in loader-path sets the switch
printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=%s; export KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$DELAY" "$T/karidns-dbloader.real" > "$T/karidns-dbloader"
chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
cat > "$T/a.ctl.conf" <<EOF
socket "$T/a.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/a.ctl.conf"
KA="./karictl -c $T/a.ctl.conf"
conf() {   # conf DATABASE-FILE "extra database statements" ["extra options statements"]
    cat > "$T/a.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PA; notify no; send-extended-errors yes; ${3:-}
    database { driver sqlite3; database-file "$1"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; acl-ceiling { 127.0.0.1; };
               park-timeout 5000; $2 };
};
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOF
}
start_srv() {
    : > "$T/a.log"
    env KARIDNS_TEST_DBDOWN_LOG_S=2 ${SRV_ENV:-} "$KARIDNS" -c "$T/a.conf" -f > "$T/a.log" 2>&1 &      # (SRV_ENV: more test switches of a phase)
    SRV=$!
}
stop_srv() {
    kill -TERM "$SRV" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
sf() { $KA -t 5 store -k 2>/dev/null | sed -n "s/^$1=//p" | head -1; }
waitfor() { w=$1; shift; i=0; while kari_poll i $((w * 10)) $((w + 60)); do "$@" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
ctl_up() { $KA -t 5 status > /dev/null 2>&1; }
stored_all() { [ "$(sf store.zones.stored)" -ge "$NZ" ] 2>/dev/null; }
# store_diag: why a fill stopped short: the store's state and its space (a store with no room for images is degraded and stops filling), the file system, the last warning of the server
store_diag() {
    $KA store -k 2>/dev/null | grep -E '^store\.(state|space\.|zones\.(known|stored)|ingest\.fetch_timeouts)' | tr '\n' ' '
    echo
    df -k "$T" | tail -1
    grep 'no room for zone images' "$T/a.log" | tail -1
}
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }

# one class of queries, in slices of SLICE seconds with fresh names, until $T/fill.over exists: "t json" lines in $T/q_CLASS
qloop() {   # qloop CLASS QPS LO HI (LO = 0: nx names)
    k=0
    : > "$T/q_$1"
    while [ ! -e "$T/fill.over" ]; do
        k=$((k + 1))
        awk -v n=$(($2 * SLICE)) -v lo="$3" -v hi="$4" -v sd="$k$2" 'BEGIN { srand(sd); for (i = 0; i < n; i++) if (lo == 0) printf "nx%d.test SOA\n", int(rand() * 1000000000); else printf "z%d.test SOA\n", lo + int(rand() * (hi - lo + 1)) }' > "$T/qf_$1"
        j=$(./dnsqps -s 127.0.0.1 -p "$PA" -d "$T/qf_$1" -Q "$2" -l "$SLICE" -t 1 -T 1 --json 2>/dev/null)
        echo "$(( ($(now_ms) - T0) / 1000 )) $j" >> "$T/q_$1"
    done
}
jv() { echo "$2" | sed -n "s/.*\"$1\":\([0-9]*\).*/\1/p" | head -1; }
jrc() { echo "$2" | sed -n "s/.*\"rcodes\":{[^}]*\"$1\":\([0-9]*\).*/\1/p" | head -1; }
jlat() { echo "$2" | sed -n "s/.*\"latency_s\":{[^}]*\"$1\":\([0-9.]*\).*/\1/p" | head -1; }   # (seconds, a decimal: p50, p90, p99, max)
# the longest times of the server's own counters (diagnostics of a slow slice, flake row 103): only the ones this build reports
max_counters() {
    out=""
    for k in store.fetch.query.rtt.max_us store.ingest.loop_max_us store.cold.max_us store.attach.max_us store.lock.writer_hold_max_us store.checkpoint.max_us store.bulk.presync_max_us store.cold_page.mincore_max_us store.cold_page.mincore_slow_100ms store.cold_page.res_ix_gone; do
        v=$(sf "$k"); [ -n "$v" ] && out="$out $k=$v"
    done
    echo "  max:${out:- (none reported)}"
}

# ---- diagnostics of a stall (flake row 103), kept apart from the phases ----
# A lost slice says only that something stalled for about 1-2 s.  While a fill runs, two helpers record what decides where (nothing here is gated):
#   - a sampler, every 2 s: the longest times of the server (the cumulative maxima and the windowed ones), kern.cp_time (FreeBSD counts no steal time: a stall
#     of the VM shows as ticks missing from the sum), the swap pages in and out, and the load average: $T/diag.samp;
#   - a stall watch (perl): a REFUSED probe every 0.1 s (nx names: the cold path of a name with no zone) and the oversleep of its own timed waits (a stall of the
#     whole VM or host delays the client as well, a stall of the server does not).  When a probe has no answer after 0.3 s it dumps at once the kernel stacks of
#     every thread of the server, the loader and the clients (procstat -kk; ps -H: a thread in state R with no kernel wait is running or waits for a CPU) and the busiest processes of the host, at most FFL_DIAG_DUMPS times, 5 s apart.
#   The two stalls after the fix of #337 (CI 2026-11-29 run 46296119775 and 2026-12-01 run 46574088066, nx lost too) had the same shape: kern.cp_time
#   sys grew by about 680-700 ticks in 2-3 s (2.5 CPUs in the kernel, normally 60), the page daemon was running, and the only server threads not asleep
#   were in pmap_mincore() (the no-fault readers, dns_store.c st_page_resident()) and pmap_enter() (a fault).  So the sampler also records the
#   mincore calls of those readers (store.cold_page.mincore, .not_resident) and the page daemon's work (v_pdpages, v_free_count), and a dump adds
#   the page counters and the kernel stacks of the page daemon: the next stall says whether it is the page daemon's scan (pdpages jumps, its
#   stack in pmap_*), a storm of mincore calls (the counter jumps), or neither.
#   Both dumps showed the threads spinning on the server's pmap mutex (pmap_mincore+0x359 and pmap_enter+0xf7c are the returns of __mtx_lock_sleep), the owner
#   unknown.  The workers no longer call mincore (the residency bitmaps); to name the owner of the next long hold: the sampler adds the residency counters, the pv
#   entry counters and v_free_reserved; a dump adds the kernel stacks of every thread of the host that is not asleep (procstat -kk -a, the owner if it runs); and
#   as root with a working dtrace, $T/diag.d records every wait of a server thread on an adaptive mutex over 50 ms (the waiter's stack) and samples, for 2 s
#   after such a wait, the stack and name of the thread that owns that mutex (FFL_DTRACE=0: off; no dtrace: skipped, nothing fails).
#   CI 2026-12-02 (flake row 103b) named the owner: the page daemon (vm_pageout_worker -> pmap_ts_referenced -> TLB shootdown IPIs) held the server's pmap mutex
#   while it scanned the active queue of a 6 GB runner whose RAM was full (free pages at the free target, swap used before); every fault of the server
#   (vm_fault -> pmap_enter) waited 51-719 ms.  The sampler therefore also records the memory of the host (active, inactive, wired, the free target) and
#   the resident size of the server, and the fill prints the host's memory and its largest processes when it starts.
# Host reclaim (diag_host_reclaim, a diagnosis only: a lost or late query fails whatever its cause): next to the failure, a slice is said to be host page
#   reclaim when the capture shows that a server thread waited at least FFL_RECLAIM_WAIT_MS on a kernel mutex in that slice, that every owner seen running during
#   those waits was the page daemon, and that the page daemon scanned at least FFL_RECLAIM_PAGES pages around it; otherwise what is missing is printed.
# diag_report T...: after a lost slice, what was seen around the slices that ended at T (the samples, the slow probes, the dumps).
DIAG_DUMPS=${FFL_DIAG_DUMPS:-6}
DIAG_PIDS=""
DIAG_DT=""
diag_keys="store.fetch.query.rtt.max_us store.cold.max_us store.attach.max_us store.lookup.drain.pass_max_us store.lock.records_hold_max_us store.lock.records_wait_max_us store.ingest.loop_max_us store.lock.writer_hold_max_us store.checkpoint.max_us store.bulk.presync_max_us store.cold_page.mincore store.cold_page.not_resident store.cold_page.mincore_max_us store.cold_page.mincore_slow_100ms store.cold_page.res_ix_swept store.cold_page.res_ix_gone store.cold_page.res_dropped"
# the dtrace capture of long mutex waits and their owners (root, dtrace usable; FFL_DTRACE=0 turns it off)
diag_dtrace_start() {
    DIAG_DT=""
    [ "${FFL_DTRACE:-1}" = 0 ] && return 0
    command -v dtrace > /dev/null 2>&1 || return 0
    # Safe probes only: the lockstat provider (hooks compiled into the lock code; they fire when a wait ends, with the time spun or slept) and
    # profile.  The first version put fbt probes on __mtx_lock_sleep: a breakpoint trap in every contended mutex of the whole kernel, on whatever
    # stack it was (a build host had two double faults recursing in dtrace.ko`dtrace_trap around these runs; the second followed a kldunload alone).
    cat > "$T/diag.d" <<'EOF'
#pragma D option quiet
#pragma D option dynvarsize=4m
/* a server thread waited over 50 ms for an adaptive mutex (spun or slept: up to two records for one wait); its lock is watched for the next 2 s */
lockstat:::adaptive-spin, lockstat:::adaptive-block /(execname == "karidns" || execname == "karidns-evict") && arg1 > 50000000/ {
  printf("%Y wait %d ms tid %d lock %p (%s) at %d\n", walltimestamp, arg1 / 1000000, tid, arg0, probename, walltimestamp / 1000000000); stack(12); printf("\n");
  wlk = arg0; wuntil = timestamp + 2000000000;
}
/* whoever runs holding that lock (a storm of waits on one lock: the owner during the next ones) */
profile-997 /wlk && timestamp < wuntil && (*(uintptr_t *)wlk & ~7ul) == (uintptr_t)curthread/ {
  @own[execname, tid, stack(16)] = count();
  @ownsec[walltimestamp / 1000000000, execname] = count();
}
END {
  printf("== the owners of the watched lock seen running (samples at 997 Hz for 2 s after a server thread waited over 50 ms):\n"); printa(@own);
  printa("owner at %d %s %@d\n", @ownsec);
}
EOF
    dtrace -s "$T/diag.d" -o "$T/diag.dt" > "$T/diag.dterr" 2>&1 &
    DIAG_DT=$!
    sleep 2
    if ! kill -0 "$DIAG_DT" 2>/dev/null; then
        echo "  (dtrace capture not available: $(head -1 "$T/diag.dterr" 2>/dev/null))"
        DIAG_DT=""
    fi
}
diag_dtrace_stop() {
    [ -n "$DIAG_DT" ] || return 0
    kill -TERM "$DIAG_DT" 2>/dev/null
    i=0; while [ $i -lt 300 ] && kill -0 "$DIAG_DT" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$DIAG_DT" 2>/dev/null
    DIAG_DT=""
    echo "  dtrace: $(grep -c ' wait [0-9]* ms tid ' "$T/diag.dt" 2>/dev/null) waits of a server thread on a mutex over 50 ms"
}
# What a lost query needs to be explained from one CI log (none of it is gated):
#   - which queries: tcpdump on the loopback, read by $T/pairs.pl as it goes: every query to the server with no answer after 1 s, when, its name, its source
#     port and id, and when the answer came if one did (a query that is not in the capture never left the client);
#   - where a packet can be lost below the server, before and after the fill: UDP's counters, the netisr queues (netstat -Q), their drops;
#   - the server's drop counters and every counter of the ingest thread; its threads with their state, CPU time and wait channel are in the samples (they have no
#     names: the one that runs through a fill is the ingest thread).
net_counters() {
    echo "-- netstat -s -p udp"; netstat -s -p udp 2>/dev/null
    echo "-- net.inet.ip.intr_queue_drops"; sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null
    echo "-- netstat -Q"; netstat -Q 2>/dev/null
}
PAIRS_PIDS=""
pairs_start() {
    PAIRS_PIDS=""; PAIRS_ERR=""
    rm -f "$T/pairs.out" "$T/pairs.err"
    command -v tcpdump > /dev/null 2>&1 || { PAIRS_ERR="tcpdump is not installed"; return 0; }
    cat > "$T/pairs.pl" <<'EOF'
use strict; use warnings;
my ($port, $t0) = @ARGV;
my (%q, @bad, $nq, $na);
sub rel { sprintf "%.3f", $_[0] - $t0 / 1000 }
sub bad { push @bad, $_[0] if @bad < 200 }
while (my $l = <STDIN>) {
    if ($l =~ /^(\d+\.\d+) IP \S+\.(\d+) > \S+\.$port: (\d+)\S* (?:\[[^\]]*\] )?(\S+)\? (\S+)/) {
        my ($ts, $sp, $id, $type, $name) = ($1, $2, $3, $4, $5);
        my $k = "$sp $id"; $nq++;
        bad("t=" . rel($q{$k}[0]) . " s $q{$k}[1] port $sp id $id: no answer (the id was used again)") if $q{$k} && $ts - $q{$k}[0] > 1;
        $q{$k} = [$ts, "$name $type"];
    } elsif ($l =~ /^(\d+\.\d+) IP \S+\.$port > \S+\.(\d+): (\d+)/) {
        my ($ts, $k) = ($1, "$2 $3");
        my $e = delete $q{$k} or next; $na++;
        bad("t=" . rel($e->[0]) . " s $e->[1] port/id $k: answered after " . sprintf("%.0f", ($ts - $e->[0]) * 1000) . " ms") if $ts - $e->[0] > 1;
    }
}
bad("t=" . rel($q{$_}[0]) . " s $q{$_}[1] port/id $_: no answer in the capture") for sort { $q{$a}[0] <=> $q{$b}[0] } keys %q;
printf "%d queries and %d answers seen; %d without an answer within 1 s%s\n", $nq || 0, $na || 0, scalar @bad, @bad >= 200 ? " (the first 200)" : "";
print "$_\n" for @bad;
EOF
    rm -f "$T/pairs.fifo"; mkfifo "$T/pairs.fifo" || return 0
    perl "$T/pairs.pl" "$PA" "$T0" < "$T/pairs.fifo" > "$T/pairs.out" 2>&1 &
    PAIRS_PIDS="$!"
    tcpdump -p -i lo0 -n -l -tt -s 128 -T domain udp port "$PA" > "$T/pairs.fifo" 2> "$T/pairs.err" &
    PAIRS_PIDS="$! $PAIRS_PIDS"
    waitfor 10 grep -qs 'listening on' "$T/pairs.err" || true
    READ0=$(server_read)
    kari_drops "$KA" > "$T/ipcd"; sysctl -n net.inet.ip.intr_queue_drops > "$T/iqd" 2>/dev/null
}
# The queries that the workers have read
server_read() { $KA -t 5 ipcstats 2>/dev/null | awk -F= '/^ipcworker\.[0-9]+\.queries=/ { n += $2 } END { print n + 0 }'; }
# True when no query was lost by the server: the host's loopback queue dropped packets during the loads, the server counts no drop, and the capture (which sees every packet before that queue) has an answer to every
# query that the workers have read.  So what is lost was dropped on its way to the server, or as an answer on its way back.  It is a count of all queries: one that the server loses is not covered by any drop of the host.
lost_by_host() {
    [ -z "${PAIRS_ERR:-}" ] && grep -q '^0 packets dropped by kernel' "$T/pairs.err" 2>/dev/null && kari_kernel_lost "$T" "$KA" || return 1
    _lh_r=$(($(server_read) - READ0)); _lh_a=$(sed -n '1s/.* and \([0-9]*\) answers seen.*/\1/p' "$T/pairs.out")
    echo "  the workers read $_lh_r queries, the capture has $_lh_a answers; net.inet.ip.intr_queue_drops $(cat "$T/iqd") -> $(sysctl -n net.inet.ip.intr_queue_drops)"
    [ "$_lh_r" -gt 0 ] && [ "$_lh_r" = "$_lh_a" ]
}
pairs_stop() {      # (the last queries have had their second: the loads have ended)
    [ -n "$PAIRS_PIDS" ] || return 0
    set -- $PAIRS_PIDS
    sleep 1; kill -TERM "$1" 2>/dev/null; wait "$1" 2>/dev/null; rc=$?; wait "$2" 2>/dev/null
    [ "$rc" = 0 ] || PAIRS_ERR="tcpdump ended with status $rc"      # (stopped by us it ends with 0)
    PAIRS_PIDS=""
}
loss_report() {
    # (tcpdump sees a packet of lo0 before the netisr queue, which drops what does not fit: a query with no answer in the capture, or one answered in it and
    # lost by the client, with QDrops / intr_queue_drops grown in the same seconds (the samples) and no drop of the server, was lost by the host)
    echo "  queries without an answer within 1 s (tcpdump on lo0):"
    if [ -n "${PAIRS_ERR:-}" ]; then echo "    (no capture: $PAIRS_ERR)"; sed 's/^/    /' "$T/pairs.err" 2>/dev/null
    elif [ -s "$T/pairs.out" ]; then sed 's/^/    /' "$T/pairs.out"; else echo "    (no capture)"; fi
    grep -i 'packets' "$T/pairs.err" 2>/dev/null | sed 's/^/    tcpdump: /'
    for w in before after; do echo "  the host's counters $w the fill:"; sed 's/^/    /' "$T/net.$w"; done
    echo "  the ingest thread:"; $KA -t 5 store -k 2>/dev/null | grep -E '^store\.(ingest|zones|lookup|park)\.' | sed 's/^/    /'
}
diag_start() {
    rm -f "$T"/diag.*
    : > "$T/diag.samp"; : > "$T/diag.watch"
    (
        while :; do
            st=$($KA -t 5 store -k 2>/dev/null)
            line="t=$(( ($(now_ms) - T0) / 1000 ))"
            for k in $diag_keys; do
                v=$(echo "$st" | sed -n "s/^$k=//p" | head -1)
                [ -n "$v" ] && line="$line ${k#store.}=$v"
            done
            line="$line own=$(ps -axww -o pid= -o time= -o command= 2>/dev/null | awk -v t="$T" 'index($0, t) { n = split($2, a, ":"); s = 0; for (i = 1; i <= n; i++) s = s * 60 + a[i]; printf "%s:%d,", $1, s * 100 }')"
            line="$line top=$(ps -ax -o %cpu= -o comm= 2>/dev/null | grep -v ' idle$' | sort -rn | head -5 | awk '{ c = $1; sub(/^[ ]*[0-9.]+[ ]*/, ""); gsub(/[ ]/, "_"); printf "%s:%s,", $0, c }')"
            line="$line cp_time=$(sysctl -n kern.cp_time 2>/dev/null | tr ' ' ',') swap_in=$(sysctl -n vm.stats.vm.v_swappgsin 2>/dev/null) swap_out=$(sysctl -n vm.stats.vm.v_swappgsout 2>/dev/null) pdpages=$(sysctl -n vm.stats.vm.v_pdpages 2>/dev/null) free_pages=$(sysctl -n vm.stats.vm.v_free_count 2>/dev/null) free_reserved=$(sysctl -n vm.stats.vm.v_free_reserved 2>/dev/null) free_target=$(sysctl -n vm.stats.vm.v_free_target 2>/dev/null) active=$(sysctl -n vm.stats.vm.v_active_count 2>/dev/null) inactive=$(sysctl -n vm.stats.vm.v_inactive_count 2>/dev/null) wired=$(sysctl -n vm.stats.vm.v_wire_count 2>/dev/null) ip_qdrops=$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null) udp_full=$(netstat -s -p udp 2>/dev/null | awk '/full socket buffers/ { print $1 }') recv_q=$(netstat -an -p udp 2>/dev/null | awk -v a="127.0.0.1.$PA" '$4 == a { s += $2 } END { print s + 0 }') srv_rss_kb=$(ps -ax -o rss= -o command= 2>/dev/null | awk -v c="$T/a.conf" 'index($0, c) { s += $1 } END { print s + 0 }') pv_entries=$(sysctl -n vm.pmap.pv_entry_count 2>/dev/null) pv_pages=$(sysctl -n vm.pmap.pv_page_count 2>/dev/null) pc_tryfail=$(sysctl -n vm.pmap.pc_chunk_tryfail 2>/dev/null) load=$(sysctl -n vm.loadavg 2>/dev/null | tr -d '{}' | awk '{print $1}')"
            echo "$line" >> "$T/diag.samp"
            p=$(pgrep -f "$T/a.conf" | tr '\n' ',')
            [ -n "$p" ] && echo "t=$(( ($(now_ms) - T0) / 1000 )) threads (pid lwp state cputime %cpu wchan): $(ps -H -o pid= -o lwp= -o state= -o time= -o %cpu= -o wchan= -p "${p%,}" 2>/dev/null | awk '{ $1 = $1; printf "%s; ", $0 }')" >> "$T/diag.samp"
            sleep 2
        done
    ) &
    DIAG_PIDS="$!"
    cat > "$T/diag.pl" <<'EOF'
use strict; use warnings; use IO::Socket::INET; use Time::HiRes qw(time sleep);
my ($port, $out, $t0, $dir, $maxd) = @ARGV;
my $s = IO::Socket::INET->new(Proto => 'udp', PeerAddr => "127.0.0.1:$port") or die "socket: $!";
open(my $o, '>>', $out) or die; select((select($o), $| = 1)[0]);
my ($id, $nd, $last_dump, $n, $slow, $maxlat, $maxlat_t, $maxover, $maxover_t) = (0, 0, 0, 0, 0, 0, 0, 0, 0);
sub rel { sprintf "%.1f", time - $t0 / 1000 }
sub dump_now {
    my ($why) = @_;
    $nd++; $last_dump = time;
    my $f = "$dir/diag.dump.$nd";
    my @p = grep { $_ != $$ } map { chomp; $_ } `pgrep -f '$dir/'`;
    my ($pids, $plist) = (join(' ', @p), join(',', @p));
    system("{ echo '== t=" . rel() . " s: $why'; sysctl kern.cp_time vm.loadavg vm.stats.vm.v_swappgsin vm.stats.vm.v_swappgsout vm.stats.vm.v_pdwakeups vm.stats.vm.v_pdpages vm.stats.vm.v_free_count vm.stats.vm.v_inactive_count vm.stats.vm.v_laundry_count; ps -ax -r -o pid,%cpu,state,time,comm | head -12; ps -H -o pid,lwp,state,%cpu,wchan,comm -p $plist; procstat -kk $pids; echo '-- the page daemon:'; procstat -kk \$(pgrep -S -x pagedaemon); procstat -kk -a > $f.all 2>&1; echo '-- every thread of the host not asleep (procstat -kk -a; the owner of a held lock if it runs):'; grep -v -e 'mi_switch' -e ' - *\$' $f.all | head -60; } > $f 2>&1");
    print $o "t=" . rel() . " dump $nd ($why)\n";
}
$SIG{TERM} = sub { printf $o "summary: %d probes, %d slow (over 0.25 s), the slowest %.0f ms at t=%s, the longest oversleep of the watch %.0f ms at t=%s, %d dumps\n", $n, $slow, $maxlat * 1000, $maxlat_t, $maxover * 1000, $maxover_t, $nd; exit 0; };
while (1) {
    $id = ($id + 1) & 0xffff; $n++;
    my $q = pack('n n n n n n', $id, 0, 1, 0, 0, 0) . join('', map { chr(length $_) . $_ } ("nxwatch$n", 'test')) . "\0" . pack('n n', 6, 1);
    my $ts = time; send($s, $q, 0);
    my ($got, $dumped, $over) = (0, 0, 0);
    while (!$got && time - $ts < 2.0) {
        my $rin = ''; vec($rin, fileno($s), 1) = 1;
        my $w0 = time;
        my $r = select(my $rout = $rin, undef, undef, 0.05);
        my $late = time - $w0 - 0.05;
        $over = $late if $late > $over;
        if ($r > 0) { my $buf = ''; recv($s, $buf, 4096, 0); $got = 1 if length($buf) >= 2 && unpack('n', $buf) == $id; }
        if (!$got && !$dumped && time - $ts > 0.3 && $nd < $maxd && time - $last_dump > 5) { dump_now(sprintf "no answer to probe %d after %.0f ms", $n, (time - $ts) * 1000); $dumped = 1; }
    }
    my $lat = time - $ts;
    if ($lat > $maxlat) { $maxlat = $lat; $maxlat_t = rel(); }
    if ($over > $maxover) { $maxover = $over; $maxover_t = rel(); }
    if ($lat > 0.25 || $over > 0.2) { $slow++ if $lat > 0.25; printf $o "t=%s probe %d %s %.0f ms, oversleep of the watch %.0f ms\n", rel(), $n, $got ? 'answered in' : 'no answer in', $lat * 1000, $over * 1000; }
    my $w0 = time; sleep 0.1; my $late = time - $w0 - 0.1;
    if ($late > 0.2) { printf $o "t=%s the watch overslept %.0f ms (a 0.1 s sleep)\n", rel(), $late * 1000; if ($late > $maxover) { $maxover = $late; $maxover_t = rel(); } }
}
EOF
    perl "$T/diag.pl" "$PA" "$T/diag.watch" "$T0" "$T" "$DIAG_DUMPS" &
    DIAG_PIDS="$DIAG_PIDS $!"
    diag_dtrace_start
}
# the memory of the host and who holds it when a fill starts (printed, not gated): the page counts and swap, the largest processes, and what wires memory
# outside the processes: the ZFS ARC, tmpfs and md(4) disks, System V shared memory, the largest UMA zones of the kernel
host_mem() {
    pg=$(sysctl -n hw.pagesize 2>/dev/null); pg=${pg:-4096}
    m=""
    for k in v_free_count v_free_target v_inactive_count v_active_count v_wire_count v_laundry_count; do
        v=$(sysctl -n vm.stats.vm.$k 2>/dev/null) && m="$m ${k#v_}=$((v * pg / 1048576))M"
    done
    echo "  host memory: physmem=$(( $(sysctl -n hw.physmem 2>/dev/null || echo 0) / 1048576 ))M$m swap used=$(swapinfo -k 2>/dev/null | awk 'NR > 1 { u = $3 } END { print int(u / 1024) "M" }')"      # (the last line: the device, or the Total of several)
    echo "  largest processes (RSS KB): $(ps -ax -o rss= -o comm= 2>/dev/null | sort -rn | head -6 | awk '{ printf "%s %s; ", $2, $1 }')"
    a=$(sysctl -n kstat.zfs.misc.arcstats.size 2>/dev/null) && a="zfs arc=$((a / 1048576))M arc.max=$(( $(sysctl -n vfs.zfs.arc.max 2>/dev/null || echo 0) / 1048576 ))M c_max=$(( $(sysctl -n kstat.zfs.misc.arcstats.c_max 2>/dev/null || echo 0) / 1048576 ))M"
    echo "  host memory detail: ${a:-zfs none}; tmpfs: $(df -k -t tmpfs 2>/dev/null | awk 'NR > 1 { printf "%s %dM; ", $6, $3 / 1024 }')md: $(mdconfig -l -v 2>/dev/null | awk '$1 ~ /^md[0-9]/ { printf "%s %s %s; ", $1, $2, $3 }')shm: $(ipcs -mb 2>/dev/null | awk '$1 == "m" { s += $7 } END { print int(s / 1048576) "M" }'); uma: $(vmstat -z 2>/dev/null | awk -F '[:,] *' 'NR > 1 { printf "%d=%s\n", $2 * $4 / 1048576, $1 }' | sort -rn | head -4 | awk -F = '{ printf "%s %sM; ", $2, $1 }')tmpdir ${TMPDIR:-/tmp}: $(du -sk "${TMPDIR:-/tmp}" 2>/dev/null | awk '{ print int($1 / 1024) "M" }')"
}
# Room for the fill (flake row 103b).  A fill of 200000 zones adds about 1 GB to the host (measured: the server's RSS up to 490 MB, of which 270 MB the mapped
# store; the store files 275 MB and the database 290 MB in the page cache).  With the RAM full the page daemon reclaims during the fill, and on a CI runner its
# scan held the server's pmap mutex up to 0.7 s.  The CI runners (6 GB, ZFS) had 5 GB wired before this test: the ARC, whose default maximum is the RAM less
# 1 GB, grown by the tests before.  So before a fill the test makes FFL_ROOM_MB free above the free target: it lowers vfs.zfs.arc.max by what is missing
# (not below the ARC's minimum; the value of the host is put back at the end of the test), then a process touches the room and exits, up to 4
# times (the ARC and the page cache give their memory back now, not during the fill).  A host that still cannot give it fails here, with its memory, before
# any query is sent.
ROOM_MB=${FFL_ROOM_MB:-1300}
ARC_MAX0=""
host_room() {   # host_room LABEL: true when the free pages are ROOM_MB above the free target (made so if needed)
    pg=$(sysctl -n hw.pagesize 2>/dev/null) || return 0              # (no vm.stats: nothing is checked)
    fr() { echo $(( ($(sysctl -n vm.stats.vm.v_free_count) - $(sysctl -n vm.stats.vm.v_free_target)) * pg / 1048576 )); }
    room=$(fr)
    [ "$room" -ge "$ROOM_MB" ] && { echo "  room for the fill: ${room} MB free above the free target"; return 0; }
    t0=$(now_ms)
    arc=$(sysctl -n kstat.zfs.misc.arcstats.size 2>/dev/null); amin=$(sysctl -n kstat.zfs.misc.arcstats.c_min 2>/dev/null)
    how=""
    floor=$(( ${amin:-0} + 67108864 ))      # (the ARC's minimum and 64 MB: a maximum at the minimum is refused)
    if [ -n "$arc" ] && [ -n "$amin" ] && [ "$arc" -gt $((floor + 67108864)) ]; then
        [ -n "$ARC_MAX0" ] || ARC_MAX0=$(sysctl -n vfs.zfs.arc.max)
        nmax=$(( arc - (ROOM_MB + 256 - room) * 1048576 )); [ "$nmax" -ge "$floor" ] || nmax=$floor
        if sysctl vfs.zfs.arc.max="$nmax" > /dev/null 2>&1; then
            i=0; while [ $i -lt 20 ] && [ "$(sysctl -n kstat.zfs.misc.arcstats.size)" -gt $((nmax + 67108864)) ]; do sleep 0.1; i=$((i + 1)); done      # (up to 2 s: the ARC gives most back only under the pressure of the touch below)
            how="the ZFS ARC limited to $((nmax / 1048576)) MB (it held $((arc / 1048576)) MB, now $(( $(sysctl -n kstat.zfs.misc.arcstats.size) / 1048576 )) MB); "
        else
            how="(vfs.zfs.arc.max=$nmax refused) "
        fi
    fi
    # A process touches the room and exits: no more than the memory that is not wired, less 512 MB, so it never takes from the kernel.  The ARC gives its
    # memory back under that pressure (and the kernel's caches with it, which lowers the wired count), so up to 4 rounds, each with the wired count of then.
    k=0; touched=""
    while [ $k -lt 4 ] && [ "$(fr)" -lt "$ROOM_MB" ]; do
        cap=$(( ($(sysctl -n hw.physmem) / 1048576) - $(sysctl -n vm.stats.vm.v_wire_count) * pg / 1048576 - 512 ))
        want=$(( ROOM_MB + 64 )); [ "$want" -le "$cap" ] || want=$cap      # (all of it: the process takes the free pages first, and what it gives back at its end is what it held)
        [ "$want" -gt 0 ] || break
        perl -e '$x = chr(1) x ($ARGV[0] * 1048576); 1' "$want" 2>/dev/null
        touched="$touched${touched:+ + }$want MB"
        k=$((k + 1))
    done
    room2=$(fr)
    echo "  room for the fill: $room MB free above the free target; ${how}touched ${touched:-nothing}: $room2 MB, in $(( $(now_ms) - t0 )) ms"
    [ "$room2" -ge "$ROOM_MB" ] && return 0
    fail "$1: host memory below $ROOM_MB MB above the free target before the test ($room2 MB after making room): the fill would run into page reclaim, not run"
    host_mem
    return 1
}
diag_stop() {
    for p in $DIAG_PIDS; do kill "$p" 2>/dev/null; done
    for p in $DIAG_PIDS; do wait "$p" 2>/dev/null; done
    DIAG_PIDS=""
    diag_dtrace_stop
    grep '^summary:' "$T/diag.watch" 2>/dev/null | sed 's/^/  stall watch: /'
}
RECL_WAIT=${FFL_RECLAIM_WAIT_MS:-250}
RECL_PAGES=${FFL_RECLAIM_PAGES:-20000}
# diag_host_reclaim T...: true when every slice that ended at T lost its queries while the host's page daemon held the server (the rule above); prints the
# evidence or what is missing (a diagnosis only)
diag_host_reclaim() {
    if [ ! -s "$T/diag.dt" ]; then echo "  diagnosis: host reclaim not shown (no dtrace capture: root and dtrace needed)"; return 1; fi
    rc=0
    for t in "$@"; do
        lo=$((T0 / 1000 + t - SLICE - 1)); hi=$((T0 / 1000 + t + 1))
        w=$(awk -v lo=$lo -v hi=$hi '/ wait [0-9]+ ms tid .* at [0-9]+$/ { s = $NF + 0; if (s < lo || s > hi) next; ms = $0; sub(/.* wait /, "", ms); ms += 0; if (ms > m) m = ms } END { print m + 0 }' "$T/diag.dt")
        own=$(awk -v lo=$lo -v hi=$((hi + 2)) '$1 == "owner" && $2 == "at" && $3 + 0 >= lo && $3 + 0 <= hi { n[$4] += $5 } END { for (k in n) printf "%s=%d ", k, n[k] }' "$T/diag.dt")
        pd=$(awk -v lo=$((t - SLICE - 3)) -v hi=$((t + 3)) '{ split($1, a, "="); if (a[2] + 0 < lo || a[2] + 0 > hi) next; for (i = 2; i <= NF; i++) if ($i ~ /^pdpages=[0-9]/) { v = substr($i, 9) + 0; if (mn == "" || v < mn) mn = v; if (v > mx) mx = v } } END { print mx - mn }' "$T/diag.samp")
        why=""
        [ "$w" -ge "$RECL_WAIT" ] || why="the longest wait of a server thread on a kernel mutex was $w ms (under $RECL_WAIT)"
        [ -n "$own" ] || why="${why:+$why; }no owner of that mutex was seen running"
        other=$(echo "$own" | tr ' ' '\n' | grep -v -e '^$' -e '^pagedaemon=')
        [ -z "$other" ] || why="${why:+$why; }owners other than the page daemon: $own"
        [ "${pd:-0}" -ge "$RECL_PAGES" ] || why="${why:+$why; }the page daemon scanned ${pd:-0} pages (under $RECL_PAGES)"
        if [ -z "$why" ]; then
            echo "  diagnosis: host page reclaim at t=${t}s: a server thread waited $w ms on a kernel mutex held by the page daemon (samples: ${own% }), which scanned $pd pages then"
        else
            echo "  diagnosis: not host page reclaim at t=${t}s: $why"
            rc=1
        fi
    done
    return $rc
}
# host_cpu_taken T...: true when, for every slice that ended at T, the samples show a time in which the CPUs of the host had nothing left (under 15 percent idle; a sample can be of 5 s, the end of the load in it) and processes that are not of this test had a quarter of them or
# more.  The ingest thread, which brings every zone, needs most of a CPU while a fill runs with queries; without it they run into their time.  Seen 2026-12-27 and 2026-12-31 on a build host (219 and 1294 queries: idle 4
# and 0 percent for 2 s, that thread runnable, with a quarter and an eighth of its CPU time of before), and made: 0 of 3 fills without other load, 6 of 6 with 6 or 12 busy loops for 5 s.  Prints what each sample says
CPU_IDLE=${FFL_CPU_IDLE:-15}; CPU_OTHER=${FFL_CPU_OTHER:-25}
host_cpu_taken() {
    perl -e '
        use strict; use warnings;
        my ($file, $slice, $imax, $omin, @t) = @ARGV; my (@s, $all);
        open(my $h, "<", $file) or exit 1;
        while (<$h>) {
            next unless /^t=(-?\d+) / && !/ threads \(/; my $t = $1;
            my ($cp) = / cp_time=([\d,]+)/ or next; my ($own) = / own=(\S*)/; my ($top) = / top=(\S*)/;
            push @s, { t => $t, cp => [split /,/, $cp], own => { map { split /:/ } grep { /:/ } split /,/, $own // "" }, top => $top // "" };
        }
        my $ncpu = `sysctl -n hw.ncpu` || 1; my $hz = `sysctl -n kern.clockrate` =~ /stathz = (\d+)/ ? $1 : 127;
        $all = @t > 0;
        for my $e (@t) {
            my $hit = 0;
            for my $i (1 .. $#s) {
                my ($a, $b) = @s[$i - 1, $i]; next if $b->{t} < $e - $slice - 1 || $a->{t} > $e + 1;
                my @d = map { $b->{cp}[$_] - $a->{cp}[$_] } 0 .. 4; my $tot = 0; $tot += $_ for @d; next unless $tot > 0;
                my $own = 0;
                for my $p (keys %{$b->{own}}) { my $was = $a->{own}{$p} // 0; $own += $b->{own}{$p} - $was if $b->{own}{$p} > $was }
                my $idle = 100 * $d[4] / $tot; my $o = 100 * $own / 100 * $hz / $tot; my $oth = 100 - $idle - $o; $oth = 0 if $oth < 0;
                my $x = $idle < $imax && $oth >= $omin; $hit ||= $x;
                printf "  the CPUs from t=%ds to t=%ds: idle %.0f%%, this test %.0f%%, others %.0f%%%s (%s)\n", $a->{t}, $b->{t}, $idle, $o, $oth, $x ? ": nothing left" : "", $b->{top};
            }
            $all = 0 unless $hit;
        }
        exit($all ? 0 : 1);
    ' "$T/diag.samp" "$SLICE" "$CPU_IDLE" "$CPU_OTHER" "$@"
}
diag_report() {   # diag_report T...: the slices that lost ended at T (a slice covers [T - SLICE, T])
    for t in "$@"; do
        lo=$((t - SLICE - 4)); hi=$((t + 4))
        echo "  diag around the slice that ended at t=${t}s (t=$lo..$hi):"
        awk -v lo=$lo -v hi=$hi '{ split($1, a, "="); if (a[2] + 0 >= lo && a[2] + 0 <= hi) print "    " $0 }' "$T/diag.samp"
        awk -v lo=$lo -v hi=$hi '{ split($1, a, "="); if (a[2] + 0 >= lo && a[2] + 0 <= hi) print "    watch " $0 }' "$T/diag.watch"
    done
    for f in "$T"/diag.dump.1 "$T"/diag.dump.2; do
        [ -f "$f" ] && { echo "  $(basename "$f"):"; sed 's/^/    /' "$f" | head -400; }
    done
    grep -h '^== ' "$T"/diag.dump.? 2>/dev/null | sed 's/^/  (dump) /'
    [ -s "$T/diag.dt" ] && { echo "  dtrace (mutex waits over 50 ms, the owners seen running):"; sed 's/^/    /' "$T/diag.dt" | head -300; }
    :
}

fill_run() {   # (fill_try(), again while the host had no CPU for it)
    TRY=1; AGAIN=1
    while :; do
        [ $TRY = 3 ] && AGAIN=""
        TAKEN=""; fill_try "$@"
        [ -n "$TAKEN" ] && [ -n "$AGAIN" ] || break
        echo "  other processes took the CPUs of the host while queries were lost: this fill says nothing about the server, and is made again (try $((TRY + 1)) of 3)"
        TRY=$((TRY + 1))
    done
}
fill_try() {   # fill_try LT [NAME SECS ENV]: a first fill with loader-threads LT under the three loads (NAME: a variant whose loads end after SECS s, the server started with ENV)
    lt=$1
    lab="lt=$lt${2:+ $2}"
    echo "== the first fill, loader-threads $lt${2:+ ($2)}, with queries from the start"
    rm -rf "$T/store" "$T/fill.over"
    conf "$T/db/z.db" "loader-threads $lt; store \"$T/store\"; memory-limit 4g;"
    host_mem
    host_room "$lab" || return
    T0=$(now_ms)
    SRV_ENV="${4:-}"
    start_srv
    SRV_ENV=""
    waitfor 60 ctl_up || { fail "$lab: the control channel did not answer"; tail -20 "$T/a.log"; stop_srv; return; }
    # the first answer: when the sockets answer at all (printed, not gated: the kernel queues what comes before)
    i=0; FIRST=""
    while [ $i -lt 300 ]; do
        if ./dag @127.0.0.1 -p "$PA" nx0.test SOA +short +nohexdump +time=1 +tries=1 > /dev/null 2>&1; then FIRST=$(( $(now_ms) - T0 )); break; fi
        i=$((i + 1))
    done
    echo "  the first answer $FIRST ms after the start"
    net_counters > "$T/net.before"
    pairs_start
    diag_start
    QPIDS=""
    qloop known "$Q_KNOWN" 1 "$NZ" & QPIDS="$QPIDS $!"
    qloop late "$Q_LATE" $((NZ - NZ / 10)) "$NZ" & QPIDS="$QPIDS $!"
    qloop nx "$Q_NX" 0 0 & QPIDS="$QPIDS $!"
    if [ -n "${3:-}" ]; then
        waitfor "$3" stored_all
        pass "$lab: the loads ran $(( ($(now_ms) - T0) / 1000 )) s with the fill ($(sf store.zones.stored) of $NZ zones stored)"
    elif waitfor "$MAXS" stored_all; then
        pass "$lab: the store holds all $NZ zones after $(( ($(now_ms) - T0) / 1000 )) s"
    else
        fail "$lab: the store holds $(sf store.zones.stored) of $NZ zones after $MAXS s"
    fi
    touch "$T/fill.over"
    for p in $QPIDS; do wait "$p" 2>/dev/null; done
    QPIDS=""
    diag_stop                     # (its probes are queries too: before the capture ends and the server's count is read)
    pairs_stop
    net_counters > "$T/net.after"
    LOSS_T=""
    sent=0; lost=0; sfail=0; bad=0; late=0
    for c in known late nx; do
        while read -r t j; do
            s=$(jv sent "$j"); l=$(jv lost "$j"); f=$(jrc SERVFAIL "$j"); u=$(jv unmatched "$j")
            [ -n "$s" ] || { bad=$((bad + 1)); echo "    $c t=$t: no report: $j"; continue; }
            sent=$((sent + s)); lost=$((lost + ${l:-0})); sfail=$((sfail + ${f:-0})); late=$((late + ${u:-0}))
            if [ "${l:-0}" != 0 ] || [ "${f:-0}" != 0 ] || [ "${u:-0}" != 0 ]; then echo "    $c slice at t=${t}s: $j"; LOSS_T="$LOSS_T $t"; fi
            p99=$(jlat p99 "$j")      # (output only: a slow slice, p99 above 0.25 s, with its spread; not gated)
            if [ -n "$p99" ] && awk -v p="$p99" 'BEGIN { exit !(p > 0.25) }'; then
                echo "    slow $c slice t=${t}s: sent=$s lost=${l:-0} p50=$(jlat p50 "$j") p90=$(jlat p90 "$j") p99=$p99 max=$(jlat max "$j")"
            fi
        done < "$T/q_$c"
    done
    echo "  queries: $sent sent, $lost lost at 1 s, $late answered after 1 s (unmatched), $sfail SERVFAIL"
    [ "$sent" -gt 0 ] && [ "$bad" = 0 ] && pass "$lab: the loads ran ($sent queries in $(cat "$T/q_known" "$T/q_late" "$T/q_nx" | wc -l | tr -d ' ') slices)" || fail "$lab: $bad slices without a report, $sent queries"
    RECL=""      # (a diagnosis next to the failure: a lost or late query fails whatever its cause)
    if [ "$lost" != 0 ] || [ "$late" != 0 ]; then
        diag_host_reclaim $(for x in $LOSS_T; do echo "$x"; done | sort -nu) && RECL=" (diagnosis: host page reclaim, above)"
    fi
    TAKEN=""
    if [ "$lost" != 0 ] || [ "$late" != 0 ]; then host_cpu_taken $(for x in $LOSS_T; do echo "$x"; done | sort -nu) && TAKEN=1; fi
    [ -n "$TAKEN" ] || AGAIN=""
    if [ "$lost" = 0 ]; then pass "$lab: no query lost at 1 s"
    elif lost_by_host; then pass "$lab: the server lost no query ($lost of $sent were dropped in the loopback queue of the host)"
    else lossfail "$lab: $lost queries lost at 1 s$RECL"; fi
    [ "$late" = 0 ] && pass "$lab: no answer came after 1 s" || lossfail "$lab: $late answers came after 1 s (dnsqps unmatched: a late answer is a failure)$RECL"
    [ "$sfail" = 0 ] && pass "$lab: no SERVFAIL" || fail "$lab: $sfail SERVFAIL"
    DROPS=$($KA store -k 2>/dev/null | grep -E '^store\.(park|lookup)\.drop\.' | tr '\n' ' ')
    NZD=$(echo "$DROPS" | tr ' ' '\n' | grep -v '=0$' | grep -c .)
    [ "$NZD" = 0 ] && pass "$lab: the server dropped nothing (store.park.drop.*, store.lookup.drop.* all 0)" || lossfail "$lab: drops: $DROPS"
    if [ "$lost" != 0 ] || [ "$late" != 0 ] || [ "$sfail" != 0 ] || [ "$NZD" != 0 ]; then
        echo "  $($KA dbstatus 2>/dev/null | grep -E '^(fetchq|lookup of names)' | sed 's/ hist=.*//')"
        echo "  store.lookup.rtt.p99_us=$(sf store.lookup.rtt.p99_us) store.cold.p99=$(sf store.cold.p99_us) journal_wait_slices=$(sf store.ingest.journal_wait_slices)"
        max_counters
        loss_report
        diag_report $(for x in $LOSS_T; do echo "$x"; done | sort -nu)
        kari_log_tail "$T/a.log" 2>/dev/null || tail -20 "$T/a.log"
    fi
    grep 'fetch reads in' "$T/a.log" | tail -3 | sed 's/^/  loader: /'
    # the time the fill was held (printed, not gated: the baseline of plan A's gate) and its last limit
    FTH="fill_throttled=$(sf store.ingest.fill_throttled) fill_throttled_ms=$(sf store.ingest.fill_throttled_ms) fill_throttled_ck_ms=$(sf store.ingest.fill_throttled_ck_ms) fill_limit=$(sf store.ingest.fill_limit) checkpoints=$(sf store.checkpoint.count)"
    echo "  $FTH"
    echo "$FTH" | grep -Eq 'fill_throttled_ms=[0-9]+ fill_throttled_ck_ms=[0-9]+ fill_limit=[0-9]+ ' && pass "$lab: karictl store reports the hold time and the limit of the fill" || fail "$lab: the hold counters are missing: $FTH"
    [ -n "${FR_AFTER:-}" ] && $FR_AFTER        # (the checks of a variant, before the stop)
    stop_srv
}

case " $PHASES " in *" 1 "*)
fill_run 1
fill_run 4

echo "== the fill alone (no queries): the zones of a read of the fill"
rm -rf "$T/store" "$T/fill.over"
conf "$T/db/z.db" "loader-threads 4; store \"$T/store\"; memory-limit 4g;"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor "$MAXS" stored_all && pass "the store holds all $NZ zones" || fail "the store holds $(sf store.zones.stored) of $NZ zones"
i=0; while [ $i -lt 300 ] && ! grep -q 'fetch reads in' "$T/a.log"; do sleep 0.1; i=$((i + 1)); done
FR=$(grep 'fetch reads in' "$T/a.log" | tail -1)
ZPR=$(echo "$FR" | sed -n 's/.*(\([0-9.]*\) zones a read).*/\1/p')
echo "  loader: $FR"
perl -e "exit(!(${ZPR:-0} >= 32))" && pass "the fill reads ${ZPR} zones a read (at least 32: before, about 2)" || fail "the fill reads ${ZPR:-?} zones a read"
stop_srv
;; esac

case " $PHASES " in *" 7 "*)
# flake 103: every mincore(2) of the server waits for the end of a 1.5 s window that starts every 4 s (KARIDNS_TEST_MINCORE_STALL_MS: a pmap mutex another thread holds).  The workers
# do not call it (they read the residency bitmaps; one residency thread asks the kernel), so no query waits for it.  Before the table every worker's look at a page that was not in its
# own cache did, and these loads lost queries (the PR of flake 103).  Gated as phase 1, and the windows were met (store.cold_page.mincore_slow_100ms > 0).
p7_after() {
    echo "  residency: cached=$(sf store.cold_page.cached) not_resident=$(sf store.cold_page.not_resident) ix_seeded=$(sf store.cold_page.res_ix_seeded) ix_swept=$(sf store.cold_page.res_ix_swept) ix_found=$(sf store.cold_page.res_ix_found) ix_gone=$(sf store.cold_page.res_ix_gone) ix_recorded=$(sf store.cold_page.res_ix_recorded) image hit=$(sf store.cold_page.res_hit) miss=$(sf store.cold_page.res_miss) dropped=$(sf store.cold_page.res_dropped) mincore_max_us=$(sf store.cold_page.mincore_max_us)"
    [ "$(sf store.cold_page.mincore_slow_100ms)" -gt 0 ] 2>/dev/null && pass "$lab: mincore calls were held ($(sf store.cold_page.mincore_slow_100ms) over 100 ms, the longest $(sf store.cold_page.mincore_max_us) us)" || fail "$lab: no mincore call was held (the injection did not happen: mincore_slow_100ms=$(sf store.cold_page.mincore_slow_100ms))"
}
FR_AFTER=p7_after
fill_run 1 "mincore held" "${FFL_STALL_S:-30}" "KARIDNS_TEST_MINCORE_STALL_MS=1500 KARIDNS_TEST_MINCORE_STALL_EVERY_MS=4000"
FR_AFTER=""
;; esac

case " $PHASES " in *" 5 "*)
# a checkpoint holds the fill only while an attach of a query waits (plan A C4): with no query none waits, so the bulk checkpoints of the fill hold nothing
echo "== the fill alone with bulk checkpoints every 500 ms: no hold"
rm -rf "$T/store"
conf "$T/db/z.db" "loader-threads 4; store \"$T/store\"; memory-limit 4g;"
SRV_ENV="KARIDNS_TEST_STORE_BULK_MS=500"
start_srv
SRV_ENV=""
waitfor 60 ctl_up || fail "the control channel did not answer"
# (not the whole fill: three checkpoints and a fifth of the zones, at most 20000, are the case; the server is stopped when the checks are done)
P5N=$((NZ / 5 < 20000 ? NZ / 5 : 20000))
p5_ready() { [ "$(sf store.zones.stored)" -ge "$P5N" ] 2>/dev/null && [ "$(sf store.checkpoint.count)" -ge 3 ] 2>/dev/null; }
waitfor "$MAXS" p5_ready && pass "the fill stored $(sf store.zones.stored) zones with $(sf store.checkpoint.count) checkpoints" || fail "the fill did not reach $P5N zones and 3 checkpoints: stored $(sf store.zones.stored), checkpoints $(sf store.checkpoint.count)"
FTH="checkpoints=$(sf store.checkpoint.count) fill_throttled=$(sf store.ingest.fill_throttled) fill_throttled_ms=$(sf store.ingest.fill_throttled_ms) fill_throttled_ck_ms=$(sf store.ingest.fill_throttled_ck_ms) fgp: wait=$(sf store.ingest.fgp.wait) fly=$(sf store.ingest.fgp.fly) att=$(sf store.ingest.fgp.att) behind=$(sf store.ingest.fgp.behind)"
echo "  $FTH"
[ "$(sf store.checkpoint.count)" -gt 0 ] 2>/dev/null && pass "checkpoints ran during the fill ($(sf store.checkpoint.count))" || fail "no checkpoint during the fill: the case is not tested ($FTH)"
[ "$(sf store.ingest.fill_throttled_ck_ms)" = 0 ] && [ "$(sf store.ingest.fill_throttled_ms)" = 0 ] && [ "$(sf store.ingest.fill_throttled)" = 0 ] \
    && pass "a checkpoint with no attach waiting does not hold the fill (fill_throttled, _ms, _ck_ms all 0)" || fail "the fill was held with no query: $FTH"
echo "$FTH" | grep -Eq 'wait=[0-9]+ fly=[0-9]+ att=[0-9]+ behind=[01]$' && pass "karictl store reports the foreground pressure (store.ingest.fgp.*)" || fail "store.ingest.fgp.* missing: $FTH"
stop_srv
;; esac

case " $PHASES " in *" 6 "*)
# plan A C8: the count of the attach requests that queries wait for leaves out the engine's background attaches (a CNAME into a zone of the store that is not in memory, priority 2).  A front zone
# whose names are CNAMEs into the stored zones is queried while a slow fill runs with bulk checkpoints every 500 ms: the background attaches it makes (store.attach.bg_requests) neither hold the fill
# behind a checkpoint (store.ingest.fill_throttled_ck_ms) nor slow a checkpoint (store.checkpoint.slow_bytes); then queries that park for zones the fill has not reached do hold it
echo "== background attaches during the fill: no hold, no slow checkpoint; a parked query holds it"
mkdir -p "$T/db6"
cp "$T/db/z.db" "$T/db6/z6.db"
sqlite3 "$T/db6/z6.db" <<SQL
INSERT INTO domains (name, type) VALUES ('f.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = 'f.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.example.test.', 300, 0, 0 FROM domains WHERE name = 'f.test';
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < $NZ)
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'c' || n.i || '.f.test', 'CNAME', 'www.z' || n.i || '.test.', 300, 0, 0 FROM n, domains d WHERE d.name = 'f.test';
SQL
chown -R nobody "$T/db6"; chmod 600 "$T/db6/z6.db"*
printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=%s; export KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "${FFL_P6_DELAY_MS:-500}" "$T/karidns-dbloader.real" > "$T/karidns-dbloader"     # (a slow fill, about 770 zones a second: it runs through both windows)
rm -rf "$T/store"
conf "$T/db6/z6.db" "loader-threads 4; store \"$T/store\"; memory-limit 4g;"
SRV_ENV="KARIDNS_TEST_STORE_BULK_MS=500 KARIDNS_TEST_BG_ATTACH_US=20000"     # (a background attach takes 20 ms, as from a disk: its requests stay pending, and a count that took them would hold the fill)
start_srv
SRV_ENV=""
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 60 sh -c "./dag @127.0.0.1 -p $PA c1.f.test CNAME +short +nohexdump +time=1 +tries=1 2>/dev/null | grep -q www" || fail "f.test is not served"
# the front names whose targets the fill has stored already (in the store, not in memory: a background attach), looked at while the fill goes on; the phase waits for a fifth of the zones, at most
# 4000 (it does not wait for the whole fill: the server is stopped when the checks are done)
P6N=$((NZ / 5 < 4000 ? NZ / 5 : 4000))
waitfor 120 sh -c "[ \"\$($KA store -k 2>/dev/null | sed -n 's/^store.zones.stored=//p')\" -ge $P6N ] 2>/dev/null" || fail "the fill did not reach $P6N zones: $(sf store.zones.stored)"
stored_now=$(sf store.zones.stored)
B0=$(sf store.attach.bg_requests); C0=$(sf store.ingest.fill_throttled_ck_ms); S0=$(sf store.checkpoint.slow_bytes); K0=$(sf store.checkpoint.count)
# (a checkpoint ends with syncs, and a busy disk stalls one for seconds: CI flake row 151, no checkpoint was over in the 6 s.  The load goes on, over the zones stored meanwhile, until one that ran beside it is over, 10
# windows at most, and not longer than the fill)
P6W=0
while :; do
    P6W=$((P6W + 1))
    awk -v n=6000 -v s="$((65 + P6W))" -v hi="$(($(sf store.zones.stored) / 2))" 'BEGIN { srand(s); for (i = 0; i < n; i++) printf "c%d.f.test A\n", 1 + int(rand() * hi) }' > "$T/qf_p6"
    ./dnsqps -s 127.0.0.1 -p "$PA" -d "$T/qf_p6" -Q 1000 -l 6 -t 1 -T 1 --json > "$T/p6.json" 2>/dev/null
    B1=$(sf store.attach.bg_requests); C1=$(sf store.ingest.fill_throttled_ck_ms); S1=$(sf store.checkpoint.slow_bytes); K1=$(sf store.checkpoint.count); ST1=$(sf store.zones.stored)
    [ "${K1:-0}" -gt "${K0:-0}" ] 2>/dev/null && break
    { [ "$P6W" -lt 10 ] && [ "${ST1:-0}" -lt "$NZ" ]; } 2>/dev/null || break
    echo "  no checkpoint was over in window $P6W (last_us $(sf store.checkpoint.last_us), max_us $(sf store.checkpoint.max_us), stored $ST1): the load goes on"
done
P6="$P6W window(s) of 6 s, bg_requests $B0 -> $B1, checkpoints $K0 -> $K1 (last_us $(sf store.checkpoint.last_us), max_us $(sf store.checkpoint.max_us)), fill_throttled_ck_ms $C0 -> $C1, checkpoint.slow_bytes $S0 -> $S1, stored $stored_now -> $ST1 of $NZ, fg_waiting=$(sf store.attach.fg_waiting) fg_drift=$(sf store.attach.fg_drift)"
echo "  $P6"
[ "${B1:-0}" -gt "${B0:-0}" ] 2>/dev/null && [ "${K1:-0}" -gt "${K0:-0}" ] 2>/dev/null && [ "${ST1:-0}" -lt "$NZ" ] 2>/dev/null \
    && pass "the window had background attaches, checkpoints and a fill that still ran" || fail "the case is not tested (no background attach, no checkpoint, or the fill was over): $P6"
[ "$C1" = "$C0" ] && [ "$S1" = "$S0" ] && pass "background attaches neither held the fill behind a checkpoint nor slowed one" || fail "background attaches held the fill or slowed a checkpoint: $P6"
# a parked query (a zone the fill has not reached: read for the query) holds the fill: the limit goes below its maximum
H0=$(sf store.ingest.fill_throttled_ms)
awk -v n=600 -v lo="$((NZ - NZ / 10))" -v hi="$NZ" 'BEGIN { srand(67); for (i = 0; i < n; i++) printf "z%d.test SOA\n", lo + int(rand() * (hi - lo + 1)) }' > "$T/qf_p6b"
./dnsqps -s 127.0.0.1 -p "$PA" -d "$T/qf_p6b" -Q 200 -l 3 -t 1 -T 1 --json > "$T/p6b.json" 2>/dev/null
waitfor 15 sh -c "[ \"\$($KA store -k 2>/dev/null | sed -n 's/^store.ingest.fill_throttled_ms=//p')\" -gt ${H0:-0} ] 2>/dev/null" \
    && pass "queries that park hold the fill (store.ingest.fill_throttled_ms $H0 -> $(sf store.ingest.fill_throttled_ms))" || fail "queries that park did not hold the fill: fill_throttled_ms ${H0:-?} -> $(sf store.ingest.fill_throttled_ms), stored $(sf store.zones.stored)"
[ "$(sf store.attach.fg_drift)" = 0 ] && pass "no drift of the count (store.attach.fg_drift 0)" || fail "store.attach.fg_drift $(sf store.attach.fg_drift)"
stop_srv
rm -rf "$T/db6" "$T/store"     # (the copy of the database and the store are large: the phases after this one need the room; on a 1 GiB tmpfs /tmp the store of phase 3 went degraded with them still there)
printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=%s; export KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$DELAY" "$T/karidns-dbloader.real" > "$T/karidns-dbloader"
;; esac

case " $PHASES " in *" 3 "*)
# queries first (0.7, fq_pick()): a flood of queries that keeps the one worker of loader-threads 1 busy stalls the fill; the stall is counted and said once a window, and the fill goes on by
# itself when the flood stops (a NOTICE), to the end
echo "== a flood of queries stalls the fill (loader-threads 1, 20 ms a read), which goes on when it stops"
printf '#!/bin/sh\nKARIDNS_FETCH_SHARE_MS=86400000; KARIDNS_TEST_FETCH_DELAY_MS=20; export KARIDNS_FETCH_SHARE_MS KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$T/karidns-dbloader.real" > "$T/karidns-dbloader"     # (0.8: without the share of its own that the fill has, FQ_BG_SHARE_MS: with it the fill goes on slowly, below)
rm -rf "$T/store"
conf "$T/db/z.db" "loader-threads 1; store \"$T/store\"; memory-limit 4g;"
SRV_ENV="KARIDNS_TEST_FETCH_TIMEOUT_MS=1500"          # (review #279, A: the bodies of the fill that wait behind the flood expire, as they do in 30 s in production; the stall stays the queries')
start_srv
SRV_ENV=""
waitfor 60 ctl_up || fail "the control channel did not answer"
awk -v n=40000 -v hi="$NZ" 'BEGIN { srand(77); for (i = 0; i < n; i++) printf "z%d.test SOA\n", 1 + int(rand() * hi) }' > "$T/qf_flood"
./dnsqps -s 127.0.0.1 -p "$PA" -d "$T/qf_flood" -Q 4000 -l 10 -t 1 -T 1 --json > "$T/flood.json" 2>/dev/null
FS=$(sf store.ingest.fill_stalled_windows)
[ "${FS:-0}" -ge 1 ] && grep -q 'the fill of the store made no progress' "$T/a.log" && pass "the flood stalled the fill: counted (store.ingest.fill_stalled_windows $FS) and said ($(grep -c 'made no progress' "$T/a.log") lines)" \
    || fail "no stall seen: store.ingest.fill_stalled_windows ${FS:-?}, stored $(sf store.zones.stored); $(grep 'fetch reads in' "$T/a.log" | tail -1)"
FF=$(sf store.ingest.fill_failed_windows); FT=$(sf store.ingest.fetch_timeouts)
[ "${FT:-0}" -ge 1 ] && pass "bodies waited behind the flood until they expired (store.ingest.fetch_timeouts $FT)" || fail "no fetch expired (store.ingest.fetch_timeouts ${FT:-?}): the case below is not tested"
[ "${FF:-x}" = 0 ] && grep -q 'made no progress.*the queries take the loader first' "$T/a.log" && ! grep -q 'made no progress.*reads of the database failed' "$T/a.log" \
    && pass "the stall is said to be the queries' although bodies expired (store.ingest.fill_failed_windows 0: no read of the database failed)" \
    || fail "the stall is not told apart: store.ingest.fill_failed_windows ${FF:-?}, fetch_timeouts ${FT:-?}; $(grep 'made no progress' "$T/a.log" | tail -1)"
waitfor 30 grep -q 'the fill of the store goes on' "$T/a.log" && pass "the NOTICE that the fill goes on" || fail "no NOTICE that the fill goes on"
waitfor "$MAXS" stored_all && pass "the fill went on to the end: the store holds all $NZ zones" || { fail "the fill did not end: $(sf store.zones.stored) of $NZ zones"; store_diag; }
stop_srv
# 0.8: the same with the share of the fill (a small read every 200 ms whatever queries wait): it goes on while the flood lasts
printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=20; export KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$T/karidns-dbloader.real" > "$T/karidns-dbloader"
rm -rf "$T/store"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
./dnsqps -s 127.0.0.1 -p "$PA" -d "$T/qf_flood" -Q 4000 -l 10 -t 1 -T 1 --json > "$T/flood2.json" 2>/dev/null & FP=$!
sleep 3; S1=$(sf store.zones.stored); sleep 5; S2=$(sf store.zones.stored)
wait $FP
[ "${S2:-0}" -gt "${S1:-0}" ] && pass "with its share the fill goes on under the flood (zones stored in 5 s: $((S2 - S1)))" || fail "the fill stands under the flood although it has a share: ${S1:-?} -> ${S2:-?}"
stop_srv
printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=%s; export KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$DELAY" "$T/karidns-dbloader.real" > "$T/karidns-dbloader"
;; esac

case " $PHASES " in *" 4 "*)
# (review #279, A, B) the fill's own reads fail (the test loader answers every request of the fill with a read error, KARIDNS_TEST_FILL_FAIL=1): a window without progress is counted as
# failed and said so, not blamed on queries (there are none)
echo "== the fill's reads of the database fail"
printf '#!/bin/sh\nKARIDNS_TEST_FILL_FAIL=1; KARIDNS_TEST_FETCH_DELAY_MS=200; export KARIDNS_TEST_FILL_FAIL KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$T/karidns-dbloader.real" > "$T/karidns-dbloader"   # (200 ms a read: the failing reads go on over several windows, not all in the first)
rm -rf "$T/store"
conf "$T/db/z.db" "loader-threads 2; store \"$T/store\"; memory-limit 4g;"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 30 sh -c "[ \"\$($KA store -k 2>/dev/null | sed -n 's/^store.ingest.fill_failed_windows=//p')\" -ge 1 ] 2>/dev/null" \
    && grep -q 'made no progress.*reads of the database failed' "$T/a.log" \
    && pass "a fill whose reads fail is counted as failed and said so (store.ingest.fill_failed_windows $(sf store.ingest.fill_failed_windows))" \
    || fail "the failed fill is not told: fill_failed_windows $(sf store.ingest.fill_failed_windows), fill_stalled_windows $(sf store.ingest.fill_stalled_windows); $(grep 'made no progress' "$T/a.log" | tail -1)"
[ "$(sf store.ingest.fill_stalled_windows)" = 0 ] && ! grep -q 'made no progress.*the queries take the loader first' "$T/a.log" \
    && pass "and not as a stall of the queries (store.ingest.fill_stalled_windows 0)" || fail "the failed fill was blamed on queries: fill_stalled_windows $(sf store.ingest.fill_stalled_windows)"
stop_srv
printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=%s; export KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$DELAY" "$T/karidns-dbloader.real" > "$T/karidns-dbloader"
;; esac

case " $PHASES " in *" 2 "*)
echo "== a database that cannot be read"
mkdir "$T/db2"
sh tests/db/gen_sqlite3_zones.sh "$T/db2/s.db" 5 11 > "$T/gen2.log" 2>&1 || { echo "gen failed"; cat "$T/gen2.log"; exit 1; }
sqlite3 "$T/db2/s.db" "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains WHERE name = 'z4.test'"
chown -R nobody "$T/db2"; chmod 700 "$T/db2"; chmod 600 "$T/db2/s.db"*
conf "$T/db2/s.db" "store none; transfer-fetch-timeout 2000;"
start_srv
waitfor 60 ctl_up || fail "the control channel did not answer"
waitfor 60 sh -c "./dag @127.0.0.1 -p $PA www.z3.test A +short +nohexdump +time=1 +tries=1 2>/dev/null | grep -q ." && pass "the zones are served" || fail "z3.test is not served"
$KA evict z3.test > /dev/null 2>&1 && $KA evict z4.test > /dev/null 2>&1 && pass "z3.test and z4.test are out of memory" || fail "karictl evict: $($KA evict z3.test 2>&1)"
mv "$T/db2" "$T/db2.gone"
D0=$(sf store.park.drop.failed); D0=${D0:-0}
# NB queries at once (in one window of the WARNING, 2 s): none is answered, and the log has a line a window, not a line a query
NB=20
DPIDS=""
k=0; while [ $k -lt $NB ]; do
    ( ./dag @127.0.0.1 -p "$PA" www.z3.test A +nohexdump +time=1 +tries=1 > "$T/q2.$k.out" 2>&1; echo $? > "$T/q2.$k.rc" ) &
    DPIDS="$DPIDS $!"
    k=$((k + 1))
done
for p in $DPIDS; do wait "$p"; done          # (not a bare wait: the server is a child of this shell too)
NOANS=0
k=0; while [ $k -lt $NB ]; do
    if [ "$(cat "$T/q2.$k.rc")" = 9 ]; then NOANS=$((NOANS + 1)); else echo "  an answer: $(grep -E 'status:|EDE' "$T/q2.$k.out" | head -2 | tr '\n' ' ')"; fi
    k=$((k + 1))
done
[ "$NOANS" = "$NB" ] && pass "an ordinary query for a zone the database cannot give is not answered ($NOANS of $NB; dag exit 9)" || fail "$((NB - NOANS)) of $NB queries were answered"
waitfor 10 sh -c "[ \"\$($KA store -k 2>/dev/null | sed -n 's/^store.park.drop.failed=//p')\" -gt $D0 ] 2>/dev/null" && pass "the drops are counted (store.park.drop.failed $D0 -> $(sf store.park.drop.failed))" || fail "store.park.drop.failed stays $(sf store.park.drop.failed); $($KA dbstatus 2>/dev/null | grep -E '^fetchq' | sed 's/ hist=.*//')"
waitfor 15 grep -q 'queries were not answered in the last' "$T/a.log" && pass "the WARNING of the window: $(grep 'queries were not answered in the last' "$T/a.log" | head -1 | sed 's/.*\[DB\] //' | cut -c1-200)" || fail "no WARNING about the queries that were not answered"
NW=$(grep -c 'queries were not answered in the last' "$T/a.log")
NF=$(grep -c 'fetch of zone .* failed' "$T/a.log")
[ "$NW" -le 2 ] && [ "$NF" -le 2 ] && pass "a line a window, not a line a query ($NB queries: $NW lines of the window, $NF of a failed fetch)" || fail "$NB queries: $NW lines of the window, $NF of a failed fetch"
./dag @127.0.0.1 -p "$PA" z4.test AXFR +nohexdump +time=5 +tries=1 > "$T/x.out" 2>&1
# (dag prints "; Transfer failed." for an error rcode of a transfer, as dig does; the server says which: SERVFAIL, Not Ready = EDE 14 of RFC 8914 4.15, axfr_send_error())
grep -q 'Transfer failed' "$T/x.out" && waitfor 5 grep -q 'AXFR request failed: the zone data could not be read in time (SERVFAIL, Not Ready)' "$T/a.log" \
    && pass "an AXFR of a zone that is out of memory gets SERVFAIL + EDE 14 when the database cannot give it (a transfer is not an ordinary query)" \
    || { fail "AXFR of z4.test:"; sed 's/^/    /' "$T/x.out" | head -15; grep -i 'axfr' "$T/a.log" | tail -3; }
# options { not-ready-answer servfail; } (W6, reloadable): the same query gets SERVFAIL + EDE 14, as BIND
conf "$T/db2/s.db" "store none; transfer-fetch-timeout 2000;" "not-ready-answer servfail;"
$KA reload > /dev/null 2>&1
ok=0
for i in 1 2 3 4 5 6 7 8 9 10; do
    ./dag @127.0.0.1 -p "$PA" www.z3.test A +nohexdump +time=3 +tries=1 > "$T/q3.out" 2>&1
    grep -q 'status: SERVFAIL' "$T/q3.out" && { ok=1; break; }
    sleep 0.3                                      # (a bounded wait for the reload to be published)
done
[ "$ok" = 1 ] && grep -q 'EDE: 14' "$T/q3.out" && pass "not-ready-answer servfail: the query gets SERVFAIL + EDE 14" || { fail "not-ready-answer servfail:"; grep -E 'status:|EDE|reached' "$T/q3.out" | sed 's/^/    /'; }
conf "$T/db2/s.db" "store none; transfer-fetch-timeout 2000;"
$KA reload > /dev/null 2>&1
mv "$T/db2.gone" "$T/db2"
waitfor 30 sh -c "./dag @127.0.0.1 -p $PA www.z3.test A +short +nohexdump +time=1 +tries=1 2>/dev/null | grep -q ." && pass "the database is back: the zone is answered" || fail "the zone is not answered after the database came back"
waitfor 15 grep -q 'the database is read again' "$T/a.log" && pass "the NOTICE that the database is read again" || fail "no NOTICE that the database is read again"
stop_srv
;; esac

echo
echo "run_db_firstfill_latency_test: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
