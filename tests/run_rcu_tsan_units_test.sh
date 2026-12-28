#!/bin/sh
# R-25 regression, the unit-test half of tests/run_rcu_tsan_test.sh: the unit tests of the lock-free parts under ThreadSanitizer.
#   test_epoch_rcu-tsan (publish order, grace period, reuse stress); test_zone_dir-tsan (the zone directory, D1a);
#   test_park-tsan, test_db_fetch-tsan, test_park_worker-tsan, test_db_stream-tsan, test_pdns_reader-tsan, test_db_registry-tsan (parked queries,
#   D1a milestone 2; test_park_worker-tsan also the 0.7 work stealing: an owner and two thieves on one socket); test_server_core-tsan (the logger threads and the control thread);
#   test_response_cache-tsan (the entries of the response cache: four threads on a few sets);
#   test_repl_pub-tsan (kd-repl, the thread of the feeds, with reloads, publications and a karidns-ctrl that ends, is replaced or stops reading);
#   test_repl_sub-tsan (kd-repl-in, the thread that takes the zones of other servers, with reloads);
#   test_said_once-tsan (dns_said_once.h: one winner an interval);
#   test_store-tsan (the zone store: its writers, commits, checkpoints, readers and background threads; about 5 minutes, the longest of them);
#   test_child_sup-tsan (the supervisor of the manager's helper programs and the reader of their messages);
#   test_tls-tsan (the manager's side of karidns-tls, the reload the Backend asks for);
#   test_tls_bell-tsan (the link between the Backend and karidns-tls: both sides with their real loops, as threads);
#   test_tls_peer-tsan (the places for connections to primaries and NOTIFY targets: many threads while the link changes);
#   test_tls_client-tsan (karidns-tls in that role, with the threads of the Backend and its servers);
#   test_tls_proxy-tsan (karidns-tls, its Backend and its clients as threads), test_tls_msg-tsan (kd-tls with the asynchronous threads, the ingest thread and the manager), test_update_queue-tsan (the queue of the dynamic updates);
#   test_zone_sign-tsan and karidns-signzone-tsan (the signing threads of the zone signer, docs/karidns-signzone.md --threads: the unit test, and a
#   zone of a few thousand RRsets signed by `karidns-signzone sign --threads 8` and checked by `verify`).
# A test of its own (0.6.2) so that it runs next to the other tests: the servers half stays "serial" (tests/run_all_suite.sh).
# Any ThreadSanitizer report fails the test.  Every binary runs under tests/run_unit_with_watchdog.sh: one that hangs is a FAIL with its thread
# backtraces, not a test that the suite stops at its own time-out.  The limits: UT_TIMEOUT_TSAN (default 900 s) for a unit test (alone on 8 cores
# test_db_fetch-tsan takes 67 s, test_park-tsan 55 s, and they share the CPU with the suite), UT_TIMEOUT_TSAN_SIGN (default 300 s) for a run of
# karidns-signzone-tsan (6 to 10 s alone and also with 8 copies of it on 8 cores), so that a hang of part 1e is reported before the suite's limit.

. "$(dirname "$0")/lib_proc.sh"
set -u

cd "$(dirname "$0")/.." || exit 1

echo "=== R-25 RCU TSan unit tests ==="

# One parallel make (Makefile: tsan-test-bins), as the invoking user (kari_make).
JOBS=$( (sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 2) | head -n 1)
if ! kari_make -j"$JOBS" tsan-test-bins >/dev/null 2>&1; then
    echo "FAIL: could not build the TSan unit tests (make tsan-test-bins)"
    exit 1
fi

WORK="$(mktemp -d /tmp/karidns-rcu-tsan-units.XXXXXX)" || exit 1
trap '[ -n "${KEEP:-}" ] || rm -rf "$WORK"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# tsan_run LIMIT LOG BINARY [ARGS...] : run one TSan binary under the watchdog (LIMIT seconds), its output to LOG; a non-zero exit fails the test
# with the log (for a hang it holds the thread backtraces the watchdog printed).  A "CHECK failed" of the sanitizer runtime is named: in capability
# mode (cap_enter()) the runtime cannot read the process maps (sysctl) that it symbolizes a report with, even one that a suppression then hides,
# and after the CHECK it deadlocks on the symbolizer's lock.  The sanitizer builds therefore do not enter the sandbox (enter_sandbox() of
# tools/admin/karidns_signzone.c).
tsan_run() {
    _lim=$1; _log=$2; shift 2
    TSAN_OPTIONS="halt_on_error=0" sh tests/run_unit_with_watchdog.sh "$_lim" "$@" >"$_log" 2>&1
    _rc=$?
    [ "$_rc" -eq 0 ] && return 0
    if [ "$_rc" -eq 124 ]; then
        echo "FAIL: $1 did not finish within $_lim s (stopped by the watchdog: the thread backtraces are in the log below)"
    else
        echo "FAIL: $1 exited with status $_rc"
    fi
    grep -q "CHECK failed" "$_log" && echo "  the ThreadSanitizer runtime failed a CHECK (in capability mode it cannot read the process maps it symbolizes with)"
    cat "$_log"
    exit 1
}

# run_unit BINARY SUMMARY_PATTERN : run one TSan unit test; an error exit, a hang or a ThreadSanitizer report fails the test
run_unit() {
    tsan_run "${UT_TIMEOUT_TSAN:-900}" "$WORK/$1.log" "./$1"
    if grep -q "WARNING: ThreadSanitizer" "$WORK/$1.log"; then
        echo "FAIL: ThreadSanitizer reports in $1"
        cat "$WORK/$1.log"
        exit 1
    fi
    grep "$2" "$WORK/$1.log"
}

echo "--- part 1: test_epoch_rcu-tsan"
run_unit test_epoch_rcu-tsan "reads="

echo "--- part 1b: test_zone_dir-tsan (the zone directory under concurrent readers, D1a)"
run_unit test_zone_dir-tsan "inconsistencies"

# part 1c (D1a milestone 2): the park table, the wake and fetch rings, workers and the ingest thread; the Backend side of the fetch stream
# with the real ingest thread; a worker parking and answering a UDP query
for t in test_park test_db_fetch test_park_worker test_db_stream test_pdns_reader test_db_registry test_server_core test_xfr_store test_store test_response_cache test_said_once test_child_sup test_tls test_tls_bell test_tls_peer test_tls_client test_tls_proxy test_tls_msg test_update_queue; do
    echo "--- part 1c: ${t}-tsan"
    run_unit "${t}-tsan" "checks,"
done

echo "--- part 1c: test_repl_pub-tsan (the thread of the feeds)"
run_unit test_repl_pub-tsan "all tests passed"
echo "--- part 1c: test_repl_sub-tsan (the thread that takes the zones of other servers)"
run_unit test_repl_sub-tsan "all tests passed"

echo "--- part 1d: test_zone_sign-tsan (the signing threads)"
run_unit test_zone_sign-tsan "PASSED"

echo "--- part 1e: karidns-signzone-tsan sign --threads 8"
SZ="./karidns-signzone-tsan"
SZ_LIM=${UT_TIMEOUT_TSAN_SIGN:-300}
perl -e 'print "\$ORIGIN example.test.\n\$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"; for my $i (1 .. 3000) { printf "h%d IN A 192.0.2.%d\nh%d IN TXT \"t%d\"\n", $i, $i % 250 + 1, $i, $i }' > "$WORK/z.zone"
for f in ksk zsk; do                                   # the key file stem is the last line of the output (standard output and error share the log)
    tsan_run "$SZ_LIM" "$WORK/keygen.$f.log" "$SZ" keygen -a 13 $([ $f = ksk ] && echo "-f KSK") -K "$WORK" example.test
    sed -n 's/^\(Kexample\.test\.+013+[0-9]*\)$/\1/p' "$WORK/keygen.$f.log" | tail -n 1 > "$WORK/$f.stem"
    if [ ! -s "$WORK/$f.stem" ] || grep -q "WARNING: ThreadSanitizer" "$WORK/keygen.$f.log"; then
        echo "FAIL: keygen $f of karidns-signzone-tsan: no key file name, or a ThreadSanitizer report"; cat "$WORK/keygen.$f.log"; exit 1
    fi
done
for k in "$(cat "$WORK/ksk.stem")" "$(cat "$WORK/zsk.stem")"; do grep -v '^;' "$WORK/$k.key" | sed 's/ IN DNSKEY/ 300 IN DNSKEY/' >> "$WORK/z.zone"; done      # the DNSKEY RRset of the zone is the input's
for chain in "" "-3 -"; do
    tag=$(echo "$chain" | tr -d ' -'); tag=${tag:-nsec}
    tsan_run "$SZ_LIM" "$WORK/sign.$tag.log" "$SZ" sign --json -n 8 -x $chain -K "$WORK" -o example.test -f "$WORK/z.$tag.out" "$WORK/z.zone" "$(cat "$WORK/ksk.stem")" "$(cat "$WORK/zsk.stem")"
    if grep -q "WARNING: ThreadSanitizer" "$WORK/sign.$tag.log"; then
        echo "FAIL: ThreadSanitizer reports in karidns-signzone-tsan $chain"; cat "$WORK/sign.$tag.log"; exit 1
    fi
    # "sandbox":"none": the sanitizer build stays out of capability mode, where a report (even one that a suppression hides) hangs instead of being
    # printed.  The signing threads meet one such report, a libthr false positive that race:libthr.so of src/lib/dns_utils.c hides (a thread that
    # starts late gets the recycled per-thread block of a finished one), and more often the more the CPU is shared: a hang only under load.
    if ! grep -q '"verified":true' "$WORK/sign.$tag.log" || ! grep -q '"sandbox":"none"' "$WORK/sign.$tag.log"; then
        echo "FAIL: karidns-signzone-tsan sign $chain: not verified, or the sanitizer build entered the sandbox (\"sandbox\":\"none\" expected)"
        cat "$WORK/sign.$tag.log"; exit 1
    fi
    grep '"verified"' "$WORK/sign.$tag.log"
done

echo "PASS: no ThreadSanitizer report"
exit 0
