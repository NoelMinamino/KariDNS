#!/bin/sh
# ==============================================================================
# run_dag_replay_diff_test.sh
#
# Integration test for dag DNS Replay and Differential Testing engine.
# Tests text query file replay, differential comparison across two servers,
# order-independent RRset comparison, --ignore-ttl, --stop-after, --output-diff,
# and positive detection of DIFF_GLUE_MISSING, DIFF_CNAME_CHAIN, DIFF_DNSSEC_*.
# ==============================================================================

. "$(dirname "$0")/lib_proc.sh"
set -e

# Comparison mode exit status: 1 when a mismatch or a pair that could not be compared was found, 0 otherwise.
check_replay_rc() {
    _name="$1"; _out="$2"; _rc="$3"
    _mm=$(printf '%s\n' "$_out" | sed -n -e 's/.*"mismatched_queries": \([0-9]*\).*/\1/p' \
                                      -e 's/.*Mismatched responses: \([0-9]*\).*/\1/p' | head -n 1)
    if [ -z "$_mm" ]; then
        echo "FAIL: $_name: no mismatch count in the report"
        exit 1
    fi
    _ic=$(printf '%s\n' "$_out" | sed -n -e 's/.*"incomparable": { "total": \([0-9]*\).*/\1/p' \
                                      -e 's/.*Incomparable pairs: \([0-9]*\).*/\1/p' | head -n 1)
    if [ -z "$_ic" ]; then
        echo "FAIL: $_name: no incomparable count in the report"
        exit 1
    fi
    if [ "$_mm" -gt 0 ] || [ "$_ic" -gt 0 ]; then _want=1; else _want=0; fi
    if [ "$_rc" -ne "$_want" ]; then
        echo "FAIL: $_name: exit status $_rc, expected $_want (mismatched=$_mm incomparable=$_ic)"
        exit 1
    fi
    echo "  PASS: $_name exit status $_rc (mismatched=$_mm incomparable=$_ic)"
}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$BASE_DIR"

PORT1=${KARIDNS_REPLAY_PORT1:-$(kari_port 0 $((28000 + $$ % 1000)))}
PORT2=$((PORT1 + 1))

TMP_DIR="$(mktemp -d /tmp/karidns_replay_test.XXXXXX)"
CONF1="$TMP_DIR/server1.conf"
CONF2="$TMP_DIR/server2.conf"
ZONE1="$TMP_DIR/server1.zone"
ZONE2="$TMP_DIR/server2.zone"
QUERY_FILE="$TMP_DIR/queries.txt"
PID1=""
PID2=""
LOG1="$TMP_DIR/server1.log"
LOG2="$TMP_DIR/server2.log"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    [ -n "$PID1" ] && kill "$PID1" 2>/dev/null || true
    [ -n "$PID2" ] && kill "$PID2" 2>/dev/null || true
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

USER_OPT=""
if [ "$(id -u)" = "0" ]; then
    USER_OPT="user \"nobody\"; group \"nobody\";"
fi

echo "=== Running dag DNS Replay & Differential Testing Suite ==="

# Build binaries
[ -x ./karidns ] || {
    echo "[+] Building karidns..."
    kari_make karidns
}
[ -x ./dag ] || {
    echo "[+] Building dag..."
    kari_make dag
}

# 1. Prepare Zones
# Zone 1
cat << 'EOF' > "$ZONE1"
$ORIGIN example.com.
$TTL 300
@       IN  SOA ns1.example.com. hostmaster.example.com. ( 2026091101 3600 900 1209600 300 )
        IN  NS  ns1.example.com.
ns1     IN  A   127.0.0.1
match1  IN  A   192.0.2.1
match2  IN  A   192.0.2.2
differ  IN  A   192.0.2.10

; Shuffled RRset test
round   IN  A   192.0.2.1
round   IN  A   192.0.2.2

; TTL difference test
ttltest 300 IN A 192.0.2.50

; Delegation and Glue
sub     IN  NS  ns.sub.example.com.
ns.sub  IN  A   192.0.2.77

; CNAME Chain test
cnamechain IN CNAME target1.example.com.
target1    IN A     192.0.2.88

; DNSSEC records
sec     300 IN A     192.0.2.90
sec     300 IN RRSIG A 13 3 300 20300101000000 20260101000000 12345 example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
sec     300 IN NSEC  next.example.com. A RRSIG NSEC
EOF

# Zone 2 (differing records)
cat << 'EOF' > "$ZONE2"
$ORIGIN example.com.
$TTL 300
@       IN  SOA ns1.example.com. hostmaster.example.com. ( 2026091101 3600 900 1209600 300 )
        IN  NS  ns1.example.com.
ns1     IN  A   127.0.0.1
match1  IN  A   192.0.2.1
match2  IN  A   192.0.2.2
differ  IN  A   192.0.2.99

; Shuffled RRset test (order reversed)
round   IN  A   192.0.2.2
round   IN  A   192.0.2.1

; TTL difference test (600 vs 300)
ttltest 600 IN A 192.0.2.50

; Delegation missing glue
sub     IN  NS  ns.sub.example.com.

; CNAME Chain test (different target)
cnamechain IN CNAME target2.example.com.
target2    IN A     192.0.2.89

; DNSSEC test (missing RRSIG and NSEC)
sec     300 IN A     192.0.2.90
EOF

# 2. Prepare Configs
cat << EOF > "$CONF1"
options {
    port $PORT1;
    bind-address { 127.0.0.1; };
    $USER_OPT
};
zone "example.com" {
    type primary;
    file "$ZONE1";
};
EOF

cat << EOF > "$CONF2"
options {
    port $PORT2;
    bind-address { 127.0.0.1; };
    $USER_OPT
};
zone "example.com" {
    type primary;
    file "$ZONE2";
};
EOF

# 3. Prepare Query File
cat << 'EOF' > "$QUERY_FILE"
match1.example.com A
match2.example.com A
differ.example.com A
EOF

chmod 755 "$TMP_DIR"
chmod 644 "$CONF1" "$CONF2" "$ZONE1" "$ZONE2" "$QUERY_FILE"

# 4. Start Servers
echo "[+] Starting Server 1 on 127.0.0.1:$PORT1..."
./karidns -f -c "$CONF1" > "$LOG1" 2>&1 &
PID1=$!

echo "[+] Starting Server 2 on 127.0.0.1:$PORT2..."
./karidns -f -c "$CONF2" > "$LOG2" 2>&1 &
PID2=$!
kari_wait_tcp_port "$PORT1" || true
kari_wait_tcp_port "$PORT2" || true

if ! kill -0 "$PID1" 2>/dev/null; then
    echo "FAIL: Server 1 failed to start. Log:"
    cat "$LOG1"
    exit 1
fi
if ! kill -0 "$PID2" 2>/dev/null; then
    echo "FAIL: Server 2 failed to start. Log:"
    cat "$LOG2"
    exit 1
fi

# 5. Test 1: Single Server Replay
echo "[+] Test 1: Single server replay..."
OUT1=$(./dag --replay "$QUERY_FILE" --server1 "127.0.0.1:$PORT1")
echo "$OUT1"
if echo "$OUT1" | grep -q "Server 1: 3 responses"; then
    echo "  PASS: Single server replay completed with 3 responses."
else
    echo "FAIL: Expected 3 responses from server 1."
    exit 1
fi

# 6. Test 2: Differential Replay with Text Report
echo "[+] Test 2: Differential replay (text output)..."
RC_OUT2=0
OUT2=$(./dag --replay "$QUERY_FILE" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff) || RC_OUT2=$?
check_replay_rc "OUT2" "$OUT2" "$RC_OUT2"
echo "$OUT2"
if echo "$OUT2" | grep -q "Identical responses: 2" && echo "$OUT2" | grep -q "Mismatched responses: 1"; then
    echo "  PASS: Differential test detected 2 matching and 1 differing response."
else
    echo "FAIL: Differential test mismatch count unexpected."
    exit 1
fi

# 7. Test 3: Differential Replay with JSON Output
echo "[+] Test 3: Differential replay (JSON output)..."
RC_OUT3=0
OUT3=$(./dag --replay "$QUERY_FILE" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output json) || RC_OUT3=$?
check_replay_rc "OUT3" "$OUT3" "$RC_OUT3"
echo "$OUT3"
if echo "$OUT3" | grep -q '"mismatched_queries": 1' && echo "$OUT3" | grep -q '"identical_queries": 2'; then
    echo "  PASS: JSON report accurately reported identical and mismatched query counts."
else
    echo "FAIL: JSON output did not contain expected fields."
    exit 1
fi

# 8. Test 4: Rate Limiting & Max Queries
echo "[+] Test 4: Rate limit and max-queries limit..."
OUT4=$(./dag --replay "$QUERY_FILE" --server1 "127.0.0.1:$PORT1" --rate 50 --workers 2 --max-queries 2)
echo "$OUT4"
if echo "$OUT4" | grep -q "Server 1: 2 responses"; then
    echo "  PASS: Max queries limit (2) correctly enforced."
else
    echo "FAIL: Max queries limit not enforced."
    exit 1
fi

# 9. Test 5: Order-Independent Set Comparison (Shuffled RRset in Answer)
echo "[+] Test 5: Order-independent set comparison..."
Q_SHUFFLE="$TMP_DIR/q_shuffle.txt"
echo "round.example.com A" > "$Q_SHUFFLE"
RC_OUT5=0
OUT5=$(./dag --replay "$Q_SHUFFLE" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output json) || RC_OUT5=$?
check_replay_rc "OUT5" "$OUT5" "$RC_OUT5"
echo "$OUT5"
if echo "$OUT5" | grep -q '"identical_queries": 1' && echo "$OUT5" | grep -q '"mismatched_queries": 0'; then
    echo "  PASS: Shuffled RRset records correctly recognized as identical set."
else
    echo "FAIL: Order-independent comparison failed to match shuffled RRset."
    exit 1
fi

# 10. Test 6: --ignore-ttl flag
echo "[+] Test 6: TTL difference with and without --ignore-ttl..."
Q_TTL="$TMP_DIR/q_ttl.txt"
echo "ttltest.example.com A" > "$Q_TTL"

RC_OUT6_STRICT=0
OUT6_STRICT=$(./dag --replay "$Q_TTL" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output json) || RC_OUT6_STRICT=$?
check_replay_rc "OUT6_STRICT" "$OUT6_STRICT" "$RC_OUT6_STRICT"
echo "$OUT6_STRICT"
if echo "$OUT6_STRICT" | grep -q '"mismatched_queries": 1'; then
    echo "  PASS: Strict mode flagged TTL difference as mismatch."
else
    echo "FAIL: Strict mode missed TTL difference."
    exit 1
fi

RC_OUT6_IGNORE=0
OUT6_IGNORE=$(./dag --replay "$Q_TTL" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --ignore-ttl --output json) || RC_OUT6_IGNORE=$?
check_replay_rc "OUT6_IGNORE" "$OUT6_IGNORE" "$RC_OUT6_IGNORE"
echo "$OUT6_IGNORE"
if echo "$OUT6_IGNORE" | grep -q '"identical_queries": 1' && echo "$OUT6_IGNORE" | grep -q '"mismatched_queries": 0'; then
    echo "  PASS: --ignore-ttl successfully suppressed false positive on TTL difference."
else
    echo "FAIL: --ignore-ttl failed to ignore TTL difference."
    exit 1
fi

# 11. Test 7: Positive Detection of DIFF_GLUE_MISSING
echo "[+] Test 7: Positive detection of missing glue (DIFF_GLUE_MISSING)..."
Q_GLUE="$TMP_DIR/q_glue.txt"
echo "host.sub.example.com A" > "$Q_GLUE"
DIFF_GLUE_LOG="$TMP_DIR/diff_glue.log"
RC_OUT7=0
OUT7=$(./dag --replay "$Q_GLUE" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output-diff "$DIFF_GLUE_LOG" --output json) || RC_OUT7=$?
check_replay_rc "OUT7" "$OUT7" "$RC_OUT7"
echo "$OUT7"
if echo "$OUT7" | grep -q '"glue_missing_diffs": 1'; then
    echo "  PASS: DIFF_GLUE_MISSING counter incremented in JSON output."
else
    echo "FAIL: DIFF_GLUE_MISSING not detected in JSON output."
    exit 1
fi
if grep -q "GLUE_MISSING" "$DIFF_GLUE_LOG"; then
    echo "  PASS: DIFF_GLUE_MISSING present in output-diff file."
else
    echo "FAIL: DIFF_GLUE_MISSING missing from output-diff file."
    exit 1
fi

# 12. Test 8: Positive Detection of DIFF_CNAME_CHAIN
echo "[+] Test 8: Positive detection of CNAME chain differences (DIFF_CNAME_CHAIN)..."
Q_CNAME="$TMP_DIR/q_cname.txt"
echo "cnamechain.example.com A" > "$Q_CNAME"
DIFF_CNAME_LOG="$TMP_DIR/diff_cname.log"
RC_OUT8=0
OUT8=$(./dag --replay "$Q_CNAME" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output-diff "$DIFF_CNAME_LOG" --output json) || RC_OUT8=$?
check_replay_rc "OUT8" "$OUT8" "$RC_OUT8"
echo "$OUT8"
if echo "$OUT8" | grep -q '"cname_chain_diffs": 1'; then
    echo "  PASS: DIFF_CNAME_CHAIN counter incremented in JSON output."
else
    echo "FAIL: DIFF_CNAME_CHAIN not detected in JSON output."
    exit 1
fi
if grep -q "CNAME_CHAIN" "$DIFF_CNAME_LOG"; then
    echo "  PASS: DIFF_CNAME_CHAIN present in output-diff file."
else
    echo "FAIL: DIFF_CNAME_CHAIN missing from output-diff file."
    exit 1
fi

# 13. Test 9: Positive Detection of DIFF_DNSSEC_RRSIG & DIFF_DNSSEC_NSEC
echo "[+] Test 9: Positive detection of DNSSEC RRSIG & NSEC differences..."
Q_SEC="$TMP_DIR/q_sec.txt"
cat << 'EOF' > "$Q_SEC"
sec.example.com A +dnssec
sec.example.com TXT +dnssec
EOF
DIFF_SEC_LOG="$TMP_DIR/diff_sec.log"
RC_OUT9=0
OUT9=$(./dag --replay "$Q_SEC" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output-diff "$DIFF_SEC_LOG" --output json) || RC_OUT9=$?
check_replay_rc "OUT9" "$OUT9" "$RC_OUT9"
echo "$OUT9"
if echo "$OUT9" | grep -q '"dnssec_rrsig_diffs": 1' && echo "$OUT9" | grep -q '"dnssec_nsec_diffs": 1'; then
    echo "  PASS: DIFF_DNSSEC_RRSIG and DIFF_DNSSEC_NSEC counters incremented in JSON output."
else
    echo "FAIL: DNSSEC RRSIG or NSEC difference not detected in JSON output."
    exit 1
fi
if grep -q "DNSSEC_RRSIG" "$DIFF_SEC_LOG" && grep -q "DNSSEC_NSEC" "$DIFF_SEC_LOG"; then
    echo "  PASS: DNSSEC_RRSIG and DNSSEC_NSEC present in output-diff file."
else
    echo "FAIL: DNSSEC flags missing from output-diff file."
    exit 1
fi

# 14. Test 10: --stop-after flag
echo "[+] Test 10: --stop-after early termination..."
Q_STOP="$TMP_DIR/q_stop.txt"
cat << 'EOF' > "$Q_STOP"
differ.example.com A
cnamechain.example.com A
sec.example.com A
EOF
RC_OUT10=0
OUT10=$(./dag --replay "$Q_STOP" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --stop-after 1 --output json) || RC_OUT10=$?
check_replay_rc "OUT10" "$OUT10" "$RC_OUT10"
echo "$OUT10"
if echo "$OUT10" | grep -q '"mismatched_queries": 1'; then
    echo "  PASS: --stop-after 1 terminated after recording exactly 1 mismatch."
else
    echo "FAIL: --stop-after 1 did not limit mismatches to 1."
    exit 1
fi

# Test 10b: --stop-after with a query file longer than the replay queue (1024 entries) must not hang
# (the producer was blocked on a full queue and never woken when the workers stopped).
echo "[+] Test 10b: --stop-after with a long text query file..."
# The two servers answer slowly with different addresses, so the first difference is found while the queue is full.
SLOW_PL="$TMP_DIR/slow_udp.pl"
cat << 'PL_EOF' > "$SLOW_PL"
use strict;
use warnings;
use IO::Socket::INET;
my ($port, $ip, $delay) = @ARGV;
my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'udp') or die "bind: $!";
print STDERR "ready\n";
while (1) {
    my $buf;
    $s->recv($buf, 512) or next;
    next if length($buf) < 17;
    select(undef, undef, undef, $delay);
    my $off = 12;
    $off += ord(substr($buf, $off, 1)) + 1 while ord(substr($buf, $off, 1));
    my $q = substr($buf, 12, $off + 5 - 12);
    my $resp = substr($buf, 0, 2) . pack("nnnnn", 0x8400, 1, 1, 0, 0) . $q . "\xc0\x0c" . pack("nnNn", 1, 1, 60, 4) . pack("C4", split(/\./, $ip));
    $s->send($resp);
}
PL_EOF
PORT3=$((PORT1 + 2))
PORT4=$((PORT1 + 3))
perl "$SLOW_PL" "$PORT3" 192.0.2.1 0.02 2> "$TMP_DIR/slow1.log" &
SLOW_PID1=$!
perl "$SLOW_PL" "$PORT4" 192.0.2.2 0.02 2> "$TMP_DIR/slow2.log" &
SLOW_PID2=$!
kari_wait_log "$TMP_DIR/slow1.log" ready 10 || { echo "FAIL: slow mock server 1 did not start"; exit 1; }
kari_wait_log "$TMP_DIR/slow2.log" ready 10 || { echo "FAIL: slow mock server 2 did not start"; exit 1; }
Q_STOP_LONG="$TMP_DIR/q_stop_long.txt"
awk 'BEGIN { for (i = 0; i < 4000; i++) print "differ.example.com A" }' > "$Q_STOP_LONG"
./dag --replay "$Q_STOP_LONG" --server1 "127.0.0.1:$PORT3" --server2 "127.0.0.1:$PORT4" --diff --stop-after 1 --output json > "$TMP_DIR/out10b.json" 2>&1 &
PID10B=$!
WAITED=0
while kill -0 "$PID10B" 2>/dev/null && [ "$WAITED" -lt 30 ]; do
    sleep 1
    WAITED=$((WAITED + 1))
done
kill "$SLOW_PID1" "$SLOW_PID2" 2>/dev/null || true
if kill -0 "$PID10B" 2>/dev/null; then
    kill -9 "$PID10B" 2>/dev/null || true
    wait "$PID10B" 2>/dev/null || true
    echo "FAIL: --stop-after hung with a query file longer than the replay queue."
    exit 1
fi
wait "$PID10B" 2>/dev/null || true
echo "  PASS: --stop-after 1 returned with a 4000-line query file."

# 15. Test 11: Protocol reproduction (TCP vs UDP in text and dnstap replay)
echo "[+] Test 11: Replay protocol reproduction (TCP vs UDP)..."
Q_PROTO="$TMP_DIR/q_proto.txt"
cat << 'EOF' > "$Q_PROTO"
sec.example.com A
sec.example.com A +tcp
EOF
RC_OUT11_TEXT=0
OUT11_TEXT=$(./dag --replay "$Q_PROTO" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output json) || RC_OUT11_TEXT=$?
check_replay_rc "OUT11_TEXT" "$OUT11_TEXT" "$RC_OUT11_TEXT"
echo "$OUT11_TEXT"
if echo "$OUT11_TEXT" | grep -q '"total_queries": 2' && echo "$OUT11_TEXT" | grep -q '"identical_queries": 2'; then
    echo "  PASS: Text query replay with +tcp reproduced successfully."
else
    echo "FAIL: Text query replay with +tcp failed."
    exit 1
fi

# Create synthetic dnstap Frame Streams file with 1 UDP and 1 TCP query
DNSTAP_FILE="$TMP_DIR/test_traffic.dnstap"
perl -e '
use strict;
my $wire = pack("n", 0x1234) . "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03sec\x07example\x03com\x00\x00\x01\x00\x01";
my $ct = "protobuf:dnstap.Dnstap";
my $start_p = pack("NNN", 2, 1, length($ct)) . $ct;
open(my $fh, ">:raw", $ARGV[0]) or die $!;
print $fh pack("NN", 0, length($start_p)) . $start_p;

for my $proto (1, 2) { # 1 = UDP, 2 = TCP
    my $msg = "\x08\x01" . pack("C*", 0x18, $proto) . "\x52" . pack("C", length($wire)) . $wire;
    my $dnstap = "\x72" . pack("C", length($msg)) . $msg;
    print $fh pack("N", length($dnstap)) . $dnstap;
}
close($fh);
' "$DNSTAP_FILE"

RC_OUT11_DNSTAP=0
OUT11_DNSTAP=$(./dag --replay "$DNSTAP_FILE" --server1 "127.0.0.1:$PORT1" --server2 "127.0.0.1:$PORT2" --diff --output json) || RC_OUT11_DNSTAP=$?
check_replay_rc "OUT11_DNSTAP" "$OUT11_DNSTAP" "$RC_OUT11_DNSTAP"
echo "$OUT11_DNSTAP"
if echo "$OUT11_DNSTAP" | grep -q '"total_queries": 2' && echo "$OUT11_DNSTAP" | grep -q '"identical_queries": 2'; then
    echo "  PASS: dnstap Frame Streams replay preserved and reproduced UDP and TCP transports."
else
    echo "FAIL: dnstap Frame Streams replay protocol reproduction failed."
    exit 1
fi

# 16. Test 12: two servers that do not answer are not "identical" (the slow mock servers of test 10b are gone: nothing listens there)
echo "[+] Test 12: no answer from either server..."
wait "$SLOW_PID1" "$SLOW_PID2" 2>/dev/null || true
echo "sec.example.com A" > "$TMP_DIR/q_silent.txt"
RC_OUT12=0
OUT12=$(./dag --replay "$TMP_DIR/q_silent.txt" --server1 "127.0.0.1:$PORT3" --server2 "127.0.0.1:$PORT4" --timeout-ms 500 --output json) || RC_OUT12=$?
check_replay_rc "OUT12" "$OUT12" "$RC_OUT12"
if [ "$RC_OUT12" -eq 1 ] && echo "$OUT12" | grep -q '"compared": 0,' && echo "$OUT12" | grep -q '"no_answer": 1,'; then
    echo "  PASS: the pair is incomparable, exit status 1."
else
    echo "FAIL: no answer from either server: exit $RC_OUT12: $OUT12"
    exit 1
fi

echo "=== All dag DNS Replay & Differential Tests Passed! ==="
