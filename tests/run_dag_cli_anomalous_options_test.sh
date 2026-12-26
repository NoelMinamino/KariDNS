#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
set -e

# ==============================================================================
# KariDNS dag(1) CLI Anomalous Options & Transport Resilience Test Suite
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -x "$ROOT_DIR/dag" ]; then
    echo "=== Building dag with make ==="
    [ -x "$ROOT_DIR/dag" ] || kari_make -C "$ROOT_DIR" dag
fi

DAG="${1:-${DAG:-$ROOT_DIR/dag}}"

if [ ! -x "$DAG" ]; then
    echo "Error: dag binary not found at $DAG"
    exit 1
fi

TMP_DIR="/tmp/karidns_dag_anom_test_$$"
mkdir -p "$TMP_DIR"
PORT=$(kari_port 0 $((23000 + $$ % 8000)))
TCP_PORT=$(kari_port 100 $((31000 + $$ % 8000)))

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    [ -n "$SRV_PID" ] && kill -9 "$SRV_PID" 2>/dev/null || true
    [ -n "$MOCK_TCP_PID" ] && kill -9 "$MOCK_TCP_PID" 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

FAILED=0
TEST_COUNT=0

run_expect_fail() {
    TEST_COUNT=$((TEST_COUNT + 1))
    local desc="$1"
    shift
    echo -n "Test $TEST_COUNT: $desc ... "
    if "$DAG" "$@" > "$TMP_DIR/out.txt" 2>&1; then
        echo "FAIL (expected error exit code but got 0)"
        FAILED=$((FAILED + 1))
    else
        echo "OK (safely rejected)"
    fi
}

run_expect_ok() {
    TEST_COUNT=$((TEST_COUNT + 1))
    local desc="$1"
    shift
    echo -n "Test $TEST_COUNT: $desc ... "
    if "$DAG" "$@" > "$TMP_DIR/out.txt" 2>&1; then
        echo "OK"
    else
        echo "FAIL (expected success but failed)"
        cat "$TMP_DIR/out.txt" >&2
        FAILED=$((FAILED + 1))
    fi
}

echo "=== 1. Testing Invalid / Missing / Boundary CLI Options ==="

# 1. Non-existent option
run_expect_fail "Reject non-existent +badoption" @127.0.0.1 -p $PORT example.com A +badoption_xyz_123

# 2. Missing values on options requiring values
run_expect_fail "Reject +subnet= without value" @127.0.0.1 -p $PORT example.com A +subnet=
run_expect_fail "Reject +timeout= without value" @127.0.0.1 -p $PORT example.com A +timeout=
run_expect_fail "Reject +tries= without value" @127.0.0.1 -p $PORT example.com A +tries=
run_expect_fail "Reject +retry= without value" @127.0.0.1 -p $PORT example.com A +retry=
run_expect_fail "Reject +tcp-mss= without value" @127.0.0.1 -p $PORT example.com A +tcp-mss=
run_expect_fail "Reject +tcp-window= without value" @127.0.0.1 -p $PORT example.com A +tcp-window=
run_expect_fail "Reject +qid= without value" @127.0.0.1 -p $PORT example.com A +qid=

# 3. Invalid subnet syntax
run_expect_fail "Reject +subnet with invalid IPv4 octets" @127.0.0.1 -p $PORT example.com A +subnet=999.999.999.999/24
run_expect_fail "Reject +subnet with invalid IPv4 prefix > 32" @127.0.0.1 -p $PORT example.com A +subnet=192.0.2.1/33
run_expect_fail "Reject +subnet with invalid IPv6 prefix > 128" @127.0.0.1 -p $PORT example.com A +subnet=2001:db8::1/129
run_expect_fail "Reject +subnet with arbitrary non-IP string" @127.0.0.1 -p $PORT example.com A +subnet=not_an_ip_address/24
run_expect_fail "Reject +subnet with missing mask" @127.0.0.1 -p $PORT example.com A +subnet=192.0.2.1

# 4. Invalid numeric formats
run_expect_fail "Reject non-numeric +timeout=abc" @127.0.0.1 -p $PORT example.com A +timeout=abc
run_expect_fail "Reject negative +bufsize=-100" @127.0.0.1 -p $PORT example.com A +bufsize=-100
run_expect_fail "Reject non-numeric +port=xyz" @127.0.0.1 -p $PORT example.com A +port=xyz
run_expect_fail "Reject out-of-range port +port=999999" @127.0.0.1 example.com A +port=999999
run_expect_fail "Reject out-of-range port +port=-1" @127.0.0.1 example.com A +port=-1
run_expect_fail "Reject non-numeric +split=xyz" @127.0.0.1 -p $PORT example.com A +split=xyz

# 5. Conflicting TSIG and SIG0 options
run_expect_fail "Reject TSIG and SIG0 specified together" @127.0.0.1 -p $PORT example.com A +tsig=hmac-sha256:testkey:c2Vj +sig0

# 6. Invalid EDNS Option hex format
run_expect_fail "Reject invalid ednsopt hex string" @127.0.0.1 -p $PORT example.com A +ednsopt=65001:ZZZZ_NOT_HEX

# 7. Values dig 9.20 reads as numbers (statuses and words as measured with dig 9.20.31).  Nothing listens on the port: a value
# that is taken ends with 9 (no server), one that is not ends before any query.
# status WANT WORDS ARGS
run_status() {
    TEST_COUNT=$((TEST_COUNT + 1))
    local want="$1" words="$2"
    shift 2
    echo -n "Test $TEST_COUNT: $* ends with $want ... "
    local rc=0
    "$DAG" -r @127.0.0.1 -p $PORT example.com A +tcp +tries=1 +time=1 "$@" > "$TMP_DIR/out.txt" 2>&1 || rc=$?
    if [ "$rc" -eq "$want" ] && grep -q -- "$words" "$TMP_DIR/out.txt"; then
        echo "OK"
    else
        echo "FAIL (status $rc, wanted $want and '$words')"
        cat "$TMP_DIR/out.txt" >&2
        FAILED=$((FAILED + 1))
    fi
}
for a in +time=65536:timeout +time=-1:timeout +time=x:timeout +time=1x:timeout +ti=+1:timeout +tries=x:tries +tries=4294967296:tries \
         +retry=4294967295:retries +ndots=65536:ndots "+bufsize=65536:buffer size" "+bufsize=-100:buffer size" +edns=256:edns \
         +ednsflags=65536:ednsflags +padding=513:padding +split=1024:split +qid=65536:qid +opcode=16:opcode +opcode=RESERVED4:opcode \
         +fuzztime=4294967296:fuzztime; do
    run_status 10 "Couldn't parse ${a#*:}" "${a%%:*}"
done
run_status 10 "ednsopt no code point" +ednsopt
run_status 10 "ednsopt no code point" +ednsopt=
for o in +time +tries +retry +ndots +qid +opcode; do run_status 1 "Invalid option: $o" "$o="; done
run_status 1 "Couldn't parse port number" -p x
run_status 1 "Couldn't parse port number" -p 65536
run_status 1 "Couldn't parse port number" -b "127.0.0.1#65536"
run_status 1 "Couldn't parse serial number" IXFR=x
run_status 1 "Couldn't parse serial number" -t ixfr=-1
run_status 1 "bad edns code point: 65536" +ednsopt=65536
run_status 1 "bad hex encoding" +ednsopt=65001:abc
for o in +time=65535 +tries=4294967295 +retry=4294967294 +split= +fuzztime= +edns= +ednsflags=0x10 +padding= +opcode=reserved3 \
         +ednsopt=65001: ; do
    run_status 9 "no servers could be reached" "$o" +tries=1   # (the last +tries counts)
done
run_status 9 "udp: 1232" +bufsize= +qr
run_status 9 "; NSID" +ednsopt=nsid +qr

if command -v perl >/dev/null 2>&1; then
    echo "=== 2. Testing YAML Output Escaping of Special Characters ==="
    
    # Mock DNS UDP server that returns TXT records with special characters (quotes, backslashes, tabs, nulls)
    cat <<'PL_EOF' > "$TMP_DIR/mock_special_chars_server.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0];
socket(my $srv, PF_INET, SOCK_DGRAM, getprotobyname("udp")) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, INADDR_ANY)) or die "bind: $!";

while (1) {
    my $client_addr = recv($srv, my $query, 4096, 0);
    next unless $client_addr && length($query) >= 12;
    my $qid = substr($query, 0, 2);

    # Build response with TXT records containing special characters
    # Header: QR=1, AA=1, ANCOUNT=2
    my $resp = $qid . pack("nnnnn", 0x8500, 1, 2, 0, 0);
    # Question: txt-spec.example.com IN TXT (16)
    $resp .= "\x08txt-spec\x07example\x03com\x00" . pack("nn", 16, 1);

    # Answer 1: TXT "double \"quote\" and \\backslash\\"
    my $txt1_val = "double \"quote\" and \\backslash\\";
    my $txt1_rdata = chr(length($txt1_val)) . $txt1_val;
    $resp .= "\xc0\x0c" . pack("nnNn", 16, 1, 300, length($txt1_rdata)) . $txt1_rdata;

    # Answer 2: TXT "tab\tnewline\ncolon: end"
    my $txt2_val = "tab\tnewline\ncolon: end";
    my $txt2_rdata = chr(length($txt2_val)) . $txt2_val;
    $resp .= "\xc0\x0c" . pack("nnNn", 16, 1, 300, length($txt2_rdata)) . $txt2_rdata;

    send($srv, $resp, 0, $client_addr);
}
PL_EOF

    perl "$TMP_DIR/mock_special_chars_server.pl" "$PORT" &
    SRV_PID=$!
    kari_wait_port "$PORT" || true

    run_expect_ok "Query special characters TXT with +yaml" @127.0.0.1 -p $PORT txt-spec.example.com TXT +yaml

    # Verify YAML is well-formed
    cat <<'PL_EOF' > "$TMP_DIR/verify_yaml.pl"
use strict;
use warnings;

my $file = $ARGV[0];
open(my $fh, "<", $file) or die "Cannot open $file: $!";
my $content = do { local $/; <$fh> };
close($fh);

if ($content =~ /status:\s*"?NOERROR"?/i && $content =~ /ANSWER_SECTION:/) {
    print "YAML output verified successfully.\n";
    exit 0;
} else {
    print "YAML verification failed on content:\n$content\n";
    exit 1;
}
PL_EOF

    TEST_COUNT=$((TEST_COUNT + 1))
    echo -n "Test $TEST_COUNT: Validate generated YAML format structure ... "
    if perl "$TMP_DIR/verify_yaml.pl" "$TMP_DIR/out.txt" >/dev/null 2>&1; then
        echo "OK"
    else
        echo "FAIL"
        FAILED=$((FAILED + 1))
    fi

    kill -9 "$SRV_PID" 2>/dev/null || true
    SRV_PID=""

    echo "=== 3. Testing Transport Error Handling (Timeouts & ID Mismatch) ==="
    
    # 1. Non-responsive server timeout
    DEAD_PORT=$(kari_port 200 $((36000 + $$ % 5000)))
    run_expect_fail "Timeout gracefully against non-responsive UDP server" @127.0.0.1 -p $DEAD_PORT example.com A +timeout=1 +tries=1

    # 2. Mock server sending TXID mismatch
    cat <<'PL_EOF' > "$TMP_DIR/mock_txid_mismatch_server.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0];
socket(my $srv, PF_INET, SOCK_DGRAM, getprotobyname("udp")) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, INADDR_ANY)) or die "bind: $!";

while (1) {
    my $client_addr = recv($srv, my $query, 4096, 0);
    next unless $client_addr && length($query) >= 12;
    # Send response with bad TXID (0xFFFF)
    my $bad_resp = pack("n", 0xFFFF) . pack("nnnnn", 0x8500, 1, 0, 0, 0);
    $bad_resp .= "\x07example\x03com\x00" . pack("nn", 1, 1);
    send($srv, $bad_resp, 0, $client_addr);
}
PL_EOF

    MISMATCH_PORT=$(kari_port 300 $((38000 + $$ % 5000)))
    perl "$TMP_DIR/mock_txid_mismatch_server.pl" "$MISMATCH_PORT" &
    SRV_PID=$!
    kari_wait_port "$MISMATCH_PORT" || true

    run_expect_fail "Discard mismatched TXID packet and timeout safely" @127.0.0.1 -p $MISMATCH_PORT example.com A +timeout=1 +tries=1

    kill -9 "$SRV_PID" 2>/dev/null || true
    SRV_PID=""
fi

echo "=== Summary: $TEST_COUNT tests completed, $FAILED failed ==="
if [ "$FAILED" -gt 0 ]; then
    exit 1
fi
exit 0
