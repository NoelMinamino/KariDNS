#!/bin/sh
# ==============================================================================
# run_dag_review_test.sh - dag findings of the tools review of 2026-11-23, against tests/mock_dag_review_server.pl on 127.0.0.1
#
#   T1-M1  +trace / +nssearch / +trace2 with -y: a response that fails TSIG verification is shown but not followed
#   T1-L2  +trace: the NS addresses looked up through @server are those of the NS name only (not every A record of the answer)
#   T2-L1  --replay with tls: a warning without +tls-ca; +tls-ca verifies the certificate and its name (openssl s_server; SKIP without openssl)
#   T2-L2  --replay over UDP takes the answer with the query's ID only; a TCP answer over the buffer is a failure, not compared cut
#   T2-L3  --replay text lines with an empty label or one of 64 octets are skipped with a warning, not sent
#   T2-L4  --replay: a nanosecond pcap is read; a pcapng file is refused before anything is sent
# Bounded waits only.  No real names (.test).  SKIP without perl.
# ==============================================================================
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
cd "$DIR/.." || exit 1
DAG="${DAG:-./dag}"
[ -x "$DAG" ] || { echo "SKIP: no $DAG"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
MOCK="$DIR/mock_dag_review_server.pl"
P1=$(kari_port 0 25731); P2=$(kari_port 1 25732); P3=$(kari_port 2 25733); P4=$(kari_port 3 25734); P5=$(kari_port 4 25735); P6=$(kari_port 5 25736)
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_review.XXXXXX") || exit 1
PIDS=""
cleanup() {
    set +e
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
pass() { echo "ok: $*"; }
start_mock() { # name port mode
    perl "$MOCK" --port "$2" --mode "$3" > "$W/$1.log" 2>&1 &
    PIDS="$PIDS $!"
    kari_wait_log "$W/$1.log" '^ready' 10 || { cat "$W/$1.log"; fail "mock $1 did not start"; }
}
KEY="hmac-sha256:k1.test:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"
Q="+nohexdump +time=10 +tries=1"

# ---------------------------------------------------------------- T1-M1
start_mock ref "$P1" referral
# shellcheck disable=SC2086
"$DAG" +trace +glue -y "$KEY" @127.0.0.1 -p "$P1" www.example.test A $Q > "$W/t1.out" 2>&1
grep -q "Couldn't verify signature: expected a TSIG or SIG(0)" "$W/t1.out" || fail "+trace -y: no verification error: $(head -20 "$W/t1.out")"
grep -q "TSIG verification failed, not following the referral; stopping trace" "$W/t1.out" || fail "+trace -y: the trace did not stop: $(tail -5 "$W/t1.out")"
grep -q "^Q www.example.test" "$W/ref.log" && fail "+trace -y followed the unverified referral (hop queries sent: $(grep -c '^Q www' "$W/ref.log"))"
pass "+trace -y: an unsigned referral is shown and not followed"
# shellcheck disable=SC2086
"$DAG" +nssearch -y "$KEY" @127.0.0.1 -p "$P1" example.test $Q > "$W/t2.out" 2>&1; rc=$?
grep -q "TSIG verification failed, not using the NS records of example.test" "$W/t2.out" && [ "$rc" -eq 1 ] || fail "+nssearch -y: exit $rc: $(tail -5 "$W/t2.out")"
grep -q "^Q example.test. 6 " "$W/ref.log" && fail "+nssearch -y asked the servers of an unverified NS answer"
pass "+nssearch -y: the NS records of an unverified answer are not used (exit $rc)"
# shellcheck disable=SC2086
"$DAG" +trace2 -y "$KEY" @127.0.0.1 -p "$P1" www.example.test A $Q > "$W/t3.out" 2>&1
grep -q "priming query to 127.0.0.1 failed: TSIG verification failed" "$W/t3.out" || fail "+trace2 -y: $(tail -8 "$W/t3.out")"
grep -q "^Q www.example.test" "$W/ref.log" && fail "+trace2 -y followed the unverified priming answer"
pass "+trace2 -y: the unverified priming answer is refused"
# without a key nothing changes: the trace follows the referral (each hop is the same mock: it ends at the hop limit or a loop)
# shellcheck disable=SC2086
"$DAG" +trace +glue @127.0.0.1 -p "$P1" www.example.test A $Q > "$W/t4.out" 2>&1
grep -q "TSIG verification failed\|Couldn't verify" "$W/t4.out" && fail "+trace without a key reports TSIG"
grep -q "^Q www.example.test" "$W/ref.log" || fail "+trace without a key did not follow the referral"
pass "+trace without a key follows the referral as before"

# ---------------------------------------------------------------- T1-L2
start_mock own "$P2" owner
# shellcheck disable=SC2086
"$DAG" +trace -4 @127.0.0.1 -p "$P2" www.example.test A $Q > "$W/t5.out" 2>&1
grep -q "127.0.0.9" "$W/t5.out" && fail "+trace took the address of another owner (evil.test.) for ns1.test.: $(grep 127.0.0.9 "$W/t5.out" | head -2)"
grep -q "Received [0-9]* bytes from 127.0.0.1#$P2(ns1.test)" "$W/t5.out" || fail "+trace did not reach ns1.test. at 127.0.0.1: $(tail -6 "$W/t5.out")"
pass "+trace: only the NS name's own address is used"

# ---------------------------------------------------------------- T2-L2, T2-L3: text replay against a server that sends a wrong-ID answer first
start_mock bad "$P3" badid
start_mock good "$P4" good
L64=$(printf '%064d' 0 | tr 0 a)
printf 'www.example.test A\nbig.example.test TXT +tcp\na..b.example.test A\n%s.example.test A\n' "$L64" > "$W/q.txt"
"$DAG" --replay "$W/q.txt" --server1 "127.0.0.1:$P3" --server2 "127.0.0.1:$P4" --output json --timeout-ms 10000 > "$W/r1.json" 2> "$W/r1.err"
mm=$(sed -n 's/.*"mismatched_queries": \([0-9]*\).*/\1/p' "$W/r1.json")
[ "${mm:-x}" = "0" ] || fail "replay took the wrong-ID datagram for the answer (mismatched ${mm:-?}): $(cat "$W/r1.err" | head -5)"
grep -q "larger than the 4096-byte replay buffer" "$W/r1.err" || fail "no warning for the TCP answer over the buffer: $(cat "$W/r1.err")"
[ "$(grep -c "is not a query name" "$W/r1.err")" -eq 2 ] || fail "the two bad names were not both reported: $(cat "$W/r1.err")"
grep -q "^Q a\. \|^Q a.example\|^Q aaaaaaaa" "$W/bad.log" && fail "a bad name was sent: $(grep '^Q a' "$W/bad.log")"
pass "replay: ID-checked UDP answers, no cut TCP comparison, bad names skipped"

# ---------------------------------------------------------------- T2-L4
printf '\012\015\015\012\034\000\000\000\115\074\053\032' > "$W/x.pcapng"
n0=$(grep -c '^Q' "$W/good.log")
"$DAG" --replay "$W/x.pcapng" --server1 "127.0.0.1:$P4" --timeout-ms 500 > "$W/r2.out" 2> "$W/r2.err"; rc=$?
[ "$rc" -eq 1 ] && grep -q "is a pcapng file" "$W/r2.err" || fail "pcapng: exit $rc: $(cat "$W/r2.err")"
[ "$(grep -c '^Q' "$W/good.log")" -eq "$n0" ] || fail "pcapng: queries were sent"
# a nanosecond pcap (magic a1b23c4d, little endian), LINKTYPE_RAW: one IPv4/UDP query for ns-pcap.example.test A
perl -e '
    my $q = pack("nnnnnn", 0x1234, 0x0100, 1, 0, 0, 0) . "\x07ns-pcap\x07example\x04test\x00" . pack("nn", 1, 1);
    my $udp = pack("nnnn", 40000, 53, 8 + length $q, 0) . $q;
    my $ip = pack("CCnnnCCnNN", 0x45, 0, 20 + length $udp, 1, 0, 64, 17, 0, 0xc0000201, 0xc0000202);
    my ($s, @w) = (0, unpack("n10", $ip)); $s += $_ for @w; $s = ($s & 0xffff) + ($s >> 16) while $s >> 16;
    substr($ip, 10, 2) = pack("n", ~$s & 0xffff);
    my $p = $ip . $udp;
    print pack("VvvVVVV", 0xa1b23c4d, 2, 4, 0, 0, 65535, 101), pack("VVVV", 1, 500000000, length $p, length $p), $p;' > "$W/ns.pcap"
"$DAG" --replay "$W/ns.pcap" --server1 "127.0.0.1:$P4" --timeout-ms 1000 > "$W/r3.out" 2> "$W/r3.err"
kari_wait_log "$W/good.log" '^Q ns-pcap.example.test. 1 udp' 5 || fail "nanosecond pcap: the query was not replayed: $(cat "$W/r3.err" | head -3)"
pass "replay: pcapng refused before sending, nanosecond pcap read"
# external audit 2026-12 (F-68): the capture path in the JSON summary is escaped (RFC 8259 section 7)
cp "$W/ns.pcap" "$W/q\"x.pcap"
"$DAG" --replay "$W/q\"x.pcap" --compare-recorded --server1 "127.0.0.1:$P4" --timeout-ms 300 --output json > "$W/rj.out" 2> "$W/rj.err"
grep -qF "\"source\": \"$W/q\\\"x.pcap\"," "$W/rj.out" || fail "replay JSON: the path with a quote is not escaped: $(cat "$W/rj.out" | head -12)"
if perl -MJSON::PP -e 1 2>/dev/null; then
    perl -MJSON::PP -e 'local $/; my $j = JSON::PP->new->decode(<STDIN>); exit($j->{recorded}{source} =~ /q"x\.pcap$/ ? 0 : 1)' < "$W/rj.out" 2>/dev/null || \
        fail "replay JSON: not valid JSON, or the path is not the one given"
fi
BADU=$(printf 'u\377x')   # a byte that is no UTF-8: ÿ in the JSON string, not the raw byte
cp "$W/ns.pcap" "$W/$BADU.pcap"
"$DAG" --replay "$W/$BADU.pcap" --compare-recorded --server1 "127.0.0.1:$P4" --timeout-ms 300 --output json > "$W/rj2.out" 2> "$W/rj2.err"
grep -q 'u\\u00ffx\.pcap' "$W/rj2.out" || fail "replay JSON: a byte that is no UTF-8 is not escaped: $(grep source "$W/rj2.out" | od -c | head -3)"
pass "replay: the JSON summary escapes the capture path"

# ---------------------------------------------------------------- T2-L1
printf 'www.example.test A\n' > "$W/q1.txt"
"$DAG" --replay "$W/q1.txt" --server1 "127.0.0.1:$P5" --transport tls --timeout-ms 300 > "$W/r4.out" 2> "$W/r4.err"
grep -q "TLS certificate verification is disabled" "$W/r4.err" || fail "tls replay without +tls-ca: no warning: $(cat "$W/r4.err")"
"$DAG" --replay "$W/q1.txt" --server1 "127.0.0.1:$P5" --transport tls +tls-ca="$W/none.pem" --timeout-ms 300 > "$W/r5.out" 2> "$W/r5.err"; rc=$?
[ "$rc" -eq 1 ] && grep -q "could not load TLS CA file" "$W/r5.err" || fail "+tls-ca with a missing file: exit $rc: $(cat "$W/r5.err")"
if command -v openssl >/dev/null 2>&1 &&
   openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/k.pem" -out "$W/c.pem" -days 2 -subj "/CN=test server" -addext "subjectAltName=DNS:dot.example.test" >/dev/null 2>&1 &&
   openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/kcn.pem" -out "$W/cn.pem" -days 2 -subj "/CN=dot.example.test" >/dev/null 2>&1 &&
   openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/k2.pem" -out "$W/other.pem" -days 2 -subj "/CN=other.example.test" -addext "subjectAltName=DNS:other.example.test" >/dev/null 2>&1; then
    sleep 60 | openssl s_server -accept "$P6" -cert "$W/c.pem" -key "$W/k.pem" -quiet > "$W/s_server.log" 2>&1 &   # (stdin kept open: at EOF it stops)
    # (it serves one client after the other: a query that must end with a refused certificate or an answer has 10 s, on a loaded host the handshake alone can take more than one)
    PIDS="$PIDS $!"
    i=0; until perl -MIO::Socket::INET -e 'exit(IO::Socket::INET->new("127.0.0.1:$ARGV[0]") ? 0 : 1)' "$P6" 2>/dev/null; do
        i=$((i + 1)); [ "$i" -le 50 ] || { fail "openssl s_server did not start: $(cat "$W/s_server.log")"; break; }; sleep 0.1; done
    "$DAG" --replay "$W/q1.txt" --server1 "127.0.0.1:$P6" --transport tls +tls-ca="$W/other.pem" +tls-hostname=dot.example.test \
        --timeout-ms 10000 > "$W/r6.out" 2> "$W/r6.err"
    grep -q "TLS peer certificate verification for 127.0.0.1:$P6 failed" "$W/r6.err" || fail "+tls-ca with another CA: no verification failure: $(cat "$W/r6.err")"
    "$DAG" --replay "$W/q1.txt" --server1 "127.0.0.1:$P6" --transport tls +tls-ca="$W/c.pem" +tls-hostname=wrong.example.test \
        --timeout-ms 10000 > "$W/r7.out" 2> "$W/r7.err"
    grep -q "TLS peer certificate verification for 127.0.0.1:$P6 failed" "$W/r7.err" || fail "+tls-ca with a wrong name: no failure: $(cat "$W/r7.err")"
    "$DAG" --replay "$W/q1.txt" --server1 "127.0.0.1:$P6" --transport tls +tls-ca="$W/c.pem" +tls-hostname=dot.example.test \
        --timeout-ms 1000 > "$W/r8.out" 2> "$W/r8.err"
    grep -q "verification" "$W/r8.err" && fail "+tls-ca with the right CA and name: $(cat "$W/r8.err")"
    pass "replay tls: +tls-ca verifies the CA and the name (openssl s_server)"
    # 0.8: the name in the Common Name of the Subject only.  RFC 8310 8.1: a DoT client looks at the subjectAltName alone (dig 9.20: X509_CHECK_FLAG_NEVER_CHECK_SUBJECT for
    # DoT, not for DoH, where OpenSSL falls back to the Common Name)
    P8=$(kari_port 7 25737)
    sleep 60 | openssl s_server -accept "$P8" -cert "$W/cn.pem" -key "$W/kcn.pem" -quiet > "$W/s_server2.log" 2>&1 &
    PIDS="$PIDS $!"
    i=0; until perl -MIO::Socket::INET -e 'exit(IO::Socket::INET->new("127.0.0.1:$ARGV[0]") ? 0 : 1)' "$P8" 2>/dev/null; do
        i=$((i + 1)); [ "$i" -le 50 ] || { fail "the second openssl s_server did not start: $(cat "$W/s_server2.log")"; break; }; sleep 0.1; done
    CNOPT="+tls-ca=$W/cn.pem +tls-hostname=dot.example.test"
    for t in tls doh; do
        "$DAG" --replay "$W/q1.txt" --server1 "127.0.0.1:$P8" --transport $t $CNOPT --timeout-ms 1000 > "$W/rcn_$t.out" 2> "$W/rcn_$t.err"
    done
    "$DAG" @127.0.0.1 -p "$P8" www.example.test A +tls $CNOPT +time=1 +tries=1 +nohexdump > "$W/rcn1.out" 2> "$W/rcn1.err"
    "$DAG" @127.0.0.1 -p "$P8" www.example.test A +https $CNOPT +time=1 +tries=1 +nohexdump > "$W/rcn2.out" 2> "$W/rcn2.err"
    grep -q "TLS peer certificate verification for 127.0.0.1:$P8 failed: .*ostname mismatch" "$W/rcn_tls.err" || fail "replay tls, the name in the Subject only: accepted: $(cat "$W/rcn_tls.err")"
    grep -q "TLS peer certificate verification for 127.0.0.1#$P8 failed: .*ostname mismatch" "$W/rcn1.err" || fail "+tls, the name in the Subject only: accepted: $(cat "$W/rcn1.err")"
    grep -q "certificate verification for" "$W/rcn_doh.err" "$W/rcn2.err" && fail "+https, the name in the Subject only: dig takes it: $(cat "$W/rcn_doh.err" "$W/rcn2.err")"
    pass "+tls does not look at the Subject of the certificate (RFC 8310 8.1); +https does, as dig"
    # external audit 2026-12 (F-68): each line of a dag -f batch has the CA file of its own.  A TLS context shared by the lines kept the
    # CA of the line before, so a line with +tls-ca=<another CA> was verified against both and passed
    printf 'www.example.test A +tls +tls-ca=%s +tls-hostname=dot.example.test +nohexdump +time=1 +tries=1\nwww.example.test A +tls +tls-ca=%s +tls-hostname=dot.example.test +nohexdump +time=10 +tries=1\n' \
        "$W/c.pem" "$W/other.pem" > "$W/batch_tls.txt"
    "$DAG" @127.0.0.1 -p "$P6" -f "$W/batch_tls.txt" > "$W/r9.out" 2> "$W/r9.err"
    [ "$(grep -c "TLS peer certificate verification for 127.0.0.1#$P6 failed" "$W/r9.err")" -eq 1 ] || \
        fail "dag -f batch: the line with another CA was not refused (once): $(cat "$W/r9.err")"
    printf 'www.example.test A +tls +tls-ca=%s +tls-hostname=dot.example.test +nohexdump +time=10 +tries=1\n' "$W/other.pem" > "$W/batch_tls2.txt"
    "$DAG" @127.0.0.1 -p "$P6" -f "$W/batch_tls2.txt" > "$W/r10.out" 2> "$W/r10.err"
    grep -q "TLS peer certificate verification for 127.0.0.1#$P6 failed" "$W/r10.err" || fail "dag +tls-ca with another CA alone: no failure: $(cat "$W/r10.err")"
    pass "dag -f batch: the CA file of a line does not carry over to the next"
    # the same with +keepopen: the cached connection of a line is for the same TLS settings only (CA file, certificate, host name, DoT / DoH)
    # (a server that answers: only an answered connection is kept)
    if perl -MIO::Socket::SSL -e 1 2>/dev/null; then
        P7=$(kari_port 6 25737)
        perl "$DIR/mock_dot_echo_server.pl" "$P7" "$W/c.pem" "$W/k.pem" > "$W/dot_echo.log" 2>&1 &
        PIDS="$PIDS $!"
        kari_wait_log "$W/dot_echo.log" '^ready' 10 || fail "the DoT echo server did not start: $(cat "$W/dot_echo.log")"
        printf 'www.example.test A +tls +keepopen +tls-ca=%s +tls-hostname=dot.example.test +nohexdump +time=10 +tries=1\nwww.example.test A +tls +keepopen +tls-ca=%s +tls-hostname=dot.example.test +nohexdump +time=10 +tries=1\n' \
            "$W/c.pem" "$W/other.pem" > "$W/batch_tls3.txt"
        "$DAG" @127.0.0.1 -p "$P7" -f "$W/batch_tls3.txt" > "$W/r11.out" 2> "$W/r11.err"
        grep -q "status: NOERROR" "$W/r11.out" || fail "dag -f +keepopen: the first line was not answered: $(cat "$W/r11.out" "$W/r11.err" | head -8)"
        [ "$(grep -c "TLS peer certificate verification for 127.0.0.1#$P7 failed" "$W/r11.err")" -eq 1 ] || \
            fail "dag -f batch with +keepopen: the line with another CA reused the connection (or none failed): $(cat "$W/r11.err")"
        pass "dag -f batch: a +keepopen connection is not reused for other TLS settings"
        # +proxy is part of what the connection was made with: the line with a PROXY header is a connection of its own (its handshake fails here: the server has no PROXY header to read)
        printf 'www.example.test A +tls +keepopen +tls-ca=%s +tls-hostname=dot.example.test +nohexdump +time=10 +tries=1\nwww.example.test A +tls +keepopen +proxy=192.0.2.1#1234-192.0.2.2#853 +tls-ca=%s +tls-hostname=dot.example.test +nohexdump +time=10 +tries=1\n' \
            "$W/c.pem" "$W/c.pem" > "$W/batch_tls4.txt"
        "$DAG" @127.0.0.1 -p "$P7" -f "$W/batch_tls4.txt" > "$W/r12.out" 2> "$W/r12.err"
        grep -q "TLS handshake with 127.0.0.1#$P7 failed" "$W/r12.err" || fail "dag -f +keepopen: a line with +proxy took the connection of the line before: $(cat "$W/r12.err")"
        pass "dag -f batch: a +keepopen connection is not reused for another +proxy"
    else
        echo "SKIP: the +keepopen batch case (no IO::Socket::SSL)"
    fi
else
    echo "SKIP: the +tls-ca part with a TLS server (no openssl)"
fi

grep -qE "AddressSanitizer|runtime error:" "$W"/*.out "$W"/*.err 2>/dev/null && fail "sanitizer report"
[ "$FAILED" -eq 0 ] || { echo "FAIL: dag review test"; exit 1; }
echo "PASS: dag review test"
exit 0
