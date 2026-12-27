#!/bin/sh
# ==============================================================================
# run_axfr_stall_reload_test.sh
#
# R11: an outbound zone transfer to a client that stops reading holds back nothing but the one zone version it sends.  Clients with a small
# receive buffer ask for a zone of about 1 MB and read nothing until the test lets them (tests/lib_stall_xfr_client.pl); meanwhile:
#   A. (one primary, TSIG) the zone file changes and `karictl reload` answers "OK reloaded" within 2 s, no zone failed, queries see the new
#      serial; a dynamic UPDATE is answered at once (NOERROR) and served; an IXFR client stalled at the start of a difference keeps it while
#      UPDATEs push it out of the history (ixfr-history 2).  When the clients read: the AXFR is the old version, message for message the same
#      as an AXFR taken before the change (compared without the TSIG RRs, whose time stamps differ), every TSIG MAC verifies (RFC 8945 5.3.1),
#      and the IXFR is the difference it started with (RFC 1995 4: the server's current SOA of that time first and last).
#   B. `karictl reconfig` removes one zone and changes the type of another while their transfers are stalled: it answers OK, the zones are
#      gone / a secondary, and the stalled transfers still deliver the old data.
#   C. a secondary that relays a zone: a downstream client is stalled; the primary's zone changes, the secondary transfers the new version in
#      (the inbound swap is not refused or postponed), and the stalled downstream transfer delivers the old version.
#   D. 140 transfers stalled at once (transfers-out 0, no limit as in BIND; more than the 128 auxiliary reader slots): karictl status answers within 3 s and
#      counts them, a reload answers OK.
#   G. transfers-out 0 and a server that may not have the memory for 140 transfers (ulimit -v): some run, the others are answered SERVFAIL (no thread or no memory), queries and karictl are
#      answered meanwhile; when the clients have gone nothing is left of them and a transfer works.  Not with a sanitizer (its shadow memory has no bound).
#   E. (root, a server with the test hooks: ./karidns of `make coverage` or ./karidns-evict, the loader with SQLite3, sqlite3) a database zone: its transfer stalled, `karictl evict` (TEST ONLY) is
#      refused while the transfer runs; the loader replaces the zone (a new serial in the database, `karictl reload`); the transfer delivers
#      the old version; after it the zone can be taken out of memory.
#   F. (as E; KARIDNS_XFER_MINUTE_SECS=1, max-transfer-time-out 1 = one second) max-transfer-time-out starts when the zone is there: a database zone
#      that the loader (stopped) brings 2.5 s after the request is transferred in full; one it never brings within transfer-fetch-timeout (6 s) gets
#      the one error answer, SERVFAIL with EDE 14 Not Ready (RFC 5936 2.2, 4.1.2).
# Each client reports ready only once the first octets of its answer have arrived: the transfer has taken its version before the zone changes.
# The server is ./karidns-asan when it is built (a sanitizer report fails the test), else ./karidns.  KARIDNS=... picks another (STALL_TEST_TIME_MULT=n
# multiplies the time bounds, for a TSan server).  Waits are on conditions, never fixed
# sleeps.  Loopback only.  SKIP when perl, dag or karictl is missing; parts E and F print "SKIP: part E/F: <reason>" without their prerequisites
# (tests/run_all_suite.sh shows it as the note of the PASS; --fail-on-skip fails on it).
# ==============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR" || exit 1

command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
perl -MDigest::SHA -e 1 2>/dev/null || { echo "SKIP: perl has no Digest::SHA"; exit 0; }
for b in ./dag ./karictl; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
if [ -z "${KARIDNS:-}" ]; then
    if [ -x ./karidns-asan ]; then KARIDNS=./karidns-asan; elif [ -x ./karidns ]; then KARIDNS=./karidns; else echo "SKIP: karidns is not built"; exit 0; fi
fi
CLIENT="perl $SCRIPT_DIR/lib_stall_xfr_client.pl"

T=$(mktemp -d "${TMPDIR:-/tmp}/axfr_stall_reload.XXXXXX") || exit 1
chmod 755 "$T"
PIDS=""
CPIDS=""
cleanup() {
    for p in $CPIDS; do kill "$p" 2>/dev/null; done
    for p in $PIDS; do kari_kill_tree "$p"; done
    rm -rf "$T" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }
now_ms() { perl -MTime::HiRes=time -e 'printf("%d\n", time * 1000)'; }
TMUL=${STALL_TEST_TIME_MULT:-1}     # the time bounds below are multiplied by this (tests/run_rcu_tsan_test.sh part 7: a TSan server is slower)
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=0:detect_leaks=0}"

USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
SECRET="cnMxMS1zdGFsbC1yZWxvYWQtdGVzdC1rZXktMDAwMDA="
XKEY="xk:dGhlLXN0YWxsLXRyYW5zZmVyLWtleS0wMTIzNDU2Nzg5YWI="
XSEC=${XKEY#xk:}

# big_zone ZONE SERIAL [EXTRA-LINE [FILL]]: about 1 MB (5000 TXT RRs of 200 octets; the first 1000 of FILL, default x, the others of x)
big_zone() {
    {
        echo '$TTL 300'
        echo "\$ORIGIN $1."
        echo "@ IN SOA ns1.$1. hostmaster.$1. ( $2 3600 600 86400 60 )"
        echo "@ IN NS ns1.$1."
        echo 'ns1 IN A 192.0.2.1'
        [ -n "${3:-}" ] && echo "$3"
        perl -e 'my $f = shift; for my $i (1 .. 5000) { my $c = $i <= 1000 ? $f : "x"; printf("r%05d IN TXT \"%s\"\n", $i, $c x 200) }' "${4:-x}"
    }
}
# start NAME CONF PORT: start a server, wait for its first answer
start() {
    env ${START_ENV:-} "$KARIDNS" -f "$2" > "$T/$1.log" 2>&1 &
    PIDS="$PIDS $!"
    eval "PID_$1=$!"
    kari_wait_answer ./dag "$3" "${4:-example.test}" 20 || { fail "$1 did not start"; cat "$T/$1.log"; exit 1; }
}
ctl() { ./karictl -s "$T/$1.sock" -f "$T/ctl.conf" "$2" ${3:-} ${4:-} 2>&1; }
status_num() { ctl "$1" -t 5 status | sed -n "s/^$2: \([0-9][0-9]*\).*/\1/p" | head -1; }
serial_of() { ./dag @127.0.0.1 -p "$1" "$2" SOA +short +nohexdump +time=${3:-10} +tries=2 2>/dev/null | awk '{print $3}' | head -1; }
# stalled NAME ARGS...: a client in the background that reads when $T/go.NAME exists; its result line goes to $T/NAME.res, its messages to
# $T/NAME.body; returns when the first octets of the answer have reached it (the transfer has taken its version: a change after this is not in it)
stalled() {
    n=$1; shift
    rm -f "$T/$n.ready" "$T/go.$n"
    $CLIENT "$@" --go "$T/go.$n" --ready "$T/$n.ready" --body "$T/$n.body" > "$T/$n.res" 2> "$T/$n.err" &
    CPIDS="$CPIDS $!"
    eval "CPID_$n=$!"
    i=0; while [ ! -s "$T/$n.ready" ] && [ $i -lt 700 ]; do sleep 0.05; i=$((i + 1)); done
    [ "$(cat "$T/$n.ready" 2>/dev/null)" = "started" ] || fail "client $n: the transfer did not start: '$(cat "$T/$n.ready" 2>/dev/null)' $(cat "$T/$n.err")"
}
# release NAME: the client reads; wait for it (not in a subshell: $(...) cannot wait for a child of this shell); its line is in $T/NAME.res
release() {
    : > "$T/go.$1"
    eval "wait \$CPID_$1"
}
# wait_xfers SERVER N: until karictl status counts N transfers
wait_xfers() {
    i=0; while [ "$(status_num "$1" "xfers running")" != "$2" ] && kari_poll i 100; do sleep 0.1; i=$((i + 1)); done
    [ "$(status_num "$1" "xfers running")" = "$2" ]
}
# timed_ok LABEL MAXMS COMMAND...: COMMAND prints a line starting with "OK" within MAXMS
timed_ok() {
    l=$1; mx=$2; shift 2
    t0=$(now_ms); out=$("$@"); t1=$(now_ms)
    case "$out" in
        OK*) [ $((t1 - t0)) -le $((mx * TMUL)) ] && pass "$l ($((t1 - t0)) ms: $out)" || fail "$l: $((t1 - t0)) ms ($out)" ;;
        *) fail "$l: '$out'" ;;
    esac
}
# update PORT ZONE OWNER IPV4: a dynamic UPDATE adding OWNER A IPV4 (RFC 2136 2.5.1), unsigned, over UDP; prints "rcode=<n> ms=<elapsed>"
update() {
    perl -MSocket -MTime::HiRes=time -e '
        my ($port, $zone, $owner, $ip) = @ARGV;
        sub wn { my $n = lc shift; $n =~ s/\.$//; join("", map { chr(length $_) . $_ } split /\./, $n) . "\0" }
        my $m = pack("nnnnnn", 0x7777, 5 << 11, 1, 0, 1, 0) . wn($zone) . pack("nn", 6, 1) .
                wn($owner) . pack("nnNn", 1, 1, 60, 4) . inet_aton($ip);
        socket(my $s, PF_INET, SOCK_DGRAM, 0) or die;
        my $t0 = time;
        send($s, $m, 0, sockaddr_in($port, inet_aton("127.0.0.1"))) or die;
        my $rin = ""; vec($rin, fileno($s), 1) = 1;
        if (!select($rin, undef, undef, 8)) { print "rcode=timeout\n"; exit }
        recv($s, my $r, 512, 0);
        printf("rcode=%d ms=%d\n", unpack("n", substr($r, 2, 2)) & 15, (time - $t0) * 1000);' "$@"
}
sanitizer_clean() {
    if grep -q "ERROR: AddressSanitizer\|runtime error:\|ERROR: ThreadSanitizer" "$T/$1.log"; then
        fail "$1: a sanitizer report: $(grep -m1 'ERROR: AddressSanitizer\|runtime error:\|ERROR: ThreadSanitizer' "$T/$1.log")"
    else
        pass "$1: no sanitizer report"
    fi
}
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$T/ctl.conf"
chmod 600 "$T/ctl.conf"

echo "=== R11: a stalled outbound transfer holds back only its version ($(basename "$KARIDNS")) ==="

# ---------------------------------------------------------------------------------------------------------------- A
echo "== A. reload, UPDATE and IXFR history churn during stalled transfers (TSIG)"
PA=$(kari_port 0 $((27000 + $$ % 4000)))
big_zone example.test 1 > "$T/example.test.zone"
cat > "$T/a.conf" <<EOF
options { port $PA; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT ixfr-history 2; };
control-channel { socket "$T/a.sock"; algorithm hmac-sha256; secret "$SECRET"; };
key "xk" { algorithm hmac-sha256; secret "$XSEC"; };
zone "example.test" { type primary; file "$T/example.test.zone"; allow-transfer { key "xk"; }; allow-update { 127.0.0.1; }; notify no; };
EOF
chmod 644 "$T/example.test.zone" "$T/a.conf"
start a "$T/a.conf" "$PA"
REF=$($CLIENT --port "$PA" --zone example.test --key "$XKEY" --body "$T/ref.body" --rcvbuf 262144)
echo "   reference AXFR: $REF"
case "$REF" in *"FIRST=1 LAST=1 TSIG=ok RCODE=0"*) pass "the reference AXFR (serial 1, every TSIG verifies)" ;; *) fail "the reference AXFR: $REF" ;; esac
stalled s1 --port "$PA" --zone example.test --key "$XKEY"
wait_xfers a 1 && pass "the AXFR is stalled (xfers running: 1)" || fail "xfers running: $(status_num a "xfers running")"

big_zone example.test 2 "changed IN A 192.0.2.2" y > "$T/example.test.zone.new"
mv "$T/example.test.zone.new" "$T/example.test.zone"
chmod 644 "$T/example.test.zone"
timed_ok "reload after the zone file changed, the transfer stalled: OK within 2 s, no zone failed" 2000 ctl a reload
[ "$(serial_of "$PA" example.test)" = "2" ] && pass "queries see the new serial (2)" || fail "serial: $(serial_of "$PA" example.test)"
U=$(update "$PA" example.test u1.example.test 192.0.2.11)
case "$U" in "rcode=0 "*) M=${U#*ms=}; [ "$M" -lt $((2000 * TMUL)) ] && pass "a dynamic UPDATE during the stall: NOERROR at once ($U)" || fail "the UPDATE took $M ms" ;; *) fail "the UPDATE: $U" ;; esac
./dag @127.0.0.1 -p "$PA" u1.example.test A +short +nohexdump +time=10 +tries=2 | grep -q 192.0.2.11 && pass "the update is served" || fail "u1.example.test not served"
[ "$(serial_of "$PA" example.test)" = "3" ] && pass "serial 3 after the UPDATE" || fail "serial: $(serial_of "$PA" example.test)"
# an IXFR from serial 1 (the differences 1 -> 2, 1000 TXT RRs changed by the reload, and 2 -> 3, the UPDATE: about 450 KB), stalled; then UPDATEs
# push both differences out of the history (depth 2)
stalled i1 --port "$PA" --zone example.test --type IXFR --ixfr-serial 1 --key "$XKEY"
wait_xfers a 2 && pass "an IXFR is stalled too (xfers running: 2)" || fail "xfers running: $(status_num a "xfers running")"
for k in 2 3 4; do update "$PA" example.test "u$k.example.test" "192.0.2.1$k" > /dev/null; done
[ "$(serial_of "$PA" example.test)" = "6" ] && pass "three more UPDATEs (serial 6; the differences from serial 1 have left the history)" || fail "serial: $(serial_of "$PA" example.test)"
NOW=$($CLIENT --port "$PA" --zone example.test --type IXFR --ixfr-serial 1 --key "$XKEY" --rcvbuf 262144)
case "$NOW" in *"FIRST=6 LAST=6"*) pass "an IXFR from serial 1 now is a full transfer of serial 6 ($NOW)" ;; *) fail "a new IXFR from 1: $NOW" ;; esac
timed_ok "a second reload is not postponed" 2000 ctl a reload
W=$(status_num a "retired zone snapshots waiting")
[ "$W" = "0" ] && pass "retired zone snapshots waiting: 0" || fail "retired zone snapshots waiting: $W"
release s1; R1=$(cat "$T/s1.res")
echo "   stalled AXFR: $R1"
case "$R1" in *"FIRST=1 LAST=1 TSIG=ok RCODE=0"*) pass "the stalled AXFR delivers serial 1 and every TSIG MAC verifies" ;; *) fail "the stalled AXFR: $R1" ;; esac
cmp -s "$T/ref.body" "$T/s1.body" && pass "message for message the AXFR taken before the change (without the TSIG RRs)" || fail "the stalled AXFR differs from the reference"
release i1; R2=$(cat "$T/i1.res")
echo "   stalled IXFR: $R2"
case "$R2" in *"FIRST=3 LAST=3 TSIG=ok RCODE=0"*) pass "the stalled IXFR is the two differences it started with (current SOA 3 first and last; TSIG verifies)" ;; *) fail "the stalled IXFR: $R2" ;; esac
perl -0777 -ne 'exit(/\x02u1(?:\x07example|[\xC0-\xFF])/ ? 0 : 1)' "$T/i1.body" \
    && pass "the IXFR carries the UPDATE's record" || fail "the IXFR does not carry u1"
i=0; while [ "$(status_num a "retired zone versions waiting")" != "0" ] && kari_poll i 100; do sleep 0.1; i=$((i + 1)); done
[ "$(status_num a "retired zone versions waiting")" = "0" ] && pass "the transfers over, no retired version waits" || fail "retired zone versions waiting: $(status_num a "retired zone versions waiting")"
BAD='failed to load\|[Rr]eload postponed\|postponed: active AXFR\|rejected: active AXFR'
grep -q "$BAD" "$T/a.log" && fail "the log: $(grep "$BAD" "$T/a.log" | head -2)" || pass "no failed, postponed or rejected change in the log"
sanitizer_clean a

# ---------------------------------------------------------------------------------------------------------------- B
echo "== B. reconfig removes one zone and changes the type of another during their stalled transfers"
PB=$(kari_port 1 $((PA + 1)))
PDEAD=$(kari_port 2 $((PA + 2)))
big_zone gone.test 7 > "$T/gone.test.zone"
big_zone retype.test 8 > "$T/retype.test.zone"
chmod 644 "$T/gone.test.zone" "$T/retype.test.zone"
cat > "$T/b.conf" <<EOF
options { port $PB; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$T/b.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "example.test" { type primary; file "$T/example.test.zone"; };
zone "gone.test" { type primary; file "$T/gone.test.zone"; allow-transfer { 127.0.0.1; }; notify no; };
zone "retype.test" { type primary; file "$T/retype.test.zone"; allow-transfer { 127.0.0.1; }; notify no; };
EOF
chmod 644 "$T/b.conf"
start b "$T/b.conf" "$PB"
$CLIENT --port "$PB" --zone gone.test --body "$T/gref.body" --rcvbuf 262144 > /dev/null
$CLIENT --port "$PB" --zone retype.test --body "$T/tref.body" --rcvbuf 262144 > /dev/null
stalled g1 --port "$PB" --zone gone.test
stalled t1 --port "$PB" --zone retype.test
wait_xfers b 2 && pass "two transfers stalled" || fail "xfers running: $(status_num b "xfers running")"
cat > "$T/b.conf" <<EOF
options { port $PB; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$T/b.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "example.test" { type primary; file "$T/example.test.zone"; };
zone "retype.test" { type secondary; masters { 127.0.0.1 port $PDEAD; }; };
EOF
timed_ok "reconfig: gone.test removed, retype.test now a secondary (OK within 2 s)" 2000 ctl b reconfig
./dag @127.0.0.1 -p "$PB" gone.test SOA +nohexdump +time=10 +tries=1 2>/dev/null | grep -q "status: REFUSED" && pass "gone.test is not served any more" || fail "gone.test is still served"
release g1; G=$(cat "$T/g1.res")
case "$G" in *"FIRST=7 LAST=7"*) cmp -s "$T/gref.body" "$T/g1.body" && pass "the stalled transfer of the removed zone delivers its data ($G)" || fail "gone.test: the stream differs" ;; *) fail "gone.test: $G" ;; esac
release t1; R=$(cat "$T/t1.res")
case "$R" in *"FIRST=8 LAST=8"*) cmp -s "$T/tref.body" "$T/t1.body" && pass "the stalled transfer of the retyped zone delivers its old data ($R)" || fail "retype.test: the stream differs" ;; *) fail "retype.test: $R" ;; esac
kill -0 "$PID_b" 2>/dev/null && pass "the server runs" || fail "the server is gone"
sanitizer_clean b

# ---------------------------------------------------------------------------------------------------------------- C
echo "== C. a secondary that relays: its inbound transfer is not refused while a downstream transfer is stalled"
PP=$(kari_port 3 $((PA + 3)))
PS=$(kari_port 4 $((PA + 4)))
big_zone relay.test 10 > "$T/relay.test.zone"
chmod 644 "$T/relay.test.zone"
cat > "$T/p.conf" <<EOF
options { port $PP; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$T/p.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "relay.test" { type primary; file "$T/relay.test.zone"; allow-transfer { 127.0.0.1; }; also-notify { 127.0.0.1 port $PS; }; notify explicit; };
EOF
cat > "$T/s.conf" <<EOF
options { port $PS; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$T/s.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "relay.test" { type secondary; masters { 127.0.0.1 port $PP; }; allow-transfer { 127.0.0.1; }; allow-notify { 127.0.0.1; }; notify no; };
EOF
chmod 644 "$T/p.conf" "$T/s.conf"
start p "$T/p.conf" "$PP" relay.test
start s "$T/s.conf" "$PS" relay.test
i=0; while [ "$(serial_of "$PS" relay.test 1)" != "10" ] && kari_poll i 100; do sleep 0.1; i=$((i + 1)); done
[ "$(serial_of "$PS" relay.test)" = "10" ] && pass "the secondary has serial 10" || fail "the secondary: '$(serial_of "$PS" relay.test)'"
$CLIENT --port "$PS" --zone relay.test --body "$T/rref.body" --rcvbuf 262144 > /dev/null
stalled d1 --port "$PS" --zone relay.test
wait_xfers s 1 && pass "a downstream transfer from the secondary is stalled" || fail "xfers running: $(status_num s "xfers running")"
big_zone relay.test 11 "new IN A 192.0.2.111" > "$T/relay.test.zone.new"
mv "$T/relay.test.zone.new" "$T/relay.test.zone"; chmod 644 "$T/relay.test.zone"
timed_ok "the primary reloads" 2000 ctl p reload
ctl s retransfer relay.test > /dev/null
i=0; while [ "$(serial_of "$PS" relay.test 1)" != "11" ] && kari_poll i 150; do sleep 0.1; i=$((i + 1)); done
[ "$(serial_of "$PS" relay.test)" = "11" ] && pass "the secondary installed serial 11 while its downstream transfer is stalled" || fail "the secondary: '$(serial_of "$PS" relay.test)'"
grep -q "Inbound transfer swap.*postponed" "$T/s.log" && fail "the inbound swap was postponed" || pass "no postponed inbound swap in the log"
release d1; D=$(cat "$T/d1.res")
case "$D" in *"FIRST=10 LAST=10"*) cmp -s "$T/rref.body" "$T/d1.body" && pass "the stalled downstream transfer delivers serial 10 as before ($D)" || fail "relay: the stream differs" ;; *) fail "relay: $D" ;; esac
sanitizer_clean p
sanitizer_clean s

# ---------------------------------------------------------------------------------------------------------------- D
echo "== D. 140 stalled transfers at once (transfers-out 0: no limit): the control channel still answers"
PD=$(kari_port 5 $((PA + 5)))
# (tcp-initial-timeout: a connection whose request comes later than that, 10 s by default, is closed without a word.  On a host whose loopback queue is flooded a request can be lost several times)
cat > "$T/d.conf" <<EOF
options { port $PD; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT transfers-out 0; tcp-initial-timeout 1200; };
control-channel { socket "$T/d.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "example.test" { type primary; file "$T/example.test.zone"; allow-transfer { 127.0.0.1; }; notify no; };
EOF
chmod 644 "$T/d.conf"
start d "$T/d.conf" "$PD"
rm -f "$T/many.ready" "$T/go.many"
$CLIENT --port "$PD" --zone example.test --count 140 --ready "$T/many.ready" --go "$T/go.many" > "$T/many.res" 2> "$T/many.err" &
MANY=$!
CPIDS="$CPIDS $MANY"
i=0; while [ ! -s "$T/many.ready" ] && [ $i -lt 700 ]; do sleep 0.05; i=$((i + 1)); done
i=0; while [ "$(status_num d "xfers running")" != "140" ] && kari_poll i 200; do sleep 0.1; i=$((i + 1)); done
t0=$(now_ms); N=$(status_num d "xfers running"); t1=$(now_ms)
[ "$N" = "140" ] && [ $((t1 - t0)) -lt $((3000 * TMUL)) ] && pass "karictl status answers in $((t1 - t0)) ms with 140 transfers running" || fail "status: '$N' transfers, $((t1 - t0)) ms ($(cat "$T/many.err")) $(ctl d stats | grep "^karidns_transfers_out_total" | tr "\n" " ")$(tail -5 "$T/d.log")"
timed_ok "a reload with 140 stalled transfers" 3000 ctl d reload
: > "$T/go.many"
wait "$MANY" 2>/dev/null
i=0; while [ "$(status_num d "xfers running")" != "0" ] && kari_poll i 200; do sleep 0.1; i=$((i + 1)); done
[ "$(status_num d "xfers running")" = "0" ] && pass "the clients gone, the transfers end" || fail "xfers running: $(status_num d "xfers running")"
sanitizer_clean d

# ---------------------------------------------------------------------------------------------------------------- G
echo "== G. transfers-out 0 and not enough memory for all: SERVFAIL for the rest, everything else goes on"
# the largest address space (KB) among the processes of the server: the Backend's
vsz_max() { ps -ax -o pid= -o ppid= -o vsz= | awk -v r="$1" '{ p[$1] = $2; v[$1] = $3 } END { for (i in p) { j = i; while (j > 1 && j != r) j = p[j]; if (j == r && v[i] > m) m = v[i] } print m + 0 }'; }
VD=$(vsz_max "$PID_d")
if [ "$VD" -gt 67108864 ]; then
    echo "  (part G is left out: a sanitizer build, $VD KB of address space)"
else
    PG=$(kari_port 8 $((PA + 8)))
    sed "s/port $PD;/port $PG;/; s#$T/d.sock#$T/g.sock#" "$T/d.conf" > "$T/g.conf"; chmod 644 "$T/g.conf"
    kari_kill_tree "$PID_d"
    # started without a limit it needs VG KB; then it gets a little more than that, less and less until the memory does not do for 140 transfers.  Counted by the server (the log is limited to 50 lines a second)
    start g "$T/g.conf" "$PG"; VG=$(vsz_max "$PID_g"); kari_kill_tree "$PID_g"
    rejected() { ctl g stats | sed -n 's/^karidns_transfers_out_total{proto="tcp",result="rejected"} //p'; }
    for MORE in 65536 32768 16384 8192 4096; do
        ulimit -S -v $((VG + MORE))
        start g "$T/g.conf" "$PG"
        ulimit -S -v unlimited
        rm -f "$T/g.ready" "$T/go.g"
        $CLIENT --port "$PG" --zone example.test --count 140 --ready "$T/g.ready" --go "$T/go.g" > "$T/g.res" 2> "$T/g.err" &
        GC=$!; CPIDS="$CPIDS $GC"
        i=0; while [ ! -s "$T/g.ready" ] && kari_poll i 200; do sleep 0.05; i=$((i + 1)); done
        GR=0; GD=0; i=0
        while [ $((GR + GD)) -lt 140 ] && kari_poll i 200; do sleep 0.1; GR=$(status_num g "xfers running"); GD=$(rejected); GR=${GR:-0}; GD=${GD:-0}; i=$((i + 1)); done
        [ "$GD" -ge 20 ] && break
        : > "$T/go.g"; wait "$GC" 2>/dev/null; kari_kill_tree "$PID_g"
    done
    [ "$GR" -gt 0 ] && [ "$GD" -ge 20 ] && [ $((GR + GD)) -eq 140 ] && pass "140 requests, $MORE KB to spare: $GR transfers run, $GD were rejected (karidns_transfers_out_total)" \
        || fail "140 requests, $MORE KB to spare: $GR run, $GD rejected ($(cat "$T/g.err"); $(tail -3 "$T/g.log"))"
    sleep 1                              # (a new second: the limit on the log lines)
    G=$($CLIENT --port "$PG" --zone example.test --edns)
    case "$G" in *"RCODE=2 EDE=0"*) pass "one more is answered SERVFAIL with EDE 0" ;; *) fail "one more: $G" ;; esac
    kari_wait_log "$T/g.log" "AXFR request denied: \(cannot start a thread for the transfer\|out of memory\)\|AXFR aborted: .*(SERVFAIL)" 20 && pass "the log says why" || fail "no reason in the log: $(grep AXFR "$T/g.log" | tail -3)"
    [ "$(serial_of "$PG" example.test)" != "" ] && pass "queries are answered meanwhile" || fail "no answer to a query"
    : > "$T/go.g"
    wait "$GC" 2>/dev/null
    wait_xfers g 0 && pass "the clients gone, nothing is left of the transfers" || fail "xfers running: $(status_num g "xfers running")"
    G=$($CLIENT --port "$PG" --zone example.test --rcvbuf 262144)
    case "$G" in *"RCODE=0"*) pass "a transfer works again ($G)" ;; *) fail "a transfer afterwards: $G" ;; esac
    grep -qE "Backend process .*(signal|terminated)|crash" "$T/g.log" && fail "the Backend ended: $(grep -E 'Backend process' "$T/g.log" | head -2)" || pass "the Backend is the same process"
fi

# ---------------------------------------------------------------------------------------------------------------- E, F
# (database zones: root, a server with the test hooks -- ./karidns of `make coverage` or ./karidns-evict --, the loader with SQLite3, sqlite3.  A part
# that cannot run prints "SKIP: part ...", which tests/run_all_suite.sh shows as the note of the PASS and --fail-on-skip counts as a failure.)
has_hook() { [ -x "$1" ] && grep -q 'no such zone in memory' "$1" 2>/dev/null; }
HOOKED=""
if has_hook ./karidns; then HOOKED=./karidns; elif has_hook ./karidns-evict; then HOOKED=./karidns-evict; fi
DB_SKIP=""
[ "$(id -u)" = "0" ] || DB_SKIP="needs root (the loader runs as another user)"
[ -z "$DB_SKIP" ] && [ -z "$HOOKED" ] && DB_SKIP="no server with the test hooks (make evict, or the build of make coverage)"
[ -z "$DB_SKIP" ] && { [ -x ./karidns-dbloader ] && ./karidns-dbloader --drivers | grep -qx sqlite3 || DB_SKIP="./karidns-dbloader with SQLite3 is not built"; }
[ -z "$DB_SKIP" ] && { command -v sqlite3 >/dev/null 2>&1 || DB_SKIP="the sqlite3 command line tool is not installed"; }
[ -z "$DB_SKIP" ] && { id nobody >/dev/null 2>&1 || DB_SKIP="no user nobody"; }
# db_zone NAME SERIAL NTXT: the SQL of a zone (PowerDNS schema): SOA, NS, glue, NTXT TXT RRs of 200 octets, transfers allowed to 127.0.0.1
db_zone() {
    perl -e '
        my ($z, $s, $n) = @ARGV;
        print "INSERT INTO domains (name, type) VALUES (\x27$z\x27, \x27NATIVE\x27);\n";
        my $id = "(SELECT id FROM domains WHERE name = \x27$z\x27)";
        my @rr = (["$z", "SOA", "ns1.$z hostmaster.$z $s 3600 600 86400 60"], ["$z", "NS", "ns1.$z"], ["ns1.$z", "A", "192.0.2.1"]);
        push @rr, [sprintf("r%05d.%s", $_, $z), "TXT", "\"" . ("x" x 200) . "\""] for 1 .. $n;
        print "BEGIN;\n";
        printf("INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (%s, \x27%s\x27, \x27%s\x27, \x27%s\x27, 300, 0, 0);\n", $id, @$_) for @rr;
        print "INSERT INTO domainmetadata (domain_id, kind, content) VALUES ($id, \x27ALLOW-AXFR-FROM\x27, \x27127.0.0.1\x27);\nCOMMIT;\n";' "$@"
}
loader_of() { pgrep -P "$1" -f 'karidns-dbloader -s 3' | head -1; }
if [ -z "$DB_SKIP" ]; then
    mkdir "$T/db"
    chown nobody "$T/db"; chmod 777 "$T/db"
    sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    { db_zone dbz.test 20 5000; db_zone late.test 30 5; } | sqlite3 "$T/db/z.db"
    chmod 666 "$T/db/z.db"*
    install -o root -m 755 ./karidns-dbloader "$T/karidns-dbloader" 2>/dev/null || { cp ./karidns-dbloader "$T/karidns-dbloader"; chown 0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
fi

echo "== E. a database zone: eviction deferred and the loader's replacement during a stalled transfer"
if [ -n "$DB_SKIP" ]; then
    echo "  SKIP: part E: $DB_SKIP"
else
    PE=$(kari_port 6 $((PA + 6)))
    cat > "$T/e.conf" <<EOF
options {
    user "nobody"; pid-file "none"; port $PE; bind-address { 127.0.0.1; };
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; db-reload-timeout 1; acl-ceiling { 127.0.0.1; }; store none; };
};
control-channel { socket "$T/e.sock"; algorithm hmac-sha256; secret "$SECRET"; };
EOF
    chmod 644 "$T/e.conf"
    KARIDNS_SAVE=$KARIDNS; KARIDNS=$HOOKED
    start e "$T/e.conf" "$PE" dbz.test
    KARIDNS=$KARIDNS_SAVE
    i=0; while [ "$(serial_of "$PE" dbz.test 1)" != "20" ] && kari_poll i 100; do sleep 0.1; i=$((i + 1)); done
    [ "$(serial_of "$PE" dbz.test)" = "20" ] && pass "the database zone is served (serial 20)" || fail "dbz.test: '$(serial_of "$PE" dbz.test)'"
    $CLIENT --port "$PE" --zone dbz.test --body "$T/eref.body" --rcvbuf 262144 > "$T/eref.res"
    case "$(cat "$T/eref.res")" in *"FIRST=20 LAST=20"*) pass "the reference transfer of the database zone" ;; *) fail "the reference: $(cat "$T/eref.res")" ;; esac
    stalled e1 --port "$PE" --zone dbz.test
    ctl e evict dbz.test | grep -q '^ERROR evict refused: a zone transfer holds the zone' && pass "karictl evict (TEST ONLY) is refused while the transfer runs, and says why (the zone stays in memory)" || fail "the zone was evicted during its transfer"
    sqlite3 "$T/db/z.db" "UPDATE records SET content = REPLACE(content, ' 20 3600 ', ' 21 3600 ') WHERE type = 'SOA' AND domain_id = (SELECT id FROM domains WHERE name = 'dbz.test');"
    ctl e reload > /dev/null
    i=0; while [ "$(serial_of "$PE" dbz.test 1)" != "21" ] && kari_poll i 150; do sleep 0.1; i=$((i + 1)); done
    [ "$(serial_of "$PE" dbz.test)" = "21" ] && pass "the loader replaced the zone (serial 21) during the stalled transfer" || fail "dbz.test after the change: '$(serial_of "$PE" dbz.test)'"
    release e1; E1=$(cat "$T/e1.res")
    case "$E1" in *"FIRST=20 LAST=20"*) cmp -s "$T/eref.body" "$T/e1.body" && pass "the stalled transfer delivers the old version ($E1)" || fail "dbz.test: the stream differs" ;; *) fail "dbz.test: $E1" ;; esac
    i=0; while [ "$(status_num e "xfers running")" != "0" ] && kari_poll i 100; do sleep 0.1; i=$((i + 1)); done
    i=0; until ctl e evict dbz.test | grep -q '^OK' || ! kari_poll i 50; do sleep 0.1; i=$((i + 1)); done
    [ $i -lt 50 ] && pass "after the transfer the zone can be taken out of memory" || fail "karictl evict after the transfer: $(ctl e evict dbz.test)"
    sanitizer_clean e
fi

echo "== F. max-transfer-time-out starts when the zone is there: a database zone read late is transferred, one never read gets SERVFAIL + EDE 14"
if [ -n "$DB_SKIP" ]; then
    echo "  SKIP: part F: $DB_SKIP"
else
    PF=$(kari_port 7 $((PA + 7)))
    # KARIDNS_XFER_MINUTE_SECS=1: max-transfer-time-out 1 is one second; the wait for the zone (transfer-fetch-timeout 6000 ms) is longer
    cat > "$T/f.conf" <<EOF
options {
    user "nobody"; pid-file "none"; port $PF; bind-address { 127.0.0.1; }; max-transfer-time-out 1;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; db-reload-timeout 1; acl-ceiling { 127.0.0.1; };
               transfer-fetch-timeout 6000; store none; };
};
control-channel { socket "$T/f.sock"; algorithm hmac-sha256; secret "$SECRET"; };
EOF
    chmod 644 "$T/f.conf"
    KARIDNS_SAVE=$KARIDNS; KARIDNS=$HOOKED
    START_ENV=KARIDNS_XFER_MINUTE_SECS=1; start f "$T/f.conf" "$PF" late.test; START_ENV=""
    KARIDNS=$KARIDNS_SAVE
    # (start returns at the first answer of any kind, a REFUSED before the loader has read the zone too: wait until it is served, or there is nothing to take out of memory yet)
    i=0; while [ "$(serial_of "$PF" late.test 1)" != "30" ] && kari_poll i 300; do sleep 0.1; i=$((i + 1)); done
    [ "$(serial_of "$PF" late.test)" = "30" ] || fail "late.test is not served (serial '$(serial_of "$PF" late.test)')"
    LP=$(loader_of "$PID_f")
    # (1) the zone is out of memory and the loader stopped; the transfer waits 2.5 s for it (more than the 1 s time-out), then the loader goes on
    ctl f evict late.test | grep -q '^OK' && pass "late.test taken out of memory (TEST ONLY evict)" || fail "evict late.test: $(ctl f evict late.test)"
    [ -n "$LP" ] && kill -STOP "$LP" || fail "no loader process"
    t0=$(now_ms)
    $CLIENT --port "$PF" --zone late.test --edns > "$T/f1.res" 2> "$T/f1.err" &
    F1=$!
    CPIDS="$CPIDS $F1"
    until [ $(( $(now_ms) - t0 )) -ge 2500 ]; do sleep 0.1; done
    kill -CONT "$LP"
    wait "$F1"
    R=$(cat "$T/f1.res")
    case "$R" in *"FIRST=30 LAST=30"*"RCODE=0"*) pass "a zone read 2.5 s after the request is transferred in full ($R)" ;; *) fail "the late zone: '$R' $(cat "$T/f1.err")" ;; esac
    # (2) the zone does not come within transfer-fetch-timeout: the one error answer, sent although the 1 s time-out is long over (RFC 5936 4.1.2)
    i=0; until ctl f evict late.test | grep -q '^OK' || ! kari_poll i 50; do sleep 0.1; i=$((i + 1)); done
    kill -STOP "$LP"
    R=$($CLIENT --port "$PF" --zone late.test --edns)
    kill -CONT "$LP"
    case "$R" in *"RCODE=2 EDE=14"*) pass "a zone not read in time: SERVFAIL with EDE 14 Not Ready, after the 6 s wait ($R)" ;; *) fail "the zone never read: '$R'" ;; esac
    sanitizer_clean f
fi

if [ "$FAILED" -eq 0 ]; then
    echo "=== run_axfr_stall_reload_test: all checks passed ==="
    exit 0
fi
echo "=== run_axfr_stall_reload_test: $FAILED check(s) FAILED ==="
exit 1
