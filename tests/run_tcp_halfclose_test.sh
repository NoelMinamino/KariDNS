#!/bin/sh
# ==============================================================================
# run_tcp_halfclose_test.sh
#
# R3 PR 2 (core#2), RFC 1035 §4.2.2, RFC 7766 §6.2.1.1: a TCP client that sends its queries and then closes its sending side (shutdown(SHUT_WR))
# gets every answer before the server closes, with tcp-connection-reuse yes too (tests/run_tcp_adversary_test.sh does one query without reuse):
#  1. 3 pipelined queries + FIN: all 3 answered in order, then the connection is closed.
#  2. 40 pipelined queries + FIN: the server reads 16 a turn, yields (quota_yield), and re-arms the read filter (EV_CLEAR) for the rest: all 40 answered.
#  3. A frame cut short (the length says 20, 5 octets follow) + FIN: closed at once, not when tcp-initial-timeout / tcp-idle-timeout run out (20 s here).
#  4. A reset (SO_LINGER 0, with a query sent or not): the connection is released (karidns_tcp_clients goes back to 0), the server keeps answering.
# The timeouts are long so that only the end of the stream can close a connection within the bounds below.
# ==============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

[ -x "$ROOT_DIR/karidns" ] && [ -x "$ROOT_DIR/karictl" ] || kari_make -C "$ROOT_DIR" karidns karictl
KARIDNS="$ROOT_DIR/karidns"
KARICTL="$ROOT_DIR/karictl"

PORT=$(kari_port 0 $((26000 + $$ % 4000)))
TMP_DIR="/tmp/tcp_halfclose_test_$$"
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"
chmod 755 "$TMP_DIR"
SERVER_PID=""
FAILED=0
SECRET="dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl"

cleanup() {
    kari_kill_tree "$SERVER_PID"
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }

USER_OPT=""
if [ "$(id -u)" = "0" ]; then
    USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
fi

cat > "$TMP_DIR/example.test.zone" <<'EOF'
$TTL 300
$ORIGIN example.test.
@ IN SOA ns1.example.test. hostmaster.example.test. ( 1 3600 600 86400 60 )
@ IN NS ns1.example.test.
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
EOF
cat > "$TMP_DIR/karidns.conf" <<EOF
options {
    port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT
    tcp-connection-reuse yes;
    tcp-initial-timeout 20000ms;
    tcp-idle-timeout 20000ms;
};
control-channel { socket "$TMP_DIR/ctl.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "example.test" { type primary; file "$TMP_DIR/example.test.zone"; };
EOF
cat > "$TMP_DIR/karictl.conf" <<EOF
socket "$TMP_DIR/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 644 "$TMP_DIR"/*
chmod 600 "$TMP_DIR/karictl.conf"

echo "=== TCP half-close and reset (R3 PR 2 core#2) ==="
"$KARIDNS" -f "$TMP_DIR/karidns.conf" > "$TMP_DIR/karidns.log" 2>&1 &
SERVER_PID=$!

# modes: "fin N": N pipelined queries, then SHUT_WR; prints "<answers in order> <ms until the server closed>" ("-1": it did not within 8 s)
#        "cut":   a frame whose length (20) is more than what follows (5 octets), then SHUT_WR; prints "0 <ms until the server closed>"
#        "rst V":  V=1: a query, V=0: nothing, then close() with SO_LINGER 0 (a reset); prints "ok"
cat > "$TMP_DIR/hc.pl" <<'EOF'
use strict; use warnings;
use IO::Socket::INET; use Socket qw(SOL_SOCKET SO_LINGER); use Time::HiRes qw(time sleep);
my ($port, $mode, $arg) = @ARGV;
sub query { my ($id) = @_;
    my $q = pack('nnnnnn', $id, 0x0100, 1, 0, 0, 0) . "\x03www\x07example\x04test\x00" . pack('nn', 1, 1);
    return pack('n', length $q) . $q; }
my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp') or die "connect: $!";
if ($mode eq 'rst') {
    syswrite($s, query(1)) if $arg;
    setsockopt($s, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0)) or die "linger: $!";
    close($s);
    print "ok\n";
    exit 0;
}
my $n = 0;
if ($mode eq 'fin') { $n = $arg; syswrite($s, join('', map { query($_) } 1 .. $n)) or die "write: $!"; }
else { syswrite($s, pack('n', 20) . '12345') or die "write: $!"; }
my $t0 = time;
shutdown($s, 1);
my ($buf, $closed) = ('', -1);
$s->blocking(0);
while (time - $t0 < 8) {
    my $got;
    my $r = sysread($s, $got, 65535);
    if (defined $r && $r == 0) { $closed = int((time - $t0) * 1000); last; }
    if (defined $r) { $buf .= $got; next; }
    if ($!{EAGAIN} || $!{EWOULDBLOCK}) { sleep 0.01; next; }
    $closed = int((time - $t0) * 1000); last;      # a reset
}
my @ids; my $p = 0;
while ($p + 2 <= length $buf) { my $len = unpack('n', substr($buf, $p, 2)); last if $p + 2 + $len > length $buf; push @ids, unpack('n', substr($buf, $p + 2, 2)); $p += 2 + $len; }
my $in_order = (@ids == $n && !grep { $ids[$_ - 1] != $_ } 1 .. $n) ? $n : scalar(@ids) . 'of' . $n;
print "$in_order $closed\n";
EOF

ok=0
for i in $(seq 1 50); do
    if perl "$TMP_DIR/hc.pl" "$PORT" fin 1 > "$TMP_DIR/p.out" 2>/dev/null && grep -q '^1 ' "$TMP_DIR/p.out"; then ok=1; break; fi
    sleep 0.1
done
[ "$ok" = 1 ] || { fail "the server did not come up"; cat "$TMP_DIR/karidns.log"; exit 1; }

# a bound, in ms, for "closed at once": far below the 20 s timeouts, far above what a loaded CI VM needs
BOUND=5000
r=$(perl "$TMP_DIR/hc.pl" "$PORT" fin 3 2>&1); set -- $r
[ "$1" = 3 ] && [ "${2:--1}" -ge 0 ] && [ "${2:--1}" -lt $BOUND ] && pass "3 pipelined queries + FIN (tcp-connection-reuse yes): all answered in order, closed after $2 ms" \
    || fail "3 pipelined queries + FIN: got '$r' (answers in order, ms until closed; bound $BOUND ms)"

r=$(perl "$TMP_DIR/hc.pl" "$PORT" fin 40 2>&1); set -- $r
[ "$1" = 40 ] && [ "${2:--1}" -ge 0 ] && [ "${2:--1}" -lt $BOUND ] && pass "40 pipelined queries + FIN (16 a turn, quota_yield, EV_CLEAR re-arm): all answered in order, closed after $2 ms" \
    || fail "40 pipelined queries + FIN: got '$r' (answers in order, ms until closed; bound $BOUND ms)"

r=$(perl "$TMP_DIR/hc.pl" "$PORT" cut 2>&1); set -- $r
[ "$1" = 0 ] && [ "${2:--1}" -ge 0 ] && [ "${2:--1}" -lt $BOUND ] && pass "a frame cut short + FIN: closed after $2 ms, not at the 20 s timeouts" \
    || fail "a frame cut short + FIN: got '$r' (ms until closed; bound $BOUND ms)"

# resets: 100 of them (half with a query sent first); every connection is released, the server keeps answering
i=0
while [ $i -lt 100 ]; do perl "$TMP_DIR/hc.pl" "$PORT" rst $((i % 2)) >/dev/null 2>&1; i=$((i + 1)); done
n=-1
for i in $(seq 1 100); do
    n=$("$KARICTL" -f "$TMP_DIR/karictl.conf" stats 2>/dev/null | awk '/^karidns_tcp_clients /{print $2}')
    [ "${n:--1}" = 0 ] && break
    sleep 0.1
done
[ "$n" = 0 ] && pass "100 resets: every connection released (karidns_tcp_clients 0)" \
    || fail "100 resets: karidns_tcp_clients is '$n' after 10 s (0 expected)"
r=$(perl "$TMP_DIR/hc.pl" "$PORT" fin 2 2>&1); set -- $r
[ "$1" = 2 ] && pass "the server still answers after the resets" || fail "after the resets: got '$r'"
kari_alive "$SERVER_PID" 2>/dev/null || kill -0 "$SERVER_PID" 2>/dev/null || fail "the server is gone"

if [ "$FAILED" -ne 0 ]; then
    echo "--- server log ---"; cat "$TMP_DIR/karidns.log"
    echo "FAILED: $FAILED"
    exit 1
fi
echo "All TCP half-close and reset checks passed."
exit 0
