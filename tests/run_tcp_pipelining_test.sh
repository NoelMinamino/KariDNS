#!/bin/sh
# ==============================================================================
# run_tcp_pipelining_test.sh
#
# The answers to pipelined queries (RFC 7766 §6.2.1.1) do not wait for the client's delayed ACK, and do not cost a segment each (tcp_hold() in
# dns_server_core.c; TCP_NODELAY on the workers' listeners).  tcp-connection-reuse yes, worker-threads 1.
#   1. many times 20 queries in one write (two turns of the event loop), then nothing is sent until all answers are there.  With Nagle's algorithm
#      all after the first segment leave when the client acknowledges that one, and it does that when its delayed-ACK timer (net.inet.tcp.delacktime, 40 ms)
#      runs out: no round is ever quicker than the timer, on any host.  Without it a slow host makes some rounds slow, never all: the quickest is looked at.
#   2. 3 queries, then one for a forward zone whose forwarder never answers, in one write: the 3 answers come before that of the 4th (what is held back is
#      let go before the connection goes to another thread; the kernel would send it 40 ms later, with its own delayed ACK)
#   3. 3 queries, then an AXFR, in one write: the answers and the whole transfer come, in order, then the stream ends
#   4. as root, with tcpdump: 12 queries in one write are answered in 1 segment, 40 (three turns of the event loop) in 6 at most
#   5. the same way: 3 queries and an AXFR (or an IXFR of a client that is up to date, or a transfer that is refused), and 3 queries, an UPDATE and 3
#      queries, in one write: the first segment is the 3 answers and nothing else, so they left before the zone of the transfer was looked up and the
#      connection went to its thread, and before the UPDATE, which rebuilds the zone, began (its answer is sent by the thread that does it, those after it by the worker)
#   6. the same way, with tcp-connection-reuse no: 2 queries in one write get one answer, and its segment has no FIN: it was not held back until the close
# Needs perl.
# ==============================================================================
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
KARIDNS=${KARIDNS:-$ROOT_DIR/karidns}
DAG=${DAG:-$ROOT_DIR/dag}
[ -x "$KARIDNS" ] && [ -x "$DAG" ] || kari_make -C "$ROOT_DIR" karidns dag >/dev/null || exit 1

PORT=$(kari_port 0 $((30000 + $$ % 3000)))
PU=$(kari_port 1 $((33100 + $$ % 3000)))     # the forwarder that never answers
PC=$(kari_port 2 $((36200 + $$ % 3000)))     # the server that closes after each answer
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-pipelining.XXXXXX")"
chmod 755 "$W"
SERVER_PID=""
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
RC=1
cleanup() {
    kari_kill_tree $SERVER_PID ${_ks_pid:-}
    [ "$RC" -eq 0 ] || { echo "--- the server's log"; tail -15 "$W/karidns.log"; }
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

printf '$TTL 300\n$ORIGIN example.test.\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n' > "$W/example.test.zone"
cat > "$W/karidns.conf" <<CONF
options { port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT worker-threads 1; tcp-connection-reuse yes; };
zone "example.test" { type primary; file "$W/example.test.zone"; allow-transfer { any; }; allow-update { 127.0.0.1; }; };
zone "fwd.test" { type forward; forwarders { 127.0.0.1 port $PU; }; };
CONF
sed -e "s/port $PORT;/port $PC;/" -e 's/tcp-connection-reuse yes/tcp-connection-reuse no/' "$W/karidns.conf" > "$W/close.conf"
chmod 644 "$W"/*

cat > "$W/t.pl" <<'PERL'
use strict; use warnings;
use Socket qw(:all);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
$| = 1;
my ($mode, $port, $pu, $arg) = @ARGV;
my $fails = 0;
sub check { my ($ok, $what, $why) = @_; print $ok ? "  PASS: $what\n" : "  FAIL: $what ($why)\n"; $fails++ unless $ok; }
sub now { return clock_gettime(CLOCK_MONOTONIC) }
sub query { my ($id, $name, $type) = @_; my $m = pack('nnnnnn', $id, 0, 1, 0, 0, 0) . join('', map { chr(length $_) . $_ } split /\./, $name) . "\0" . pack('nn', $type, 1); return pack('n', length $m) . $m; }
sub client { socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!"; connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or die "connect: $!"; return $s; }
sub put { my ($s, $q) = @_; syswrite($s, $q) == length $q or die "write: $!"; }
# reads until N messages are there (or the end of the stream, or 10 s): the messages, one read may bring more than N
sub answers { my ($s, $n) = @_; my ($buf, @m) = (''); my $end = now() + 10;
    while (@m < $n) {
        my $left = $end - now(); last if $left <= 0;
        my $r = ''; vec($r, fileno $s, 1) = 1; select($r, undef, undef, $left) or last;
        sysread($s, $buf, 65536, length $buf) or last;
        while (length $buf >= 2 && length $buf >= 2 + unpack('n', $buf)) { my $l = unpack('n', $buf); push @m, substr($buf, 2, $l); substr($buf, 0, 2 + $l) = ''; } }
    return @m; }
sub ids { return join ' ', map { unpack 'n', $_ } @_ }

if ($mode eq 'burst') {                             # one burst of $arg queries, or of 3 and an "xfr", "ixfr" (the client is up to date), "refused" (a transfer) or "update" (for the packet trace)
    my ($n, $tail, $what, $want) = ($arg, '', "$arg queries", '');
    if ($arg !~ /^\d/) {
        ($n, $what) = (4, "3 queries and an $arg");
        $tail = query(4, 'example.test', 252);
        if ($arg eq 'refused') { $tail = query(4, 'other.test', 252); $want = '0 0 0 5'; }
        if ($arg eq 'ixfr') { my $m = pack('nnnnnn', 4, 0, 1, 0, 1, 0) . "\7example\4test\0" . pack('nn', 251, 1) . "\xc0\x0c" . pack('nnNnCCN5', 6, 1, 0, 22, 0, 0, 1, 0, 0, 0, 0); $tail = pack('n', length $m) . $m; }
        if ($arg eq 'update') { my $m = pack('nnnnnn', 4, 5 << 11, 1, 0, 1, 0) . "\7example\4test\0" . pack('nn', 6, 1) . "\3new\xc0\x0c" . pack('nnNnC4', 1, 1, 300, 4, 192, 0, 2, 77); $tail = join('', pack('n', length $m), $m, map { query($_, 'www.example.test', 1) } 5 .. 7); ($n, $what) = (7, '3 queries, an update and 3 queries'); }
    }
    my $s = client(); put($s, join('', map { query($_, 'www.example.test', 1) } 1 .. ($tail ? 3 : $n)) . $tail);
    my @m = answers($s, $n); my $rc = join ' ', map { unpack('x3 C', $_) & 15 } @m;
    check(ids(@m) eq "@{[1 .. $n]}" && $rc eq ($want || join(' ', (0) x $n)), "$what in one write: all answered in order", 'ids ' . ids(@m) . ", rcodes $rc");
    if ($tail) { my $o = 0; $o += 2 + length $_ for @m[0 .. 2]; open my $f, '>', $ENV{OCTETS} or die; print $f "$o\n"; }
    exit($fails != 0);
}
if ($mode eq 'close') {                             # 2 queries in one write to a server that closes after its first answer
    my $s = client(); put($s, query(1, 'www.example.test', 1) . query(2, 'www.example.test', 1));
    my @m = answers($s, 2); check(ids(@m) eq '1', 'tcp-connection-reuse no, 2 queries in one write: one answer, then the end of the stream', "ids '" . ids(@m) . "'");
    exit($fails != 0);
}
my $delack = `sysctl -n net.inet.tcp.delacktime 2>/dev/null` || 0; chomp $delack;
my $on = `sysctl -n net.inet.tcp.delayed_ack 2>/dev/null` || 0;
if ($on != 0 && $delack >= 20) {
    my $s = client(); my ($min, $max, $bad) = (1e9, 0, '');
    for my $r (1 .. 50) {
        my $t = now(); put($s, join '', map { query($_, 'www.example.test', 1) } 1 .. 20);
        my @m = answers($s, 20); $t = (now() - $t) * 1000;
        $min = $t if $t < $min; $max = $t if $t > $max;
        if (ids(@m) ne "@{[1 .. 20]}") { $bad = "round $r: ids '" . ids(@m) . "'"; last; }
    }
    my $f = sprintf 'quickest round %.2f ms, slowest %.2f ms, delayed-ACK time %d ms', $min, $max, $delack;
    check($bad eq '', '50 rounds of 20 pipelined queries: all answered in order', $bad);
    check($min < $delack / 2, "the answers do not wait for the client's delayed ACK: $f", $f);
} else { print "  SKIP: this host does not delay its ACKs (net.inet.tcp.delayed_ack, delacktime): part 1\n" }

socket(my $u, PF_INET, SOCK_DGRAM, 0) or die; bind($u, pack_sockaddr_in($pu, inet_aton('127.0.0.1'))) or die "bind $pu: $!";
my ($min, $bad) = (1e9, '');
for my $r (1 .. 8) {                                # (fewer than the 16 threads, which these queries hold)
    my $s = client(); my $t = now(); put($s, join('', map { query($_, 'www.example.test', 1) } 1 .. 3) . query(4, 'www.fwd.test', 1));
    my @m = answers($s, 3); $t = (now() - $t) * 1000; $min = $t if $t < $min;
    $bad = "round $r: ids '" . ids(@m) . "' in the reads up to the third" if ids(@m) ne '1 2 3';
    close $s;
}
check($bad eq '', '3 queries and one for a forward zone that is not answered: the 3 answers come first', $bad);
if ($on != 0 && $delack >= 20) { my $f = sprintf 'quickest of 8 rounds %.2f ms, delayed-ACK time %d ms', $min, $delack; check($min < $delack / 2, "and at once: $f", $f) }

my $s = client(); put($s, join('', map { query($_, 'www.example.test', 1) } 1 .. 3) . query(4, 'example.test', 252));
my @m = answers($s, 1e9);                              # (to the end of the stream)
my $soa = 0; $soa += () = $m[$_] =~ /\x00\x06\x00\x01\x00\x00/g for 3 .. $#m;      # (type SOA, class IN, a TTL below 65536)
check(ids(@m[0 .. ($#m < 3 ? $#m : 3)]) eq '1 2 3 4' && $soa == 2, '3 queries and an AXFR: the answers, then the whole transfer', "ids '" . ids(@m) . "', $soa SOA records");
exit($fails != 0);
PERL

echo "=== TCP pipelining: the answers leave at once, few segments ==="
"$KARIDNS" -f "$W/karidns.conf" > "$W/karidns.log" 2>&1 &
SERVER_PID=$!
"$KARIDNS" -f "$W/close.conf" > "$W/close.log" 2>&1 &
SERVER_PID="$SERVER_PID $!"
kari_wait_answer "$DAG" "$PORT" example.test && kari_wait_answer "$DAG" "$PC" example.test || { echo "FAIL: the server did not start"; exit 1; }
FAILED=0
perl "$W/t.pl" all "$PORT" "$PU" || FAILED=1

# segments N MOST: a burst of N queries: how many segments the answers took;  first_segment TAIL MOST: 3 queries and TAIL: is the first segment the 3 answers, and are they MOST at most?
export OCTETS="$W/octets"
segments() {
    kari_tcp_segments "$PORT" "$W" perl "$W/t.pl" burst "$PORT" "$PU" "$1"; r=$?
    [ $r -eq 2 ] && { echo "  SKIP: the segments are counted as root, with tcpdump: $1 queries"; return; }
    [ $r -eq 0 ] || FAILED=1
    n=$(grep -c . "$W/segments")
    if [ "$n" -ge 1 ] && [ "$n" -le "$2" ]; then echo "  PASS: $1 answers in $n segment(s) (at most $2)"
    else echo "  FAIL: $1 answers in $n segments (at most $2)"; cat "$W/segments.txt"; FAILED=1; fi
}
first_segment() {
    kari_tcp_segments "$PORT" "$W" perl "$W/t.pl" burst "$PORT" "$PU" "$1"; r=$?
    [ $r -eq 2 ] && { echo "  SKIP: the segments are looked at as root, with tcpdump: $1"; return; }
    [ $r -eq 0 ] || FAILED=1
    n=$(head -1 "$W/segments")
    c=$(grep -c . "$W/segments")
    if [ "$n" = "$(cat "$OCTETS")" ] && [ "$c" -le "$2" ]; then echo "  PASS: the 3 answers before the $1 left before it began (the first segment: $n octets; $c segments, at most $2)"
    else echo "  FAIL: the first segment has $n octets, the 3 answers before the $1 are $(cat "$OCTETS"); $c segments (at most $2)"; head -20 "$W/segments.txt"; FAILED=1; fi
}
segments 12 1; segments 40 6; first_segment xfr 100; first_segment ixfr 2; first_segment refused 2; first_segment update 3
kari_tcp_segments "$PC" "$W" perl "$W/t.pl" close "$PC" "$PU"; r=$?
if [ $r -eq 2 ]; then echo "  SKIP: the segments are looked at as root, with tcpdump: tcp-connection-reuse no"
else
    [ $r -eq 0 ] || FAILED=1
    if [ "$(grep -c . "$W/segments")" = 1 ] && grep "\.$PC > .*length [1-9]" "$W/segments.txt" | grep -qv 'Flags \[F'; then echo "  PASS: ... which left at once, not with the FIN"
    else echo "  FAIL: the one answer of a connection that is closed was held back until the FIN"; cat "$W/segments.txt"; FAILED=1; fi
fi

RC=$FAILED
[ "$RC" -eq 0 ] && echo "=== run_tcp_pipelining_test: all checks passed ===" || echo "=== run_tcp_pipelining_test: FAILED ==="
exit "$RC"
