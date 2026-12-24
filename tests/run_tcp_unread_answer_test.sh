#!/bin/sh
# ==============================================================================
# run_tcp_unread_answer_test.sh
#
# A TCP client that does not read its answers holds nobody but itself: neither the worker (worker-threads 1 here) nor the threads of the forward and
# program zones wait for it.  What the kernel does not take stays with the connection and goes out when the client reads (RFC 7766 §6.2.1: the
# answers are complete and in order); nothing is read from the connection meanwhile; after tcp-idle-timeout it is reset.
#   1. four clients pipeline queries for a TXT RRset of about 50 KB and do not read: UDP and another TCP client are answered at once (each query within
#      2 s; before: one answer in each tcp-idle-timeout, 4 s here)
#   2. a client that reads late gets every answer whole and in order, and its connection goes on
#   3. so does one that closed its sending side after its queries (RFC 7766 §6.2.1.1), then the stream ends
#   4. one that never reads is reset after tcp-idle-timeout, and one that reads a little at a time too
#   5. tcp-connection-reuse no: the one answer is whole when the client reads late, then the stream ends
#   6. a forward zone: more clients that do not read than there are threads (16): another query of the zone is answered within 2 s; a late reader gets the
#      whole answer, then the stream ends (the connection is closed after the answer of a forward zone)
#   7. no connection is left over at the end (karictl status: tcp clients)
# Needs perl.
# ==============================================================================
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
KARIDNS=${KARIDNS:-$ROOT_DIR/karidns}
DAG=${DAG:-$ROOT_DIR/dag}
KARICTL=${KARICTL:-$ROOT_DIR/karictl}
[ -x "$KARIDNS" ] && [ -x "$DAG" ] && [ -x "$KARICTL" ] || kari_make -C "$ROOT_DIR" karidns dag karictl >/dev/null || exit 1

P1=$(kari_port 0 $((30000 + $$ % 3000)))     # the server, tcp-connection-reuse yes
P2=$(kari_port 1 $((33100 + $$ % 3000)))     # the server, tcp-connection-reuse no
PU=$(kari_port 2 $((36200 + $$ % 3000)))     # the upstream of the forward zone
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-unread.XXXXXX")"
chmod 755 "$W"
PIDS=""
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
RC=1
cleanup() {
    kari_kill_tree $PIDS
    [ "$RC" -eq 0 ] || { echo "--- the server's log"; tail -15 "$W/p1.log"; }
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

for z in example.test fwd.test; do
    {
        printf '$TTL 300\n$ORIGIN %s.\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' "$z"
        perl -e 'for my $i (1 .. 200) { printf("big IN TXT \"%03d%s\"\n", $i, "x" x 240); printf("mid IN TXT \"%03d%s\"\n", $i, "x" x 240) if $i <= 16 }'
    } > "$W/$z.zone"
done
conf() { # conf PORT REUSE : the configuration of a server
    cat <<EOF
options {
    port $1; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT
    worker-threads 1; tcp-connection-reuse $2; tcp-idle-timeout 40;
};
EOF
}
{ conf "$P1" yes; echo "control-channel { socket \"$W/p1.sock\"; algorithm hmac-sha256; secret \"dW5yZWFkLWFuc3dlci10ZXN0LXNlY3JldC0wMDAwMDE=\"; };"
  echo "zone \"example.test\" { type primary; file \"$W/example.test.zone\"; allow-transfer { none; }; };"
  echo "zone \"fwd.test\" { type forward; forwarders { 127.0.0.1 port $PU; }; };"; } > "$W/p1.conf"
{ conf "$P2" no; echo "zone \"example.test\" { type primary; file \"$W/example.test.zone\"; };"; } > "$W/p2.conf"
{ conf "$PU" yes; echo "zone \"fwd.test\" { type primary; file \"$W/fwd.test.zone\"; };"; } > "$W/pu.conf"
chmod 644 "$W"/*.conf "$W"/*.zone
echo "key \"karictl\" { algorithm hmac-sha256; secret \"dW5yZWFkLWFuc3dlci10ZXN0LXNlY3JldC0wMDAwMDE=\"; };" > "$W/ctl.cf"; chmod 600 "$W/ctl.cf"
for s in pu p2 p1; do "$KARIDNS" -f "$W/$s.conf" > "$W/$s.log" 2>&1 & PIDS="$PIDS $!"; done
kari_wait_answer "$DAG" "$PU" fwd.test && kari_wait_answer "$DAG" "$P2" example.test && kari_wait_answer "$DAG" "$P1" example.test ||
    { echo "FAIL: a server did not start"; exit 1; }

cat > "$W/t.pl" <<'EOF'
use strict; use warnings;
use Socket qw(:all);
use Time::HiRes qw(time sleep);
use Errno qw(EAGAIN EINTR ECONNRESET);
$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($p1, $p2, $ctl) = @ARGV;
my $fails = 0;
sub check { my ($ok, $what, $why) = @_; print $ok ? "  PASS: $what\n" : "  FAIL: $what" . (defined $why ? " ($why)" : '') . "\n"; $fails++ unless $ok; return $ok; }
sub query { my ($id, $name, $type) = @_; return pack('nnnnnn', $id, 0, 1, 0, 0, 0) . join('', map { chr(length $_) . $_ } split /\./, $name) . "\0" . pack('nn', $type, 1); }
sub framed { my $m = query(@_); return pack('n', length $m) . $m; }
# a connection with a small receive buffer that has sent N queries for the big RRset of ZONE (ids 1 .. N)
sub slow_client {
    my ($port, $zone, $n) = @_;
    socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!";
    setsockopt($s, SOL_SOCKET, SO_RCVBUF, pack('i', 2048)) or die "rcvbuf: $!";
    connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or die "connect: $!";
    my $q = join '', map { framed($_, "big.$zone", 16) } 1 .. $n;
    syswrite($s, $q) == length $q or die "write: $!";
    return $s;
}
sub readable { my ($s, $t) = @_; my $r = ''; vec($r, fileno($s), 1) = 1; return select($r, undef, undef, $t) > 0; }
# reads until the stream ends, MAX messages are there or nothing came for 8 s: (messages, how it ended: full eof reset quiet)
sub read_all {
    my ($s, $max) = @_;
    my ($buf, @m) = ('');
    while (1) {
        while (length $buf >= 2 && length $buf >= 2 + unpack('n', $buf)) { my $l = unpack('n', $buf); push @m, substr($buf, 2, $l); substr($buf, 0, 2 + $l) = ''; }
        return (\@m, 'full') if @m >= $max;
        return (\@m, 'quiet') unless readable($s, 8);
        my $n = sysread($s, $buf, 65536, length $buf);
        return (\@m, $! == ECONNRESET ? 'reset' : "error $!") unless defined $n;
        return (\@m, length $buf ? 'cut' : 'eof') if $n == 0;
    }
}
# the messages are the answers with the ids 1 .. n, each with the 200 TXT records of the RRset, the strings unchanged
sub whole {
    my ($m, $n) = @_;
    return "$#{$m}+1 answers of $n" unless @$m == $n;
    for my $i (1 .. $n) {
        my ($id, $fl, $qd, $an) = unpack 'n4', $m->[$i - 1];
        return "answer $i has the id $id" unless $id == $i;
        return "answer $i has $an records" unless $an == 200 && ($fl & 0x820f) == 0x8000;
        my %seen;
        $seen{$1}++ while $m->[$i - 1] =~ /\xf3(\d{3})x{240}/g;
        return "answer $i has " . (scalar keys %seen) . " whole strings" unless keys %seen == 200;
    }
    return '';
}
# the longest time one of N queries took: UDP (its own socket) and TCP (a new connection); 5 = none
sub slowest {
    my ($port, $name, $n, $udp) = @_;
    my $max = 0;
    for my $i (1 .. $n) {
        my $t0 = time;
        my $ok = 0;
        if ($udp) {
            socket(my $s, PF_INET, SOCK_DGRAM, 0) or die;
            connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or die;
            send($s, query($i, $name, 1), 0);
            $ok = readable($s, 5);
        } else {
            socket(my $s, PF_INET, SOCK_STREAM, 0) or die;
            connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or die;
            syswrite($s, framed($i, $name, 1));
            $ok = readable($s, 5);
        }
        my $t = $ok ? time - $t0 : 5;
        $max = $t if $t > $max;
    }
    return $max;
}

# 1.
my @c = map { slow_client($p1, 'example.test', 20) } 1 .. 4;
readable($_, 5) or die "no answer begins" for @c;      # (the first answers are being written; nobody reads them)
my $u = slowest($p1, 'ns1.example.test', 10, 1);
my $t = slowest($p1, 'ns1.example.test', 10, 0);
check($u < 2, sprintf('UDP is answered while four TCP clients do not read (slowest of 10: %.0f ms)', $u * 1000));
check($t < 2, sprintf('so is another TCP client (slowest of 10: %.0f ms)', $t * 1000));
# 2.
sleep 1;
my ($m, $end) = read_all($c[0], 20);
my $why = whole($m, 20);
check($why eq '' && $end eq 'full', 'a client that reads late has its 20 answers whole and in order', "$why, $end");
syswrite($c[0], framed(1, 'big.example.test', 16));
($m, $end) = read_all($c[0], 1);
check(whole($m, 1) eq '', 'and its connection goes on', whole($m, 1) . ", $end");
# 3.
my $h = slow_client($p1, 'example.test', 20);
shutdown($h, 1);
sleep 1.5;
($m, $end) = read_all($h, 21);
$why = whole($m, 20);
check($why eq '' && $end eq 'eof', 'a client that closed its sending side has its 20 answers, then the stream ends', "$why, $end");
close $h;
# 4.  (the idle time is 4 s: the three clients of part 1 that never read are reset by now or soon; each is asked only for how its stream ends)
my $t0 = time;
my $n = slow_client($p1, 'example.test', 20);
my $d = slow_client($p1, 'example.test', 20);
my ($over, $got) = ('', 0);
while (time - $t0 < 15) {        # $d takes 100 octets every 0.1 s: 50 KB would take 50 s
    last unless readable($d, 5);
    my $r = sysread($d, my $b, 100);
    if (!defined $r) { $over = $! == ECONNRESET ? 'reset' : "error $!"; last; }
    if ($r == 0) { $over = 'eof'; last; }
    $got += $r;
    sleep 0.1;
}
my $el = time - $t0;
check($over eq 'reset' && $el > 3 && $el < 9, 'a client that reads a little at a time is reset after tcp-idle-timeout (4 s)', sprintf('%s after %.1f s, %d octets', $over || 'open', $el, $got));
($m, $end) = read_all($n, 21);
check($end eq 'reset' && @$m < 20, 'one that never reads too', "$end, " . scalar(@$m) . ' answers');
close $_ for $n, $d, @c;
# 5.
my $o = slow_client($p2, 'example.test', 1);
readable($o, 5) or die "no answer begins";
check(slowest($p2, 'ns1.example.test', 5, 1) < 2, 'tcp-connection-reuse no: UDP is answered meanwhile');
sleep 1;
($m, $end) = read_all($o, 2);
$why = whole($m, 1);
check($why eq '' && $end eq 'eof', 'the late reader has its answer whole, then the stream ends', "$why, $end");
close $o;
# 6.
my @f = map { slow_client($p1, 'fwd.test', 1) } 1 .. 24;
readable($_, 5) or die "no answer begins" for @f;
$u = slowest($p1, 'ns1.fwd.test', 3, 1);
$t = slowest($p1, 'ns1.fwd.test', 3, 0);
check($u < 2 && $t < 2, sprintf('a forward zone is answered while 24 TCP clients do not read (slowest of 3: UDP %.0f ms, TCP %.0f ms)', $u * 1000, $t * 1000));
($m, $end) = read_all($f[23], 2);
$why = whole($m, 1);
check($why eq '' && $end eq 'eof', 'a late reader of the forward zone has its answer whole, then the stream ends', "$why, $end");
sleep 5;
($m, $end) = read_all($f[0], 2);
check($end eq 'reset', 'one that does not read in time is reset', $end);
close $_ for @f;
# several questions in one write (name, type)
sub mixed_client {
    my @q = @_;
    socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!";
    setsockopt($s, SOL_SOCKET, SO_RCVBUF, pack('i', 2048)) or die "rcvbuf: $!";
    connect($s, pack_sockaddr_in($p1, inet_aton('127.0.0.1'))) or die "connect: $!";
    my ($id, $o) = (0, 0);
    my $q = join '', map { ref $_ ? framed(++$id, @$_) : do { my $m = pack('n', ++$id) . $_; pack('n', length $m) . $m } } @q;
    while ($o < length $q) { my $n = syswrite($s, $q, length($q) - $o, $o); die "write: $!" unless $n; $o += $n; }
    return $s;
}
# the answers are all there, in order, each with its RCODE and ANCOUNT ([rcode, ancount] for each): '' or what is wrong
sub in_order {
    my ($m, @want) = @_;
    return scalar(@$m) . ' answers of ' . scalar(@want) unless @$m == @want;
    for my $i (1 .. @want) {
        my ($id, $fl, $qd, $an) = unpack 'n4', $m->[$i - 1];
        return "answer $i: id $id, RCODE " . ($fl & 15) . ", $an records" unless $id == $i && ($fl & 15) == $want[$i - 1][0] && $an == $want[$i - 1][1];
    }
    return '';
}
# 7. a worker takes 16 messages of a connection in one turn.  K small questions before the big ones: for one K the answer that the client does not take is the 16th
my ($bad, @k) = ('');
my ($small, $big) = (['ns1.example.test', 1], ['big.example.test', 16]);
push @k, mixed_client(($small) x $_, ($big) x 20, ($small) x 5) for 0 .. 15;
readable($_, 5) or die "no answer begins" for @k;
for my $k (0 .. 15) {
    ($m, $end) = read_all($k[$k], $k + 25);
    $why = in_order($m, ([0, 1]) x $k, ([0, 200]) x 20, ([0, 1]) x 5);
    $bad ||= "$k small questions before: $why, $end" if $why ne '' || $end ne 'full';
}
check($bad eq '', 'more than 16 questions in one write, the wait at the 16th answer or another: all are answered in order', $bad);
close $_ for @k;
sub clients { my ($n) = `$ctl -t 5 status 2>&1` =~ /^tcp clients: (-?\d+) /m; return $n // die "no status"; }
sub until_closed { my $t = time; my $c; while (($c = clients()) != 0 && time - $t < $_[0]) { sleep 0.02; } return $c == 0; }
until_closed(8) or die "a connection is left over";
@k = map { mixed_client(($small) x $_, ($big) x 20) } 0 .. 15;
readable($_, 5) or die "no answer begins" for @k;
check(until_closed(9), 'the same clients that never read: each is given up after tcp-idle-timeout (4 s)', clients() . ' connections are left after 9 s');
close $_ for @k;
# 8. a refused transfer whose answer the client does not take at once.  The connection is closed when that answer is out, so `tcp clients` of `karictl status` tells whether the server waits with it.  The answers before it
#    (4 KB each, then 21 octets each, less than the one of the transfer, which has an OPT record with an EDE text) fill the buffers to the point where it just does not fit; the point is searched
my ($mid, $tiny) = (['mid.example.test', 16], ['x', 1]);
my $xfr = substr(query(0, 'example.test', 252), 2) . "\0" . pack('nnNn', 41, 1232, 0, 0);
substr($xfr, 9, 1) = "\1";                             # ARCOUNT 1
sub held {          # (the connection, does the server still have it after 0.5 s?)
    until_closed(8) or die "a connection is left over";
    my $s = mixed_client(($mid) x $_[0], ($tiny) x $_[1], $xfr);
    return ($s, !until_closed(0.5));
}
my ($nm, $lo, $hi) = (0, 0, 250);                      # (250 tiny ones are more than one of 4 KB)
$nm++ while $nm < 500 && !(held($nm + 1, 0))[1];
while ($hi - $lo > 1) { my $try = int(($lo + $hi) / 2); if ((held($nm, $try))[1]) { $hi = $try; } else { $lo = $try; } }
my $late = 0;
$bad = '';
for my $n ($lo, $hi, $hi + 1) {
    my ($s, $h) = held($nm, $n);
    $late++ if $h;
    ($m, $end) = read_all($s, $nm + $n + 2);
    $why = in_order($m, ([0, 16]) x $nm, ([5, 0]) x $n, [5, 0]);
    $bad ||= "$nm and $n answers before it: $why, $end" if $why ne '' || $end ne 'eof';
    close $s;
}
check($bad eq '' && $late, "a refused transfer whose answer is not taken at once (after $nm answers of 4 KB and $hi tiny ones): the late reader has it, then the stream ends", $bad || 'the server never had to wait');
exit($fails ? 1 : 0);
EOF
echo "=== TCP clients that do not read their answers ==="
perl "$W/t.pl" "$P1" "$P2" "$KARICTL -s $W/p1.sock -f $W/ctl.cf"
RC=$?
"$DAG" @127.0.0.1 -p "$P1" ns1.example.test A +short +nohexdump +tcp +time=10 +tries=3 | grep -q 192.0.2.1 && echo "  PASS: the server serves TCP" || { echo "  FAIL: no TCP answer at the end"; RC=1; }
i=0; n=""
while kari_poll i 50; do
    n=$("$KARICTL" -s "$W/p1.sock" -f "$W/ctl.cf" -t 5 status 2>&1 | sed -n 's/^tcp clients: \([-0-9]*\) .*/\1/p')
    [ "$n" = 0 ] && break
    sleep 0.1; i=$((i + 1))
done
[ "$n" = 0 ] && echo "  PASS: no TCP connection is left over" || { echo "  FAIL: tcp clients: '$n' at the end"; RC=1; }
[ "$RC" -eq 0 ] && echo "=== run_tcp_unread_answer_test: all checks passed ===" || echo "=== run_tcp_unread_answer_test: FAILED ==="
exit "$RC"
