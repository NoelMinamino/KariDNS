#!/bin/sh
# ==============================================================================
# run_update_queue_test.sh
#
# 0.8: a dynamic update builds the whole next version of its zone.  It is done by a thread of its own (dns_update_queue.c), and nobody but its client waits.  worker-threads 1, so that there
# is one worker for everything (2 for part 3: as many updates at once as workers); big.test has 200,000 records (an update of it takes 0.7 s on a fast host, seconds on a slow one: T, measured first).
#   1. queries over UDP and TCP beside updates of big.test: no answer takes half of T
#   2. on one connection an UPDATE of big.test and queries in one write: everything is answered in order; with tcp-connection-reuse no the update alone, and the stream ends
#   3. two updates of big.test from two clients are done in the order they came; one of another zone that came after them is answered first
#   4. clients that go while their update waits (a reset, a close, the end of the sending side): all the updates are done, and the last client has its answer
#   5. a signature with a fudge of 1 s, whose update waits for more than 2: it is held against the time the message came
#   6. the zone is loaded again while updates of it wait: they are done; it is taken out of the configuration: NOTAUTH
#   7. 110 updates of one zone at once and update-quota 20 (which came with the reconfig of 6): the others are dropped, logged and counted (karictl stats), and the server goes on
#   8. the server is stopped while updates wait: it ends as ever
#      and with a rate-limit the answers over UDP are counted, cut (TC) and dropped as those of a worker, and signed
#   9. nsupdate of BIND, when it is installed, over UDP and TCP, signed and not
# Updates over UDP and over TCP in 1, 5 and 7.
# KARIDNS, KARICTL: other binaries (a sanitizer build).  Needs perl with Digest::SHA.
# ==============================================================================
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
perl -MDigest::SHA -e 1 2>/dev/null || { echo "SKIP: perl with Digest::SHA is not installed"; exit 0; }
KARIDNS=${KARIDNS:-$ROOT_DIR/karidns}
KARICTL=${KARICTL:-$ROOT_DIR/karictl}
DAG=${DAG:-$ROOT_DIR/dag}
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] || kari_make -C "$ROOT_DIR" karidns karictl dag >/dev/null || exit 1

PORT=$(kari_port_outside 0)                  # (nsupdate over TCP)
PC=$(kari_port 1 $((33100 + $$ % 3000)))     # the server that closes after each answer
PL=$(kari_port 2 $((36200 + $$ % 3000)))     # the one with a rate limit
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-updq.XXXXXX")"
chmod 755 "$W"
SERVER_PID=""
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
RC=1
cleanup() {
    kari_kill_tree $SERVER_PID
    [ "$RC" -eq 0 ] || { echo "--- the server's log"; tail -25 "$W/karidns.log"; }
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

SOA='$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n'
zone() { printf "$SOA"; perl -e 'printf "h%d IN A 10.%d.%d.%d\n", $_, $_ >> 16, $_ >> 8 & 255, $_ & 255 for 1 .. $ARGV[0]' "$1"; }
zone 200000 > "$W/big.zone"; zone 20000 > "$W/mid.zone"; zone 10 > "$W/small.zone"
SECRET=$(perl -MMIME::Base64 -e 'print encode_base64("k" x 32, "")')
kari_ctl_conf "$SCRIPT_DIR/karictl-test.conf" "$W/karictl.conf" "$W/ctl.sock"
zones() { for z in $1; do echo "zone \"$z.test\" { type primary; file \"$W/${z%%[0-9]*}.zone\"; allow-update { 127.0.0.1; key \"k\"; }; };"; done; }
conf() {                                     # PORT REUSE SOCKET WORKERS
    cat <<CONF
key "k" { algorithm hmac-sha256; secret "$SECRET"; };
options { port $1; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT worker-threads $4; tcp-connection-reuse $2; };
control-channel { socket "$3"; algorithm hmac-sha256; secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl"; };
CONF
}
{ conf "$PORT" yes "$W/ctl.sock" 1; zones "big big2 mid small"; } > "$W/karidns.conf"
{ conf "$PORT" yes "$W/ctl.sock" 1 | sed 's/worker-threads/update-quota 20; &/'; zones "big mid small"; } > "$W/without.conf"
{ conf "$PC" no "$W/ctl2.sock" 2; zones "big small"; } > "$W/close.conf"
{ conf "$PL" no "$W/ctl3.sock" 1 | sed 's/worker-threads/rate-limit { responses-per-second 2; slip 2; }; &/'; zones "small"; } > "$W/limit.conf"
chmod 644 "$W"/*; chmod 600 "$W/karictl.conf"

cat > "$W/t.pl" <<'PERL'
use strict; use warnings;
use Socket qw(:all);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);
use Digest::SHA qw(hmac_sha256);
$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($port, $pc, $w, $ctl, $pl) = @ARGV;
my $fails = 0;
sub check { my ($ok, $what, $why) = @_; print $ok ? "  PASS: $what\n" : "  FAIL: $what ($why)\n"; $fails++ unless $ok; }
sub now { return clock_gettime(CLOCK_MONOTONIC) }
sub wire { return join('', map { chr(length $_) . $_ } split /\./, $_[0]) . "\0" }
sub query { my ($id, $name) = @_; return pack('nnnnnn', $id, 0, 1, 0, 0, 0) . wire($name) . pack('nn', 1, 1) }
# an UPDATE that adds NAME.ZONE A 192.0.2.N, or deletes it (N = 0)
sub update { my ($id, $zone, $name, $n) = @_;
    return pack('nnnnnn', $id, 5 << 11, 1, 0, 1, 0) . wire($zone) . pack('nn', 6, 1) . chr(length $name) . "$name\xc0\x0c" . ($n ? pack('nnNnC4', 1, 1, 300, 4, 192, 0, 2, $n) : pack('nnNn', 1, 255, 0, 0)); }
sub sign { my ($m, $time, $fudge) = @_;     # TSIG (RFC 8945) with the key "k"
    my ($k, $alg) = (wire('k'), wire('hmac-sha256')); my $t = pack('nNn', 0, $time, $fudge);
    my $mac = hmac_sha256($m . $k . pack('nN', 255, 0) . $alg . $t . pack('nn', 0, 0), 'k' x 32);
    my $rd = $alg . $t . pack('n', 32) . $mac . substr($m, 0, 2) . pack('nn', 0, 0);
    return substr($m, 0, 10) . pack('n', 1 + unpack('x10 n', $m)) . substr($m, 12) . $k . pack('nnNn', 250, 255, 0, length $rd) . $rd; }
sub client { my $p = shift || $port; socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!"; connect($s, pack_sockaddr_in($p, inet_aton('127.0.0.1'))) or die "connect: $!"; return $s; }
sub put { my $s = shift; my $q = join '', map { pack('n', length $_) . $_ } @_; syswrite($s, $q) == length $q or die "write: $!"; }
sub uclient { my $p = shift || $port; socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!"; connect($s, pack_sockaddr_in($p, inet_aton('127.0.0.1'))) or die "connect: $!"; return $s; }
sub uput { my ($s, $m) = @_; defined syswrite($s, $m) or die "send: $!"; }
sub uanswer { my ($s, $secs) = @_; my $r = ''; vec($r, fileno $s, 1) = 1; select($r, undef, undef, $secs || 120) or return; my $m; return sysread($s, $m, 65536) ? $m : (); }
# reads until N messages are there (or the end of the stream, or SECONDS); $eof: the stream ended
our $eof;
sub answers { my ($s, $n, $secs) = @_; my ($buf, @m) = (''); my $end = now() + ($secs || 120); $eof = 0;
    while (@m < $n) {
        my $left = $end - now(); last if $left <= 0;
        my $r = ''; vec($r, fileno $s, 1) = 1; select($r, undef, undef, $left) or last;
        if (!sysread($s, $buf, 65536, length $buf)) { $eof = 1; last }
        while (length $buf >= 2 && length $buf >= 2 + unpack('n', $buf)) { my $l = unpack('n', $buf); push @m, substr($buf, 2, $l); substr($buf, 0, 2 + $l) = ''; } }
    return @m; }
sub said { return join ' ', map { unpack('n', $_) . ':' . (unpack('x3 C', $_) & 15) } @_ }     # "id:rcode ..."
sub has { my ($p, $name) = @_; my $s = client($p); put($s, query(9, $name)); my ($m) = answers($s, 1); return $m && (unpack('x3 C', $m) & 15) == 0 ? unpack('x6 n', $m) : 0 }
# children that ask one query after the other, over UDP and TCP, until SIGTERM, and write the longest time and what they lost
my @ask;
sub ask { my ($udp) = @_; my $pid = fork(); return push @ask, $pid if $pid;
    my ($stop, $worst, $n, $lost, $s) = (0, 0, 0, 0); $SIG{TERM} = sub { $stop = 1 };
    if ($udp) { socket($s, PF_INET, SOCK_DGRAM, 0); connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) }
    while (!$stop) {
        $n = $n % 60000 + 1; my ($q, $t, $ok) = (query($n, 'ns1.small.test'), now(), 0);
        if ($udp) { syswrite($s, $q); while (now() < $t + 5) { my $r = ''; vec($r, fileno $s, 1) = 1; select($r, undef, undef, $t + 5 - now()) > 0 or next; sysread($s, my $m, 4096) or next; if (unpack('n', $m) == $n) { $ok = 1; last } } }
        else { $s = client(); put($s, $q); $ok = said(answers($s, 1, 5)) eq "$n:0" }
        my $d = now() - $t; $worst = $d if $d > $worst; $lost++ unless $ok; sleep 0.002;
    }
    open my $f, '>', "$w/ask.$udp" or die; print $f "$worst $n $lost\n"; close $f; exec '/usr/bin/true' or exit 0; }

my $s = client(); my $t = now(); put($s, update(1, 'big.test', 'first', 1)); my $a = said(answers($s, 1)); my $T = now() - $t;
check($a eq '1:0' && has($port, 'first.big.test'), sprintf('an update of 200,000 records is done: %.2f s', $T), $a);

my $u = uclient(); my $n;
for my $over ('TCP', 'UDP') {
@ask = (); ask(1); ask(0); sleep 0.3;
$t = now(); $n = 0; while ($n < 4) { my $m = update(10 + $n, 'big.test', "b$n$over", 1); if ($over eq 'UDP') { uput($u, $m); $a = said(uanswer($u)) } else { put($s, $m); $a = said(answers($s, 1)) } last if $a ne (10 + $n) . ':0'; $n++ }
$T = (now() - $t) / 4 if $n == 4;
kill 'TERM', @ask; waitpid $_, 0 for @ask;
for my $udp (1, 0) { open my $f, '<', "$w/ask.$udp" or die; my ($worst, $asked, $lost) = split ' ', <$f>;
    my $what = sprintf '%d queries over %s beside 4 updates of %.2f s over %s: the longest took %.3f s', $asked, $udp ? 'UDP' : 'TCP', $T, $over, $worst;
    check($n == 4 && !$lost && $worst < $T / 2, $what, "$what, $lost lost, $n updates done"); }
}
uput($u, update(1, 'big.test', 'u1', 1)); uput($u, query(2, 'ns1.small.test')); $a = said(map { uanswer($u) } 1, 2);
check($a eq '2:0 1:0' && has($port, 'u1.big.test'), 'UDP: an update, then a query: the query is answered while the update is done', $a);
$a = said(map { uput($u, $_); uanswer($u) } update(3, 'other.test', 'x', 1), update(4, 'small.test', 'u2', 1), sign(update(5, 'small.test', 'u3', 1), time() - 1000, 300), sign(update(6, 'small.test', 'u4', 1), time(), 300));
check($a eq '3:9 4:0 5:9 6:0', 'UDP: no zone of ours, a good one, an old signature, a good signature: NOTAUTH, done, NOTAUTH, done', $a);

my ($full, $slip, $none, $unsigned) = (0, 0, 0, 0); my $l3 = uclient($pl);
for my $i (1 .. 12) { uput($l3, sign(update($i, 'small.test', "l$i", 1), time(), 300)); my $m = uanswer($l3, 0.5); if (!defined $m) { $none++; next }
    unpack('x2 C', $m) & 2 ? $slip++ : $full++; $unsigned++ unless unpack('n', $m) == $i && unpack('x10 n', $m) == 1 && $m =~ /\x01k\x00\x00\xfa\x00\xff/ }
check($full > 0 && $slip > 0 && $none > 0 && !$unsigned && 12 == grep({ has($pl, "l$_.small.test") } 1 .. 12), "rate-limit counts the answers of updates over UDP: $full whole, $slip with TC, $none dropped, all signed; the 12 updates are done",
    "$full whole, $slip with TC, $none dropped, $unsigned not signed");
$s = client(); put($s, query(1, 'ns1.small.test'), update(2, 'big.test', 'p1', 1), query(3, 'p1.big.test'), update(4, 'small.test', 'p2', 1), query(5, 'p2.small.test'));
my @m = answers($s, 5); check(said(@m) eq '1:0 2:0 3:0 4:0 5:0' && unpack('x6 n', $m[2]) == 1 && unpack('x6 n', $m[4]) == 1, 'queries and updates in one write: each is answered in its turn', said(@m));
my $c = client($pc); put($c, update(1, 'big.test', 'c1', 1), query(2, 'ns1.small.test'));
@m = answers($c, 2); check(said(@m) eq '1:0' && $eof && has($pc, 'c1.big.test'), 'tcp-connection-reuse no: the update is answered and the stream ends', said(@m));

my @c = map { client($pc) } 1 .. 3;
put($c[0], update(1, 'big.test', 'order', 1)); sleep 0.05; put($c[1], update(2, 'big.test', 'order', 0)); sleep 0.05; put($c[2], update(3, 'small.test', 'other', 1));
$t = now(); $a = said(answers($c[2], 1)); my $d = now() - $t; my $r = ''; vec($r, fileno $c[1], 1) = 1; my $second = select($r, undef, undef, 0);
check($a eq '3:0' && !$second, sprintf('an update of another zone does not wait for those of big.test: %.3f s', $d), "$a, the second update of big.test was answered before: $second");
$a = said(answers($c[0], 1)) . ' ' . said(answers($c[1], 1)); check($a eq '1:0 2:0' && !has($pc, 'order.big.test'), 'two updates of a zone are done in the order they came', $a);

@c = map { client() } 1 .. 4;
put($c[0], update(1, 'big.test', 'g0', 1)); sleep 0.05;
put($c[$_], update(1, 'big.test', "g$_", 1)) for 1 .. 3; sleep 0.05;
setsockopt($c[1], SOL_SOCKET, SO_LINGER, pack('ii', 1, 0)); close $c[1]; close $c[2]; shutdown $c[3], 1;
$a = said(answers($c[0], 1)); @m = answers($c[3], 2); my $e = $eof;
check($a eq '1:0' && said(@m) eq '1:0' && $e, 'a client that has ended its sending side has its answer, then the stream ends', "$a, " . said(@m));
check(!grep({ !has($port, "g$_.big.test") } 0 .. 3), 'the updates of the clients that went (a reset, a close) are done', join ' ', map { has($port, "g$_.big.test") } 0 .. 3);
close $_ for @c[0, 3];

# as many updates of big.test, each on its own connection, as take SECONDS and more
sub fill { my ($zone, $secs) = @_; my $k = int($secs / $T) + 2; my @f = map { client() } 1 .. $k; put($f[$_], update(1, $zone, "f$_", 1)) for 0 .. $k - 1; return @f }
my @f = fill('big.test', 3); my $x = client(); $t = now(); uput($u, sign(update(8, 'big.test', 'usig', 1), time(), 1)); put($x, sign(update(7, 'big.test', 'sig', 1), time(), 1));
$a = said(uanswer($u), answers($x, 1)); $d = now() - $t;
check($a eq '8:0 7:0' && $d > 2.2 && has($port, 'sig.big.test') && has($port, 'usig.big.test'), sprintf('a signature with a fudge of 1 s, looked at after %.1f s: held against the time it came', $d), sprintf '%s after %.1f s', $a, $d);
$x = client(); put($x, sign(update(8, 'big.test', 'old', 1), time() - 5, 1)); $a = said(answers($x, 1)); check($a eq '8:9', 'one that was too old when it came: NOTAUTH', $a);

@f = fill('big.test', 1); my $o = `$ctl reload big.test 2>&1`; $a = join ' ', map { said(answers($_, 1)) } @f;
check($? == 0 && $a eq join(' ', ('1:0') x @f) && has($port, "f$#f.big.test"), scalar(@f) . ' updates and a reload of the zone: all done', "$o $a");
@f = fill('big2.test', 6); rename "$w/karidns.conf", "$w/with.conf"; rename "$w/without.conf", "$w/karidns.conf";
$o = `$ctl reconfig 2>&1`; $a = join ' ', map { said(answers($_, 1)) } @f;
check($a =~ /^1:0(?: 1:0)*(?: 1:9)+$/, 'updates that wait when the zone is taken out of the configuration: NOTAUTH', "$o $a");

sleep 1.1;                                  # (the log takes 20 lines of a category a second)
@f = map { $_ & 1 ? client() : uclient() } 1 .. 110; for (0 .. 109) { my $m = update($_, 'mid.test', "m$_", 1); $_ & 1 ? uput($f[$_], $m) : put($f[$_], $m) }
my $q = client(); put($q, update(1, 'mid.test', 'none', 1), query(2, 'ns1.small.test')); $a = said(answers($q, 1));
check($a eq '2:0', 'an update beyond the places is dropped, the connection stays and the next message is answered', $a);
uput($u, update(1, 'mid.test', 'none', 1)); uput($u, query(2, 'ns1.small.test')); $a = said(uanswer($u)); check($a eq '2:0', '... over UDP too', $a);
my %n; my $end = now() + 5 + 12 * $T; for (0 .. 109) { my $secs = $end - now(); $secs = 0.05 if $secs < 0.05; $n{($_ & 1 ? uanswer($f[$_], $secs) : answers($f[$_], 1, $secs)) ? 'done' : 'dropped'}++ }
open my $l, '<', "$w/karidns.log" or die; my $drops = grep { /mid\.test\/IN': update failed: too many DNS UPDATEs queued \(dropped\)/ } <$l>;
$o = `$ctl stats 2>&1`; my ($cd) = $o =~ /^karidns_updates_total\{result="dropped"\} (\d+)$/m; my ($cw) = $o =~ /^karidns_updates_waiting (\d+)$/m; my $j = `$ctl stats -f json 2>&1`;
check(defined $cd && $cd == ($n{dropped} || 0) + 2 && $cw == 0 && $j =~ /"updates":\{"waiting":0,"running":0,"done":\d+,"dropped":$cd,"expired":0\}/, "karictl stats counts them: $cd", 'dropped ' . ($cd // 'none') . ', waiting ' . ($cw // 'none'));
check(($n{done} || 0) >= 20 && $n{done} <= 40 && $n{done} + ($n{dropped} || 0) == 110 && $drops > 0, "110 updates at once: $n{done} done, @{[$n{dropped} || 0]} dropped, $drops lines in the log", "done @{[$n{done} || 0]}, dropped @{[$n{dropped} || 0]}, $drops lines");

@f = fill('big.test', 60);                  # (they wait while the server is stopped)
exit($fails != 0);
PERL

echo "=== Dynamic updates in threads of their own ==="
"$KARIDNS" -f "$W/karidns.conf" > "$W/karidns.log" 2>&1 &
MAIN=$!
"$KARIDNS" -f "$W/close.conf" > "$W/close.log" 2>&1 &
SERVER_PID="$MAIN $!"
"$KARIDNS" -f "$W/limit.conf" > "$W/limit.log" 2>&1 &
SERVER_PID="$SERVER_PID $!"
kari_wait_answer "$DAG" "$PORT" small.test 60 && kari_wait_answer "$DAG" "$PC" small.test 60 && kari_wait_tcp_port "$PL" 60 || { echo "FAIL: the server did not start"; exit 1; }
FAILED=0
if command -v nsupdate >/dev/null 2>&1; then
    n=0
    for o in "" "-v" "-y hmac-sha256:k:$SECRET" "-v -y hmac-sha256:k:$SECRET"; do
        n=$((n + 1))
        r=$(printf 'server 127.0.0.1 %s\nzone small.test\nprereq nxdomain ns%s.small.test\nupdate add ns%s.small.test 300 A 192.0.2.%s\nsend\n' "$PORT" "$n$n" "$n$n" "$n" | nsupdate $o 2>&1)
        a=$("$DAG" @127.0.0.1 -p "$PORT" "ns$n$n.small.test" A +short)
        case $o in *-v*) p=TCP ;; *) p=UDP ;; esac; case $o in *-y*) p="$p, signed" ;; esac
        if [ -z "$r" ] && [ "$a" = "192.0.2.$n" ]; then echo "  PASS: nsupdate over $p"; else echo "  FAIL: nsupdate over $p: '$r', the name has '$a'"; FAILED=1; fi
    done
else echo "  SKIP: nsupdate is not installed"; fi
perl "$W/t.pl" "$PORT" "$PC" "$W" "$KARICTL -c $W/karictl.conf" "$PL" || FAILED=1

t0=$(date +%s); kill -TERM "$MAIN"
i=0; while kari_alive "$MAIN" && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
if kari_alive "$MAIN"; then echo "  FAIL: the server did not stop in 30 s while updates waited"; FAILED=1; else echo "  PASS: the server was stopped while updates waited: $(($(date +%s) - t0)) s"; fi
if grep -qE "AddressSanitizer|ThreadSanitizer|runtime error|proc\.crash" "$W/karidns.log" "$W/close.log" "$W/limit.log"; then echo "  FAIL: a report in the log"; grep -E "Sanitizer|runtime error|crash" "$W/karidns.log" "$W/close.log" "$W/limit.log" | head; FAILED=1; fi

RC=$FAILED
[ "$RC" -eq 0 ] && echo "=== PASS ===" || echo "=== FAIL ==="
exit "$RC"
