#!/bin/sh
# ==============================================================================
# run_reload_gives_way_test.sh
#
# 0.8: a reload builds its zones beside the queries.  The control thread leaves the CPU to the workers again and again (dns_long_work.h), as long as there are queries, and only then.  One worker and
# big.test with 500,000 records (a reload takes a second and more).  How often the thread has left the CPU is its number of voluntary context switches (procstat -r -H), which does not depend on what
# else the host does; the times are printed only.
#   1. without a query: the reload does not pause
#   2. beside queries over UDP: at least one pause for 12 ms of its CPU time; all the queries are answered, the zone is the new one
#   3. karictl gives up before the reload is done (-t 1): the server goes on and serves the new zone; a second reload that comes meanwhile waits for its turn and reads the file as it is then
#   4. dynamic updates during a reload: that of the zone waits, those of another zone do not
#   5. the server is stopped while it reloads beside queries: it ends as ever
# SKIP without procstat (FreeBSD) or perl.
# ==============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR" || exit 1

for c in perl procstat; do command -v $c >/dev/null 2>&1 || { echo "SKIP: $c is not installed"; exit 0; }; done
for b in ./karidns ./karictl ./dag; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done

T=$(mktemp -d "${TMPDIR:-/tmp}/reload_gives_way.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
QRY=""
cleanup() {
    [ -n "$QRY" ] && kill "$QRY" 2>/dev/null
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    rm -rf "$T" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }
now_ms() { perl -MTime::HiRes=time -e 'printf("%d\n", time * 1000)'; }
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=0:detect_leaks=0}"
P=$(kari_port 0 $((27000 + $$ % 4000)))
SECRET="cmVsb2FkLWdpdmVzLXdheS10ZXN0LWtleS0wMDAwMDA="
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$T/ctl.conf"
chmod 600 "$T/ctl.conf"
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"

RECORDS=500000
perl -e 'my ($f, $n) = @ARGV; open my $h, ">", $f or die; printf $h "h%d IN A 10.%d.%d.%d\n", $_, $_ >> 16, $_ >> 8 & 255, $_ & 255 for 1 .. $n; close $h or die' "$T/big.body" $RECORDS
# zone SERIAL: the next version of big.test takes the place of the file
zone() {
    { printf '$TTL 300\n@ IN SOA ns1 h %d 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' "$1"; cat "$T/big.body"; } > "$T/big.new"
    chmod 644 "$T/big.new"
    mv "$T/big.new" "$T/big.zone"
}
zone 1
printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.2\n' > "$T/small.zone"
cat > "$T/s.conf" <<E
options { port $P; directory "$T"; pid-file "none"; $USER_OPT worker-threads 1; zone-store none; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; };
control-channel { socket "$T/c.sock"; secret "$SECRET"; };
zone "small.test" { type master; file "$T/small.zone"; allow-update { 127.0.0.1; }; };
zone "big.test" { type master; file "$T/big.zone"; allow-update { 127.0.0.1; }; };
E
ctl() { ./karictl -s "$T/c.sock" -f "$T/ctl.conf" "$@" 2>&1; }
serial() { ./dag @127.0.0.1 -p "$P" big.test SOA +short +nohexdump +time=5 +tries=3 2>/dev/null | awk '{print $3}' | head -1; }
# wait_serial N SECONDS
wait_serial() { i=0; while [ "$(serial)" != "$1" ] && [ $i -lt $(($2 * 5)) ]; do sleep 0.2; i=$((i + 1)); done; [ "$(serial)" = "$1" ]; }
# the control thread: "<voluntary context switches> <ms of CPU>"
control() {
    for p in $SRV $(pgrep -P "$SRV"); do
        t=$(procstat -h -t "$p" 2>/dev/null | awk '/kd-control/ {print $2; exit}')
        [ -n "$t" ] || continue
        procstat -h -r -H "$p" | awk -v t="$t" '$2 != t {next}
            /voluntary context/ && !/involuntary/ {v = $NF}
            /(user|system) time/ {split($NF, a, ":"); ms += (a[1] * 3600 + a[2] * 60 + a[3]) * 1000}
            END {printf "%d %d\n", v, ms}'
        return
    done
}
# queries over UDP, one after the other, until it is killed: how many, how many without an answer in 5 s, the longest wait
cat > "$T/q.pl" <<'E'
use strict; use IO::Socket::INET; use Time::HiRes qw(time sleep);
my ($port, $out) = @ARGV; my ($n, $lost, $max, $stop) = (0, 0, 0, 0);
$SIG{TERM} = sub { $stop = 1 };
my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'udp') or die;
until ($stop) {
    my $id = ++$n & 0xffff; my $t = time;
    $s->send(pack('n6', $id, 0, 1, 0, 0, 0) . "\3www\5small\4test\0" . pack('n2', 1, 1));
    my $ok = 0;
    while (!$ok && time - $t < 5) { my $r = ''; vec($r, fileno($s), 1) = 1; next unless select($r, undef, undef, 0.2) > 0; $s->recv(my $m, 512); $ok = length($m) > 12 && unpack('n', $m) == $id }
    $lost++ unless $ok; my $d = time - $t; $max = $d if $d > $max; sleep 0.001;
}
open my $h, '>', $out or die; printf $h "%d %d %d\n", $n, $lost, $max * 1000; close $h;
E
ask() { rm -f "$T/q.out"; perl "$T/q.pl" "$P" "$T/q.out" & QRY=$!; sleep 0.5; }
# (not in a subshell: the client has written its file when it has been waited for)
asked() { kill "$QRY"; wait "$QRY" 2>/dev/null; QRY=""; Q=$(cat "$T/q.out"); }

echo "=== a reload gives way to the queries ==="
KARIDNS_NOSYSLOG=1 ./karidns -f -c "$T/s.conf" > "$T/s.log" 2>&1 &
SRV=$!
i=0
until ctl status > /dev/null 2>&1; do
    sleep 0.3; i=$((i + 1))
    kill -0 "$SRV" 2>/dev/null && [ $i -lt 300 ] || { echo "  FAIL: the server does not start"; tail -5 "$T/s.log"; exit 1; }
done
[ "$(serial)" = 1 ] || fail "big.test is not served"
[ -n "$(control)" ] || { echo "SKIP: procstat does not show the control thread"; exit 0; }
sleep 0.5

# reload_counted: "<ms> <switches> <ms of CPU> <reply>" of one reload
reload_counted() {
    a=$(control); : > "$T/go"; t0=$(now_ms); r=$(ctl -t 300 reload big.test | head -1); t1=$(now_ms); b=$(control)
    echo "$((t1 - t0)) $((${b% *} - ${a% *})) $((${b#* } - ${a#* })) $r"
}

echo "== 1. without a query"
zone 2
set -- $(reload_counted)
echo "  $1 ms, $3 ms of CPU, $2 times left the CPU"
[ "$4 $(serial)" = "OK 2" ] && pass "the zone is loaded again" || fail "the reload: $4, serial $(serial)"
[ "$2" -lt $(($3 / 24 + 12)) ] && pass "it does not pause" || fail "it pauses though nobody asks"

echo "== 2. beside queries"
zone 3
ask
set -- $(reload_counted)
asked
echo "  $1 ms, $3 ms of CPU, $2 times left the CPU; queries: $Q (asked, lost, longest ms)"
[ "$4 $(serial)" = "OK 3" ] && pass "the zone is loaded again" || fail "the reload: $4, serial $(serial)"
[ "$2" -ge $(($3 / 12)) ] && pass "it leaves the CPU to the queries again and again" || fail "it does not pause often enough"
Q=${Q#* }
[ "${Q% *}" = 0 ] && pass "every query is answered" || fail "queries without an answer"

echo "== 3. karictl does not wait to the end"
zone 4
ask
R=$(ctl -t 1 reload big.test)
RC=$?
if echo "$R" | grep -q "no reply from the server within 1 s"; then
    [ $RC -eq 1 ] && echo "$R" | grep -q "the server goes on with the reload" && pass "karictl says so, and that the server goes on; exit status 1" || fail "karictl: status $RC, $R"
    zone 5
    R=$(ctl -t 300 reload big.test | head -1)
    [ "$R" = "OK reloaded" ] && [ "$(serial)" = 5 ] && pass "a reload that comes meanwhile is done after it, with the file as it is then" || fail "the second reload: $R, serial $(serial)"
    zone 6
    ctl -t 1 reload big.test > /dev/null
    wait_serial 6 120 && pass "the first one goes on without karictl" || fail "the reload was not finished: serial $(serial)"
else
    echo "  (the reload takes less than a second here: $R)"
    wait_serial 4 10 || fail "the reload: serial $(serial)"
fi
asked
Q=${Q#* }
[ "${Q% *}" = 0 ] && pass "every query is answered" || fail "queries without an answer: $Q"

echo "== 4. updates while it reloads: that of the zone waits, those of another zone do not (one thread does them)"
cat > "$T/u.pl" <<'E'
use strict; use IO::Socket::INET; use Time::HiRes qw(time sleep);
my ($port, $stop) = @ARGV; my ($id, $n, $max) = (0, 0, 0);
sub update { my ($s, $z) = @_; my $name = sub { join('', map { pack('C/a', $_) } split /\./, $_[0]) . "\0" }; $id++;
  $s->send(pack('n6', $id, 5 << 11, 1, 0, 1, 0) . $name->($z) . pack('n2', 6, 1) . $name->("u$id.$z") . pack('n2Nn', 1, 1, 60, 4) . "\1\2\3\4"); return $id }
sub answer { my ($s, $i, $t) = @_; my $end = time + $t; while ((my $w = $end - time) > 0) { my $r = ''; vec($r, fileno($s), 1) = 1; select($r, undef, undef, $w) > 0 or next; $s->recv(my $a, 512); return ord(substr $a, 3, 1) & 15 if unpack('n', $a) == $i } -1 }
my ($big, $small) = map { IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'udp') } 1 .. 2;
my $t0 = time; my $b = update($big, 'big.test');
until (-e $stop) { my $t = time; my $r = answer($small, update($small, 'small.test'), 30); $r == 0 or die "small.test: $r\n"; last if -e $stop; my $d = time - $t; $max = $d if $d > $max; $n++; sleep 0.02 }      # (the last one may have waited for the update of big.test, which begins when the reload has ended)
my $r = answer($big, $b, 60); printf "%d %d %d %d\n", $n, $max * 1000, $r, (time - $t0) * 1000;
E
zone 7
rm -f "$T/stop" "$T/go"
(while [ ! -e "$T/go" ]; do sleep 0.05; done; sleep 0.3; exec perl "$T/u.pl" "$P" "$T/stop") > "$T/u.out" 2>&1 &
U=$!
set -- $(reload_counted)
touch "$T/stop"
wait $U
echo "  the reload $1 ms; updates of small.test, the longest wait, the RCODE of big.test and its wait: $(cat "$T/u.out")"
MS=$1
set -- $(cat "$T/u.out")
[ "${1:-x}" -ge 5 ] 2>/dev/null && [ "$2" -lt $((MS / 3 + 50)) ] && pass "the updates of another zone are done meanwhile" || fail "the updates of another zone waited for the reload"
[ "${3:-x}" = 0 ] && pass "the update of the zone is done after it" || fail "the update of the zone that was loaded: ${3:-none}"

echo "== 5. a stop while it reloads"
zone 8
ask
ctl -t 1 reload big.test > /dev/null &
C=$!
sleep 0.3
t0=$(now_ms)
kill "$SRV"
i=0
while kill -0 "$SRV" 2>/dev/null && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done
t1=$(now_ms)
kill "$QRY" 2>/dev/null; wait "$QRY" 2>/dev/null; QRY=""
wait $C 2>/dev/null
if kill -0 "$SRV" 2>/dev/null; then
    fail "the server does not end"
else
    wait "$SRV"; rc=$?
    SRV=""
    [ $rc -eq 0 ] && pass "the server ends ($((t1 - t0)) ms)" || fail "the server ends with status $rc"
fi
if grep -q "ERROR: AddressSanitizer\|runtime error:\|ERROR: ThreadSanitizer" "$T/s.log"; then fail "a sanitizer report: $(grep -m1 'Sanitizer\|runtime error:' "$T/s.log")"; fi

[ $FAILED -eq 0 ] && { echo "ALL PASSED"; exit 0; }
echo "$FAILED FAILED"
exit 1
