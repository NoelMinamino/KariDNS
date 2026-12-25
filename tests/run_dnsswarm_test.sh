#!/bin/sh
# dnsswarm (docs/dnsswarm.md) against scripted servers: a perl DNS server on loopback (UDP and TCP) that, by the name it is asked for, drops the first tries,
# truncates, refuses EDNS, asks for a cookie, fails, or denies the name, and that writes each query it gets to a log.  The checks compare dnsswarm's report with
# that log: retries and backoff, TC to TCP, the EDNS steps, a dead server that is left alone and found again, a slow server that is asked less, cookies,
# the forwarder's cache (positive, NXDOMAIN, NODATA, CNAME), the source addresses, the arrival patterns, JSON, agents and a controller, the examples of the manual.
# Bounded waits only.  No real domain names: example.test.  SKIP without perl.
# 127.0.0.2: there on Linux; on FreeBSD and macOS added to lo0 and removed again when run as root, else that part is a SKIP.
# DNSSWARM=./dnsswarm-asan: the same under the sanitizers.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
cd "$DIR/.." || exit 1
SW="${DNSSWARM:-./dnsswarm}"
[ -x "$SW" ] || { echo "SKIP: no $SW"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
P1=$(kari_port 0 15771)
P2=$(kari_port 1 15772)
A1=$(kari_port 2 15773)
A2=$(kari_port 3 15774)
A3=$(kari_port 4 15775)
PX=$(kari_port 5 15776)   # nothing listens here
S1=127.0.0.1:$P1
S2=127.0.0.1:$P2
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsswarm.XXXXXX") || exit 1
PIDS=""
ALIAS=""
cleanup() {
    set +e
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    [ -n "$ALIAS" ] && ifconfig lo0 inet 127.0.0.2 -alias
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
OUT="$W/out"; ERR="$W/err"; RC=0
# run ARGS: dnsswarm with a JSON report; OUT, ERR, RC
# -t 10: these runs are answered; the default of 1 s would add retries on a host that stalls.  A run that must time out gives its own -t (the later one wins)
run() { "$SW" -j -t 10 "$@" > "$OUT" 2> "$ERR"; RC=$?; }
# j FIELD: a field of the whole run (srv: of one server)
j() { sed -n 's/,"servers":.*//; s/.*[{,]"'"$1"'":\([0-9.]*\).*/\1/p' "$OUT" | head -1; }
# srv N FIELD: a field of server N (from 0) in the report
srv() { perl -e 'local $/; $_ = <STDIN>; my @s = /\{"server":(.*?)\}/g; print $1 if $s[$ARGV[0]] =~ /"$ARGV[1]":([0-9.]+)/' "$1" "$2" < "$OUT"; }
# want WHAT FIELD=VALUE...: exit 0 and these fields of the report; every report must account for each lookup
want() {
    _w=$1; shift
    [ "$RC" -eq 0 ] || fail "$_w: exit $RC: $(cat "$ERR")"
    for _f in "$@"; do
        [ "$(j "${_f%%=*}")" = "${_f#*=}" ] || fail "$_w: ${_f%%=*} is $(j "${_f%%=*}"), not ${_f#*=}: $(cat "$OUT")"
    done
    perl -e 'local $/; $_ = <STDIN>; my %v; $v{$1} = $2 while /"(\w+)":([0-9.]+)/g; exit !($v{lookups} == $v{ok} + $v{failed} + $v{abandoned} + $v{hit} + $v{neg_hit})' < "$OUT" ||
        fail "$_w: the lookups do not add up: $(cat "$OUT")"
}
between() { perl -e 'exit !($ARGV[0] ne "" && $ARGV[0] >= $ARGV[1] && $ARGV[0] <= $ARGV[2])' "${1:-}" "$2" "$3"; }
# one client whose first ten lookups are more than 0.1 s apart (this seed), so each one knows what the last one learnt
SEQ="-c 1 -Q 5 --seed 99"
# newlog: the server logs start again (the servers append)
newlog() { : > "$W/log1"; : > "$W/log2"; }
# bg ARGS: dnsswarm in the background: OUT, ERR, BG.  The files are emptied here, not only by the child: until the child has opened them they hold the lines of the run
# before, and a wait for a line of this run would end at once.  A SIGTERM then meets a child that is still the shell, which dies of it, or loses it (FreeBSD's sh:
# taken by the handler of the trap that the child inherited, and gone with the exec), and dnsswarm runs on
bg() { : > "$OUT"; : > "$ERR"; "$SW" -t 10 "$@" > "$OUT" 2> "$ERR" & BG=$!; PIDS="$PIDS $BG"; }
wait_exit() { # PID SECONDS
    _i=0
    while kill -0 "$1" 2>/dev/null; do
        _i=$((_i + 1)); [ "$_i" -le $(($2 * 10)) ] || return 1
        sleep 0.1
    done
    return 0
}

# ---------------------------------------------------------------- the server
# A log line: time, proto, source address, source port, ID, qname, qtype, EDNS size (0: none), DO, RD, client cookie, server cookie, not before.
# "time" is when the query was read, which on a busy host is any time late; "not before" is the last moment the UDP socket was seen empty: the query arrived between the
# two.  A check of a wait of dnsswarm fails only when these bounds show it (two queries were at most "time of the second - not before of the first" apart), so a late
# read cannot fail a client that waits rightly.  The loop looks at the socket every few milliseconds, which keeps the bounds close.
# The first label that is one of the words below says what happens; the rest answer with an A record.  COUNTERS are by the whole name.
cat > "$W/mock.pl" <<'PERL'
use strict; use warnings; use IO::Socket::INET; use IO::Select; use Time::HiRes 'time'; use Socket;
my ($port, $log, $ctl) = @ARGV;   # $ctl: a file: "down" drops all, "slow" answers after 1 s
my $u = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'udp') or die "udp: $!";
my $t = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'tcp', Listen => 100, ReuseAddr => 1) or die "tcp: $!";
setsockopt($u, SOL_SOCKET, SO_RCVBUF, 1 << 18);
open my $lf, '>>', $log or die; $lf->autoflush(1);
my $empty = time;   # the UDP socket held nothing then
my (%n, @later, %conn);
$SIG{PIPE} = 'IGNORE';
sub name { join('', map { chr(length) . $_ } split /\./, $_[0]) . "\0" }
sub rr { my ($o, $type, $ttl, $rd) = @_; name($o) . pack('nnNn', $type, 1, $ttl, length $rd) . $rd }
my $A = "\xc0\0\2\1";
my $SOA = rr('example.test', 6, 900, name('ns.example.test') . name('h.example.test') . pack('N5', 1, 2, 3, 4, 60));
sub answer {
    my ($q, $proto, $ip, $pt) = @_;
    return if length $q < 17;
    my ($id, $fl, $qd, undef, undef, $ar) = unpack 'n6', $q;
    my ($o, @l) = (12);
    while (my $c = ord substr($q, $o, 1)) { push @l, substr($q, $o + 1, $c); $o += 1 + $c }
    my $qn = lc join '.', @l;
    my $qt = unpack 'n', substr($q, $o + 1, 2);
    my $quest = substr($q, 12, $o + 5 - 12);
    my ($size, $do, $cc, $sc) = (0, 0, '', '');
    if ($ar) {
        my $r = $o + 5;
        $size = unpack 'n', substr($q, $r + 3, 2);
        $do = ord(substr $q, $r + 7, 1) >> 7;
        my $opt = substr($q, $r + 11);
        while (length $opt >= 4) { my ($c, $l) = unpack 'nn', $opt; ($cc, $sc) = (substr($opt, 4, 8), substr($opt, 12, $l - 8)) if $c == 10; $opt = substr($opt, 4 + $l) }
    }
    printf $lf "%.4f %s %s %d %d %s %d %d %d %d %s %s %.4f\n", time, $proto, $ip, $pt, $id, $qn, $qt, $size, $do, ($fl >> 8) & 1, unpack('H*', $cc) || '-', unpack('H*', $sc) || '-', $empty;
    my $mode = ''; if (open my $c, '<', $ctl) { $mode = <$c> // ''; chomp $mode }
    return if $mode eq 'down';
    my ($w) = grep { /^(drop\d|tc|noedns|smalledns|badvers|cookie|cookietcp|servfail|refused|stray|junk|nx|nosoa|nodata|cname)$/ } @l; $w //= '';
    my ($rc, $flag, @an, @au) = (0, 0);
    my $k = ++$n{"$qn $qt"};
    return if $w =~ /^drop(\d)/ && $k <= $1;
    my ($opt, $extra) = ($size > 0, '');
    if ($w eq 'tc' && $proto eq 'udp') { $flag = 0x200 }
    elsif ($w eq 'noedns' && $size) { $rc = 1; $opt = 0 }
    elsif ($w eq 'smalledns' && $size > 512) { $rc = 1; $opt = 0 }
    elsif ($w eq 'badvers' && $size) { $rc = 16 }
    elsif ($w =~ /^cookie/) {
        my $good = "SERVERCK" . substr($cc . "\0" x 8, 0, 8);
        $extra = pack('nn', 10, 24) . $cc . $good if length $cc;
        $rc = 23 if $proto eq 'udp' && ($w eq 'cookietcp' || $sc ne $good);
    }
    elsif ($w eq 'servfail') { $rc = 2 } elsif ($w eq 'refused') { $rc = 5 }
    elsif ($w eq 'nx') { $rc = 3; @au = ($SOA) } elsif ($w eq 'nosoa') { $rc = 3 } elsif ($w eq 'nodata') { @au = ($SOA) }
    elsif ($w eq 'cname') { @an = (rr($qn, 5, 300, name('target.example.test')), rr('target.example.test', 1, 1, $A)) }
    @an = (rr($qn, 1, $qn =~ /short/ ? 1 : 300, $A)) if !$rc && !$flag && !@an && !@au;
    my $m = pack('n6', $id, 0x8000 | $flag | ($fl & 0x100) | ($rc & 15), 1, scalar @an, scalar @au, $opt ? 1 : 0) . $quest . join('', @an, @au);
    $m .= "\0" . pack('nnCCnn', 41, 1232, $rc >> 4, 0, 0, length $extra) . $extra if $opt;
    my @m = ($m);
    @m = (pack('n', $id ^ 1) . substr($m, 2), $m) if $w eq 'stray';
    @m = (substr $m, 0, length($m) - 14) if $w eq 'junk' && $k == 1;   # cut in the answer
    return ($mode eq 'slow' ? 1 : 0, @m);
}
my $sel = IO::Select->new($u, $t);
print STDERR "serving\n";
while (1) {
    my $now = time;
    while (@later && $later[0][0] <= $now) { my $x = shift @later; send $u, $x->[1], 0, $x->[2] }
    my $looked = time;
    my @ready = $sel->can_read(@later ? 0.002 : 0.005);
    $empty = $looked unless grep { $_ == $u } @ready;
    for my $h (@ready) {
        if ($h == $u) {
            my $from = recv $u, my $q, 4096, 0; next unless $from;
            my ($pt, $ip) = sockaddr_in $from;
            my ($wait, @m) = answer($q, 'udp', inet_ntoa($ip), $pt);
            for my $m (@m) { if ($wait) { push @later, [time + $wait, $m, $from] } else { send $u, $m, 0, $from } }
        } elsif ($h == $t) {
            my $c = $t->accept or next; $sel->add($c); $conn{$c} = '';
        } else {
            my $r = sysread $h, my $x, 4096;
            if (!$r) { $sel->remove($h); delete $conn{$h}; close $h; next }
            $conn{$h} .= $x;
            next if length $conn{$h} < 2 || length $conn{$h} < 2 + unpack 'n', $conn{$h};
            my (undef, @m) = answer(substr($conn{$h}, 2), 'tcp', $h->peerhost, $h->peerport);
            for my $m (@m) { my $f = pack('n', length $m) . $m; syswrite $h, substr($f, 0, 5); select undef, undef, undef, 0.002; syswrite $h, substr($f, 5) }   # in two pieces
            $sel->remove($h); delete $conn{$h}; close $h;
        }
    }
}
PERL
: > "$W/ctl1"; : > "$W/ctl2"; newlog
perl "$W/mock.pl" "$P1" "$W/log1" "$W/ctl1" 2> "$W/mock1.err" & PIDS="$PIDS $!"
perl "$W/mock.pl" "$P2" "$W/log2" "$W/ctl2" 2> "$W/mock2.err" & PIDS="$PIDS $!"
kari_wait_log "$W/mock1.err" serving 10 && kari_wait_log "$W/mock2.err" serving 10 || { cat "$W/mock1.err" "$W/mock2.err"; fail "the servers did not start"; exit 1; }
lines() { wc -l < "$W/$1" | tr -d ' '; }

# ---------------------------------------------------------------- 1. usage
"$SW" > "$OUT" 2> "$ERR"; [ $? -eq 2 ] && grep -q '^usage: dnsswarm' "$ERR" || fail "no arguments: usage and exit 2"
"$SW" --help > "$OUT" 2> "$ERR"; [ $? -eq 0 ] && grep -q '^usage: dnsswarm' "$OUT" && [ ! -s "$ERR" ] || fail "--help"
"$SW" --version > "$OUT" 2>&1; [ $? -eq 0 ] && grep -Eq '^dnsswarm .* \((kqueue|epoll|poll)\)$' "$OUT" || fail "--version: $(cat "$OUT")"
usage_err() { # PATTERN ARGS
    _p=$1; shift
    "$SW" "$@" > "$OUT" 2> "$ERR"; _r=$?
    [ "$_r" -eq 2 ] && grep -q -- "$_p" "$ERR" && [ ! -s "$OUT" ] || fail "dnsswarm $*: exit $_r, not 2 with '$_p': $(cat "$ERR")"
}
usage_err 'no server' -n a.example.test
usage_err 'no names' -s "$S1"
usage_err 'unknown option' -s "$S1" --nonsense
usage_err 'cannot read' -s "$S1" -d "$W/missing"
usage_err 'line 2' -s "$S1" -d /dev/stdin <<'EOF'
good.example.test
bad..name
EOF
usage_err '192.0.2.77' -s "$S1" -n a.example.test --bind-addr 192.0.2.77
usage_err 'ranges for tests' -s "$S1" -n a.example.test -b 203.0.113.0/24
usage_err 'no --rate with it' --agent 127.0.0.1:1 -Q 100   # an agent's load is the controller's
usage_err 'no --no-edns with it' --no-edns --agent 127.0.0.1:1
usage_err 'resolve' -s 'no such host' -n a.example.test
echo "ok: usage errors, --help, --version ($("$SW" --version))"

# ---------------------------------------------------------------- 2. all is well, then nobody is there
newlog
run -s "$S1" -n www.example.test -N 200 -Q 400 -c 20 --seed 7
want "all answered" lookups=200 ok=200 failed=0 queries=200 udp=200 tcp=0 retries=0 amplification=1.000000 success_ratio=1.000000
[ "$(lines log1)" = 200 ] || fail "the server got $(lines log1) queries, the report says 200"
[ "$(awk '{print $4}' "$W/log1" | sort -u | wc -l)" -ge 150 ] || fail "the source ports are not fresh"
[ "$(awk '{print $5}' "$W/log1" | sort -u | wc -l)" -ge 190 ] || fail "the IDs are not random"
awk '$8 != 1232 || $10 != 1 || $11 == "-" { bad = 1 } END { exit bad }' "$W/log1" || fail "a query without EDNS 1232, RD or a client cookie: $(head -1 "$W/log1")"
perl -MJSON::PP -e 'local $/; my $r = JSON::PP->new->decode(<STDIN>); die unless $r->{tool} eq "dnsswarm" && @{$r->{servers}} == 1 && $r->{latency_s}{p50} > 0 && $r->{latency_s}{max} < 5' < "$OUT" || fail "the JSON report: $(cat "$OUT")"
run -s "127.0.0.1:$PX" -n www.example.test -N 5 -Q 100 -c 5 -t 0.05 --backoff 1
[ "$RC" -eq 1 ] && grep -q 'no lookup succeeded' "$ERR" && [ "$(j amplification)" = 3.000000 ] && [ "$(j failed)" = 5 ] || fail "no server: exit $RC, $(cat "$OUT" "$ERR")"
"$SW" -t 10 -s "$S1" -n www.example.test -c 10 -Q 100 -l 2.3 -S 1 --forwarders 0.5 -T 2 > "$OUT" 2> "$ERR"; RC=$?
[ "$RC" -eq 0 ] && grep -q 'dnsswarm: 10 clients (5 stubs, 5 forwarders), 2 threads' "$OUT" && grep -q '^  Amplification: *0\.' "$OUT" && [ "$(grep -c '^\[Interval\] t=.*amplification=' "$OUT")" -ge 2 ] || fail "the text report: $(cat "$OUT" "$ERR")"
echo "ok: 200 lookups are 200 queries, with fresh ports and IDs; a dead port is an amplification of 3 and exit 1; the text report"

# ---------------------------------------------------------------- 3. lost queries: the retries and their times (--miss 1: each lookup has a name of its own)
newlog
run -s "$S1" -n drop2.example.test --miss 1 -N 10 -Q 50 -c 10 -t 0.2 --edns-timeouts 9
want "two of three queries lost" lookups=10 ok=10 udp=30 timeouts=20 retries=20 amplification=3.000000
# (none of the twenty waits may be shown to be too short: 0.2 s, then 0.4 s; and at least one of the ten first waits must be possible below 0.35 s, so the second is longer)
perl -e 'my %t; while (<STDIN>) { my @f = split; push @{$t{$f[5]}}, [$f[0], $f[12]] } my $bad = keys %t != 10; my $short = 0;
    for (values %t) { if (@$_ != 3) { $bad = 1; next } my ($x, $y, $z) = @$_;
        $bad = 1 if $y->[0] - $x->[1] < 0.19 || $z->[0] - $y->[1] < 0.39; $short = 1 if $y->[1] - $x->[0] < 0.35 } exit($bad || !$short)' < "$W/log1" ||
    fail "the waits are not 0.2 s, then 0.4 s (time, name, not before): $(awk '{print $1, $6, $13}' "$W/log1" | sort -k2,2 -k1,1 | tr '\n' ';')"
between "$(sed -n 's/.*"min":\([0-9.]*\).*/\1/p' "$OUT")" 0.59 5 || fail "the latency leaves the lost tries out: $(cat "$OUT")"
run -s "$S1" -n drop3.example.test --miss 1 -N 4 -Q 50 -c 4 -t 0.05 --edns-timeouts 9
[ "$RC" -eq 1 ] && [ "$(j failed)" = 4 ] && [ "$(j udp)" = 12 ] || fail "three tries and no more: exit $RC $(cat "$OUT")"
# (nobody answers: the count of the queries does not depend on how fast the server is)
run -s "$S1" -n drop4.example.test --miss 1 -N 4 -Q 50 -c 4 -t 0.05 --edns-timeouts 9 --tries 4 --max-timeout 0.05
[ "$RC" -eq 1 ] && [ "$(j failed)" = 4 ] && [ "$(j udp)" = 16 ] || fail "four tries: exit $RC $(cat "$OUT")"
newlog
# (the query that is answered waits 0.2 s or more for its answer: with 0.05 s a server that was late made one more try)
run -s "$S1" -n drop3.example.test --miss 1 -N 1 -c 1 -t 0.2 --tries 5
want "EDNS after timeouts" ok=1 edns_fallbacks=1
[ "$(awk '{print $8}' "$W/log1" | tr '\n' ' ')" = "1232 1232 512 512 " ] || fail "the EDNS sizes after timeouts: $(awk '{print $8}' "$W/log1" | tr '\n' ' ')"
echo "ok: retries with backoff, the limit of the tries, the EDNS steps after timeouts"

# ---------------------------------------------------------------- 4. TCP
newlog
run -s "$S1" -n tc.example.test -N 50 -Q 200 -c 10
want "truncated answers" lookups=50 ok=50 udp=50 tcp=50 truncated=50 retries=0 amplification=2.000000
[ "$(grep -c ' tcp ' "$W/log1")" = 50 ] || fail "TCP queries at the server: $(grep -c ' tcp ' "$W/log1")"
run -s "$S1" -n www.example.test -N 50 -Q 200 -c 10 --tcp
want "--tcp" ok=50 udp=0 tcp=50
# (the refusal is a reset, and FreeBSD sends about 200 a second for the whole host: beside a load it comes for a later SYN, after 1, 3, 7 ... s)
run -s "127.0.0.1:$PX" -n www.example.test -N 3 -c 3 --tcp -Q 50 -t 30 --max-timeout 30
[ "$RC" -eq 1 ] && [ "$(j net_errors)" = 9 ] || fail "TCP to a closed port: exit $RC $(cat "$OUT")"
# loopback source to a non-loopback destination (RFC 1122): the kernel refuses connect() (Linux EINVAL) or send() (FreeBSD EADDRNOTAVAIL); nothing is sent
run --bind-addrs 127.0.0.1 -s 192.0.2.1:53 -n www.example.test -N 2 -c 2 -Q 50
[ "$RC" -eq 1 ] && [ $(($(j local_errors) + $(j net_errors))) -ge 2 ] && [ "$(j failed)" = 2 ] && [ "$(j queries)" = 0 ] || fail "a send that this host refuses: exit $RC $(cat "$OUT")"
echo "ok: TC goes to TCP at the same server, --tcp, a refused connection"

# ---------------------------------------------------------------- 5. EDNS
newlog
# shellcheck disable=SC2086
run -s "$S1" -n noedns.example.test -N 5 $SEQ
want "a server without EDNS" ok=5 edns_fallbacks=2 queries=7 retries=0
[ "$(awk '{print $8}' "$W/log1" | tr '\n' ' ')" = "1232 512 0 0 0 0 0 " ] || fail "the EDNS steps after FORMERR: $(awk '{print $8}' "$W/log1" | tr '\n' ' ')"
newlog
# shellcheck disable=SC2086
run -s "$S1" -n smalledns.example.test -N 6 $SEQ --edns-hold 0.5
want "EDNS of 512 only" ok=6
[ "$(j edns_fallbacks)" -ge 2 ] && ! awk '{print $8}' "$W/log1" | grep -q '^0$' || fail "a server that takes 512 was asked without EDNS: $(cat "$W/log1")"
newlog
run -s "$S1" -n badvers.example.test -N 1 -c 1
want "BADVERS" ok=1 queries=2
newlog
run -s "$S1" -n www.example.test -N 5 -Q 50 -c 2 --no-edns
want "--no-edns" ok=5
awk '$8 != 0 || $11 != "-" { bad = 1 } END { exit bad }' "$W/log1" || fail "--no-edns sent an OPT record"
echo "ok: FORMERR leads from 1232 to 512 to no EDNS, and that is remembered; BADVERS; --no-edns"

# ---------------------------------------------------------------- 6. cookies
newlog
# shellcheck disable=SC2086
run -s "$S1" -n cookie.example.test -N 10 $SEQ
want "BADCOOKIE once" ok=10 badcookies=1 udp=11 tcp=0 retries=0 stray=0
perl -e 'my @l = map { [split] } <STDIN>; exit !($l[0][11] eq "-" && $l[1][11] =~ /^53455256455243/ && $l[1][10] eq $l[0][10] && !grep { $_->[11] ne $l[1][11] } @l[1 .. $#l])' < "$W/log1" ||
    fail "the server cookie is not returned from the second query on: $(head -3 "$W/log1")"
newlog
run -s "$S1" -n cookie.example.test -N 80 -Q 200 -c 8 --seed 99
want "a cookie for each client" ok=80
[ "$(awk '{print $11}' "$W/log1" | sort -u | wc -l | tr -d ' ')" = 8 ] && between "$(j badcookies)" 8 16 || fail "8 clients, $(j badcookies) BADCOOKIE, $(awk '{print $11}' "$W/log1" | sort -u | wc -l) client cookies"
newlog
run -s "$S1" -n cookietcp.example.test -N 1 -c 1
want "BADCOOKIE again goes to TCP" ok=1 badcookies=2 udp=2 tcp=1
newlog
run -s "$S1" -n www.example.test -N 3 -Q 50 -c 1 --no-cookie
want "--no-cookie" ok=3
awk '$11 != "-" { bad = 1 } END { exit bad }' "$W/log1" || fail "--no-cookie sent a cookie"
echo "ok: BADCOOKIE is asked again with the server's cookie, then over TCP; each client has its own cookie"

# ---------------------------------------------------------------- 7. errors, stray and broken answers
run -s "$S1" -n servfail.example.test -N 5 -Q 100 -c 5
[ "$RC" -eq 1 ] && [ "$(j servfail)" = 15 ] && [ "$(j timeouts)" = 0 ] || fail "SERVFAIL: exit $RC $(cat "$OUT")"
run -s "$S1" -n refused.example.test -N 5 -Q 100 -c 5 --tries 1
[ "$RC" -eq 1 ] && [ "$(j refused)" = 5 ] || fail "REFUSED: exit $RC $(cat "$OUT")"
run -s "$S1" -n stray.example.test -N 20 -Q 100 -c 5
want "answers with a wrong ID before the right one" ok=20 stray=20 queries=20
run -s "$S1" -n junk.example.test --miss 1 -N 5 -Q 100 -c 5
want "a broken answer" ok=5 malformed=5 retries=5
echo "ok: errors go on to the next try at once, a wrong ID is ignored, a broken answer is tried again"

# ---------------------------------------------------------------- 8. two servers: one is down, then back; one is slow
echo down > "$W/ctl1"
newlog
# shellcheck disable=SC2086
"$SW" -j -s "$S1,$S2" -n www.example.test $SEQ -l 10 -t 0.25 --select rr --dead-after 2 --reprobe 1 --edns-timeouts 9 > "$OUT" 2> "$ERR" &
HP=$!; PIDS="$PIDS $HP"
# dead after two timeouts; then a probe a second, each of one lookup; then the server is back
# (-t 0.25: with 0.1 s a short stall of the second server marked that one dead too, and when all are dead the first one is probed before its time.  The timeout stays below the
# time between two lookups for the first server, so that the third one already finds it dead)
kari_wait_log "$W/log1" ' udp ' 15 5 || fail "the dead server was not probed: $(cat "$W/log1")"
: > "$W/ctl1"
down=$(lines log1); back=$(perl -MTime::HiRes=time -e 'printf "%.3f", time')
wait_exit "$HP" 30 || fail "the run did not end"
wait "$HP"; RC=$?
want "a server that is down for a while" failed=0
between "$down" 5 5 || fail "the dead server got $down queries while it was down"
# (the server's times with their bounds, see above: none of the gaps between the probes may be shown to be shorter than --reprobe, 1 s, less 50 ms: it counts from when a probe is sent)
perl -e 'my @t = map { [(split)[0, 12]] } <STDIN>; my @g = map { $t[$_][0] - $t[$_ - 1][1] } 1 .. $ARGV[0] - 1; shift @g; exit !(@g == 3 && !grep { $_ < 0.95 } @g)' "$down" < "$W/log1" ||
    fail "the probes are not --reprobe apart (time, not before): $(awk 'NR <= 5 {print $1, $13}' "$W/log1" | tr '\n' ';')"
[ "$(srv 0 answers)" -ge 4 ] || fail "the server that came back is not used again ($(srv 0 answers) answers since $back): $(cat "$OUT")"
[ "$(j dead_marks)" -ge 1 ] || fail "no server was given up: $(cat "$OUT")"
echo slow > "$W/ctl1"
# the slow server answers after 1 s: a fast one that a busy host holds up for some hundred ms still looks faster.  Each client asks a server it knows nothing
# of until the first answer, so the rate is low: about 60 of the 300 queries in that second (a choice that ignores the time gives 150)
run -s "$S1,$S2" -n www.example.test -c 10 -Q 60 -N 300
want "a slow server" ok=300 failed=0
between "$(srv 0 queries)" 1 100 && [ "$(srv 1 queries)" -ge 200 ] || fail "--select rtt: the slow server got $(srv 0 queries) of 300 queries"
run -s "$S1,$S2" -n www.example.test -c 10 -Q 200 -N 400 --select random
between "$(srv 0 queries)" 140 260 || fail "--select random: $(srv 0 queries) of 400 queries at the first server"
: > "$W/ctl1"
echo "ok: a dead server is left alone, probed and used again; the slow one is asked less"

# ---------------------------------------------------------------- 9. the forwarder's cache
F="--forwarders 1 -c 1 -Q 100 --seed 99"
# cached WHAT FIELD N: N questions went out, and every other lookup was a FIELD.  Two lookups for a name that is not there yet are two questions, so on
# a host that answers slowly there can be more (a cache that does not work sends one for every lookup)
cached() {
    want "cache: $1" failed=0
    between "$(j queries)" "$3" $(($3 + 15)) && [ "$(j $2)" = $(($(j lookups) - $(j queries))) ] || fail "cache: $1: $(j queries) queries, $(j $2) $2: $(cat "$OUT")"
}
# shellcheck disable=SC2086
run -s "$S1" -n www.example.test -N 50 $F; cached positive hit 1
# shellcheck disable=SC2086
run -s "$S1" -n nx.example.test -N 50 $F; cached NXDOMAIN neg_hit 1
# shellcheck disable=SC2086
run -s "$S1" -n nodata.example.test -N 50 $F -q AAAA; cached NODATA neg_hit 1
# shellcheck disable=SC2086
run -s "$S1" -n nosoa.example.test -N 20 $F; want "cache: NXDOMAIN without SOA" ok=20 hit=0 neg_hit=0 queries=20
# NXDOMAIN is for the name, NODATA for the type
# shellcheck disable=SC2086
run -s "$S1" -n nx.example.test -N 60 $F -q A:1,AAAA:1,MX:1; cached "NXDOMAIN of every type" neg_hit 1
# shellcheck disable=SC2086
run -s "$S1" -n nodata.example.test -N 60 $F -q AAAA:1,MX:1; cached "NODATA by type" neg_hit 2
# the DO bit has its own entries
# shellcheck disable=SC2086
run -s "$S1" -n www.example.test -N 60 $F --do 0.5; cached DO hit 2
# the TTL: 1 s for this name, so about one query a second (4 here; up to 9 seen on a loaded host; a TTL of 0.1 s gives about 30).  CNAME: the target has a TTL of 1 s, the alias of 300
# shellcheck disable=SC2086
run -s "$S1" -n short.example.test -l 3.2 $F; [ "$RC" -eq 0 ] && between "$(j queries)" 3 20 || fail "cache: a TTL of 1 s over 3.2 s: $(j queries) queries"
# shellcheck disable=SC2086
run -s "$S1" -n cname.example.test -n target.example.test -N 50 $F -Q 400; cached CNAME hit 1
# stubs do not cache
run -s "$S1" -n www.example.test -N 50 -c 1 -Q 200; want "stubs" ok=50 hit=0 queries=50
run -s "$S1" -n www.example.test --miss 1 -N 100 -c 2 --forwarders 1 --cache-size 10 -Q 400; want "--miss" ok=100 hit=0
echo "ok: the cache: positive, NXDOMAIN, NODATA, CNAME, TTL, DO"

# ---------------------------------------------------------------- 10. where it is sent from
ALIASED=1
if ! perl -MIO::Socket::INET -e 'exit !IO::Socket::INET->new(LocalAddr => "127.0.0.2", Proto => "udp")'; then
    ALIASED=0
    if [ "$(id -u)" = 0 ] && ifconfig lo0 inet 127.0.0.2/32 alias 2>/dev/null; then ALIAS=1; ALIASED=1; fi
fi
if [ "$ALIASED" = 1 ]; then
    for o in "" --tcp; do
        newlog
        # shellcheck disable=SC2086
        run -s "$S1" -n www.example.test -N 60 -c 10 -Q 200 --bind-addrs 127.0.0.1,127.0.0.2 $o
        want "two source addresses $o" ok=60
        [ "$(awk '{print $3}' "$W/log1" | sort -u | tr '\n' ' ')" = "127.0.0.1 127.0.0.2 " ] || fail "source addresses $o: $(awk '{print $3}' "$W/log1" | sort | uniq -c)"
    done
    newlog
    run -s "$S1" -n www.example.test -N 10 -c 10 -Q 200 --bind-addr 127.0.0.2
    want "--bind-addr" ok=10
    [ "$(awk '{print $3}' "$W/log1" | sort -u)" = 127.0.0.2 ] || fail "--bind-addr 127.0.0.2 sent from $(awk '{print $3}' "$W/log1" | sort -u)"
    echo "ok: the clients are spread over two aliases, UDP and TCP"
else
    echo "SKIP: two source addresses (127.0.0.2 is not on lo0, and only root can add it)"
fi
LO=lo0; [ "$(uname -s)" = Linux ] && LO=lo
newlog
run -s "$S1" -n www.example.test -N 5 -Q 100 --bind-iface "$LO"
want "--bind-iface $LO" ok=5
if [ "$(uname -s)" = Linux ]; then   # all of 127.0.0.0/8 is local here, so the answers come back
    newlog
    run -s "$S1" -n www.example.test -N 100 -c 50 -Q 400 -b 127.9.0.0/16
    want "-b on Linux" ok=100
    [ "$(awk '$3 ~ /^127\.9\./ {print $3}' "$W/log1" | sort -u | wc -l)" -ge 30 ] || fail "-b 127.9.0.0/16: $(awk '{print $3}' "$W/log1" | sort -u | wc -l) source addresses"
    echo "ok: -b (IP_FREEBIND)"
elif [ "$(uname -s)" = FreeBSD ]; then
    run -s "$S1" -n www.example.test -N 5 -Q 100 -b 127.0.0.1/32
    if [ "$(id -u)" = 0 ]; then want "-b as root" ok=5; echo "ok: -b (IP_BINDANY)"
    else [ "$RC" -eq 2 ] && grep -q 'needs root' "$ERR" && echo "ok: -b without root says so" || fail "-b without root: exit $RC $(cat "$ERR")"; fi
fi

# ---------------------------------------------------------------- 11. when: every client at once, a flash crowd, bursts; a stop
newlog
run -s "$S1" -n www.example.test -Q 0 --sync 1 -c 40 -l 2.5
want "--sync" ok=80
# (40 queries that can have been sent within 0.5 s of each other, and 40 more that can have been sent 1 s after them, give or take 0.5 s: dnsswarm itself may stand still for a moment on a busy host)
perl -MList::Util=min,max -e 'my @t = map { [(split)[0, 12]] } <STDIN>; exit 1 unless @t == 80; my @g = ([@t[0 .. 39]], [@t[40 .. 79]]);
    for (@g) { exit 1 if max(map { $_->[1] } @$_) - min(map { $_->[0] } @$_) > 0.5 }
    exit !(max(map { $_->[0] } @{$g[1]}) - min(map { $_->[1] } @{$g[0]}) >= 0.5 && max(map { $_->[1] } @{$g[1]}) - min(map { $_->[0] } @{$g[0]}) <= 1.5)' < "$W/log1" ||
    fail "--sync 1: not 40 queries at each of two moments (time, not before): $(awk 'NR == 1 || NR == 40 || NR == 41 || NR == 80 {print $1, $13}' "$W/log1" | tr '\n' ';')"
run -s "$S1" -n www.example.test -Q 50 --flash 1:1:10 -l 2 --seed 11
[ "$RC" -eq 0 ] && between "$(j lookups)" 430 680 || fail "--flash 1:1:10 with -Q 50 for 2 s: $(j lookups) lookups, expected about 550"
run -s "$S1" -n www.example.test -Q 200 --burst 0.2:0.8 -l 2 --seed 11
[ "$RC" -eq 0 ] && between "$(j lookups)" 310 490 || fail "--burst: $(j lookups) lookups, expected about 400"
run -s "$S1" -n www.example.test -N 50 -Q 1000 --max-outstanding 1 -c 50 -t 0.2 --tcp
[ "$RC" -eq 0 ] && [ "$(j overrun)" -ge 1 ] || fail "--max-outstanding 1: $(cat "$OUT")"
bg -j -s "$S1" -n www.example.test -Q 50 -l 60 -S 0.2; HP=$BG
kari_wait_log "$ERR" '^\[Interval\]' 15 2 || fail "no interval lines on the standard error with -j"
kill -INT "$HP"; wait_exit "$HP" 10 || { kill -9 "$HP"; fail "SIGINT did not end the run"; }
wait "$HP"; RC=$?
want "interrupted" failed=0
echo "ok: --sync, --flash, --burst, an interrupted run still reports"

# ---------------------------------------------------------------- 12. the examples of the manual, with the servers of this test
printf 'www.example.test A\nmail.example.test MX\nnx.example.test\napi.example.test\n' > "$W/names.txt"
sed -n '/^```sh$/,/^```$/p' docs/dnsswarm.md | grep '^dnsswarm ' | sed "s/ *#.*//; s/^dnsswarm //; s/192\.0\.2\.53/$S1/g; s/192\.0\.2\.54/$S2/g; s,names\.txt,$W/names.txt,g; s/-l 5/-l 2.5/" > "$W/examples"
n=0
while read -r line; do
    # shellcheck disable=SC2086
    "$SW" $line > "$OUT" 2> "$ERR" < /dev/null; RC=$?
    [ "$RC" -eq 0 ] && [ -s "$OUT" ] || fail "the manual's example 'dnsswarm $line': exit $RC $(cat "$ERR")"
    n=$((n + 1))
done < "$W/examples"
[ "$n" -ge 5 ] || fail "only $n examples found in docs/dnsswarm.md"
echo "ok: $n examples of the manual"

# ---------------------------------------------------------------- 13. agents and a controller
start_agent() { # PORT ARGS
    _p=$1; shift
    "$SW" --agent "127.0.0.1:$_p" "$@" > "$W/agent$_p.log" 2>&1 &
    AGENT_PID=$!; PIDS="$PIDS $AGENT_PID"
    kari_wait_log "$W/agent$_p.log" "agent listening" 10 || fail "agent $_p did not start: $(cat "$W/agent$_p.log")"
}
start_agent "$A1" --bind-addr 127.0.0.1; PA1=$AGENT_PID
start_agent "$A2"; PA2=$AGENT_PID
AG="127.0.0.1:$A1,127.0.0.1:$A2"
newlog
run --agents "$AG" -s "$S1,$S2" -n www.example.test -n nx.example.test -N 301 -Q 600 -c 30 --forwarders 0.5 --agent-timeout 20
want "a controller and two agents" lookups=301 failed=0 clients=30 senders=3
[ "$(j queries)" = "$(($(lines log1) + $(lines log2)))" ] || fail "the merged report has $(j queries) queries, the servers got $(lines log1) and $(lines log2)"
[ "$(srv 0 queries)" = "$(lines log1)" ] && [ "$(srv 1 queries)" = "$(lines log2)" ] || fail "the merged queries by server: $(cat "$OUT")"
[ "$(grep -c '^\[Agent .*\] 100 lookups' "$ERR")" = 2 ] || fail "the shares of the agents: $(cat "$ERR")"
run --agents "$AG" --no-local -s "$S1" -n www.example.test -l 2.5 -Q 200 -c 10 -S 1 --agent-timeout 20
want "--no-local" failed=0 senders=2
[ "$(grep -c '^\[Interval\]' "$ERR")" -ge 2 ] || fail "--no-local -S 1: $(cat "$ERR")"
# the names file is not there: refused, and the agent is free again
"$SW" --agents "127.0.0.1:$A1" --no-local -s "$S1" -d "$W/missing" --agent-timeout 10 > "$OUT" 2> "$ERR"; RC=$?
[ "$RC" -eq 2 ] && grep -q "agent 127.0.0.1:$A1: .*missing" "$ERR" || fail "an agent without the names file: exit $RC $(cat "$ERR")"
"$SW" --agents "127.0.0.1:$A1" -s "$S1" -d "$W/missing" --agent-timeout 10 > "$OUT" 2> "$ERR"; RC=$?
[ "$RC" -eq 2 ] || fail "a controller without the names file: exit $RC"
"$SW" --agents "127.0.0.1:$PX" -s "$S1" -n www.example.test --agent-timeout 2 > "$OUT" 2> "$ERR"; RC=$?
[ "$RC" -eq 2 ] && grep -q "agent 127.0.0.1:$PX" "$ERR" || fail "no agent there: exit $RC $(cat "$ERR")"
usage_err 'clients' --agents "$AG" -s "$S1" -n www.example.test -c 2 --agent-timeout 5
echo "ok: a controller and two agents: exact sums, --no-local, a refused run"

# what an agent must not take from a controller (a raw one), and garbage
cat > "$W/raw.pl" <<'PERL'
use strict; use warnings; use IO::Socket::INET; use IO::Select;
my ($port, @a) = @ARGV;
my $c = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => 'tcp') or die "connect: $!";
sub rd { my ($n) = @_; my $b = ''; my $s = IO::Select->new($c);
    while (length $b < $n) { return undef unless $s->can_read(8); my $r = sysread($c, my $x, $n - length $b); return undef unless $r; $b .= $x } $b }
sub msg { my $h = rd(4); defined $h ? rd(unpack 'N', $h) : undef }
my $h = msg() // ''; $h =~ /^HELLO\n(?s:.*)tool=dnsswarm\n/ or die "no HELLO of dnsswarm: $h\n";
if ($a[0] eq 'garbage') { syswrite $c, "\xff\xff\xff\xffgarbage" }
else { my $m = "RUN\nv=2\n" . join('', map { "arg=$_\n" } @a); syswrite $c, pack('N', length $m) . $m }
my $r = msg(); print defined $r ? join(' ', split /\n/, $r) : 'CLOSED', "\n";
PERL
for o in "--bind-addr 127.0.0.1" "-b 198.18.0.0/15" "-b198.18.0.0/15 --allow-any-source" "-T 8" "--max-outstanding 9" "--agents 127.0.0.1:1" "--agent-key /etc/hosts"; do
    # shellcheck disable=SC2086
    r=$(perl "$W/raw.pl" "$A1" -s "$S1" -n www.example.test $o 2>&1)
    case "$r" in "ERR msg="*) ;; *) fail "an agent took '$o' from a controller: $r" ;; esac
done
r=$(perl "$W/raw.pl" "$A1" garbage 2>&1); case "$r" in READY*) fail "garbage: $r" ;; esac
kill -0 "$PA1" 2>/dev/null || fail "the agent ended: $(cat "$W/agent$A1.log")"
echo "ok: an agent refuses source and thread options from a controller"

# the agents of dnsqps and dnsswarm do not take each other for their own
DQ="${DNSQPS:-./dnsqps}"
if [ -x "$DQ" ]; then
    "$DQ" -r --agents "127.0.0.1:$A1" --no-local -s 127.0.0.1 -p "$P1" -d "$W/names.txt" -N 10 --agent-timeout 5 > "$OUT" 2> "$ERR"; RC=$?
    [ "$RC" -eq 2 ] || fail "a dnsqps controller and a dnsswarm agent: exit $RC $(cat "$OUT" "$ERR")"
    "$DQ" -r --agent "127.0.0.1:$A3" > "$W/dq.log" 2>&1 & QP=$!; PIDS="$PIDS $QP"
    kari_wait_log "$W/dq.log" "agent listening" 10 || fail "the dnsqps agent did not start"
    "$SW" --agents "127.0.0.1:$A3" --no-local -s "$S1" -n www.example.test -N 10 --agent-timeout 5 > "$OUT" 2> "$ERR"; RC=$?
    [ "$RC" -eq 2 ] || fail "a dnsswarm controller and a dnsqps agent: exit $RC $(cat "$OUT" "$ERR")"
    kill "$QP"; wait_exit "$QP" 10 || fail "the dnsqps agent did not end"
    wait "$QP" 2>/dev/null
    echo "ok: dnsqps and dnsswarm refuse each other's agents"
else
    echo "SKIP: dnsqps and dnsswarm against each other (no $DQ)"
fi

# the key
printf 'a-shared-secret-of-some-length\n' > "$W/key"; printf 'another-secret-of-some-length!\n' > "$W/key2"
start_agent "$A3" --agent-key "$W/key"
C="--agents 127.0.0.1:$A3 -s $S1 -n www.example.test -N 20 -Q 200 -c 4 --agent-timeout 10"
# shellcheck disable=SC2086
run $C --agent-key "$W/key"; want "the right key" lookups=20 failed=0
# shellcheck disable=SC2086
run $C --agent-key "$W/key2"; [ "$RC" -eq 2 ] && grep -q 'authentication failed' "$ERR" || fail "the wrong key: exit $RC $(cat "$ERR")"
# shellcheck disable=SC2086
run $C; [ "$RC" -eq 2 ] && grep -q 'wants a key' "$ERR" || fail "no key: exit $RC $(cat "$ERR")"
echo "ok: the shared key"

# an agent killed in the run; then the controller interrupted: exit 3, and the agents are free again
bg --agents "$AG" -s "$S1" -n www.example.test -Q 100 -l 60 -S 0.5 --agent-timeout 10; CP=$BG
kari_wait_log "$OUT" '^\[Interval\]' 20 2 || fail "the run with agents did not start: $(cat "$ERR")"
kill -9 "$PA2"
wait_exit "$CP" 20 || { kill -9 "$CP"; fail "the controller did not end after an agent was killed"; }
wait "$CP"; RC=$?
[ "$RC" -eq 3 ] && grep -q "aborted: agent 127.0.0.1:$A2" "$ERR" && ! grep -q Amplification "$OUT" || fail "an agent killed in the run: exit $RC $(cat "$ERR")"
for how in "" --no-local; do
    # shellcheck disable=SC2086
    bg --agents "127.0.0.1:$A1" $how -s "$S1" -n www.example.test -Q 100 -l 60 -S 0.5 --agent-timeout 10; CP=$BG
    kari_wait_log "$OUT" '^\[Interval\]' 20 2 || fail "the run $how did not start: $(cat "$ERR")"
    kill -TERM "$CP"
    wait_exit "$CP" 15 || { _s=$(kari_proc_line "$CP"); kill -9 "$CP"; fail "the controller $how did not end after SIGTERM: $_s $(tail -3 "$OUT" "$ERR")"; }
    wait "$CP"; RC=$?
    [ "$RC" -eq 3 ] || fail "an interrupted controller $how: exit $RC $(cat "$ERR")"
done
run --agents "127.0.0.1:$A1" -s "$S1" -n www.example.test -N 20 -Q 200 --agent-timeout 10
want "the agent after two aborted runs" lookups=20 failed=0 senders=2
kill -TERM "$PA1"; wait_exit "$PA1" 10 || fail "the agent did not end after SIGTERM"
wait "$PA1"; RC=$?
[ "$RC" -eq 0 ] || fail "the agent's exit status after SIGTERM: $RC $(tail -5 "$W/agent$A1.log")"
echo "ok: a lost agent and an interrupted controller abort the run (exit 3), the other agent serves on"

for f in "$W"/agent*.log; do grep -E 'Sanitizer|runtime error' "$f" && fail "a sanitizer report in $f"; done
[ "$FAILED" = 0 ] && echo "PASS: dnsswarm" || echo "FAIL: dnsswarm"
exit "$FAILED"
