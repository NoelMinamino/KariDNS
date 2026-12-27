#!/bin/sh
# dnsqps with several client hosts (docs/dnsqps.md "Several client hosts"): a controller (--agents) and two agents (--agent) on loopback addresses, against a real
# karidns when ./karidns exists, else against dnsqps's own reflector.  The sums of the senders, the exact merge, --no-local, the shared key, an agent that is
# killed in the run (the controller aborts the others and exits 3), an agent that is never ready, an agent that refuses the run, and a raw client that sends the
# agent garbage, an oversized message and options it must not take (the agent stays up and serves the next controller).  Bounded waits only.
# The transport is TCP on 127.0.0.1; the agents' load goes over the socket paths.  No real domain names: example.test.  SKIP without perl (the raw client).
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
cd "$ROOT" || exit 1
DQ="${DNSQPS:-./dnsqps}"
BIN="./karidns"
[ -x "$DQ" ] || { echo "SKIP: no $DQ"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
PORT=$(kari_port 0 15751)
A1=$(kari_port 1 15752)
A2=$(kari_port 2 15753)
A3=$(kari_port 3 15754)
A4=$(kari_port 4 15755)
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsqps_agent.XXXXXX") || exit 1
chmod 755 "$W"
PIDS=""
SRV=""
cleanup() {
    set +e
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
jnum() { sed -n "s/.*\"$1\":\([0-9.]*\).*/\1/p" | head -1; }
# wait_exit PID SECONDS: wait for the process to end (it is a child of this shell), bounded
wait_exit() {
    _i=0
    while kill -0 "$1" 2>/dev/null; do
        _i=$((_i + 1)); [ "$_i" -le $(($2 * 10)) ] || return 1
        sleep 0.1
    done
    return 0
}
start_agent() { # port [extra args]: starts an agent, waits until it listens, adds its PID to PIDS and AGENT_PID
    _p=$1; shift
    : > "$W/agent$_p.log"   # (an agent started again on this port: its own line is waited for, not that of the one before)
    "$DQ" -r --agent "127.0.0.1:$_p" "$@" > "$W/agent$_p.log" 2>&1 &
    AGENT_PID=$!
    PIDS="$PIDS $AGENT_PID"
    kari_wait_log "$W/agent$_p.log" "agent listening" 10 || { cat "$W/agent$_p.log"; fail "agent $_p did not start"; }
}

# ---------------------------------------------------------------- the target: karidns, or the reflector
if [ -x "$BIN" ]; then
    cat > "$W/example.test.zone" <<'EOF'
$TTL 300
$ORIGIN example.test.
@ IN SOA ns1.example.test. hostmaster.example.test. ( 1 3600 600 86400 60 )
@ IN NS ns1.example.test.
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
mail IN A 192.0.2.11
EOF
    USER_OPT=""
    [ "$(id -u)" = "0" ] && USER_OPT='user "nobody"; group "nobody";'
    cat > "$W/server.conf" <<EOF
options { port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
zone "example.test" { type master; file "$W/example.test.zone"; };
EOF
    "$BIN" -f "$W/server.conf" > "$W/server.log" 2>&1 &
    SRV=$!
    i=0
    until [ -x ./dag ] && ./dag example.test SOA @127.0.0.1 -p "$PORT" +short +nohexdump +time=1 +tries=1 >/dev/null 2>&1; do
        i=$((i + 1)); [ "$i" -le 50 ] || { cat "$W/server.log"; fail "karidns did not start"; exit 1; }
        sleep 0.3
    done
    TARGET="karidns"
else
    "$DQ" -r --reflect "127.0.0.1:$PORT" > "$W/refl.log" 2>&1 &
    PIDS="$PIDS $!"
    kari_wait_log "$W/refl.log" reflecting 10 || fail "the reflector did not start"
    TARGET="the reflector"
fi
printf 'www.example.test A\nmail.example.test MX +dnssec\nnothere.example.test A +cookie=random\nwww.example.test AAAA\n' > "$W/q.txt"
CTL="-s 127.0.0.1 -p $PORT -d $W/q.txt -T 1 -q 64 -t 1 --agent-timeout 10"

# ---------------------------------------------------------------- 1. two agents and the controller: the sums are exact
start_agent "$A1"; P1=$AGENT_PID
start_agent "$A2"; P2=$AGENT_PID
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" $CTL -N 30000 --json > "$W/r1.json" 2> "$W/r1.err"; rc=$?
[ "$rc" -eq 0 ] || { cat "$W/r1.err"; fail "controller with two agents: exit $rc"; }
sent=$(jnum sent < "$W/r1.json"); done_=$(jnum completed < "$W/r1.json"); lost=$(jnum lost < "$W/r1.json")
[ "$sent" = "30000" ] || fail "merged sent $sent, expected 30000"
[ "${done_:-0}" -ge 28500 ] && [ $(( ${done_:-0} + ${lost:-0} )) -eq 30000 ] || fail "merged completed ${done_:-?} lost ${lost:-?} of 30000"
grep -q '"server":"127.0.0.1:[0-9]*, 3 senders"' "$W/r1.json" || fail "the merged report does not name 3 senders: $(head -c 300 "$W/r1.json")"
a1=$(sed -n "s/^\[Agent 127.0.0.1:$A1\] sent \([0-9]*\),.*/\1/p" "$W/r1.err"); a2=$(sed -n "s/^\[Agent 127.0.0.1:$A2\] sent \([0-9]*\),.*/\1/p" "$W/r1.err")
l0=$(sed -n 's/^\[Local\] sent \([0-9]*\),.*/\1/p' "$W/r1.err")
[ "$a1" = "10000" ] && [ "$a2" = "10000" ] && [ "$l0" = "10000" ] || fail "the shares of -N 30000: local ${l0:-?}, agents ${a1:-?} and ${a2:-?}, expected 10000 each"
[ "$(( ${a1:-0} + ${a2:-0} + ${l0:-0} ))" = "$sent" ] || fail "the lines of the senders do not add up to the merged sent"
grep -q '"p99":' "$W/r1.json" || fail "no merged latency"
echo "ok: controller + 2 agents ($TARGET): sent $sent, completed $done_, shares $l0/$a1/$a2"

# DNS over TCP shared among the senders: the senders run the controller's options, so the merged report is a TCP report (the line, the connects of all of them)
if [ "$TARGET" = "the reflector" ]; then
    "$DQ" -r --reflect "127.0.0.1:$PORT" +tcp > "$W/refl_tcp.log" 2>&1 &
    PIDS="$PIDS $!"
    kari_wait_log "$W/refl_tcp.log" reflecting 10 || fail "the TCP reflector did not start"
fi
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" $CTL +tcp -N 3000 --json > "$W/r1t.json" 2> "$W/r1t.err"; rc=$?
sent=$(jnum sent < "$W/r1t.json"); done_=$(jnum completed < "$W/r1t.json"); cn=$(jnum connects < "$W/r1t.json")
[ "$rc" -eq 0 ] && [ "${sent:-0}" = "3000" ] && [ "${done_:-0}" -ge 2900 ] && [ "${cn:-0}" -ge 100 ] && grep -q '"tcp":{"keepopen":false' "$W/r1t.json" || fail "TCP with two agents: exit $rc, sent ${sent:-?}, completed ${done_:-?}, connects ${cn:-?}, $(head -c 300 "$W/r1t.json")"
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" $CTL +tcp +keepopen -N 3000 > "$W/r1k.out" 2> "$W/r1k.err"; rc=$?
[ "$rc" -eq 0 ] && grep -q 'TCP:                  connections kept open' "$W/r1k.out" || fail "TCP report of the merged run: exit $rc, $(grep 'TCP' "$W/r1k.out")"
echo "ok: TCP through the controller and 2 agents ($TARGET): sent $sent, completed $done_, connects $cn"

# the text report, an open loop shared among the senders (-Q 3000: 1000 each), interval lines of the sum
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" $CTL -Q 3000 -l 3.5 -S 1 > "$W/r2.out" 2> "$W/r2.err"; rc=$?
[ "$rc" -eq 0 ] || { cat "$W/r2.err"; fail "open loop with agents: exit $rc"; }
sent=$(sed -n 's/^  Queries sent: *\([0-9]*\)$/\1/p' "$W/r2.out")
{ [ "${sent:-0}" -ge 8500 ] && [ "${sent:-0}" -le 11500 ]; } || fail "-Q 3000 for 3.5 s over 3 senders: sent ${sent:-?}, expected about 10500"
n=$(grep -c '^\[Interval\]' "$W/r2.out"); [ "$n" -ge 2 ] || fail "interval lines of the merged run: $n"
grep -q 'Queries per second' "$W/r2.out" && grep -q 'Average Latency' "$W/r2.out" || fail "text report of the merged run"
echo "ok: open loop shared: sent $sent, $n interval lines"

# ---------------------------------------------------------------- 2. --no-local
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" --no-local $CTL -N 5000 --json -S 1 > "$W/r3.json" 2> "$W/r3.err"; rc=$?
[ "$rc" -eq 0 ] || { cat "$W/r3.err"; fail "--no-local: exit $rc"; }
sent=$(jnum sent < "$W/r3.json")
[ "$sent" = "5000" ] && grep -q '2 senders' "$W/r3.json" && ! grep -q '^\[Local\]' "$W/r3.err" || fail "--no-local: sent ${sent:-?}, $(head -c 200 "$W/r3.json")"
echo "ok: --no-local: sent $sent"

# ~/.dnsqpsrc is part of the controller's options: the agents (which read no rc file) get its words ahead of the command line
mkdir -p "$W/home"
printf '# defaults\n-d %s\n-T 1\n' "$W/q.txt" > "$W/home/.dnsqpsrc"
HOME="$W/home" "$DQ" --agents "127.0.0.1:$A1" --no-local -s 127.0.0.1 -p "$PORT" -N 2000 --agent-timeout 10 --json > "$W/r3rc.json" 2> "$W/r3rc.err"; rc=$?
[ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/r3rc.json")" = "2000" ] || fail "a query file from ~/.dnsqpsrc is not sent to the agent: exit $rc: $(cat "$W/r3rc.err")"
echo "ok: the words of ~/.dnsqpsrc reach the agents"

# ---------------------------------------------------------------- 3. an agent that refuses: a query file it cannot read
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1" --no-local -s 127.0.0.1 -p "$PORT" -d "$W/missing.txt" -N 100 --agent-timeout 10 > "$W/r4.out" 2> "$W/r4.err"; rc=$?
[ "$rc" -eq 2 ] && grep -q "agent 127.0.0.1:$A1: .*missing.txt" "$W/r4.err" || fail "an agent that cannot read the query file: exit $rc: $(cat "$W/r4.err")"
echo "ok: an agent that refuses the run: exit $rc"
# the local set-up fails: the agents are told to abort, exit 2
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1" -s 127.0.0.1 -p "$PORT" -d "$W/missing.txt" -N 100 --agent-timeout 10 > "$W/r5.out" 2> "$W/r5.err"; rc=$?
[ "$rc" -eq 2 ] || fail "local set-up failure: exit $rc"
# and the agent is free for the next controller (one at a time, and after an abort)
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1" $CTL -N 2000 --json > "$W/r6.json" 2>/dev/null; rc=$?
[ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/r6.json")" = "2000" ] || fail "the agent did not serve the run after an aborted one: exit $rc"
echo "ok: an aborted run frees the agent"

# ---------------------------------------------------------------- 4. an agent that never gets ready
cat > "$W/hung.pl" <<'PERL'
use strict; use warnings; use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $ARGV[0], Proto => 'tcp', Listen => 2, ReuseAddr => 1) or die "listen: $!";
print STDERR "listening\n";
my $c = $s->accept or die;
my $m = "HELLO\nv=2\nnonce=00112233445566778899aabbccddeeff\nauth=0\n";
print $c pack('N', length $m), $m;
my $c2 = $s->accept or die;   # the next controller: not even a HELLO ($c stays open)
print STDERR "second\n";
sleep 30;   # takes the run, says nothing
PERL
perl "$W/hung.pl" "$A4" 2> "$W/hung.err" &
PIDS="$PIDS $!"
kari_wait_log "$W/hung.err" listening 10 || fail "the silent agent did not start"
t0=$(date +%s)
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A4" $CTL -N 1000 --agent-timeout 2 > "$W/r7.out" 2> "$W/r7.err"; rc=$?
t1=$(date +%s)
[ "$rc" -eq 2 ] && grep -q 'not ready in time' "$W/r7.err" || fail "an agent that is not ready: exit $rc: $(cat "$W/r7.err")"
[ $((t1 - t0)) -le 10 ] || fail "the controller waited $((t1 - t0)) s for an agent that is not ready (--agent-timeout 2)"
echo "ok: an agent that is not ready in time: exit $rc after $((t1 - t0)) s"
# interrupted while an agent has not answered yet (this one never says HELLO): no GO, no waiting for --agent-timeout, exit 2
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A4" $CTL -N 1000 --agent-timeout 30 > "$W/r7b.out" 2> "$W/r7b.err" &
CTLPID=$!
PIDS="$PIDS $CTLPID"
kari_wait_log "$W/hung.err" second 15 || fail "the controller did not connect to the silent agent"
kill -TERM "$CTLPID" 2>/dev/null
wait_exit "$CTLPID" 8 || { kill -9 "$CTLPID" 2>/dev/null; fail "the controller waited for an agent that is not ready after SIGTERM"; }
wait "$CTLPID"; rc=$?
[ "$rc" -eq 2 ] && grep -q "aborted: interrupted" "$W/r7b.err" || fail "interrupted before GO: exit $rc: $(cat "$W/r7b.err")"
echo "ok: an interrupt before GO ends the controller at once: exit $rc"
# an agent that is not there at all
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A3" $CTL -N 1000 --agent-timeout 2 > "$W/r8.out" 2> "$W/r8.err"; rc=$?
[ "$rc" -eq 2 ] && grep -q "agent 127.0.0.1:$A3" "$W/r8.err" || fail "no agent at the address: exit $rc: $(cat "$W/r8.err")"
echo "ok: no agent at the address: exit $rc"

# ---------------------------------------------------------------- 5. an agent killed in the run
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" $CTL -Q 2000 -l 30 -S 1 > "$W/r9.out" 2> "$W/r9.err" &
CTLPID=$!
PIDS="$PIDS $CTLPID"
kari_wait_log "$W/r9.out" '^\[Interval\]' 30 2 || fail "the run did not start (no interval lines)"
kill -9 "$P2" 2>/dev/null
wait_exit "$CTLPID" 20 || { kill "$CTLPID" 2>/dev/null; fail "the controller did not end 20 s after an agent was killed"; }
wait "$CTLPID"; rc=$?
[ "$rc" -eq 3 ] && grep -q "aborted: agent 127.0.0.1:$A2" "$W/r9.err" || fail "an agent killed in the run: exit $rc: $(tail -3 "$W/r9.err")"
! grep -q '^Statistics:' "$W/r9.out" || fail "a merged report was printed although an agent was lost"
echo "ok: an agent killed in the run: exit $rc, no merged report"
# the other agent noticed the abort and is free again
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1" $CTL -N 2000 --json > "$W/r10.json" 2>/dev/null; rc=$?
[ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/r10.json")" = "2000" ] || fail "the surviving agent is not free after the abort: exit $rc"
echo "ok: the surviving agent stopped its load and serves again"
start_agent "$A2"; P2=$AGENT_PID

# ---------------------------------------------------------------- 5b. the controller is interrupted (SIGTERM, as SIGINT): it tells the agents to stop
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" $CTL -Q 2000 -l 60 -S 1 > "$W/r9b.out" 2> "$W/r9b.err" &
CTLPID=$!
PIDS="$PIDS $CTLPID"
kari_wait_log "$W/r9b.out" '^\[Interval\]' 30 2 || fail "the run did not start (no interval lines)"
kill -TERM "$CTLPID" 2>/dev/null
wait_exit "$CTLPID" 15 || { kill -9 "$CTLPID" 2>/dev/null; fail "the controller did not end 15 s after SIGTERM (-l 60)"; }
wait "$CTLPID"; rc=$?
[ "$rc" -eq 3 ] && grep -q "aborted: interrupted" "$W/r9b.err" || fail "a controller interrupted in the run: exit $rc: $(tail -3 "$W/r9b.err")"
# the agents got ABORT: both are free again at once (a run of the 60 s the agents were given would still hold them)
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A1,127.0.0.1:$A2" $CTL -N 2000 --json --agent-timeout 5 > "$W/r10b.json" 2>/dev/null; rc=$?
[ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/r10b.json")" = "2000" ] || fail "the agents did not stop after the controller was interrupted: exit $rc"
echo "ok: an interrupted controller aborts its agents: exit 3 and the agents serve again"

# ---------------------------------------------------------------- 6. the shared key
printf 'a-shared-secret-of-some-length\n' > "$W/key"
printf 'another-secret-of-some-length!\n' > "$W/key2"
start_agent "$A3" --agent-key "$W/key"; P3=$AGENT_PID
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A3" --agent-key "$W/key" $CTL -N 3000 --json > "$W/r11.json" 2> "$W/r11.err"; rc=$?
[ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/r11.json")" = "3000" ] || fail "the right key: exit $rc: $(cat "$W/r11.err")"
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A3" --agent-key "$W/key2" $CTL -N 3000 > "$W/r12.out" 2> "$W/r12.err"; rc=$?
[ "$rc" -eq 2 ] && grep -q 'authentication failed' "$W/r12.err" || fail "the wrong key: exit $rc: $(cat "$W/r12.err")"
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A3" $CTL -N 3000 > "$W/r13.out" 2> "$W/r13.err"; rc=$?
[ "$rc" -eq 2 ] && grep -q 'wants a key' "$W/r13.err" || fail "no key for an agent that wants one: exit $rc: $(cat "$W/r13.err")"
echo "ok: the shared key: right key runs, wrong key and no key are refused"

# ---------------------------------------------------------------- 6b. the key covers the whole RUN and the agent's replies (T3-L1); a silent peer does not hold the agent (T3-L2)
if perl -MDigest::SHA -e 1 2>/dev/null; then
cat > "$W/auth.pl" <<'PERL'
use strict; use warnings; use IO::Socket::INET; use IO::Select; use Digest::SHA qw(hmac_sha256_hex);
my ($port, $case, $keyfile, @args) = @ARGV;
open my $kf, '<', $keyfile or die; my $key = <$kf>; close $kf; $key =~ s/[\r\n \t]+\z//;
my $c = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => 'tcp') or die "connect: $!";
sub rd { my ($n) = @_; my $b = ''; my $sel = IO::Select->new($c);
    while (length $b < $n) { return undef unless $sel->can_read(8); my $r = sysread($c, my $x, $n - length $b); return undef unless $r; $b .= $x } $b }
sub msg { my $h = rd(4); return undef unless defined $h; rd(unpack('N', $h)) }
my $hello = msg(); die "no hello\n" unless defined $hello && $hello =~ /^HELLO\nv=2\nnonce=([0-9a-f]{32})\n/;
my $na = $1;
my $nc = '0123456789abcdef0123456789abcdef';
my $body = "RUN\nv=2\ncnonce=$nc\n" . join('', map { "arg=$_\n" } @args);
my $mac = hmac_sha256_hex("dnsqps-agent-v2 c2a $na 0\n" . $body, $key);
$body =~ s/arg=10\n/arg=99999\n/ if $case eq 'tamper';           # an option changed on the path after the MAC was made
$mac = hmac_sha256_hex("dnsqps-agent-v1:$na", $key) if $case eq 'v1mac';   # the old proof: the nonce only
my $m = $body . "mac=$mac\n";
syswrite($c, pack('N', length $m) . $m);
my $r = msg();
if (!defined $r) { print "CLOSED\n"; exit 0 }
if ($r =~ /\AREADY\nmac=([0-9a-f]{64})\n\z/) {
    print hmac_sha256_hex("dnsqps-agent-v2 a2c $nc 0\nREADY\n", $key) eq $1 ? "READY signed\n" : "READY badmac\n";
} elsif ($r =~ /^ERR\nmsg=(.*)\n/) { print "ERR $1\n" } else { print "OTHER ", (split /\n/, $r)[0], "\n" }
PERL
cat > "$W/fake.pl" <<'PERL'
use strict; use warnings; use IO::Socket::INET;
my ($port, $case) = @ARGV;
my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'tcp', Listen => 2, ReuseAddr => 1) or die "listen: $!";
print STDERR "listening\n";
my $c = $s->accept or die;
my $m = "HELLO\nv=2\nnonce=00112233445566778899aabbccddeeff\nauth=" . ($case eq 'noauth' ? 0 : 1) . "\n";
print $c pack('N', length $m), $m;
sysread($c, my $x, 65536);
my $r = "READY\n";   # not signed: anyone could send it
print $c pack('N', length $r), $r;
sleep 5;
PERL
    QF="$W/q.txt"
    out=$(perl "$W/auth.pl" "$A3" good "$W/key" -s 127.0.0.1 -p "$PORT" -d "$QF" -N 10 2>&1 | head -1)
    [ "$out" = "READY signed" ] || fail "a RUN with the v2 MAC: $out"
    out=$(perl "$W/auth.pl" "$A3" tamper "$W/key" -s 127.0.0.1 -p "$PORT" -d "$QF" -N 10 2>&1 | head -1)
    [ "$out" = "ERR authentication failed" ] || fail "a RUN whose options were changed after the MAC: $out"
    out=$(perl "$W/auth.pl" "$A3" v1mac "$W/key" -s 127.0.0.1 -p "$PORT" -d "$QF" -N 10 2>&1 | head -1)
    [ "$out" = "ERR authentication failed" ] || fail "a RUN with the old nonce-only proof: $out"
    echo "ok: the MAC covers the RUN's options; the agent's READY is signed"
    A6=$(kari_port 6 15757)
    for case in noauth unsigned; do
        perl "$W/fake.pl" "$A6" "$case" 2> "$W/fake_$case.err" &
        FPID=$!; PIDS="$PIDS $FPID"
        kari_wait_log "$W/fake_$case.err" listening 10 || fail "the fake agent ($case) did not start"
        # shellcheck disable=SC2086
        "$DQ" -r --agents "127.0.0.1:$A6" --agent-key "$W/key" $CTL -N 100 --agent-timeout 3 > "$W/fk_$case.out" 2> "$W/fk_$case.err"; rc=$?
        kill "$FPID" 2>/dev/null; wait "$FPID" 2>/dev/null
        case "$case" in
            noauth) [ "$rc" -eq 2 ] && grep -q "has no key" "$W/fk_$case.err" || fail "a controller with a key and an agent without: exit $rc: $(cat "$W/fk_$case.err")" ;;
            unsigned) [ "$rc" -ne 0 ] && grep -q "not authenticated" "$W/fk_$case.err" || fail "an unsigned READY: exit $rc: $(cat "$W/fk_$case.err")" ;;
        esac
    done
    echo "ok: the controller authenticates the agent (no key, unsigned reply)"
else
    echo "SKIP: the v2 MAC checks (no Digest::SHA)"
fi
# a peer that connects and says nothing: the controller is served beside it, not after it
perl -MIO::Socket::INET -e 'my $c = IO::Socket::INET->new("127.0.0.1:$ARGV[0]") or die; sleep 12' "$A2" &
HOLD=$!; PIDS="$PIDS $HOLD"
sleep 0.5
t0=$(date +%s)
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A2" $CTL -N 2000 --json --agent-timeout 3 > "$W/hold.json" 2> "$W/hold.err"; rc=$?
t1=$(date +%s)
kill "$HOLD" 2>/dev/null
[ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/hold.json")" = "2000" ] || fail "a silent peer held the agent: exit $rc after $((t1 - t0)) s: $(cat "$W/hold.err")"
echo "ok: a silent peer does not hold the agent (served in $((t1 - t0)) s)"

# ---------------------------------------------------------------- 7. a raw client: garbage, an oversized message, options an agent must not take
cat > "$W/raw.pl" <<'PERL'
use strict; use warnings; use IO::Socket::INET; use IO::Select;
my ($port, $case) = @ARGV;
my $c = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => 'tcp') or die "connect: $!";
sub rd { my ($n) = @_; my $b = ''; my $sel = IO::Select->new($c);
    while (length $b < $n) { return undef unless $sel->can_read(5); my $r = sysread($c, my $x, $n - length $b); return undef unless $r; $b .= $x } $b }
sub msg { my $h = rd(4); return undef unless defined $h; my $n = unpack('N', $h); return undef if $n > 262144; rd($n) }
my $hello = msg(); die "no hello\n" unless defined $hello && $hello =~ /^HELLO\n/;
if ($case eq 'garbage') { syswrite($c, "\xff\xff\xff\xffgarbage") }
elsif ($case eq 'zero') { syswrite($c, pack('N', 0)) }
elsif ($case eq 'badverb') { my $m = "run\nv=2\n"; syswrite($c, pack('N', length $m) . $m) }
elsif ($case eq 'nokv') { my $m = "RUN\nv=2\narg=-h\n"; syswrite($c, pack('N', length $m) . $m) }
elsif ($case eq 'reflect') { my $m = "RUN\nv=2\narg=--reflect\narg=127.0.0.1:1\n"; syswrite($c, pack('N', length $m) . $m) }
elsif ($case eq 'agent') { my $m = "RUN\nv=2\narg=--agent=127.0.0.1:9\n"; syswrite($c, pack('N', length $m) . $m) }
elsif ($case eq 'badopt') { my $m = "RUN\nv=2\narg=--nosuchoption\n"; syswrite($c, pack('N', length $m) . $m) }
elsif ($case eq 'slow') { syswrite($c, pack('N', 100) . "RUN\nv=2\n"); sleep 1 }   # a cut message, then the end of the connection
my $r = msg();
if (defined $r && $r =~ /^ERR\nmsg=(.*)\n/) { print "ERR $1\n" } elsif (defined $r) { print "OTHER ", (split /\n/, $r)[0], "\n" } else { print "CLOSED\n" }
PERL
for c in garbage zero badverb nokv reflect agent badopt slow; do
    out=$(perl "$W/raw.pl" "$A2" "$c" 2>&1 | head -1)
    case "$c:$out" in
        garbage:CLOSED|zero:CLOSED|slow:CLOSED|badverb:CLOSED) ;;
        nokv:ERR*|reflect:ERR*|agent:ERR*|badopt:ERR*) ;;
        *) fail "raw client '$c': $out" ;;
    esac
done
echo "ok: the agent answers garbage, a bad length, a bad verb, banned options and a bad option with an error or a close"
# the agent still serves
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A2" $CTL -N 2000 --json > "$W/r14.json" 2>/dev/null; rc=$?
[ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/r14.json")" = "2000" ] || fail "the agent does not serve after the bad clients: exit $rc"
echo "ok: the agent serves a controller after the bad clients"

# ---------------------------------------------------------------- 7b. netmap on the interface of the control connection (FreeBSD: 127.0.0.1 is on lo0)
# The agent's own --io / --iface are used (not the controller's); netmap there would take the interface from the host stack, so both sides refuse
# before anything is opened.
if [ "$(uname -s)" = "FreeBSD" ]; then
    A5=$(kari_port 5 15756)
    start_agent "$A5" --io netmap --iface lo0
    # shellcheck disable=SC2086
    "$DQ" -r --agents "127.0.0.1:$A5" $CTL -N 100 > "$W/r15.out" 2> "$W/r15.err"; rc=$?
    [ "$rc" -eq 2 ] && grep -q "agent 127.0.0.1:$A5: netmap on lo0" "$W/r15.err" || fail "an agent with netmap on its control interface: exit $rc: $(cat "$W/r15.err")"
    # shellcheck disable=SC2086
    "$DQ" -r --io netmap --iface lo0 --agents "127.0.0.1:$A1" $CTL -N 100 > "$W/r16.out" 2> "$W/r16.err"; rc=$?
    [ "$rc" -eq 2 ] && grep -q "netmap on lo0" "$W/r16.err" || fail "a controller with netmap on its control interface: exit $rc: $(cat "$W/r16.err")"
    # the controller's --io netmap is not the agent's: an agent with the socket paths serves a netmap controller's command line (--no-local)
    # shellcheck disable=SC2086
    "$DQ" -r --io netmap --iface lo0 --no-local --agents "127.0.0.1:$A1" $CTL -N 2000 --json > "$W/r17.json" 2> "$W/r17.err"; rc=$?
    [ "$rc" -eq 0 ] && [ "$(jnum sent < "$W/r17.json")" = "2000" ] || fail "an agent with its own sending path: exit $rc: $(cat "$W/r17.err")"
    echo "ok: the sending path is the agent's own; netmap on the control interface is refused on both sides"
fi

# ---------------------------------------------------------------- 7b. tools#2: the reason in an agent's ERR is printed: no escape sequence reaches the terminal
A7=$(kari_port 7 15758)
cat > "$W/esc.pl" <<'PERL'
use strict; use warnings; use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $ARGV[0], Proto => 'tcp', Listen => 2, ReuseAddr => 1) or die "listen: $!";
print STDERR "listening\n";
my $c = $s->accept or die;
my $m = "HELLO\nv=2\nnonce=00112233445566778899aabbccddeeff\nauth=0\n";
print $c pack('N', length $m), $m;
my $h = '';
read($c, $h, 4) == 4 or exit 0;          # the RUN: read and refused with a reason full of control bytes
my $run = '';
read($c, $run, unpack('N', $h));
$m = "ERR\nmsg=x\x1b]0;title\x07\x1b[2Jy\x9bz\n";
print $c pack('N', length $m), $m;
sleep 10;
PERL
perl "$W/esc.pl" "$A7" 2> "$W/esc.err" &
PIDS="$PIDS $!"
kari_wait_log "$W/esc.err" listening 10 || fail "the agent with the escape sequence did not start"
# shellcheck disable=SC2086
"$DQ" -r --agents "127.0.0.1:$A7" --no-local $CTL -N 100 --agent-timeout 5 > "$W/r18.out" 2> "$W/r18.err"; rc=$?
ESC=$(printf '\033')
if grep -qF "agent 127.0.0.1:$A7: x?]0;title??[2Jy?z" "$W/r18.err" && ! grep -q "$ESC" "$W/r18.err"; then
    echo "ok: the reason of an agent's ERR is printed without its control bytes (exit $rc)"
else
    fail "an ERR with control bytes: exit $rc: $(od -c "$W/r18.err" | head -8)"
fi

# ---------------------------------------------------------------- 8. usage errors
for bad in "--agent 0.0.0.0:5301" "--agent 127.0.0.1" "--agents nohost" "--no-local" "--agent-key $W/key"; do
    # shellcheck disable=SC2086
    "$DQ" -r $bad -s 127.0.0.1 -d "$W/q.txt" -N 10 >/dev/null 2>&1; rc=$?
    [ "$rc" -eq 2 ] || fail "'$bad' should be a usage error, exit $rc"
done
echo "ok: usage errors of --agent / --agents"

grep -qE "AddressSanitizer|runtime error:" "$W"/agent*.log "$W"/r*.err 2>/dev/null && fail "sanitizer report"
[ "$FAILED" -eq 0 ] || { echo "FAIL: dnsqps agent test"; exit 1; }
echo "PASS: dnsqps agent test"
exit 0
