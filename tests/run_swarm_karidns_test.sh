#!/bin/sh
# KariDNS under clients that behave as real ones do (dnsswarm, docs/dnsswarm.md): for each scenario, how many lookups failed in the end and how much more the
# clients sent (amplification, queries per lookup).  Loopback, a few hundred lookups a second, one source address.
#   1. reload and reconfig while lookups run; a stop and start with the port closed (ICMP port unreachable) and with the port silent
#   2. a primary and a secondary (AXFR): the primary is stopped and comes back
#   3. rate-limit with slip: clients without cookies get their answer over TCP; clients with cookies are not limited (docs/karidns.md "rate-limit", as BIND)
#   4. answers above the EDNS size: TC, then TCP; --bufsize and --no-edns
# The expected values are from the manuals and from reasoning (in the comments).  That a scenario happened at all is checked with the server's counters (karictl
# stats) and with what the clients saw.  Bounded waits; the only fixed sleeps are the outages, which are what is tested.  Server names are example.test.
# KARIDNS=, DNSSWARM=: other builds (./karidns-asan).  SKIP without perl.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$(cd "$DIR/.." && pwd)"
cd "$ROOT" || exit 1
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
for b in karidns karictl dag dnsswarm; do
    [ -x "$ROOT/$b" ] || kari_make -C "$ROOT" "$b"
done
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="$ROOT/karictl"
DAG="$ROOT/dag"
SW="${DNSSWARM:-$ROOT/dnsswarm}"
for b in "$KARIDNS" "$KARICTL" "$DAG" "$SW"; do
    [ -x "$b" ] || { echo "FAIL: no $b"; exit 1; }
done

W=$(mktemp -d "${TMPDIR:-/tmp}/swarmk.XXXXXX") || exit 1
chmod 755 "$W"
P1=$(kari_port 0 $((24000 + $$ % 4000)))
P2=$(kari_port 1 $((24001 + $$ % 4000)))
PID_A="" PID_B="" HOLD="" BG=""
cleanup() {
    set +e
    [ -n "$BG" ] && kill -9 "$BG" 2>/dev/null
    [ -n "$HOLD" ] && kill "$HOLD" 2>/dev/null
    [ -n "$PID_A" ] && kari_kill_tree "$PID_A"
    [ -n "$PID_B" ] && kari_kill_tree "$PID_B"
    kari_kill_conf "$W/a.conf" "$W/b.conf"
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

OUT="$W/out" ERR="$W/err" RC=0
FAILED=0
fail() {
    echo "FAIL: $*"
    FAILED=1
}
# what the last run and the servers have to say
show() {
    echo "  report: $(cat "$OUT" 2>/dev/null)"
    echo "  stderr (last lines):"; tail -n 12 "$ERR" 2>/dev/null | sed 's/^/    /'
    for f in "$W"/a.log "$W"/b.log; do [ -f "$f" ] && { echo "  $f:"; grep -v '\[Control\]' "$f" | tail -n 8 | cut -c1-250 | sed 's/^/    /'; }; done
}
die() { fail "$*"; show; echo "FAIL: KariDNS with dnsswarm"; exit 1; }

# ---------------------------------------------------------------- the zone
# big: about 2200 octets of answer, above the 1232 of max-udp-size; mid: about 960, between 512 and 1232; keys: a DNSKEY set of about 1700 (not signed: only its
# size matters).  www2, www3: names that have a rate-limit budget of their own.  h1..h20000 make a reload take some tens of milliseconds.
write_zone() { # SERIAL
    {
        printf '$TTL 300\n@ SOA ns h %s 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\nwww2 A 192.0.2.81\nwww3 A 192.0.2.82\n' "$1"
        awk 'BEGIN {
            for (i = 0; i < 200; i++) x = x "x"
            for (i = 1; i <= 10; i++) printf "big TXT \"%d%s\"\n", i, x
            for (i = 1; i <= 4; i++) printf "mid TXT \"%d%s\"\n", i, x
            for (i = 0; i < 327; i++) k = k "Q"
            for (i = 1; i <= 6; i++) printf "keys DNSKEY 256 3 8 AwEAAa%s%dQQQQ%s\n", substr("ABCDEF", i, 1), i, substr(k, 1, 324)
            for (i = 1; i <= 20000; i++) printf "h%d A 192.0.2.%d\n", i, i % 250 + 1
        }'
    } > "$W/a.zone.tmp" && mv "$W/a.zone.tmp" "$W/a.zone"
}

# ---------------------------------------------------------------- the servers
USER_OPT=""
[ "$(id -u)" = 0 ] && USER_OPT='user "nobody"; group "nobody";'
SECRET='dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl'
conf_a() { # [OPTIONS STATEMENTS [MORE ZONES]]
    cat > "$W/a.conf" <<EOF
options { port $P1; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT ${1:-} };
control-channel { algorithm hmac-sha256; secret "$SECRET"; socket "$W/a.sock"; };
zone "example.test" { type primary; file "$W/a.zone"; allow-transfer { 127.0.0.1; }; };
${2:-}
EOF
}
cat > "$W/b.conf" <<EOF
options { port $P2; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { algorithm hmac-sha256; secret "$SECRET"; socket "$W/b.sock"; };
zone "example.test" { type secondary; masters { 127.0.0.1 port $P1; }; };
EOF
for s in a b; do kari_ctl_conf "$ROOT/tests/karictl-test.conf" "$W/$s.ctl" "$W/$s.sock"; done
ctl() { _c=$1; shift; "$KARICTL" -c "$W/$_c.ctl" -t 30 "$@"; }
# counter a|b NAME{labels}: a counter of the server
counter() { ctl "$1" stats 2>/dev/null | awk -v m="$2" '$1 == m { print $2 }'; }

start_a() { "$KARIDNS" -c "$W/a.conf" -f >> "$W/a.log" 2>&1 & PID_A=$!; kari_wait_answer "$DAG" "$P1" example.test 60 || die "the primary does not answer"; }
# (the secondary answers when its first transfer is done)
start_b() {
    "$KARIDNS" -c "$W/b.conf" -f >> "$W/b.log" 2>&1 & PID_B=$!
    _i=0
    while kari_poll _i 600 60 && [ "$(soa "$P2" example.test)" != "NOERROR 1" ]; do sleep 0.1; _i=$((_i + 1)); done
    [ "$(soa "$P2" example.test)" = "NOERROR 1" ] || die "the secondary did not get the zone: $(soa "$P2" example.test)"
}
soa() { kari_soa_status "$DAG" "$1" "$2" 2; }
# stop PID CONF: the server and all its processes are gone afterwards
stop() {
    kill -TERM "$1" 2>/dev/null
    _i=0
    while kari_poll _i 600 60 && [ -n "$(kari_conf_pids "$2")" ]; do sleep 0.1; _i=$((_i + 1)); done
    [ -z "$(kari_conf_pids "$2")" ] || die "the server of $2 did not stop"
    wait "$1" 2>/dev/null
}
stop_a() { stop "$PID_A" "$W/a.conf"; PID_A=""; }

# ---------------------------------------------------------------- dnsswarm
# j FIELD: a field of the whole run;  srv N FIELD: of server N (from 0)
j() { sed -n 's/,"servers":.*//; s/.*[{,]"'"$1"'":\([0-9.]*\).*/\1/p' "$OUT" | head -1; }
srv() { perl -e 'local $/; $_ = <STDIN>; my @s = /\{"server":(.*?)\}/g; print $1 if $s[$ARGV[0]] =~ /"$ARGV[1]":([0-9.]+)/' "$1" "$2" < "$OUT"; }
# every report must account for each lookup
adds_up() {
    perl -e 'local $/; $_ = <STDIN>; my %v; $v{$1} = $2 while /"(\w+)":([0-9.]+)/g; exit !(defined $v{lookups} && $v{lookups} == $v{ok} + $v{failed} + $v{abandoned} + $v{hit} + $v{neg_hit})' < "$OUT" ||
        die "the lookups of the report do not add up, or there is no report"
}
want() { # WHAT FIELD=VALUE...
    _w=$1; shift
    for _f in "$@"; do
        [ "$(j "${_f%%=*}")" = "${_f#*=}" ] || { fail "$_w: ${_f%%=*} is '$(j "${_f%%=*}")', not ${_f#*=}"; show; }
    done
}
check() { # WHAT TEST-ARGS...
    _w=$1; shift
    [ "$@" ] || { fail "$_w: not true: $*"; show; }
}
run() { "$SW" -j "$@" > "$OUT" 2> "$ERR"; RC=$?; adds_up; }
# swarm_start ARGS: in the background, a line every 0.25 s on stderr; -l is only the bound of a run that swarm_stop does not end
swarm_start() {
    : > "$OUT"; : > "$ERR"
    "$SW" -j -S 0.25 -l 90 "$@" > "$OUT" 2> "$ERR" & BG=$!
    intervals_reach 4
}
intervals() { grep -c '^\[Interval\]' "$ERR"; }
intervals_reach() { kari_wait_log "$ERR" '^\[Interval\]' 30 "$1" || die "dnsswarm: no $1 interval lines"; }
# calm N: after interval line N there are 4 lines in a row, the last ones, with no failed lookup and an amplification near 1
calm() {
    awk -v skip="$1" '/^\[Interval\]/ { if (++n <= skip) next; f = a = -1
            for (i = 2; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "failed") f = kv[2] + 0; if (kv[1] == "amplification") a = kv[2] + 0 }
            if (f == 0 && a > 0 && a <= 1.05) c++; else c = 0 }
        END { exit !(c >= 4) }' "$ERR"
}
wait_calm() { # N WHAT
    _i=0
    while kari_poll _i 300 30 && ! calm "$1"; do sleep 0.1; _i=$((_i + 1)); done
    calm "$1" || { fail "$2: the clients did not get back to one query a lookup and no failure"; show; }
}
# failed_after N: failed lookups in the interval lines after line N
failed_after() { awk -v skip="$1" '/^\[Interval\]/ { if (++n <= skip) next; for (i = 2; i <= NF; i++) if ($i ~ /^failed=/) s += substr($i, 8) } END { print s + 0 }' "$ERR"; }
swarm_stop() {
    kill -INT "$BG" 2>/dev/null
    _i=0
    while kari_poll _i 300 30 && kari_alive "$BG"; do sleep 0.1; _i=$((_i + 1)); done
    kari_alive "$BG" && die "dnsswarm did not end"
    wait "$BG"; RC=$?; BG=""
    adds_up
    [ "$RC" -eq 0 ] || die "dnsswarm: exit $RC"
}
now_ms() { perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000'; }
result() { echo "failed $(j failed) of $(j lookups) lookups, amplification $(j amplification)"; }

write_zone 1
conf_a
start_a
RATE=200

# served NAME: the primary's answer to NAME SOA ("NOERROR 7").  "none": no answer to any of four questions of 1 s, about 6 s in all (soa, kari_soa_status).
# No excuse for that: a lost datagram loses one question, not four in a row.  The counters and the state of the server are printed, against the snapshot.
served() {
    kari_try_snap "$W/soa.snap" "ctl a"
    _sv=$(soa "$P1" "$1")
    [ "$_sv" != none ] || kari_noanswer_diag "$W/soa.snap" "ctl a" "$W/a.log" "$P1" "$1" SOA "$W/a.conf" >&2
    echo "$_sv"
}
# lost_in_queue N: N queries of the last run (kari_try_snap "$W/snap" before it) can be the host's: its loopback queue dropped at least N datagrams meanwhile
# and the server counted no loss of its own (CI flake row 104, lib_proc.sh)
iqd() { sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null; }
lost_in_queue() { kari_kernel_lost "$W/snap" "ctl a" && [ $(($(iqd) - $(cat "$W/snap/iqd"))) -ge "$1" ]; }

# ---------------------------------------------------------------- 1a. reload and reconfig
# Both put a new configuration and new zones in place while the old ones are still read (RCU): no query is lost and none is answered differently, so no lookup
# fails and no client sends anything twice.  -t 5: a host that stalls for 3 s adds no retry of its own, a lost query still does.
kari_try_snap "$W/snap"
swarm_start -s "127.0.0.1:$P1" -n www.example.test -c 20 -Q $RATE -t 5 --seed 1
zones=""
for i in 1 2 3 4 5 6 7 8; do
    write_zone $((i + 1))
    out=$(ctl a reload 2>&1); [ "$out" = "OK reloaded" ] || die "reload $i: $out"
    _z=$(served example.test)
    [ "$_z" = "NOERROR $((i + 1))" ] || die "reload $i: the new zone is not served: $_z"
    zones="$zones zone \"z$i.test\" { type primary; file \"$W/a.zone\"; };"
    conf_a "" "$zones"
    out=$(ctl a reconfig 2>&1); [ "$out" = "OK" ] || die "reconfig $i: $out"
    _z=$(served "z$i.test")
    [ "$_z" = "NOERROR $((i + 1))" ] || die "reconfig $i: the new zone is not served: $_z"
done
intervals_reach $(($(intervals) + 4))
swarm_stop
# (the one excuse: datagrams that the host's loopback queue lost, one dropped datagram counted for each query asked again; no lookup may fail all the same)
if [ "$(j timeouts)" != 0 ] && [ "$(j timeouts)" -le $(($(j lookups) / 20)) ] && lost_in_queue "$(j timeouts)"; then
    echo "  note: $(j timeouts) queries were lost in the host's loopback queue and asked again"
    want "reload and reconfig" failed=0
else
    want "reload and reconfig" failed=0 timeouts=0 retries=0 amplification=1.000000
fi
want "reload and reconfig" net_errors=0 servfail=0 refused=0
check "reload and reconfig: enough lookups ran beside them" "$(j lookups)" -ge 100
echo "ok: 8 reloads and 8 reconfigs under load: $(result), retries $(j retries)"

# ---------------------------------------------------------------- 1b. stop and start, the port closed
# A stopped daemon on a host that is up answers with ICMP port unreachable.  A client's socket is connected, so it hears of that at once and goes on to its
# next try at once: its three tries can be over in microseconds, and a lookup that is due while the port is closed can fail, however short the pause is.
# A try can also get neither an answer nor ICMP (the kernel sends 200 such messages a second, net.inet.icmp.icmplim; a query in the server's socket when it
# stops is gone): it waits out its time, 4 s for the third try, so a lookup can be reported failed up to 4 s after the server is back.  So the checks: no
# more failures than lookups that were due in the pause, none from 6 s (24 lines) after the server is back, and one query a lookup again (no retry that
# feeds itself).
conf_a
out=$(ctl a reconfig 2>&1); [ "$out" = "OK" ] || die "reconfig: $out"
swarm_start -s "127.0.0.1:$P1" -n www.example.test -c 20 -Q $RATE -t 1 --seed 2
t0=$(now_ms)
stop_a
sleep 1.5      # the outage
start_a
t1=$(now_ms)
n=$(intervals)
intervals_reach $((n + 28))
wait_calm $((n + 24)) "restart, port closed"
swarm_stop
due=$((RATE * (t1 - t0) / 1000 + 100))     # 100: the arrivals are random
check "restart, port closed: the clients saw the port closed" "$(j net_errors)" -ge 1
check "restart, port closed: more failures than lookups due in the pause of $((t1 - t0)) ms" "$(j failed)" -le "$due"
check "restart, port closed: lookups failed after the server was back" "$(failed_after $((n + 24)))" -eq 0
echo "ok: stop and start, port closed (answering again within $((t1 - t0)) ms): $(result), $(j net_errors) port unreachable"

# ---------------------------------------------------------------- 1c. stop and start, the port silent
# As when the whole host or the way to it is gone: nobody answers, not even with ICMP.  Then a client waits, and a lookup succeeds when one of its tries is
# sent after the server is back.  --tries 4 -t 1: tries are sent at 0, 1, 3 and 7 s, so a pause of less than 7 s fails no lookup (with the default three tries:
# less than 3 s, which a pause of 1.5 s and a host that stalls for 3 s would pass).  The port is kept silent by a socket that joins the server's port group
# (SO_REUSEPORT_LB, 0x10000) before the stop and reads nothing.
cat > "$W/hold.pl" <<'PERL'
use strict; use warnings; use Socket;
socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
setsockopt($s, SOL_SOCKET, 0x10000, 1) or die "SO_REUSEPORT_LB: $!";
bind($s, sockaddr_in($ARGV[0], inet_aton('127.0.0.1'))) or die "bind: $!";
$| = 1; print "holding\n";
sleep 90;
PERL
swarm_start -s "127.0.0.1:$P1" -n www.example.test -c 20 -Q $RATE -t 1 --tries 4 --seed 3
perl "$W/hold.pl" "$P1" > "$W/hold.out" 2>&1 & HOLD=$!
kari_wait_log "$W/hold.out" holding 20 || die "no socket to keep the port: $(cat "$W/hold.out")"
t0=$(now_ms)
stop_a
sleep 1.5      # the outage
start_a
t1=$(now_ms)
kill "$HOLD"; wait "$HOLD" 2>/dev/null; HOLD=""
# (what the new server has answered so far, start_a's own questions among it: what follows are the clients')
u0=$(counter a 'karidns_queries_total{proto="udp"}')
n=$(intervals)
wait_calm "$n" "restart, port silent"
swarm_stop
want "restart, port silent" failed=0 net_errors=0 servfail=0 refused=0
check "restart, port silent: the clients waited in vain (the pause was $((t1 - t0)) ms)" "$(j timeouts)" -ge $((RATE / 2))
check "restart, port silent: the clients came back to the restarted server" $(($(counter a 'karidns_queries_total{proto="udp"}') - u0)) -ge $((RATE / 2))
echo "ok: stop and start, port silent (answering again within $((t1 - t0)) ms): $(result), $(j timeouts) timeouts"

# ---------------------------------------------------------------- 2. a primary and a secondary
# The primary is the one stopped, so the secondary has to have the zone.  A try that the primary does not answer goes on to the secondary: no lookup fails.
# --dead-after 2: a client gives the primary up; --reprobe 1: one lookup a second asks it again, and with --select rr it gets its half once it answers.
write_zone 1
stop_a; start_a
start_b
swarm_start -s "127.0.0.1:$P1,127.0.0.1:$P2" -n www.example.test -c 20 -Q $RATE -t 1 --select rr --dead-after 2 --reprobe 1 --seed 4
b0=$(counter b 'karidns_queries_total{proto="udp"}')
stop_a
sleep 2        # the outage: longer than --reprobe, so probes are sent in it
start_a
n=$(intervals)
# (a restarted server counts from 0: what it counts now are the clients that came back, and the few questions of kari_wait_answer)
_i=0
while kari_poll _i 300 30 && [ "$(counter a 'karidns_queries_total{proto="udp"}')" -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done
back=$(counter a 'karidns_queries_total{proto="udp"}')
wait_calm "$n" "two servers"
swarm_stop
b1=$(counter b 'karidns_queries_total{proto="udp"}')
want "two servers, the primary stopped" failed=0 servfail=0 refused=0
check "two servers: the clients gave the primary up" "$(j dead_marks)" -ge 1
check "two servers: the clients noticed the primary was gone" $(($(j net_errors) + $(j timeouts))) -ge 1
check "two servers: the primary is used again" "$back" -ge 100
# (2 s without the primary at this rate are 400 lookups)
check "two servers: the secondary carried the load" $((b1 - b0)) -ge $((RATE * 2))
echo "ok: primary stopped and started: $(result); queries at the primary $(srv 0 queries), at the secondary $(srv 1 queries)"
stop "$PID_B" "$W/b.conf"; PID_B=""

# ---------------------------------------------------------------- 3. rate-limit
# responses-per-second 20 and one source address: 20 answers and 20 more each second go over UDP, the rest are limited.  300 lookups in 3 s: at least 100
# are limited, however the host stalls.  A limited answer is truncated (TC=1, slip) or dropped.  That is without cookies.  A client with a valid server cookie is
# not limited (docs/karidns.md "rate-limit", as BIND): each of the 20 clients has one after its first answer, and the 20 first queries are within the 20 a second.
limited() { conf_a "rate-limit { responses-per-second 20; slip $1; };"; out=$(ctl a reconfig 2>&1); [ "$out" = "OK" ] || die "reconfig: $out"; }
counters() {
    DROP=$(counter a 'karidns_rrl_responses_total{action="dropped"}'); SLIP=$(counter a 'karidns_rrl_responses_total{action="slipped"}')
    TCPQ=$(counter a 'karidns_queries_total{proto="tcp"}')
}
delta() { counters; DDROP=$((DROP - DROP0)); DSLIP=$((SLIP - SLIP0)); DTCP=$((TCPQ - TCPQ0)); }
base() { counters; DROP0=$DROP; SLIP0=$SLIP; TCPQ0=$TCPQ; }
# exact ARGS: a run whose counts are expected to the query: no query is sent twice.  One excuse, as in 1a: datagrams that the host's loopback queue lost
# (a busy host loses several in a run).  Then LOST queries, at most one lookup in 20 and no more than the host counted as dropped, were asked again, and the
# checks count them; no lookup may fail all the same.  The counters of the server before the run are in DROP0, SLIP0, TCPQ0.
exact() {
    base
    kari_try_snap "$W/snap"
    run "$@"
    LOST=0
    if [ "$(j retries)" != 0 ] && [ "$(j retries)" = "$(j timeouts)" ] && [ "$(j retries)" -le $(($(j lookups) / 20)) ] && lost_in_queue "$(j retries)"; then
        LOST=$(j retries)
        echo "  note: $LOST queries or answers were lost in the host's loopback queue and asked again"
    fi
}
# slip 1: every limited answer is TC=1, so no lookup fails and each one costs exactly one query more.  -t 5: no retry.
limited 1
exact -s "127.0.0.1:$P1" -n www2.example.test -c 20 -Q 100 -N 300 -t 5 --seed 5 --no-cookie
delta
w="slip 1 --no-cookie"
want "$w" lookups=300 ok=300 failed=0 udp=$((300 + LOST)) retries="$LOST" stray=0 badcookies=0
check "$w: the server limited" "$DSLIP" -ge 100
check "$w: and dropped nothing" "$DDROP" -eq 0
# (a slipped answer may be one of the lost)
check "$w: every TC=1 is a slipped answer" $((DSLIP - $(j truncated))) -ge 0
check "$w: every slipped answer came as TC=1" $((DSLIP - $(j truncated))) -le "$LOST"
check "$w: and was asked again over TCP" "$(j tcp)" -eq "$(j truncated)"
check "$w: which the server counted" "$DTCP" -eq "$(j tcp)"
echo "ok: rate-limit, $w: $(result), $DSLIP slipped, $DTCP over TCP"
# with cookies the same lookups cost one query each, whatever slip is
for slip in 1 2; do
    limited $slip
    exact -s "127.0.0.1:$P1" -n "www.example.test" -c 20 -Q 100 -N 300 -t 5 --seed 5
    delta
    w="slip $slip, cookies"
    want "$w" lookups=300 ok=300 failed=0 udp=$((300 + LOST)) tcp=0 truncated=0 retries="$LOST" stray=0 badcookies=0
    check "$w: nothing was slipped or dropped" $((DSLIP + DDROP)) -eq 0
    echo "ok: rate-limit, $w: $(result), $DSLIP slipped, $DTCP over TCP"
done
# slip 2 (the default): every second limited answer is dropped.  A lookup whose three tries all meet a dropped one fails: about one limited lookup in eight.
limited 2
base
run -s "127.0.0.1:$P1" -n www3.example.test -c 20 -Q 100 -N 300 -t 1 --backoff 1 --seed 6 --no-cookie
delta
check "slip 2: the server dropped" "$DDROP" -ge 50
check "slip 2: and slipped as often" $((DDROP - DSLIP)) -ge -2
check "slip 2: and slipped as often" $((DDROP - DSLIP)) -le 2
check "slip 2: a dropped answer is a timeout at the client" "$(j timeouts)" -ge "$DDROP"
check "slip 2: the rest go over TCP" "$(j tcp)" -eq "$(j truncated)"
check "slip 2: some lookups lose all three tries" "$(j failed)" -ge 1
check "slip 2: but not most" "$(j failed)" -le 90
echo "ok: rate-limit, slip 2: $(result), $DDROP dropped, $DSLIP slipped"

# ---------------------------------------------------------------- 4. large answers
# The server sends at most max-udp-size (1232) over UDP, and no more than the client's EDNS size, 512 without EDNS (RFC 1035 4.2.1, RFC 6891 6.2.3): a larger
# answer is TC=1 and is asked again over TCP, two queries a lookup.
conf_a
out=$(ctl a reconfig 2>&1); [ "$out" = "OK" ] || die "reconfig: $out"
size() { "$DAG" @127.0.0.1 -p "$P1" "$1" "$2" +tcp +nohexdump +time=5 2>/dev/null | sed -n 's/.*MSG SIZE *rcvd: *\([0-9]*\).*/\1/p'; }
# (the premise: the three answers are of the sizes the cases are about)
big=$(size big.example.test TXT) mid=$(size mid.example.test TXT) keys=$(size keys.example.test DNSKEY)
[ "${big:-0}" -gt 1232 ] && [ "${mid:-0}" -gt 512 ] && [ "${mid:-9999}" -lt 1232 ] && [ "${keys:-0}" -gt 1232 ] || die "the sizes of the answers: big '$big', mid '$mid', keys '$keys'"
large() { # NAME TYPE UDP TCP [OPTION...]: 60 lookups, UDP and TCP queries they take
    _n=$1 _t=$2 _u=$3 _c=$4; shift 4
    exact -s "127.0.0.1:$P1" -n "$_n.example.test" -q "$_t" -c 10 -Q 300 -N 60 -t 5 --seed 7 "$@"
    delta
    _lw="$_n $_t${*:+ $*}"
    want "$_lw" lookups=60 ok=60 failed=0 retries="$LOST" udp=$((_u + LOST)) tcp="$_c"
    [ "$_u" = 0 ] || [ "$_c" = 0 ] || want "$_lw" truncated="$_c"
    check "$_lw: TCP queries at the server" "$DTCP" -eq "$_c"
    echo "ok: $_lw: $(result), $_u UDP, $_c TCP"
}
large big TXT 60 60
large big TXT 60 60 --bufsize 4096
large big TXT 0 60 --tcp
large mid TXT 60 0
large mid TXT 60 60 --bufsize 512
large mid TXT 60 60 --no-edns
large keys DNSKEY 60 60

stop_a
grep -lE 'Sanitizer|runtime error' "$W"/a.log "$W"/b.log 2>/dev/null && { fail "a sanitizer report"; grep -A20 -E 'Sanitizer|runtime error' "$W"/a.log "$W"/b.log | head -60; }
[ "$FAILED" = 0 ] && echo "PASS: KariDNS with dnsswarm" || echo "FAIL: KariDNS with dnsswarm"
exit "$FAILED"
