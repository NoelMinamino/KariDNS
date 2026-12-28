#!/bin/sh
# run_dot_hostile_test.sh - the running server beside a karidns-tls that has been taken over (0.8 A3): tests/tls_hostile.c in the place of the real one, one server for each thing it does.
#   A  what breaks a rule of the link (a position, random octets, an unknown connection, a query before the handshake, too many queries, an unknown frame, scribbling over all of the shared
#      memory, a transfer channel with a position that cannot be or given back under a wrong number): the log says which rule, the program is killed and started again with a growing wait; with the real program in its place DNS over TLS works, without a restart of the server
#   B  what breaks none: bells without end, false counters, a flood of valid queries, log lines without end, one that ends at once, a client certificate that nobody has shown: nobody else gets less CPU than he needs, and the log
#      stays small
#   C  what is only found by its time: answers that are never taken, connections about which nothing is said, a transfer channel that is not given back: given up after half a minute
# In all of them every query over UDP and TCP is answered meanwhile, by the same Backend, and no descriptor is left.  SKIP (exit 0, with the reason) without FreeBSD, a compiler or the
# openssl command.  About 2 minutes.  As root the server and the program run as nobody.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
DAG="${DAG:-$ROOT/dag}"
DNSQPS="${DNSQPS:-$ROOT/dnsqps}"
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: karidns-tls is for FreeBSD"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: no openssl command"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
for b in "$KARIDNS" "$KARICTL" "$DAG" "$DNSQPS" "$TLSBIN"; do [ -x "$b" ] || { kari_make -C "$ROOT" karidns karidns-tls karictl dag dnsqps >/dev/null || exit 1; break; }; done

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-doth.XXXXXX")"
chmod 755 "$W"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
PIDS=""; BG=""; FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
    set +e
    [ -z "$BG" ] || kill -9 $BG 2>/dev/null
    kari_kill_tree $PIDS
    for _c in "$W"/*/s.conf; do kari_kill_conf "$_c"; done
    [ "$FAILS" -eq 0 ] || for _l in "$W"/*/s.log; do echo "--- $_l (tail)"; tail -c 3000 "$_l"; done
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

${CC:-cc} -O1 -Wall -D_GNU_SOURCE -I"$ROOT/src/tls" -o "$W/hostile" "$DIR/tls_hostile.c" "$ROOT/src/tls/tls_ring.c" "$ROOT/src/tls/tls_msg.c" 2> "$W/cc.log" || { echo "SKIP: tests/tls_hostile.c does not compile"; cat "$W/cc.log"; exit 0; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=one.example.test" -keyout "$W/a.key" -out "$W/a.crt" >/dev/null 2>&1 || { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
printf '$TTL 300\n$ORIGIN ex.test.\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\n' > "$W/ex.zone"
echo 'www.ex.test A' > "$W/q"
# a forwarder that never answers: the queries for its zone stay open for as long as forward-timeout says
perl -MIO::Socket::INET -e 'my $s = IO::Socket::INET->new(Proto => "udp", LocalAddr => "127.0.0.1", LocalPort => 0) or die; open my $f, ">", "$ARGV[0].n"; print $f $s->sockport; close $f; rename "$ARGV[0].n", $ARGV[0]; sleep 600' "$W/mute.port" &
BG="$BG $!"
_i=0; while [ ! -s "$W/mute.port" ] && [ $_i -lt 100 ]; do _i=$((_i + 1)); sleep 0.1; done
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"

wait_for() { # SECONDS COMMAND...: until it succeeds
    _n=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_n" ] || return 1; sleep 0.1; done
}
# The server of mode M: its directory D, its ports P and T, its process PID
use() { M=$1; D=$W/$M; P=$(cat "$D/p"); T=$(cat "$D/t"); PID=$(cat "$D/pid"); }
ctl() { "$KARICTL" -f "$W/ctl.conf" -s "$D/c.sock" "$@"; }
stat_of() { ctl tlsstats 2>/dev/null | sed -n "s/^tls\.$1=//p"; }
ask() { _p=$1; shift; "$DAG" @127.0.0.1 -p "$_p" www.ex.test A +short +nohexdump +time=3 +tries=1 "$@" 2>/dev/null; }
udp_ok() { [ "$(ask "$P")" = 192.0.2.80 ]; }
dot_ok() { [ "$(ask "$T" +tls)" = 192.0.2.80 ]; }
fds() { for _p in "$PID" $(pgrep -P "$PID" karidns | while read -r _q; do [ "$(ps -o comm= -p "$_q")" = karidns-tls ] || echo "$_q"; done); do procstat -f "$_p" 2>/dev/null | wc -l | tr -d ' '; done | sort -n | tr '\n' ' '; }
backend_pid() { for _p in $(pgrep -P "$PID" karidns); do procstat -t "$_p" 2>/dev/null | grep -q kd-tls && { echo "$_p"; return; }; done; }
cpu_of_kd_tls() { ps -H -o tdname=,time= -p "$(backend_pid)" | awk '$1 == "kd-tls" { split($2, a, /[:.]/); print a[1] * 60000 + a[2] * 1000 + a[3] * 10 }'; }
N=0
clients() { # connections that say nothing: what the program gets, and what its queries belong to
    perl -MIO::Socket::INET -e 'my @s; for (1 .. 400) { my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $ARGV[0], Timeout => 2); push @s, $s if $s; shift @s if @s > 8; select undef, undef, undef, 0.15; exit if getppid() == 1 }' "$T" 2>/dev/null &
    CL=$!; BG="$BG $CL"; echo "$CL" > "$D/cl"
}
begin() { # MODE [the program that runs first]
    M=$1; D=$W/$M; mkdir "$D"
    N=$((N + 1)); P=$(kari_port $((2 * N)) $((16100 + 2 * N))); T=$(kari_port $((2 * N + 1)) $((16101 + 2 * N)))
    if sockstat -46 -l -p "$P,$T" 2>/dev/null | grep -q ":\($P\|$T\) "; then echo "SKIP: port $P or $T is in use"; exit 0; fi
    echo "$P" > "$D/p"; echo "$T" > "$D/t"
    cp "${2:-$W/hostile}" "$D/karidns-tls"; chmod 755 "$D/karidns-tls"
    cat > "$D/s.conf" <<EOC
tls "$M" { cert-file "$W/a.crt"; key-file "$W/a.key"; };
options { pid-file "none"; $USER_OPT port $P; tls-proxy-path "$D/karidns-tls"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; listen-on port $T tls "$M" { 127.0.0.1; }; worker-threads 1; };
control-channel { socket "$D/c.sock"; secret "$SECRET"; algorithm hmac-sha256; };
zone "ex.test" { type master; file "$W/ex.zone"; allow-transfer { any; }; };
key "k1" { algorithm hmac-sha256; secret "$SECRET"; };
zone "ct.test" { type master; file "$W/ex.zone"; allow-transfer transport tls { any; key "k1"; }; };
zone "fwd.test" { type forward; forward only; forwarders { 127.0.0.1 port $(cat "$W/mute.port"); }; forward-timeout 500; };
EOC
    "$KARIDNS" -f -c "$D/s.conf" > "$D/s.log" 2>&1 &
    PID=$!; PIDS="$PIDS $PID"; echo "$PID" > "$D/pid"
    wait_for 15 udp_ok || { fail "$M: the server did not start"; exit 1; }
    backend_pid > "$D/backend"
    [ -n "${2:-}" ] || clients
}
# What the kernel dropped or sent again, for the whole host: the queue that all packets of the loopback go through (netisr, 256 of them) belongs to everybody
kernel() {
    netstat -Q 2>/dev/null | awk '$3 == "ip" { n += $8 } END { print "netisr drops " n + 0 }'
    netstat -s -p udp 2>/dev/null | sed -nE 's/^[[:space:]]*([0-9]+) (dropped due to.*)/UDP \2 \1/p'
    netstat -s -p tcp 2>/dev/null | sed -nE 's/^[[:space:]]*([0-9]+) (retransmit timeouts|listen queue overflows|retransmitted)$/TCP \2 \1/p'
}
# LABEL: UDP and TCP for a second each, up to 500 queries a second: none is lost, and none waits for 2 s (how many TCP connections one client makes
# in a second is the speed of the host: with the real program and a link that is well it was 84 on a busy one).
# A second in which that queue dropped packets (another test floods the loopback) and the server counts no drop of its own (kari_kernel_lost) says nothing about the server: it is measured
# again, three times at most.  Without such a drop, or when the server counts one, the first loss fails
quick() {
    for _t in "" "+tcp"; do
      for _n in 1 2 3; do
        kernel > "$D/k0"
        kari_drops ctl > "$D/ipcd"; sysctl -n net.inet.ip.intr_queue_drops > "$D/iqd"
        "$DNSQPS" @127.0.0.1 -p "$P" -d "$W/q" $_t -c 1 -T 1 -Q 500 -l 1 -t 5 -j > "$D/q.json" 2> "$D/q.err"
        _d=$(sed -n 's/.*"completed":\([0-9]*\).*/\1/p' "$D/q.json" | head -1); _l=$(sed -n 's/.*"lost":\([0-9]*\).*/\1/p' "$D/q.json" | head -1)
        _m=$(sed -n 's/.*"latency_s":{[^}]*"max":\([0-9]*\)\..*/\1/p' "$D/q.json" | head -1)
        [ "${_d:-0}" -gt 0 ] && [ "$_l" = 0 ] && [ "${_m:-9}" -lt 2 ] && break
            kernel > "$D/k1"
            if [ $_n -lt 3 ] && kari_kernel_lost "$D" ctl; then
                echo "  [again] $1: ${_t:-UDP}: ${_l:-?} lost, the longest took ${_m:-?} s, while the loopback IP queue of the host dropped packets ($(cat "$D/iqd") -> $(sysctl -n net.inet.ip.intr_queue_drops)) and the server none: measured again"
                sleep 2            # (a flood that ends soon)
                continue
            fi
            fail "$1: ${_t:-UDP}: ${_d:-no} answers, ${_l:-?} lost, the longest took ${_m:-?} s; dropped by the server: $(ctl ipcstats 2>&1 | grep 'dropped' | grep -v '=0$' | tr '\n' ' '); the kernel, before and after: $(diff "$D/k0" "$D/k1" | sed -n "s/^[<>] //p" | tr "\n" ";")"
            echo "  $(cat "$D/q.json")"; return
      done
    done
    pass "$1: UDP and TCP lose nothing"
}
killed_for() { grep -q "(tls.link.broken) karidns-tls broke the rules of its link to the server: .*\($1\)" "$D/s.log" && grep -q '(tls.proxy.stopped) karidns-tls is stopped: it broke the rules' "$D/s.log"; }
# the real program in the place of the other: the next start is a good one
real() { cp "$TLSBIN" "$D/new" && chmod 755 "$D/new" && mv "$D/new" "$D/karidns-tls"; }
# asis: nobody ends the other, it runs into its end by itself
healed() {
    kill "$(cat "$D/cl")" 2>/dev/null
    real
    _k=$(pgrep -P "$PID" karidns-tls); [ -z "$_k" ] || [ "$1" = asis ] || kill -9 "$_k" 2>/dev/null
    wait_for 70 dot_ok && [ "$(backend_pid)" = "$(cat "$D/backend")" ] && pass "$M: with the real program DNS over TLS works, and the Backend is the one from the start" || fail "$M: no DNS over TLS with the real program: $(ctl status | grep 'DNS over TLS')"
}
finish() {
    kill "$PID" 2>/dev/null
    wait "$PID" 2>/dev/null
    grep -q 'Capsicum\|SIGTRAP\|proc.crashed\|signal 11\|signal 6' "$D/s.log" && fail "$M: $(grep 'Capsicum\|SIGTRAP\|proc.crashed\|signal 11\|signal 6' "$D/s.log" | head -2)"
}

# ---------------------------------------------------------------- C begins: half a minute beside the others
# Each of them lives once: as soon as it runs, the real program is in its place for the next start.  A second life would be as long as the first, or longer (xkeep waits for a client), and
# where it is when its turn comes below is chance: the server then needs the rest of that life and a longer wait to heal, and that was more than healed() gives it (a CI run)
begin deaf; begin mute; begin xkeep; C0=$(date +%s)
for M in deaf mute xkeep; do
    use $M
    runs() { [ "$(ps -o comm= -p "$(sed -n "s/.*karidns-tls started (pid \([0-9]*\).*/\1/p" "$D/s.log" | head -1)")" = karidns-tls ]; }      # (not the look at the certificates before the start)
    wait_for 10 runs || fail "$M: the program does not run"
    real
    quick "$M, while it runs"
done

# ---------------------------------------------------------------- A
for one in "position:a position in a ring" "noise:a frame that is none\|a position in a ring" "slot:a frame for a connection that does not exist" "early:does not fit the state" \
           "many:more queries than allowed" "xfer:a frame that is none" "xhead:a position in a ring" "xrel:a zone transfer channel, or a place for a peer, used against its rules" "scribble:."; do
    if [ "${one%%:*}" = scribble ]; then   # first the real program, to know the descriptors of a server that is well
        begin scribble "$TLSBIN"
        wait_for 10 dot_ok && sleep 1.5; F0=$(fds)
        cp "$W/hostile" "$D/new" && mv "$D/new" "$D/karidns-tls" && kill -9 "$(pgrep -P "$PID" karidns-tls)"
        clients
    else
        begin "${one%%:*}"
    fi
    wait_for 10 killed_for "${one#*:}" && pass "$M: $(sed -n 's/.*(tls.link.broken) karidns-tls broke the rules of its link to the server: \([^;]*\);.*/\1/p' "$D/s.log" | head -1); it is killed" || fail "$M: no line about the rule '${one#*:}'"
    quick "$M"
    # (many: its queries keep the 16 asynchronous threads busy for a while, and those of the next start are dropped before there are 17 of them: it breaks the rule once)
    want=3; again_s=2; [ "$M" = many ] && { want=2; again_s=1; }
    again() { [ "$(grep -c 'karidns-tls started (pid' "$D/s.log")" -ge $want ]; }
    wait_for 15 again && grep -q "Starting karidns-tls again in $again_s s" "$D/s.log" && [ "$(grep -c 'tls.link.broken' "$D/s.log")" -le 5 ] && pass "$M: started again with a longer wait each time, and a line for each" || fail "$M: starts: $(grep -c 'karidns-tls started (pid' "$D/s.log")"
    healed asis
    if [ "$M" = scribble ]; then
        none_open() { [ "$(stat_of active)" = 0 ] && [ "$(fds)" = "$F0" ]; }
        wait_for 10 none_open && pass "$M: no descriptor is left" || fail "$M: descriptors: $F0, then $(fds)"
    fi
    finish
done

# ---------------------------------------------------------------- B
for M in bells counters flood talks claims; do
    begin $M
    sleep 1; c0=$(cpu_of_kd_tls); w0=$(date +%s)
    quick "$M"
    sleep 1; c1=$(cpu_of_kd_tls); w1=$(($(date +%s) - w0))
    case $M in
    bells) [ $(((c1 - c0) / w1)) -le 200 ] && pass "$M: the thread for DNS over TLS has used $(((c1 - c0) / 10 / w1)) % of a CPU" || fail "$M: $((c1 - c0)) ms of CPU in $w1 s" ;;
    counters) s=$(date +%s); timeout 60 "$KARICTL" -f "$W/ctl.conf" -s "$D/c.sock" reload > "$D/r.out" 2>&1; [ $(($(date +%s) - s)) -le 20 ] && ctl status >/dev/null && ctl stats >/dev/null && ctl stats -f json >/dev/null \
                  && pass "$M: karictl status, stats and reload come to an end: $(head -c 100 "$D/r.out")" || fail "$M: karictl reload took $(($(date +%s) - s)) s: $(cat "$D/r.out")" ;;
    flood) [ "$(stat_of queries)" -gt 2000 ] && pass "$M: $(stat_of queries) queries over the link meanwhile" || fail "$M: $(stat_of queries) queries" ;;
    talks) [ "$(wc -l < "$D/s.log")" -lt 2000 ] && ! grep -v '(tls\.\|\[TLS\]' "$D/s.log" | grep -q nonsense && pass "$M: $(wc -l < "$D/s.log" | tr -d ' ') lines in the log, each marked as its own" || fail "$M: $(wc -l < "$D/s.log") lines: $(grep nonsense "$D/s.log" | head -2)" ;;
    claims) wait_for 10 grep -q 'claim: ' "$D/s.log"; grep -q 'claim: refused' "$D/s.log" && pass "$M: a client certificate on a listener without a ca-file gives nothing" || fail "$M: $(grep 'claim:' "$D/s.log" | head -2)" ;;
    esac
    [ $M = counters ] || ! grep -q 'tls.link.broken' "$D/s.log" && pass "$M: its link is not given up" || fail "$M: $(grep tls.link "$D/s.log" | head -2)"
    healed now
    finish
done
begin dies
often() { [ "$(grep -c '(tls.proxy.stopped)' "$D/s.log")" -ge 3 ]; }
wait_for 15 often && ctl status | grep -q 'DOWN, karidns-tls does not run: it ended with status 1' && pass "dies: started again with a longer wait each time; karictl status says that it is down and why" || fail "dies: $(ctl status | grep 'over TLS')"
quick dies
healed asis; finish

# ---------------------------------------------------------------- C ends
for one in "deaf:the answers are not taken" "mute:a connection got no end" "xkeep:a connection got no end"; do
    use "${one%%:*}"
    wait_for $((60 - ($(date +%s) - C0) > 5 ? 60 - ($(date +%s) - C0) : 5)) killed_for "${one#*:}" && pass "$M: given up when its time was over" || fail "$M: $(grep 'tls\.' "$D/s.log" | head -3)"
    healed asis
    [ $M = deaf ] && want="it stood still and was killed" || want="it broke the rules of its link to the server and was killed"
    ctl status | grep -q "starts of karidns-tls: 2 (before the last one: $want" && pass "$M: one life, and karictl status says why it ended" || fail "$M: $(ctl status | grep 'starts of')"
    quick "$M"
    finish
done
echo ""
[ "$FAILS" -eq 0 ] && echo "run_dot_hostile_test: all checks passed" || { echo "run_dot_hostile_test: $FAILS check(s) FAILED"; exit 1; }
