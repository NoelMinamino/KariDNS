#!/bin/sh
# run_dot_load_test.sh - DNS over TLS (0.8 A3) under load and while things break: karidns with `listen-on ... tls`, the real karidns-tls, dnsqps --tls, dig +tls, openssl s_client.
#   A  one thread kd-tls and one karidns-tls with a TLS listener, neither without; dig (BIND 9.20) gets the same answers over TLS as over TCP (SKIP without dig)
#   B  resumption: a ticket is taken up over TLS 1.3 and 1.2 by openssl, also after a reload of the certificates; with `session-tickets no` it is not
#   C  bad clients beside good ones: random octets, connections that say nothing, that stop in the middle of a message, that are killed; meanwhile dnsqps loses nothing.  tls-idle-timeout
#      closes what is left
#   D  connections that come and go (several thousand): no query lost, and no descriptor of any process is left
#   E  `karictl reload` again and again while queries run on open connections: no query lost, no connection closed
#   F  kill -9 karidns-tls under load, three times: UDP never misses an answer, DNS over TLS comes back each time, nothing is left open
#   G  karidns-tls stands still (SIGSTOP), with new clients, and with nothing but one connection that is idle: UDP goes on, the link is given up after half a minute, it is killed and started again
#   H  the Backend crashes under load: without restart-on-crash the server and karidns-tls end; with it both are there again
#   I  an update of a zone with 200,000 names, sent over TLS: the queries over TLS go on while the next version of the zone is made
#   J  karidns-tls ends while the Backend has no descriptor left (TCP connections under a low limit): the log says it, and DNS over TLS comes back by itself when there are some again
#   K  tls-handshake-share: a flood of new connections gets no more CPU time than that (measured by the server, so the speed of the host does not matter), the connections that are there lose nothing,
#      the log says it once, and a reload takes the limit away.  (The other parts have no limit: they open thousands of connections and look for losses)
#   L  a client that asks for megabytes and stops reading is cut after half a minute, and nothing of it is left in the kernel; `karictl reload` and a stop of the server take no answer from the others
# At each end: tls.unanswered 0, tls.link_broken 0 (but in G).  SKIP (exit 0, with the reason) without FreeBSD, perl or the openssl command.  About 160 s.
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

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-dotl.XXXXXX")"
chmod 755 "$W"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
P=$(kari_port 1 15921)     # plain DNS
T=$(kari_port 2 15922)     # DNS over TLS
T2=$(kari_port 3 15923)    # ... without session tickets
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
PID=""; BG=""; FAILS=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
skip() { echo "SKIP: $*"; }
cleanup() {
    set +e
    [ -z "$BG" ] || kill -9 $BG 2>/dev/null
    kari_kill_tree $PID
    kari_kill_conf "$W/s.conf"
    [ "$FAILS" -eq 0 ] || { echo "--- s.log (tail)"; grep -v '\[Control\] key' "$W/s.log" 2>/dev/null | tail -60; }
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
for p in $P $T $T2; do
    if sockstat -46 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done

cp "$TLSBIN" "$W/karidns-tls" && chmod 755 "$W/karidns-tls"       # (the program is checked before it runs: a copy that the user of this test owns)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=one.example.test" -keyout "$W/a.key" -out "$W/a.crt" >/dev/null 2>&1 || { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
chmod 600 "$W/a.key"
printf '$TTL 300\n$ORIGIN ex.test.\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\n@ IN MX 10 www\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\nwww IN AAAA 2001:db8::80\nal IN CNAME www\nsub IN NS ns.sub\nns.sub IN A 192.0.2.5\n*.w IN TXT "wild"\n' > "$W/ex.zone"
i=0; while [ $i -lt 60 ]; do printf 'big IN TXT "%04d%0236d"\n' $i 0; i=$((i + 1)); done >> "$W/ex.zone"
printf 'www.ex.test A\nwww.ex.test AAAA\nal.ex.test A\nno.ex.test A\nbig.ex.test TXT\nx.w.ex.test TXT\n' > "$W/q"
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
conf() { # [options]
    cat > "$W/s.conf" <<EOF
tls main { cert-file "$W/a.crt"; key-file "$W/a.key"; };
tls noticket { cert-file "$W/a.crt"; key-file "$W/a.key"; session-tickets no; };
options { pid-file "none"; $USER_OPT port $P; tls-proxy-path "$W/karidns-tls"; listen-on { 127.0.0.1; }; listen-on-v6 { none; };
  listen-on port $T tls main { 127.0.0.1; }; listen-on port $T2 tls noticket { 127.0.0.1; };
  tls-handshake-share ${SHARE:-unlimited};
  ${1:-}
};
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
zone "ex.test" { type master; file "$W/ex.zone"; };
EOF
}
ctl() { "$KARICTL" -f "$W/ctl.conf" -s "$W/ctl.sock" "$@"; }
stat_of() { ctl tlsstats 2>/dev/null | sed -n "s/^tls\.$1=//p"; }
tls_pid() { pgrep -P "$PID" karidns-tls 2>/dev/null | head -1; }
wait_for() { # SECONDS COMMAND...: until it succeeds
    _n=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_n" ] || return 1; sleep 0.1; done
}
ask() { _p=$1; shift; "$DAG" @127.0.0.1 -p "$_p" www.ex.test A +short +nohexdump +time=3 +tries=1 "$@" 2>/dev/null; }
dot_ok() { [ "$(ask "$T" +tls)" = 192.0.2.80 ]; }
udp_ok() { [ "$(ask "$P")" = 192.0.2.80 ]; }
none_open() { [ "$(stat_of active)" = 0 ]; }
start() {
    "$KARIDNS" -f -c "$W/s.conf" >> "$W/s.log" 2>&1 &
    PID=$!
    wait_for 60 udp_ok || { fail "the server did not start"; exit 1; }
}
stop() { kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""; }
backend_pid() { for _p in $(pgrep -P "$PID" karidns); do procstat -t "$_p" 2>/dev/null | grep -q 'kd-worker\|kd-w' && { echo "$_p"; return; }; done; }
kd_tls() { _n=0; for _p in "$PID" $(pgrep -P "$PID"); do _n=$((_n + $(procstat -t "$_p" 2>/dev/null | grep -c kd-tls))); done; echo $_n; }
# descriptors of the manager, the Backend and the others: "count count ..."
fds() { for _p in "$PID" $(pgrep -P "$PID"); do procstat -f "$_p" 2>/dev/null | wc -l | tr -d ' '; done | sort -n | tr '\n' ' '; }
json() { sed -n "s/.*\"$1\":\\([0-9]*\\).*/\\1/p" "$2" | head -1; }       # (dnsqps --json)
# load NAME [dnsqps options]: in the background, the report in $W/NAME.json; its PID in LP
load() { _o=$W/$1.json; shift; "$DNSQPS" @127.0.0.1 -p "$T" -d "$W/q" --tls --tls-insecure -T 1 -t 10 -j "$@" > "$_o" 2> "$_o.err" & LP=$!; BG="$BG $LP"; }
no_loss() { # NAME TEXT
    [ "$(json completed "$W/$1.json")" -gt 0 ] 2>/dev/null && [ "$(json lost "$W/$1.json")" = 0 ] && [ "$(json malformed "$W/$1.json")" = 0 ] \
        && pass "$2: $(json completed "$W/$1.json") queries, none lost" || fail "$2: $(cat "$W/$1.json" "$W/$1.json.err" 2>/dev/null | tail -c 900)"
}
clean() { # LABEL [LINKS-BROKEN]
    [ "$(stat_of unanswered)" = 0 ] && [ "$(stat_of link_broken)" = "${2:-0}" ] && pass "$1: no query without an end, links given up: ${2:-0}" || fail "$1: $(ctl tlsstats | tr '\n' ' ')"
}

# ---------------------------------------------------------------- A
conf
grep -v ' tls \(main\|noticket\) { 127' "$W/s.conf" > "$W/n.conf" && cp "$W/s.conf" "$W/full.conf" && mv "$W/n.conf" "$W/s.conf"
start
[ -z "$(tls_pid)" ] && [ "$(kd_tls)" = 0 ] && pass "without a TLS listener: no karidns-tls and no thread for it" || fail "without a TLS listener: karidns-tls '$(tls_pid)', kd-tls $(kd_tls)"
stop
cp "$W/full.conf" "$W/s.conf"
start
wait_for 10 dot_ok || fail "no answer over TLS"
[ -n "$(tls_pid)" ] && [ "$(kd_tls)" = 1 ] && pass "with one: one karidns-tls and one thread kd-tls" || fail "karidns-tls '$(tls_pid)', kd-tls $(kd_tls)"
if command -v dig >/dev/null 2>&1 && dig -h 2>&1 | grep -q '+\[no\]tls '; then
    digs() { dig @127.0.0.1 -p "$1" "$2" "$3" $4 +norec +time=3 +tries=1 +nocookie 2>/dev/null | sed -E -e 's/, id: [0-9]*//' -e '/^; (<<>>|PAD|\(1 server)/d' -e '/^;; (Query time|SERVER|WHEN|MSG SIZE)/d'; }
    n=0; bad=""
    for q in "www.ex.test A" "www.ex.test AAAA" "al.ex.test A" "no.ex.test A" "ex.test MX" "ex.test ANY" "ex.test SOA" "a.sub.ex.test A" "x.w.ex.test TXT" "big.ex.test TXT" "www.other.test A" "ex.test AXFR"; do
        for o in "" "+dnssec" "+noedns" "+nsid"; do
            a=$(digs "$P" ${q% *} ${q#* } "+tcp $o"); b=$(digs "$T" ${q% *} ${q#* } "+tls $o")
            [ "${q#* }" = AXFR ] && continue
            n=$((n + 1)); [ -n "$a" ] && [ "$a" = "$b" ] || bad="$bad [$q $o]"
        done
    done
    [ -z "$bad" ] && pass "dig: $n questions, the same answer over TLS as over TCP" || fail "dig: another answer over TLS:$bad"
    dig @127.0.0.1 -p "$T" ex.test AXFR +tls +time=3 +tries=1 2>&1 | grep -q 'Transfer failed' && pass "dig: a transfer over TLS is refused" || fail "dig: AXFR over TLS: $(dig @127.0.0.1 -p "$T" ex.test AXFR +tls +time=3 +tries=1 2>&1 | tail -3)"
    [ "$(dig @127.0.0.1 -p "$T" +tls +keepopen +short +time=3 www.ex.test A www.ex.test AAAA al.ex.test A | wc -l | tr -d ' ')" = 4 ] && pass "dig +tls +keepopen: three questions on one connection" || fail "dig +tls +keepopen"
else
    skip "no dig with +tls: its answers over TLS are not compared"
fi

# ---------------------------------------------------------------- B
q1='\000\035\000\001\001\000\000\001\000\000\000\000\000\000\003www\002ex\004test\000\000\001\000\001'
sess() { # PORT VERSION [s_client options]: New or Reused
    _p=$1; _v=$2; shift 2
    { printf "$q1"; sleep 0.5; } | openssl s_client -connect "127.0.0.1:$_p" -"$_v" "$@" 2>/dev/null | LC_ALL=C tr -d '\000' | LC_ALL=C sed -nE 's/^(New|Reused), TLSv.*/\1/p' | head -1
}
for v in tls1_3 tls1_2; do
    a=$(sess "$T" $v -sess_out "$W/sess.$v"); b=$(sess "$T" $v -sess_in "$W/sess.$v")
    ctl reload >/dev/null 2>&1; c=$(sess "$T" $v -sess_in "$W/sess.$v")
    [ "$a" = New ] && [ "$b" = Reused ] && pass "$v: a session is resumed (after a reload of the certificates: $c)" || fail "$v: $a, then $b"
    [ "$c" = Reused ] || [ "$c" = New ] || fail "$v: no connection with the ticket of before the reload: '$c'"
    a=$(sess "$T2" $v -sess_out "$W/sess2.$v"); b=$(sess "$T2" $v -sess_in "$W/sess2.$v")
    [ "$a" = New ] && [ "$b" != Reused ] && pass "$v, session-tickets no: a full handshake again" || fail "$v, session-tickets no: $a, then $b"
done
stop

# ---------------------------------------------------------------- C
conf "tls-idle-timeout 30; tls-clients 300;"
start; wait_for 10 dot_ok
load good -c 8 +keepopen --pipeline 4 -Q 4000 -l 8
perl -MIO::Socket::INET -e '
    my ($port, $w) = @ARGV; srand(7);
    my @keep;
    for my $i (1 .. 150) {
        my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port, Timeout => 5) or next;
        my $b = join "", map { chr int rand 256 } 1 .. 1 + int rand 600;
        substr($b, 0, 6) = "\x16\x03\x01\x02\x00\x01" if $i % 3 == 0;          # (the beginning of a ClientHello)
        syswrite($s, $b) if $i % 5;
        if ($i % 2) { push @keep, $s } else { close $s }
        select(undef, undef, undef, 0.01);
    }
    sleep 2;
' "$T" "$W" &
G1=$!
i=0; HP=""
while [ $i -lt 12 ]; do        # half a message behind a good one; every third client is killed in between
    { printf "$q1"; printf '\000\100\000\002\001'; sleep 20; } 2>/dev/null | openssl s_client -connect "127.0.0.1:$T" -quiet >/dev/null 2>&1 & HP="$HP $!"
    i=$((i + 1))
done
BG="$BG $G1 $HP"
sleep 2
for p in $(pgrep -f "s_client -connect 127.0.0.1:$T" | awk 'NR % 3 == 0'); do kill -9 "$p" 2>/dev/null; done
wait "$LP"; wait "$G1"
no_loss good "beside 150 connections of garbage and 12 that stop in the middle of a message"
[ "$(stat_of handshake_errors)" -ge 100 ] && pass "$(stat_of handshake_errors) handshakes failed" || fail "handshake errors: $(stat_of handshake_errors)"
wait_for 10 none_open && pass "tls-idle-timeout 3 s closes the connections that say no more" || fail "still open: $(stat_of active)"
dot_ok || fail "no answer over TLS after the bad clients"
pkill -9 -f "s_client -connect 127.0.0.1:$T" 2>/dev/null; kill $HP 2>/dev/null
clean "bad clients"
stop

# ---------------------------------------------------------------- D
conf
start; wait_for 10 dot_ok; wait_for 5 none_open; F0=$(fds)
load churn -c 20 -N 4000; wait "$LP"
no_loss churn "$(json connects "$W/churn.json") connections, one query on each"
load churn2 -c 20 -N 4000 --no-tls-resume --tls-min 1.3 +keepopen --queries-per-conn 3; wait "$LP"
no_loss churn2 "$(json connects "$W/churn2.json") connections with full handshakes"
wait_for 10 none_open || fail "connections are left: $(stat_of active)"
[ "$(fds)" = "$F0" ] && pass "no descriptor is left ($F0)" || fail "descriptors: before $F0, after $(fds)"

# ---------------------------------------------------------------- E
r0=$(stat_of reloads)
load reload -c 10 +keepopen --pipeline 8 -Q 5000 -l 8
n=0; bad=0
while kill -0 "$LP" 2>/dev/null; do ctl reload >/dev/null 2>&1 || bad=$((bad + 1)); n=$((n + 1)); sleep 0.2; done
wait "$LP"
no_loss reload "$n reloads meanwhile"
[ "$bad" = 0 ] && [ "$(($(stat_of reloads) - r0))" -ge 6 ] && [ "$(json resets "$W/reload.json")" = 0 ] && [ "$(json server_closes "$W/reload.json")" = 0 ] && [ "$(json connects "$W/reload.json")" = 0 ] \
    && pass "the certificates were loaded $(($(stat_of reloads) - r0)) times, and no connection was closed" || fail "reloads: $bad failed, $r0 -> $(stat_of reloads); $(cat "$W/reload.json")"
clean "reloads"

# ---------------------------------------------------------------- F
( n=0; bad=0; while [ ! -e "$W/stop" ]; do n=$((n + 1)); udp_ok || bad=$((bad + 1)); done; echo "$n $bad" > "$W/plain" ) &
LOOP=$!; BG="$BG $LOOP"
( while [ ! -e "$W/stop" ]; do "$DNSQPS" @127.0.0.1 -p "$T" -d "$W/q" --tls --tls-insecure -T 1 -t 1 -c 10 +keepopen --pipeline 8 -l 1 >/dev/null 2>&1 || sleep 0.1; done ) &
L2=$!; BG="$BG $L2"
wait_for 10 dot_ok
i=0
while [ $i -lt 3 ]; do
    old=$(tls_pid); sleep 1; kill -9 "$old"
    another() { _tp=$(tls_pid); [ -n "$_tp" ] && [ "$_tp" != "$old" ]; }
    wait_for 15 another && wait_for 10 dot_ok && pass "kill -9 of karidns-tls under load ($((i + 1))): it is back" || fail "karidns-tls did not come back"
    i=$((i + 1))
done
: > "$W/stop"; wait "$LOOP"; wait "$L2"
read -r n bad < "$W/plain"
[ "$bad" = 0 ] && [ "$n" -gt 20 ] && pass "UDP answered all $n queries meanwhile" || fail "UDP: $bad of $n queries without an answer"
wait_for 10 none_open || fail "connections of a karidns-tls that is gone: $(stat_of active)"
[ "$(fds)" = "$F0" ] && pass "no descriptor is left ($F0)" || fail "descriptors: before $F0, after $(fds)"
clean "kill -9 of karidns-tls"

# ---------------------------------------------------------------- G
rm -f "$W/stop"
load still -c 4 +keepopen --pipeline 4 -Q 2000 -l 6
sleep 1; old=$(tls_pid); kill -STOP "$old"
t0=$(date +%s)
bad=0; i=0; while [ $i -lt 40 ]; do udp_ok || bad=$((bad + 1)); i=$((i + 1)); done
[ "$bad" = 0 ] && pass "karidns-tls stands still: UDP answers" || fail "UDP: $bad of 40 without an answer while karidns-tls stood still"
another() { _tp=$(tls_pid); [ -n "$_tp" ] && [ "$_tp" != "$old" ]; }
dot_ok && fail "an answer over TLS from a karidns-tls that stands still"      # (a new connection: it is what the Backend waits for in vain)
wait_for 60 another && wait_for 10 dot_ok && pass "... it was killed and started again after $(($(date +%s) - t0)) s" || fail "karidns-tls stands still for $(($(date +%s) - t0)) s and nothing happened"
grep -q '(tls.link.broken)' "$W/s.log" && grep -q 'it broke the rules of its link to the server (' "$W/s.log" && pass "... with the reason in the log" || fail "no line about the link"
wait "$LP" 2>/dev/null
wait_for 10 none_open || fail "connections are left: $(stat_of active)"
[ "$(fds)" = "$F0" ] && pass "no descriptor is left" || fail "descriptors: before $F0, after $(fds)"
clean "a karidns-tls that stood still" 1
# nobody comes, nothing is to be sent, and nothing is late: only the sign of life is missing.  The connection has tls-idle-timeout 30 s, which nobody is there to keep
sleep 100 | openssl s_client -connect "127.0.0.1:$T" -quiet >/dev/null 2>&1 & BG="$BG $!"
one_open() { [ "$(stat_of active)" = 1 ]; }
wait_for 10 one_open || fail "the idle connection is not open: $(stat_of active)"
old=$(tls_pid); t0=$(date +%s); kill -STOP "$old"
ended() { ! kill -0 "$old" 2>/dev/null; }
wait_for 60 ended; t1=$(($(date +%s) - t0))
[ "$t1" -ge 27 ] && [ "$t1" -le 40 ] && wait_for 40 dot_ok && pass "with one idle connection and no new client too: killed after $t1 s, and started again" || fail "with one idle connection: karidns-tls $(tls_pid), before $old, after $t1 s"
grep -q '(tls.link.broken).*it stands still' "$W/s.log" && ctl status | grep -q 'before the last one: it stood still and was killed' && pass "... the log and karictl status say why" || fail "the reason: $(ctl status | grep -i 'starts of')"
wait_for 10 none_open || fail "connections are left: $(stat_of active)"
clean "a karidns-tls that stood still beside an idle connection" 2

# ---------------------------------------------------------------- H
load crash -c 4 +keepopen --pipeline 4 -Q 2000 -l 4 -t 1
sleep 1
M=$PID; TP=$(tls_pid); B=$(backend_pid)
[ -n "$B" ] && kill -9 "$B"
gone() { ! kill -0 "$M" 2>/dev/null && ! kill -0 "$TP" 2>/dev/null; }
wait_for 20 gone && pass "kill -9 of the Backend: the server and karidns-tls have ended" || fail "left after the end of the Backend: $(ps -o pid,command -p "$M,$TP" 2>/dev/null | tail -2)"
wait "$PID" 2>/dev/null; PID=""; wait "$LP" 2>/dev/null
# the manager and the Backend at once: nobody is there to end karidns-tls, and it has a client that goes on
start; wait_for 10 dot_ok
load alone -c 4 +keepopen --pipeline 4 -Q 2000 -l 4 -t 1
sleep 1
M=$PID; TP=$(tls_pid); B=$(backend_pid); KIDS=$(pgrep -P "$M" | tr '\n' ' ')
kill -9 "$M" "$B"
alone() { for _p in $TP $KIDS; do ! kill -0 "$_p" 2>/dev/null || return 1; done; }
[ -n "$TP" ] && [ -n "$B" ] && wait_for 20 alone && pass "kill -9 of the manager and the Backend: karidns-tls and all others have ended by themselves" || fail "left: $(ps -o pid,command -p "$(echo $TP $KIDS | tr ' ' ',')" 2>/dev/null | tail -n +2)"
wait "$PID" 2>/dev/null; PID=""; wait "$LP" 2>/dev/null
mkdir -p "$W/run"
conf "restart-on-crash yes;"
sed -i '' "s|pid-file \"none\"|pid-file \"$W/run/k.pid\"|" "$W/s.conf"
start; wait_for 10 dot_ok
load crash2 -c 4 +keepopen --pipeline 4 -Q 2000 -l 4 -t 1
sleep 1; TP=$(tls_pid); B=$(backend_pid)
[ -n "$B" ] && kill -SEGV "$B"               # (after a SIGKILL there is no restart)
back() { _tp=$(tls_pid); [ -n "$_tp" ] && [ "$_tp" != "$TP" ] && dot_ok && udp_ok; }
wait_for 30 back && ! kill -0 "$TP" 2>/dev/null && pass "restart-on-crash: DNS over TLS and UDP are back, with a new karidns-tls" || fail "restart-on-crash: karidns-tls $(tls_pid), before $TP"
wait "$LP" 2>/dev/null
clean "restart-on-crash"
stop

# ---------------------------------------------------------------- I
perl -e 'print "\$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"; printf "h%d IN A 10.%d.%d.%d\n", $_, $_ >> 16, $_ >> 8 & 255, $_ & 255 for 1 .. 200000' > "$W/large.zone"
conf
printf 'key "k1" { algorithm hmac-sha256; secret "%s"; };\nzone "large.test" { type master; file "%s"; allow-update { key k1; }; };\n' "$SECRET" "$W/large.zone" >> "$W/s.conf"
# a forward zone, whose queries wait for the same threads as the updates
F=$(kari_port 4 15924)
printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n* IN A 192.0.2.9\n' > "$W/fwd.zone"
echo "options { pid-file \"none\"; $USER_OPT port $F; worker-threads 1; router-threads 1; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; }; zone \"fwd.test\" { type master; file \"$W/fwd.zone\"; };" > "$W/f.conf"
"$KARIDNS" -f -c "$W/f.conf" > "$W/f.log" 2>&1 & FWD=$!; BG="$BG $FWD"
printf 'zone "fwd.test" { type forward; forward only; forwarders { 127.0.0.1 port %s; }; forward-timeout 500; };\n' "$F" >> "$W/s.conf"
echo 'a.fwd.test A' > "$W/qf"
start; wait_for 20 dot_ok
fwd_ok() { [ "$("$DAG" @127.0.0.1 -p "$P" a.fwd.test A +short +nohexdump +time=1 +tries=1 2>/dev/null)" = 192.0.2.9 ]; }
wait_for 15 fwd_ok || fail "the forward zone does not answer: $(tail -3 "$W/f.log")"
late() { ctl ipcstats 2>/dev/null | sed -n 's/^ipc.worker.async.dropped_late=//p'; }
load large -c 4 +keepopen --pipeline 2 -Q 4000 -l 12
ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time() * 1000'; }
sleep 1; n=0; ok=0; t0=$(ms)
while [ $n -lt 5 ]; do
    n=$((n + 1))
    "$DAG" @127.0.0.1 -p "$T" large.test +tls +nohexdump +time=60 +tries=1 -y "hmac-sha256:k1:$SECRET" --update-add "new$n.large.test 300 IN A 192.0.2.$n" 2>/dev/null | grep -q 'status: NOERROR' && ok=$((ok + 1))
done
each=$((($(ms) - t0) / 5))
wait "$LP"
no_loss large "beside 5 updates of a zone with 200,000 names ($each ms each)"
worst=$(sed -n 's/.*"latency_s":.*"max":\([0-9.]*\).*/\1/p' "$W/large.json" | awk '{ printf "%d", $1 * 1000 }')
[ $ok = 5 ] && [ "$("$DAG" @127.0.0.1 -p "$P" new5.large.test A +short +nohexdump 2>/dev/null)" = 192.0.2.5 ] && pass "all five were done" || fail "$ok of 5 updates were done"
[ "$each" -lt 40 ] && skip "an update takes $each ms here: too short to say anything about the queries beside it" || {
    [ $((worst * 2)) -lt "$each" ] && pass "the slowest query over TLS meanwhile: $worst ms" || fail "a query over TLS took $worst ms while an update of $each ms ran"; }
clean "updates of a large zone"
# 200 at a time: more than the threads, so the estimate of the wait decides about them.  A host that stands still for a third of a second makes it jump, and the next queries are dropped although they
# could be served: that says nothing about the updates.  A probe sent straight to the forwarder meanwhile shows such a pause; then all of it is done again, the updates too, once
forwards() {
    l0=$(late); "$DNSQPS" @127.0.0.1 -p "$F" -d "$W/qf" -c 1 -T 1 -Q 200 -l 4 -t 3 -j > "$W/probe.json" 2>/dev/null & PROBE=$!; BG="$BG $PROBE"
    "$DNSQPS" @127.0.0.1 -p "$P" -d "$W/qf" -c 1 -T 1 -q 200 -N 1000 -t 3 -j > "$W/fwd.json" 2>&1; l1=$(late); wait "$PROBE"
    pause=$(sed -n 's/.*"latency_s":.*"max":\([0-9.]*\).*/\1/p' "$W/probe.json" | awk '{ printf "%d", $1 * 1000 }')
    [ "$l1" = "$l0" ] && [ "$(json lost "$W/fwd.json")" = 0 ]
}
again=""
if ! forwards && [ "${pause:-0}" -ge 100 ]; then
    again=" (the second time: the first time $((l1 - l0)) were, and the forwarder itself stood still for $pause ms)"
    n=0; ok=0; while [ $n -lt 5 ]; do
        n=$((n + 1))
        "$DAG" @127.0.0.1 -p "$T" large.test +tls +nohexdump +time=60 +tries=1 -y "hmac-sha256:k1:$SECRET" --update-add "again$n.large.test 300 IN A 192.0.2.$n" 2>/dev/null | grep -q 'status: NOERROR' && ok=$((ok + 1))
    done
    [ $ok = 5 ] || fail "the second time $ok of 5 updates were done"
    forwards
fi
[ "$l1" = "$l0" ] && [ "$(json lost "$W/fwd.json")" = 0 ] && pass "after them no query for a forward zone is dropped as late$again" || fail "after the updates $((l1 - l0)) queries for a forward zone were dropped as late$again, longest pause of the forwarder ${pause:-?} ms: $(tail -c 300 "$W/fwd.json")"
stop
kill "$FWD" 2>/dev/null; wait "$FWD" 2>/dev/null


# ---------------------------------------------------------------- J
conf "worker-threads 2; router-threads 1; tcp-idle-timeout 1200; tcp-initial-timeout 1200;"
: > "$W/s.log"
(ulimit -n 110; exec "$KARIDNS" -f -c "$W/s.conf") >> "$W/s.log" 2>&1 &
PID=$!
wait_for 15 udp_ok && wait_for 10 dot_ok || fail "the server does not work with 110 descriptors: $(grep -v Control "$W/s.log" | tail -3)"
grep -q 'the limit on open files (RLIMIT_NOFILE, 110) is too low' "$W/s.log" && pass "the start says that 110 descriptors are few" || fail "no warning about the limit"
grep -q '(tls.transfers.limited) at most 4 zone transfers at a time over TLS, not 32' "$W/s.log" && pass "... and that there is room for fewer zone transfers over TLS: the server starts all the same" || fail "transfers over TLS: $(grep tls.transfers "$W/s.log")"
perl -MIO::Socket::INET -e 'for (1 .. 110) { my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $ARGV[0], Timeout => 2) or last; push @s, $s } open my $f, ">", $ARGV[1]; close $f; sleep 60' "$P" "$W/held" &
HOLD=$!; BG="$BG $HOLD"
wait_for 20 test -e "$W/held"; sleep 1
kill -9 "$(tls_pid)"
lost() { grep -q '(tls.link.lost).*Too many open files' "$W/s.log" && grep -q 'karidns-tls is stopped: the server could not take its end of the link' "$W/s.log"; }
wait_for 15 lost && pass "a link that the Backend has no descriptors for is said in the log, and tried again" || fail "no word about the lost link: $(grep -v Control "$W/s.log" | tail -4)"
udp_ok && pass "... UDP goes on" || fail "UDP while the descriptors are used up"
kill "$HOLD" 2>/dev/null; wait "$HOLD" 2>/dev/null
wait_for 40 dot_ok && pass "... and DNS over TLS is back when the connections have gone" || fail "DNS over TLS did not come back: $(grep -v Control "$W/s.log" | tail -6)"
clean "lost links"
stop

# ---------------------------------------------------------------- K
SHARE="2%"; conf
: > "$W/s.log"
start; wait_for 10 dot_ok || fail "no answer over TLS with tls-handshake-share"
ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
load kept -c 4 +keepopen -Q 2000 -l 8; KEPT=$LP
sleep 1
t0=$(ms); c0=$(stat_of handshake_cpu_ms)
load flood -c 30 --no-tls-resume -l 5; wait "$LP"
c1=$(stat_of handshake_cpu_ms); t1=$(ms)
most=$(((t1 - t0) * 2 / 100 + 200))        # (what was saved up, 100 ms, and 100 ms for a last step on any host)
[ $((c1 - c0)) -gt 0 ] && [ $((c1 - c0)) -le "$most" ] && [ "$(stat_of handshakes_delayed)" -gt 0 ] && pass "a flood of handshakes: $((c1 - c0)) ms of CPU in $((t1 - t0)) ms, $most at most; $(stat_of handshakes_delayed) had to wait" \
    || fail "a flood of handshakes: $((c1 - c0)) ms of CPU in $((t1 - t0)) ms, $most at most; $(stat_of handshakes_delayed) had to wait"
wait "$KEPT"
no_loss kept "the connections that were there"
[ "$(grep -c 'new clients have to wait for their handshakes: these use all of tls-handshake-share, 2 % of a CPU' "$W/s.log")" = 1 ] && pass "the log says it once" || fail "the log: $(grep -c 'have to wait' "$W/s.log") lines"
ctl stats -f prometheus 2>/dev/null | grep -q '^karidns_tls_handshakes_delayed_total [1-9]' && pass "... and so does karictl stats" || fail "karictl stats: $(ctl stats -f prometheus 2>&1 | grep handshake)"
sed -i '' 's/tls-handshake-share [^;]*;/tls-handshake-share unlimited;/' "$W/s.conf"
ctl reload >/dev/null || fail "the reload"
d0=$(stat_of handshakes_delayed); h0=$(stat_of handshakes)
load flood2 -c 30 --no-tls-resume -N 300; wait "$LP"
no_loss flood2 "without the limit, by a reload"
[ "$(stat_of handshakes_delayed)" = "$d0" ] && [ $(($(stat_of handshakes) - h0)) -ge 300 ] && pass "... and nobody waits" || fail "after the reload: $(stat_of handshakes_delayed) had to wait, before $d0"
clean "handshakes that wait"
stop

# ---------------------------------------------------------------- L
SHARE=""; conf
start; wait_for 10 dot_ok
# A client that stops reading: dnsqps asks for big.ex.test TXT, 14 KB each, 16 at a time on each connection, through a relay whose sockets towards the server take a few KB.  When it has passed on 300 KB
# of a connection it reads no more of that one, but the queries still go to the server: so 16 answers are due, and there is no room for them but in the server's own kernel, on any host
echo 'big.ex.test TXT' > "$W/qbig"
cat > "$W/relay.pl" <<'EOF'
use strict; use warnings; use Socket; use IO::Select;
my ($to, $portfile) = @ARGV;
$SIG{PIPE} = 'IGNORE';
socket(my $l, PF_INET, SOCK_STREAM, 0) or die; bind($l, sockaddr_in(0, INADDR_LOOPBACK)) or die; listen($l, 8) or die;
my ($port) = sockaddr_in(getsockname $l);
open my $f, '>', "$portfile.new" or die; print $f "$port\n"; close $f; rename "$portfile.new", $portfile or die;
my $sel = IO::Select->new($l); my (%other, %server, %passed);
while (my @r = $sel->can_read) {
    for my $s (@r) {
        if ($s == $l) {
            accept(my $c, $l) or next;
            socket(my $u, PF_INET, SOCK_STREAM, 0) or die;
            setsockopt($u, SOL_SOCKET, SO_RCVBUF, pack('i', 4096)) or die;
            connect($u, sockaddr_in($to, INADDR_LOOPBACK)) or die "connect: $!";
            $other{$c} = $u; $other{$u} = $c; $server{$u} = 1; $passed{$u} = 0;
            $sel->add($c, $u);
            next;
        }
        my $n = sysread $s, my $b, 4096;
        if (!$n) { $sel->remove($s); next; }          # (nothing is closed: the client is still there)
        for (my $o = 0; $o < $n; ) { my $w = syswrite $other{$s}, $b, $n - $o, $o; last unless $w; $o += $w; }
        next unless $server{$s};
        $passed{$s} += $n;
        $sel->remove($s) if $passed{$s} > 300_000;
    }
}
EOF
perl "$W/relay.pl" "$T" "$W/relay.port" & RELAY=$!; BG="$BG $RELAY"
relay_up() { [ -s "$W/relay.port" ]; }
wait_for 20 relay_up || fail "the relay did not start"
"$DNSQPS" @127.0.0.1 -p "$(cat "$W/relay.port")" -d "$W/qbig" --tls --tls-insecure -T 1 -c 2 +keepopen --pipeline 16 -t 200 -l 300 > /dev/null 2>&1 &
DEAF=$!; BG="$BG $DEAF"
# connections of the server's side of the port, in any state but those that hold nothing: "Send-Q state" of each
held() { netstat -an -p tcp 2>/dev/null | awk -v p=".$T" '$4 ~ p "$" && $6 != "LISTEN" && $6 != "TIME_WAIT" { print $3, $6 }'; }
stuck() { [ -n "$(held | awk '$1 > 10000')" ]; }
wait_for 20 stuck && pass "a client that has stopped reading: $(held | sort -rn | head -1) in the kernel" || fail "the client that stops reading: $(held | tr '\n' ';')"
load beside -c 4 +keepopen -Q 1000 -l 45; BESIDE=$LP
# (the two are cut when half a minute has passed without progress: until then they are open, and count)
nothing() { [ "$(stat_of active)" -le 4 ] && ! stuck && ! held | grep -q FIN_WAIT; }
wait_for 60 nothing && pass "... it is cut, and nothing of it is left in the kernel" || fail "after the cut: $(held | tr '\n' ';') active $(stat_of active)"
wait "$BESIDE"
no_loss beside "the others meanwhile"
kill -9 "$DEAF" "$RELAY" 2>/dev/null; wait "$DEAF" "$RELAY" 2>/dev/null
clean "a client that is cut"
stop

! pgrep -f "$W/karidns-tls" >/dev/null && ! pgrep -f "$W/s.conf" >/dev/null && pass "no process is left at the end" || fail "left: $(pgrep -lf "$W")"

echo
if [ "$FAILS" -eq 0 ]; then echo "run_dot_load_test: all checks passed"; exit 0; fi
echo "run_dot_load_test: $FAILS check(s) FAILED"
exit 1
