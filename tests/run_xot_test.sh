#!/bin/sh
# run_xot_test.sh - zone transfers to secondaries over TLS (RFC 9103, 0.8 A3): karidns with the real karidns-tls, asked with dag +tls and tests/xot_client.pl.
#   A  AXFR and IXFR, IPv4 and IPv6, signed and not: the same records as over TCP; a client that is up to date; views, a zone that two views share; dnstap says DoT
#   B  what is refused, with RCODE, EDE and log line: no key, another transport, another port, TLS 1.2, no ALPN; a zone for `transport tls` over TCP and UDP
#   D  one connection: 5 transfers of the same zone and 50 queries, all at once; the queries do not wait for the transfers
#   E  clients that ask and leave at once, and one that reads the last octets slowly for longer than karidns-tls may keep a channel: nobody is called broken, and no channel is lost
#   F  a client that reads nothing: DNS over TLS and TCP go on, max-transfer-idle-out ends it; more transfers than transfers-out, and more than the 32 channels: SERVFAIL
#   G  during a transfer: a reload (it goes on, with the old zone), karidns-tls killed, karidns-tls stopped (SIGSTOP), a crash of the server with restart-on-crash, its end.  A transfer that was cut is
#      seen as cut by its client, without a close_notify
# Part C (client certificates) comes with them; the hostile programs are in run_dot_hostile_test.sh.  SKIP (exit 0, with the reason) without FreeBSD or the openssl command; without IO::Socket::SSL the
# parts D to G say SKIP.  About 130 s.  As root the server runs as nobody.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
DAG="${DAG:-$ROOT/dag}"
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: karidns-tls is for FreeBSD"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: no openssl command"; exit 0; }
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] && [ -x "$TLSBIN" ] || kari_make -C "$ROOT" karidns karidns-tls karictl dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-xot.XXXXXX")" || exit 1
chmod 755 "$W"; mkdir "$W/logs"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && { USER_OPT='user "nobody"; group "nobody";'; chown nobody "$W/logs"; }
P=$(kari_port 1 15931)      # plain DNS
T=$(kari_port 2 15932)      # DNS over TLS
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
TSECRET="ZG90LXRlc3QtdHNpZy1zZWNyZXQtMzItb2N0ZXRzISE="
KEY="k1:$TSECRET"
PID=""; BG=""; FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
skip() { echo "SKIP: $*"; }
cleanup() {
    set +e
    [ -z "$BG" ] || kill -9 $BG 2>/dev/null
    _t=$(pgrep -P "${PID:-0}" karidns-tls 2>/dev/null); [ -z "$_t" ] || kill -CONT $_t 2>/dev/null
    kari_kill_tree $PID
    kari_kill_conf "$W/s.conf"
    [ "$FAILS" -eq 0 ] || { echo "--- s.log (tail)"; tail -40 "$W/s.log" 2>/dev/null; echo "--- xo.log (tail)"; tail -20 "$W/logs/xo.log" 2>/dev/null; }
    rm -rf "${W:?}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
for p in $P $T; do
    if sockstat -46 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done
HAVE_V6=0
ifconfig lo0 2>/dev/null | grep -q "inet6 ::1 " && HAVE_V6=1
HAVE_SSL=0
perl -MIO::Socket::SSL -e 1 2>/dev/null && HAVE_SSL=1

cp "$TLSBIN" "$W/karidns-tls" && chmod 755 "$W/karidns-tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=xot.example.test" -keyout "$W/a.key" -out "$W/a.crt" >/dev/null 2>&1 || { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
chmod 600 "$W/a.key"
zone_file() { # NAME SERIAL RECORDS [MORE]
    {
        printf '$TTL 300\n$ORIGIN %s.\n@ IN SOA ns1 hostmaster %s 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\n' "$1" "$2"
        awk -v n="$3" 'BEGIN { for (i = 0; i < n; i++) printf "t%d IN TXT \"%0200d\"\n", i, i }'
        [ -z "${4:-}" ] || printf '%s\n' "$4"
    } > "$W/$1.new"
    mv "$W/$1.new" "$W/$1.zone"
}
zone_file big.test 1 30000            # about 7 MB: more than the buffers on its way
zone_file mid.test 1 3000
for z in key tcp port none share; do zone_file $z.test 1 20; done
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"
chmod 600 "$W/ctl.conf"
conf() { # TRANSFERS-OUT
    cat > "$W/s.conf" <<EOF
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls main { cert-file "$W/a.crt"; key-file "$W/a.key"; };
options { directory "$W/logs"; pid-file "none"; $USER_OPT port $P; tls-proxy-path "$W/karidns-tls"; transfers-out $1; tls-handshake-share unlimited; restart-on-crash yes;
  listen-on { 127.0.0.1; }; listen-on-v6 { $( [ $HAVE_V6 = 1 ] && echo ::1 || echo none); };
  listen-on port $T tls main { 127.0.0.1; };
  $( [ $HAVE_V6 = 1 ] && echo "listen-on-v6 port $T tls main { ::1; };")
};
logging { channel xo { file "$W/logs/xo.log"; severity info; }; category xfer-out { xo; }; category security { xo; }; };
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
dnstap { socket "$W/logs/tap.sock"; log-queries yes; log-responses yes; };
view "v6" { match-clients { ::1; }; allow-transfer transport tls { key "k1"; };
  zone "share.test" { type master; file "$W/share.test.zone"; allow-transfer transport tls { !{ !::1; any; }; key "k1"; }; };
  zone "mid.test" { type master; file "$W/mid.test.zone"; allow-transfer { any; }; };
};
view "all" { match-clients { any; };
  zone "big.test" { type master; file "$W/big.test.zone"; allow-transfer { any; }; max-transfer-idle-out 1; };
  zone "mid.test" { type master; file "$W/mid.test.zone"; allow-transfer { any; }; };
  zone "key.test" { type master; file "$W/key.test.zone"; allow-transfer port $T transport tls { key "k1"; }; };
  zone "tcp.test" { type master; file "$W/tcp.test.zone"; allow-transfer transport tcp { any; }; };
  zone "port.test" { type master; file "$W/port.test.zone"; allow-transfer port $P { any; }; };
  zone "none.test" { type master; file "$W/none.test.zone"; };
  zone "share.test" { in-view "v6"; };
};
EOF
}
ctl() { "$KARICTL" -f "$W/ctl.conf" -s "$W/ctl.sock" "$@"; }
tls_pid() { pgrep -P "$PID" karidns-tls 2>/dev/null | head -1; }
stat_of() { ctl tlsstats 2>/dev/null | sed -n "s/^tls\.$1=//p"; }
total() { ctl stats 2>/dev/null | sed -n "s/^karidns_transfers_out_total{proto=\"tls\",result=\"$1\"} //p"; }
wait_for() { # SECONDS COMMAND...: until it succeeds
    _end=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_end" ] || return 1; sleep 0.1; done
}
ask() { _p=$1; shift; "$DAG" @127.0.0.1 -p "$_p" www.mid.test A +short +nohexdump +time=3 +tries=1 "$@" 2>/dev/null; }
udp_ok() { [ "$(ask "$P")" = 192.0.2.80 ]; }
tcp_ok() { [ "$(ask "$P" +tcp)" = 192.0.2.80 ]; }
dot_ok() { [ "$(ask "$T" +tls)" = 192.0.2.80 ]; }
none_run() { [ "$(stat_of transfers)" = 0 ]; }
running() { [ "$(stat_of transfers)" -ge "$1" ] 2>/dev/null; }
start() {
    "$KARIDNS" -f -c "$W/s.conf" >> "$W/s.log" 2>&1 &
    PID=$!
    wait_for 15 udp_ok && wait_for 15 dot_ok || { fail "the server did not start"; exit 1; }
}
xo_lines() { wc -l < "$W/logs/xo.log"; }
said() { tail -n "+$(($1 + 1))" "$W/logs/xo.log" | grep -q "$2"; }

conf 40
: > "$W/logs/tap.out"
perl "$DIR/mock_dnstap_receiver.pl" --socket "$W/logs/tap.sock" --output "$W/logs/tap.out" --timeout 600 --max-frames 1000000 >/dev/null 2>&1 &
BG="$BG $!"
wait_for 10 test -S "$W/logs/tap.sock"; chmod 777 "$W/logs/tap.sock" 2>/dev/null
start
STARTS=$(stat_of starts)

# ---------------------------------------------------------------- A
# recs SERVER ZONE TYPE +tls|+tcp [dag options]: the records of a transfer, in the order of the answer
recs() { _s=$1; _z=$2; _t=$3; shift 3; _q=$P; [ "$1" = +tls ] && _q=$T; "$DAG" "@$_s" -p "$_q" "$_z" "$_t" +nohexdump +noall +answer +time=10 +tries=1 "$@" 2>/dev/null | grep -E '^[^;].*[[:space:]]IN[[:space:]]'; }
same() { # LABEL SERVER ZONE TYPE LEAST [dag options]
    _l=$1; _sv=$2; _zn=$3; _ty=$4; _least=$5; shift 5
    recs "$_sv" "$_zn" "$_ty" +tcp "$@" > "$W/tcp.out"; recs "$_sv" "$_zn" "$_ty" +tls "$@" > "$W/tls.out"
    _c=$(wc -l < "$W/tls.out" | tr -d ' ')
    if [ "$_c" -ge "$_least" ] && cmp -s "$W/tcp.out" "$W/tls.out"; then pass "$_l: $_c records, the same as over TCP"; else fail "$_l: $_c records over TLS, $(wc -l < "$W/tcp.out") over TCP: $(diff "$W/tcp.out" "$W/tls.out" | head -3)"; fi
}
same "AXFR" 127.0.0.1 mid.test AXFR 3005
same "AXFR, signed" 127.0.0.1 mid.test AXFR 3005 -y "hmac-sha256:$KEY"
same "AXFR of a large zone" 127.0.0.1 big.test AXFR 30005
same "IXFR, up to date" 127.0.0.1 mid.test IXFR=1 1
zone_file mid.test 2 3000 "new IN A 192.0.2.9"
_l0=$(xo_lines); ctl reload mid.test >/dev/null 2>&1 || ctl reload >/dev/null 2>&1
serial2() { "$DAG" @127.0.0.1 -p "$P" mid.test SOA +short +nohexdump 2>/dev/null | grep -q ' 2 3600 '; }
wait_for 10 serial2 || fail "the new version of mid.test did not come"
same "IXFR, the differences" 127.0.0.1 mid.test IXFR=1 5
[ "$(wc -l < "$W/tls.out")" -lt 100 ] || fail "IXFR: that was the whole zone: $(wc -l < "$W/tls.out") records"
same "IXFR, signed" 127.0.0.1 mid.test IXFR=1 5 -y "hmac-sha256:$KEY"
wait_for 5 said "$_l0" "transfer of 'mid.test/IN'.*IXFR ended" && pass "the log has the end of the transfers" || fail "no end in the log: $(tail -3 "$W/logs/xo.log")"
if [ $HAVE_V6 = 1 ]; then
    same "AXFR over IPv6, another view" ::1 mid.test AXFR 3005
    n=$(recs ::1 share.test AXFR +tls -y "hmac-sha256:$KEY" | wc -l | tr -d ' ')
    [ "$n" = 25 ] && pass "a zone for TLS with an address and a key: with both it is given" || fail "share.test over IPv6: $n records"
else skip "no ::1: IPv6 and the view for it are not checked"; fi
n=$(recs 127.0.0.1 key.test AXFR +tls -y "hmac-sha256:$KEY" | wc -l | tr -d ' ')
[ "$n" = 25 ] && pass "a zone with allow-transfer port ... transport tls { key; }: signed it is given" || fail "key.test signed: $n records"
n=$(recs 127.0.0.1 tcp.test AXFR +tcp | wc -l | tr -d ' ')
[ "$n" = 25 ] && pass "a zone with transport tcp is given over TCP" || fail "tcp.test over TCP: $n records"
tap_dot() { grep -q 'type=AUTH_RESPONSE.*proto=3' "$W/logs/tap.out"; }
wait_for 10 tap_dot && pass "dnstap: the messages of a transfer over TLS have the protocol DoT" || fail "dnstap: $(tail -2 "$W/logs/tap.out")"
wait_for 10 none_run && [ "$(total done)" -ge 8 ] && pass "karictl stats: $(total done) transfers over TLS, and none runs any more" || fail "transfers: done $(total done), running $(stat_of transfers)"

# ---------------------------------------------------------------- B
refused() { # LABEL ZONE LOG-LINE [dag options]
    _lb=$1; _zn=$2; _log=$3; shift 3; _q=$P; case " $* " in *" +tls "*) _q=$T;; esac
    _l0=$(xo_lines)
    _n=$("$DAG" @127.0.0.1 -p "$_q" "$_zn" AXFR +nohexdump +noall +answer +time=5 +tries=1 "$@" 2>/dev/null | grep -c 'IN.*TXT')
    wait_for 5 said "$_l0" "$_log" && [ "$_n" = 0 ] && pass "$_lb: refused, and the log says why" || fail "$_lb: $_n records; the log: $(tail -n "+$((_l0 + 1))" "$W/logs/xo.log" | head -2)"
}
refused "without a key" key.test "zone transfer 'key.test/AXFR/IN' denied" +tls
refused "a zone for TLS over TCP, signed" key.test "zone transfer 'key.test/AXFR/IN' denied" +tcp -y "hmac-sha256:$KEY"
refused "a zone for TCP over TLS" tcp.test "zone transfer 'tcp.test/AXFR/IN' denied" +tls
refused "a zone for another port" port.test "zone transfer 'port.test/AXFR/IN' denied" +tls
refused "a zone without allow-transfer" none.test "zone transfer 'none.test/AXFR/IN' denied" +tls
refused "a zone that another view shares, for an address that its list does not have" share.test "zone transfer 'share.test/AXFR/IN' denied" +tls -y "hmac-sha256:$KEY"
_l0=$(xo_lines)
o=$("$DAG" @127.0.0.1 -p "$P" key.test IXFR=0 +notcp +nohexdump +time=3 +tries=1 2>/dev/null)
echo "$o" | grep -q 'IN.*TXT' && fail "IXFR over UDP of key.test: $o" || { wait_for 5 said "$_l0" "zone transfer 'key.test/IXFR/IN' denied" && pass "IXFR over UDP of a zone for TLS: refused" || fail "IXFR over UDP of key.test: $o"; }
if [ $HAVE_SSL = 1 ]; then
    xc() { perl "$DIR/xot_client.pl" "$T" "$@"; }
    is() { # LABEL WANT LOG-LINE CLIENT-ARGUMENTS
        _lb=$1; _w=$2; _log=$3; shift 3; _l0=$(xo_lines); _o=$(xc "$@" 2>&1)
        [ "$_o" = "$_w" ] && wait_for 5 said "$_l0" "$_log" && pass "$_lb: $_o" || fail "$_lb: $_o, not $_w; the log: $(tail -n "+$((_l0 + 1))" "$W/logs/xo.log" | head -2)"
    }
    is "no ALPN (RFC 9103 7.1)" "rcode=5 ede=21 records=0" "zone transfers over TLS need ALPN dot" ask mid.test nodot
    is "TLS 1.2 (RFC 9103 7.2)" "rcode=5 ede=21 records=0" "zone transfers over TLS need TLS 1.3" ask mid.test tls12
    is "TLS 1.2, a zone that is not for this client" "rcode=5 ede=18 records=0" "zone transfer 'key.test/AXFR/IN' denied" ask key.test tls12

    # ---------------------------------------------------------------- D
    o=$(xc mix big.test www.mid.test 5 50)
    [ "$o" = "whole=5 answers=50 early=50" ] && pass "5 transfers of one zone and 50 queries on one connection: all whole, and no query waits for the last transfer" || fail "one connection: $o"

    # ---------------------------------------------------------------- F begins: a client that reads nothing, for a minute beside the others
    _idle0=$(xo_lines)
    xc stall big.test "$W/idle" > "$W/idle.out" 2>&1 &
    IDLE=$!; BG="$BG $IDLE"
    wait_for 20 test -f "$W/idle" && wait_for 5 running 1 && dot_ok && tcp_ok && udp_ok && pass "beside a client that reads nothing DNS over TLS, TCP and UDP are answered" || fail "beside a client that reads nothing: $(cat "$W/idle.out")"

    # ---------------------------------------------------------------- E
    xc slow big.test 131072 45 > "$W/slow.out" 2>&1 &
    SLOW=$!; BG="$BG $SLOW"
    o=$(xc leave big.test 150)
    left() { [ "$(stat_of transfers)" -le 2 ]; }
    [ "$o" = "left=150" ] && wait_for 20 left && [ "$(stat_of link_broken)" = 0 ] && [ "$(stat_of starts)" = "$STARTS" ] && pass "150 clients that ask and leave: no channel is lost, and karidns-tls is not blamed" \
        || fail "clients that leave: $o; running $(stat_of transfers), broken $(stat_of link_broken), starts $(stat_of starts)"

    # ---------------------------------------------------------------- F
    # (on one connection: beside the ones that run already)
    # (the log takes 50 lines a second, and the clients before have had them)
    _s=$(($(date +%s) + 1)); later() { [ "$(date +%s)" -gt "$_s" ]; }
    wait_for 5 later; was=$(stat_of transfers); o=$(xc many big.test 40)
    [ "$o" = "whole=$((32 - was)) refused=$((8 + was))" ] && grep -q "quota reached (32 transfers over TLS at the same time)" "$W/logs/xo.log" && pass "40 more at once beside $was: 32 have a channel and are whole, the others are answered SERVFAIL ($o)" \
        || fail "more than 32 at once, beside $was: $o; the log: $(grep -i quota "$W/logs/xo.log" | head -2)"
    wait "$SLOW"; o=$(cat "$W/slow.out")
    [ "${o#whole seconds=}" -ge 40 ] 2>/dev/null && _o=slow || _o=$o
    case $_o in slow) pass "a client that reads the end of a zone at 1000 octets a second for 45 s has the whole zone ($o)" ;; *) fail "a slow reader: $o" ;; esac
    [ "$(stat_of link_broken)" = 0 ] && [ "$(stat_of starts)" = "$STARTS" ] && pass "... and karidns-tls is not blamed for it" || fail "after a slow reader: broken $(stat_of link_broken), starts $(stat_of starts)"
    wait_for 90 said "$_idle0" "big.test/IN'.*aborted: the client takes nothing (max-transfer-idle-out)" && pass "max-transfer-idle-out 1 ends the client that reads nothing" || fail "max-transfer-idle-out: $(tail -2 "$W/logs/xo.log")"
    : > "$W/idle.go"; wait "$IDLE"
    [ "$(cat "$W/idle.out")" = "cut close_notify=0" ] && wait_for 10 none_run && pass "... which sees that it was cut" || fail "the idle client: $(cat "$W/idle.out"); running $(stat_of transfers)"
    conf 4; ctl reload >/dev/null 2>&1
    _l0=$(xo_lines); o=$(xc many big.test 6)
    [ "$o" = "whole=4 refused=2" ] && said "$_l0" "quota reached (transfers-out 4)" && pass "transfers-out 4, by a reload: 6 at once, 2 are answered SERVFAIL" || fail "transfers-out 4: $o"
    conf 40; ctl reload >/dev/null 2>&1

    # ---------------------------------------------------------------- G
    stalled() { # NAME: a client that waits in the middle of big.test; each NAME once
        xc stall big.test "$W/$1" > "$W/$1.out" 2>&1 &
        CL=$!; BG="$BG $CL"
        wait_for 20 test -f "$W/$1" || fail "$1: no transfer: $(cat "$W/$1.out")"
    }
    is_cut() { # NAME LABEL
        : > "$W/$1.go"; wait "$CL"; _o=$(cat "$W/$1.out")
        [ "$_o" = "cut close_notify=0" ] && wait_for 40 dot_ok && wait_for 10 none_run && pass "$2: the client sees that its transfer was cut, and DNS over TLS is there again" || fail "$2: $_o; $(tail -3 "$W/s.log")"
    }
    stalled g1
    zone_file big.test 2 10; ctl reload big.test >/dev/null 2>&1 || ctl reload >/dev/null 2>&1
    small() { [ "$(recs 127.0.0.1 big.test AXFR +tls | wc -l)" -eq 15 ]; }
    wait_for 15 small || fail "the new version of big.test did not come"
    : > "$W/g1.go"; wait "$CL"; o=$(cat "$W/g1.out")
    [ "$o" = whole ] && pass "a reload: the transfer that runs goes on to its end" || fail "a reload during a transfer: $o"
    zone_file big.test 3 30000; ctl reload big.test >/dev/null 2>&1 || ctl reload >/dev/null 2>&1
    large() { [ "$(recs 127.0.0.1 big.test AXFR +tls | wc -l)" -eq 30005 ]; }
    wait_for 15 large || fail "the third version of big.test did not come"

    stalled g2; kill -9 "$(tls_pid)"; is_cut g2 "karidns-tls is killed"
    udp_ok && [ "$(stat_of starts)" -gt "$STARTS" ] || fail "after the kill: starts $(stat_of starts)"

    stalled g3; _b=$(stat_of link_broken); kill -STOP "$(tls_pid)"
    broke() { [ "$(stat_of link_broken)" -gt "$_b" ]; }
    wait_for 60 broke && udp_ok && tcp_ok || fail "a karidns-tls that stands still: broken $(stat_of link_broken)"
    is_cut g3 "karidns-tls stands still (given up after half a minute)"

    case $KARIDNS in
    *asan*|*tsan*) echo "INFO: a sanitizer takes the signal of a crash, and the server does not come back: that part is not run" ;;
    *)
    stalled g4
    B=$(pgrep -P "$PID" karidns | while read -r p; do procstat -t "$p" 2>/dev/null | grep -q kd-tls && echo "$p"; done | head -1)
    [ -n "$B" ] && kill -SEGV "$B" || fail "no Backend to crash"
    is_cut g4 "a crash of the server, with restart-on-crash" ;;
    esac

    stalled g5; kill "$PID"; : > "$W/g5.go"; wait "$CL"; _o=$(cat "$W/g5.out")
    gone() { ! kill -0 "$PID" 2>/dev/null; }
    wait_for 20 gone && [ "$_o" = "cut close_notify=0" ] && pass "the end of the server: the client sees that its transfer was cut" || fail "the end of the server: $_o"
    wait "$PID" 2>/dev/null; PID=""
else
    skip "no IO::Socket::SSL: transfers and queries on one connection, slow and idle clients, and transfers that are cut are not checked"
    kill "$PID"; wait "$PID" 2>/dev/null; PID=""
fi
grep -q 'Capsicum\|SIGTRAP\|signal 6\|AddressSanitizer\|runtime error' "$W/s.log" && fail "$(grep 'Capsicum\|SIGTRAP\|signal 6\|AddressSanitizer\|runtime error' "$W/s.log" | head -2)"
echo ""
[ "$FAILS" -eq 0 ] && echo "run_xot_test: all checks passed" || { echo "run_xot_test: $FAILS check(s) FAILED"; exit 1; }
