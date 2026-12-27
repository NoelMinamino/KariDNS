#!/bin/sh
# run_refresh_turns_test.sh - what cannot be done now takes no turn from what can (0.8): a server of 300 zones that have to wait and of 5 (or 200) others.
#   1  karidns-tls does not run: the zones whose primaries have a `tls` wait, and those of a primary in clear text are fetched at once.  One that has both kinds is fetched from the second
#   2  a primary that takes connections and says nothing is at its transfers-per-ns: the zones of the other one are fetched at once
#   3  karidns-tls does not run: the NOTIFYs for three targets with a `tls` wait, and a target in clear text hears of all zones as notify-rate allows
#   4  a zone with a dead primary in clear text in front of one with a `tls`, and karidns-tls comes only later: it is fetched soon after that, not at the retry time (needs the openssl command)
# (Before, each of the 300 took a share of serial-query-rate, 20 a second, once a second, only to be put off: 287 s until the 5 were there.  And the NOTIFYs the same of notify-rate.)
# SKIP (exit 0) without perl or ::1.  Parts 1 and 3 need FreeBSD.  About a minute.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
KARICTL="${KARICTL:-$ROOT/karictl}"
DAG="${DAG:-$ROOT/dag}"
perl -MSocket=:all -e 'my $s; socket($s, AF_INET6, SOCK_DGRAM, 0) && bind($s, pack_sockaddr_in6(0, inet_pton(AF_INET6, "::1"))) or exit 1' 2>/dev/null || { echo "SKIP: no perl or no ::1"; exit 0; }
for b in "$KARIDNS" "$KARICTL" "$DAG"; do [ -x "$b" ] || { kari_make -C "$ROOT" karidns karictl dag >/dev/null || exit 1; break; }; done

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-turn.XXXXXX")" || exit 1
chmod 755 "$W"; mkdir "$W/s"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && { USER_OPT='user "nobody"; group "nobody";'; chown nobody "$W/s"; }
P=$(kari_port 1 16401); S=$(kari_port 2 16402); M=$(kari_port 3 16403); H=$(kari_port 4 16404); PT=$(kari_port 5 16405); DEAD=$(kari_port 6 16406)
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
PPID_=""; SPID=""; TGT=""; FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
stop() { [ -z "$TGT" ] || kill "$TGT" 2>/dev/null; [ -z "$SPID" ] || { kari_kill_tree "$SPID"; wait "$SPID" 2>/dev/null; }; SPID=""; TGT=""; }
cleanup() { set +e; [ "$FAILS" -eq 0 ] || { echo "--- the server (tail)"; tail -15 "$W/s.log" 2>/dev/null | cut -c1-220; }; stop; [ -z "$PPID_" ] || kari_kill_tree "$PPID_"; rm -rf "${W:?}"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
wait_for() { # SECONDS COMMAND...
    _e=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_e" ] || return 1; sleep 0.1; done
}
soa() { "$DAG" @127.0.0.1 -p "$1" "$2.test" SOA +short +nohexdump +time=1 +tries=1 2>/dev/null | awk '$3 ~ /^[0-9]+$/ { print $3 }'; }
is_there() { for _z in "$@"; do [ -n "$(soa "$S" "$_z")" ] || return 1; done; }
answers() { "$DAG" @127.0.0.1 -p "$1" nothing.test SOA +short +nohexdump +time=1 +tries=1 >/dev/null 2>&1; }
zone_file() { printf '$TTL 60\n@ IN SOA ns h %s 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n' "$1" > "$W/z.n"; mv "$W/z.n" "$W/z"; }
zone_file 1
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
# the primary: in clear text, and with TLS for part 4
PTLS=""
if [ "$(uname -s)" = FreeBSD ] && [ -x "$TLSBIN" ] && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=p.example.test -keyout "$W/p.key" -out "$W/p.crt" >/dev/null 2>&1; then
    cp "$TLSBIN" "$W/karidns-tls"; chmod 755 "$W/karidns-tls"; PTLS="listen-on port $PT tls own { 127.0.0.1; }; tls-proxy-path \"$W/karidns-tls\";"
    echo "tls own { cert-file \"$W/p.crt\"; key-file \"$W/p.key\"; };" > "$W/p.conf"
else : > "$W/p.conf"; fi
LATE="l1 l2 l3 l4 l5 l6 l7 l8 l9 l10 l11 l12 l13 l14 l15 l16 l17 l18 l19 l20"
{ echo "options { directory \"$W/s\"; pid-file \"none\"; $USER_OPT port $P; listen-on { 127.0.0.1; }; $PTLS listen-on-v6 { none; }; notify no; allow-transfer { 127.0.0.1; }; };"
  for n in g1 g2 g3 g4 g5 both $LATE; do echo "zone \"$n.test\" { type primary; file \"$W/z\"; };"; done; } >> "$W/p.conf"
"$KARIDNS" -f -c "$W/p.conf" > "$W/p.log" 2>&1 & PPID_=$!
wait_for 20 answers "$P" || { fail "the primary did not start: $(tail -3 "$W/p.log")"; exit 1; }
server() { # OPTIONS; the zones: $W/zones
    { echo "options { directory \"$W/s\"; pid-file \"none\"; $USER_OPT port $S; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; $1 };
control-channel { socket \"$W/c.sock\"; secret \"$SECRET\"; algorithm hmac-sha256; };"; cat "$W/zones"; } > "$W/s.conf"
    "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & SPID=$!
    wait_for 20 answers "$S" || { fail "the server did not start: $(tail -3 "$W/s.log")"; exit 1; }
}
FIVE() { for i in 1 2 3 4 5; do echo "zone \"g$i.test\" { type secondary; primaries { 127.0.0.1 port $P; }; };"; done; }
in_time() { # LABEL SECONDS ZONE...
    _l=$1; _s=$2; shift 2; _t=$(date +%s)
    wait_for 60 is_there "$@"; _t=$(($(date +%s) - _t))
    is_there "$@" && [ $_t -le $_s ] && pass "$_l: after $_t s" || fail "$_l: after $_t s (at most $_s): $(for z in "$@"; do echo "$z=$(soa "$S" "$z")"; done | tr '\n' ' ')"
}
if [ "$(uname -s)" = FreeBSD ]; then
    cp "/usr/bin/false" "$W/no-tls" && chmod 755 "$W/no-tls"      # (it ends at once, each time)
    { echo "tls x { };"; for i in $(awk 'BEGIN { for (i = 1; i <= 300; i++) print i }'); do echo "zone \"t$i.test\" { type secondary; primaries { 127.0.0.1 port $M tls x; }; };"; done; FIVE
      echo "zone \"both.test\" { type secondary; primaries { 127.0.0.1 port $M tls x; 127.0.0.1 port $P; }; };"; } > "$W/zones"
    server "tls-proxy-path \"$W/no-tls\";"
    in_time "300 zones wait for karidns-tls, which does not run: the 5 of a primary in clear text" 10 g1 g2 g3 g4 g5
    in_time "... and one that has both kinds" 10 both
    stop
else echo "SKIP: karidns-tls is for FreeBSD"; fi

perl "$DIR/notify_targets.pl" "$W" 1 100 "m=mute:::1:$M" > "$W/out" 2> "$W/err" & TGT=$!
wait_for 10 test -e "$W/ready" || { fail "the silent primary does not run: $(cat "$W/err")"; exit 1; }
{ for i in $(awk 'BEGIN { for (i = 1; i <= 300; i++) print i }'); do echo "zone \"m$i.test\" { type secondary; primaries { ::1 port $M; }; };"; done; FIVE; } > "$W/zones"
server ""
in_time "300 zones of a primary that says nothing and is at its transfers-per-ns: the 5 of the other one" 10 g1 g2 g3 g4 g5
stop

if [ "$(uname -s)" = FreeBSD ]; then
    rm -f "$W/ready"; N=200
    perl "$DIR/notify_targets.pl" "$W" $N 90 "h=good:127.0.0.1:$H" > "$W/out" 2> "$W/err" & TGT=$!
    wait_for 10 test -e "$W/ready" || { fail "the target does not run: $(cat "$W/err")"; exit 1; }
    { echo "tls x { };"; for i in $(awk -v n=$N 'BEGIN { for (i = 1; i <= n; i++) print i }'); do echo "zone \"z$i.test\" { type primary; file \"$W/z\"; };"; done; } > "$W/zones"
    server "tls-proxy-path \"$W/no-tls\"; notify explicit; also-notify { ::1 port $M tls x; 127.0.0.2 port $M tls x; 127.0.0.3 port $M tls x; 127.0.0.1 port $H; };"
    zone_file 2
    "$KARICTL" -f "$W/ctl.conf" -s "$W/c.sock" reload > /dev/null || fail "karictl reload"
    wait "$TGT"; TGT=""
    read -r _ n t < "$W/out"
    [ "${n:-0}" -eq $N ] && [ "${t%.*}" -le 20 ] && pass "NOTIFYs for three targets wait for karidns-tls: the target in clear text has heard of $n zones after $t s (20 a second)" ||
        fail "NOTIFYs for three targets wait for karidns-tls: the target in clear text has heard of ${n:-no} of $N zones, of the last after ${t:-?} s (at most 20)"
    stop
fi
if [ -n "$PTLS" ]; then
    { echo "tls x { };"; for n in $LATE; do echo "zone \"$n.test\" { type secondary; primaries { 127.0.0.1 port $DEAD; 127.0.0.1 port $PT tls x; }; };"; done; } > "$W/zones"
    server "tls-proxy-path \"$W/no-tls\";"
    n_failed() { [ "$(grep -c "to 127.0.0.1 port $DEAD" "$W/s.log")" -ge 20 ]; }
    wait_for 20 n_failed || fail "the dead primary was not asked: $(grep -c "port $DEAD" "$W/s.log")"
    cp "$W/karidns-tls" "$W/no-tls.n"; chmod 755 "$W/no-tls.n"; mv "$W/no-tls.n" "$W/no-tls"
    in_time "a dead primary in front of one with a tls, and karidns-tls comes later: 20 zones" 35 $LATE
    stop
else echo "SKIP: part 4 needs FreeBSD, karidns-tls and openssl"; fi
[ "$FAILS" -eq 0 ] && echo "run_refresh_turns_test: OK" || { echo "run_refresh_turns_test: $FAILS failed"; exit 1; }
