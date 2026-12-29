#!/bin/sh
# run_notify_silent_target_test.sh - one NOTIFY target that does not answer must not hold back the others (0.8).
#   ZONES zones change at once (karictl reload), notify-rate RATE, `notify explicit`.  The healthy target hears of every zone in about the time that notify-rate needs for all first messages, beside
#   one that is silent over UDP (each NOTIFY is then tried once over TCP), one that is silent and `tcp-only` while the configuration is read again every 5 s, and with six silent ones.
#   A target that answers gets all of them, none is left out: `tcp-only` after 3.5 s, after 200 ms where every 25th exchange fails, or where every 25th zone gets no answer; and one that answers over TCP
#   but not over UDP, beside four silent ones that fill the lists.
#   After a reload what waits goes out with the new configuration: a target that says nothing because of a wrong key gets it without a further change.
#   With `tls`: one that is healthy beside four that are silent and one whose certificate is refused (it hears of nothing); karidns-tls is killed in between (SKIP without FreeBSD, openssl or IO::Socket::SSL).
#   A target that comes back gets what has waited for it.  What is not sent to a silent one (more than 1024 wait) is counted in the log, not told zone by zone.
# The targets are tests/notify_targets.pl on 127.0.0.1 and ::1 (`tcp-only` of the server statement is a matter of the address).  SKIP (exit 0) without ::1 or perl.  About 2 minutes.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
ZONES="${ZONES:-1000}"; RATE="${RATE:-200}"
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
perl -MSocket=:all -e 'my $s; socket($s, AF_INET6, SOCK_DGRAM, 0) && bind($s, pack_sockaddr_in6(0, inet_pton(AF_INET6, "::1"))) or exit 1' || { echo "SKIP: no ::1"; exit 0; }
for b in "$KARIDNS" "$KARICTL"; do [ -x "$b" ] || { kari_make -C "$ROOT" karidns karictl >/dev/null || exit 1; break; }; done

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-nsil.XXXXXX")" || exit 1
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
SRV=""; TGT=""; RL=""; TT=""; FAILS=0
chmod 755 "$W"; USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
stop() { [ -z "$RL" ] || kill "$RL" 2>/dev/null; RL=""; [ -z "$TGT" ] || kill "$TGT" 2>/dev/null; [ -z "$SRV" ] || { kari_kill_tree "$SRV"; wait "$SRV" 2>/dev/null; }; SRV=""; TGT=""
    ! grep -q 'Sanitizer\|runtime error' "$W/s.log" 2>/dev/null || fail "the server: $(grep -m 3 'Sanitizer\|runtime error\|SUMMARY' "$W/s.log")"; }
cleanup() { set +e; stop; [ -z "$TT" ] || kill $TT 2>/dev/null; pkill -f "xot_primary.pl [a-z]* [0-9]* $W/" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
wait_for() { # SECONDS COMMAND...
    _n=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_n" ] || return 1; sleep 0.1; done
}
P=$(kari_port 1 16301); H=$(kari_port 2 16302); A=$(kari_port 3 16303); B=$(kari_port 4 16304)
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
ctl() { timeout 30 "$KARICTL" -f "$W/ctl.conf" -s "$W/c.sock" "$@"; }
zones() { # SERIAL [FIRST LAST]
    perl -e 'my ($d, $s, $a, $b) = @ARGV; for ($a .. $b) { open my $f, ">", "$d/$_.n" or die; print $f "\$TTL 60\n@ IN SOA ns h $s 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"; close $f; rename "$d/$_.n", "$d/$_" or die }' "$W/z" "$1" "${2:-1}" "${3:-$ZONES}"
}
# (MOST: zones up to that number have the list, the others the list REST, and only those up to MOST change now; WANT: how many zones the targets wait for)
begin() { # also-notify list, more statements, seconds for the targets, targets...
    _an=$1; _st=$2; _max=$3; shift 3
    rm -rf "$W/z" "$W/ready" "$W/back" "$W/hold" "$W/out"; mkdir "$W/z"; zones 1
    { echo "options { directory \"$W\"; pid-file \"none\"; $USER_OPT port $P; listen-on { 127.0.0.1; }; listen-on-v6 { ::1; }; notify explicit; notify-rate $RATE; also-notify { $_an }; $_st"
      echo "control-channel { socket \"$W/c.sock\"; secret \"$SECRET\"; algorithm hmac-sha256; };"
      perl -e 'print "zone \"z$_.test\" { type master; file \"$ARGV[0]/z/$_\"; ", $_ > $ARGV[2] ? "also-notify { $ARGV[3] }; " : "", "};\n" for 1 .. $ARGV[1]' "$W" "$ZONES" "${MOST:-$ZONES}" "${REST:-}"; } > "$W/s.conf"
    perl "$DIR/notify_targets.pl" "$W" "${WANT:-$ZONES}" "$_max" "$@" > "$W/out" 2> "$W/err" & TGT=$!
    wait_for 10 test -e "$W/ready" || { fail "the targets do not start: $(cat "$W/err")"; exit 1; }
    "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & SRV=$!
    wait_for 30 ctl status || { fail "the server does not start: $(tail -5 "$W/s.log")"; exit 1; }
    zones 2 1 "${MOST:-$ZONES}"; ctl reload > /dev/null || fail "karictl reload"
}
# LABEL, the targets that share notify-rate, the healthy ones: they have heard of all zones in twice the time that notify-rate gives, and 10 s for a busy host.  (A calm one: 9 s, and up to 3 s more until a
# target counts as quiet; before 0.8 was repaired: 743, 288 and 126 of 1000 zones after a minute and a half)
healthy() {
    _l=$1; _max=$((2 * $2 * ZONES / RATE + 10)); shift 2
    wait "$TGT"; TGT=""
    for _h in "$@"; do
        read -r _name _n _t <<EOT
$(grep "^$_h " "$W/out")
EOT
        [ "${_n:-0}" = "$ZONES" ] && [ "${_t%.*}" -le "$_max" ] && pass "$_l: the healthy target ($_h) has heard of $_n zones after $_t s (at most $_max)" ||
            { fail "$_l: the healthy target ($_h) has heard of ${_n:-no} of $ZONES zones, of the last after ${_t:-?} s (at most $_max)"; grep '\[Notify\]' "$W/s.log" | grep -v acknowledged | tail -5; }
    done
}
NOTSENT='(notify.failed) ::1 port .* does not answer: [0-9]* NOTIFYs over TCP wait for it, and [0-9a-z]* were not sent'
# LABEL, seconds, target...: they answer, so they get every zone, in this time
whole() {
    _l=$1; _max=$2; shift 2
    wait "$TGT"; TGT=""
    while read -r _name _n _t; do
        _w=${WANT:-$ZONES}; _e=$(echo "$_l" | sed -n 's/.*every \([0-9]*\)th zone.*/\1/p'); [ -z "$_e" ] || _w=$((_w - _w / _e))
        [ "$_name" = m ] && continue
        [ "$_n" = "$_w" ] && [ "${_t%.*}" -le "$_max" ] && pass "$_l: all $_n zones after $_t s (at most $_max), none left out" ||
            fail "$_l: $_n of $_w zones after $_t s (at most $_max); $(grep "$NOTSENT" "$W/s.log" | tail -1)"
    done < "$W/out"
}

T5="notify-tcp-timeout 5;"; TO="}; server ::1 { tcp-only yes; };"
# notify-rate is what limits, not the look at all zones once a second (which gave 44 to 80 a second to a target that takes a moment, whatever notify-rate said).  2000 zones at 500 a second are 4 s
ZONES=2000; RATE=500
begin "::1 port $A;" "$TO" 90 "a=slow100:::1:$A"
whole "notify-rate 500, over TCP, a target that answers after 100 ms" 15; stop
# zones that wait for longer than 30 s are told in the log, with their number: 200 at one a second (some 30 have gone then, and 32 more are made already)
ZONES=200; RATE=1
begin "127.0.0.1 port $H;" "};" 1 "h=good:127.0.0.1:$H"
wait_for 50 grep -q '\[Notify\] the NOTIFYs of [0-9]* zones wait' "$W/s.log"
n=$(sed -n 's/.*\[Notify\] the NOTIFYs of \([0-9]*\) zones wait.*/\1/p' "$W/s.log" | head -1)
[ "${n:-0}" -ge 100 ] && [ "$n" -le 200 ] && pass "zones that wait for notify-rate: the log says how many ($n of $ZONES)" || fail "zones that wait for notify-rate: the log says '$n' of $ZONES"
stop
RATE=200
ZONES=600
begin "::1 port $A; 127.0.0.1 port $H;" "notify-retries 1; notify-retry-interval 1; };" 120 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
healthy "beside one that is silent over UDP" 2 h; stop

ZONES=1500; RATE=400
begin "::1 port $A; 127.0.0.1 port $H;" "$T5 $TO" 120 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
# (a reload every 5 s, as a script that adds zones makes them: it stays known that the target is silent)
while sleep 5; do ctl reload > /dev/null 2>&1; done & RL=$!
healthy "beside a silent one with tcp-only, with a reload every 5 s" 3 h
kill $RL 2>/dev/null; wait $RL 2>/dev/null; RL=""
wait_for 30 grep -q "$NOTSENT" "$W/s.log"; n=$(grep -c "$NOTSENT" "$W/s.log")
[ "$n" -ge 1 ] && [ "$n" -le 2 ] && pass "what is not sent to it: $n line(s)" || fail "$n lines say what is not sent to a silent one"
stop

ZONES=500; RATE=400; ports=""; set -- "h=slow50:::1:$H"
for i in 3 4 5 6 7 8; do q=$(kari_port $i $((16300 + i))); ports="$ports ::1 port $q;"; set -- "$@" "m$i=mute:::1:$q"; done
begin "$ports ::1 port $H;" "$TO" 60 "$@"
healthy "six of seven are silent, all with tcp-only" 14 h; stop
RATE=200

ZONES=500
begin "::1 port $A;" "$TO" 60 "a=slow200f25:::1:$A"
whole "one that answers after 200 ms and fails for every 25th zone" 40; stop
ZONES=150
begin "::1 port $A;" "$TO" 60 "a=slow3500:::1:$A"
whole "one that answers after 3.5 s" 40; stop
ZONES=2600; RATE=1000
begin "::1 port $A;" "$T5 $TO" 90 "a=slow0m25:::1:$A"
whole "one that says nothing for every 25th zone" 80; stop

ZONES=1200; MOST=1100; WANT=100
four=""; set --
for i in 3 4 5 6; do q=$(kari_port $i $((16300 + i))); four="$four ::1 port $q;"; set -- "$@" "m=mute:::1:$q"; done
REST="$four 127.0.0.1 port $H;"
begin "$four" "$T5 notify-retries 1; notify-retry-interval 1; $TO" 60 "h=deaf:127.0.0.1:$H" "$@"
wait_for 40 grep -q "$NOTSENT" "$W/s.log" || fail "the lists are not full"
zones 3 1101 1200; ctl reload > /dev/null
whole "one that answers over TCP and not over UDP, beside four silent ones with full lists" 60; stop
unset MOST WANT REST
RATE=200

ZONES=300
begin "::1 port $A key k1;" "notify-tcp-timeout 5; }; server ::1 { tcp-only yes; }; key \"k1\" { algorithm hmac-sha256; secret \"$SECRET\"; };" 100 "a=nokey:::1:$A"
wait_for 30 grep -q 'over TCP failed: timed out$' "$W/s.log" || fail "a wrong key: no NOTIFY has failed"
sed "s/::1 port $A key k1;/::1 port $A;/" "$W/s.conf" > "$W/n.conf" && mv "$W/n.conf" "$W/s.conf" && ctl reload > /dev/null || fail "karictl reload"
# (those that were in progress or had failed before are not made again)
wait_for 40 sh -c "[ \$(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' '$W/s.log') -ge $((ZONES - 14)) ]" &&
    pass "a wrong key is taken away, and a reload: $(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log") of $ZONES zones without a change of theirs" ||
    fail "after the reload: $(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log") of $ZONES zones"
stop
ZONES=600

# the silent one comes back: what has waited for it goes out, without a change.  (notify-tcp-timeout 2: its last exchange ends soon)
begin "::1 port $A; 127.0.0.1 port $H;" "notify-tcp-timeout 2; }; server ::1 { tcp-only yes; };" 90 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
touch "$W/hold"
quiet() { [ "$(grep -c 'NOTIFY to ::1 port .* over TCP failed: timed out$' "$W/s.log")" -ge 5 ]; }
wait_for 40 quiet || fail "comes back: it was never quiet: $(grep -c 'over TCP failed' "$W/s.log") failures"
touch "$W/back"
all() { [ "$(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log")" -ge $((ZONES - 20)) ]; }
wait_for $((4 * ZONES / RATE + 20)) all && pass "a target that comes back gets what has waited for it: $(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log") of $ZONES zones (the others failed while it was silent)" ||
    fail "comes back: $(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log") NOTIFYs of $ZONES zones answered"
stop

# NOTIFY over TLS (0.8 A3): karidns-tls has 16 places for it, 12 of them at most for targets that have not answered, 4 for each of these
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
if [ "$(uname -s)" = FreeBSD ] && command -v openssl >/dev/null 2>&1 && perl -MIO::Socket::SSL -e 1 2>/dev/null; then
    [ -x "$TLSBIN" ] || kari_make -C "$ROOT" karidns-tls >/dev/null || exit 1
    cp "$TLSBIN" "$W/karidns-tls" && chmod 755 "$W/karidns-tls"
    for c in own foreign; do openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$c" -addext "subjectAltName=DNS:target.example.test" -keyout "$W/$c.key" -out "$W/$c.crt" >/dev/null 2>&1; done
    TLS="tls-proxy-path \"$W/karidns-tls\"; }; tls x { ca-file \"$W/own.crt\"; remote-hostname \"target.example.test\"; };"
    G=$(kari_port 9 16309); R=$(kari_port 10 16310)
    tls_target() { # MODE PORT LOG CERT
        perl "$DIR/xot_primary.pl" "$1" "$2" "$W/$3" "$W/$4.crt" "$W/$4.key" 2>/dev/null & TT="$TT $!"
        wait_for 10 grep -q ready "$W/$3" || fail "the target $3 does not run"
    }
    heard() { sort -u "$W/t-good" | grep -c '^heard z'; }
    heard_all() { [ "$(heard)" -ge "$1" ]; }
    # the lines about it that say no "acknowledged", with their number and without the zone, and what the target has to say
    lost() { grep "port $G" "$W/s.log" | grep -v acknowledged | sed "s/zone '*[^ ]*//" | sort | uniq -c | sort -nr | head -5; grep -v '^heard' "$W/t-good" | sort | uniq -c | sort -nr | head -3; }
    ZONES=1500; RATE=500
    tls_target notify "$G" t-good own
    begin "127.0.0.1 port $G tls x;" "$TLS" 1 "h=good:127.0.0.1:$H"
    t0=$(date +%s); wait_for 60 heard_all $ZONES; t0=$(($(date +%s) - t0))
    [ "$(heard)" -eq $ZONES ] && [ $t0 -le 20 ] && pass "notify-rate 500, over TLS: all $ZONES zones after $t0 s (at most 20)" || fail "notify-rate 500, over TLS: $(heard) of $ZONES zones after $t0 s (at most 20)"
    stop; kill $TT 2>/dev/null; TT=""; wait_for 10 sh -c "! pgrep -f 'xot_primary.pl notify $G ' > /dev/null"; rm -f "$W/t-good"
    ZONES=600; RATE=200
    tls_target notify "$G" t-good own; tls_target notify "$R" t-foreign foreign
    sil=""
    for i in 3 5 6 7; do q=$(kari_port $i $((16300 + i))); tls_target silent "$q" "t-silent$i" own; sil="$sil 127.0.0.1 port $q tls x;"; done
    begin "$sil 127.0.0.1 port $R tls x; 127.0.0.1 port $G tls x; 127.0.0.1 port $H;" "notify-tcp-timeout 5; $TLS" 90 "h=good:127.0.0.1:$H"
    healthy "beside four silent targets with tls and one whose certificate is refused" 7 h
    wait_for 40 heard_all $ZONES && pass "... and the healthy one with tls has heard of $(heard) zones" || fail "the healthy target with tls has heard of $(heard) of $ZONES zones: $(lost)"
    grep -q heard "$W/t-foreign" && fail "a target whose certificate is refused got a NOTIFY: $(head -2 "$W/t-foreign")" || pass "... the one whose certificate is refused has heard of none"
    n=$(grep -c "(xfr.tls).*port $R (tls 'x') gets no NOTIFY" "$W/s.log")
    [ "$n" -ge 1 ] && [ "$n" -le 3 ] && pass "... and the log says it in $n line(s)" || fail "$n lines about the refused one"
    # karidns-tls is killed: what had not been sent goes out when it runs again; of what was in progress (16 at most) nothing is known
    : > "$W/t-good"; zones 3; ctl reload > /dev/null; sleep 1
    kill -9 $(pgrep -P "$SRV" karidns-tls)
    wait_for 60 heard_all $((ZONES - 16)) && pass "karidns-tls is killed in between: $(heard) of $ZONES zones" || fail "karidns-tls was killed: $(heard) of $ZONES zones; $(lost); $(grep '\[Manager\]\|were not sent' "$W/s.log" | tail -3)"
    stop; kill $TT 2>/dev/null; pkill -f "xot_primary.pl [a-z]* [0-9]* $W/" 2>/dev/null
else echo "SKIP: NOTIFY over TLS needs FreeBSD, openssl and IO::Socket::SSL"; fi

[ "$FAILS" -eq 0 ] && echo "run_notify_silent_target_test: all checks passed" || { echo "run_notify_silent_target_test: $FAILS check(s) FAILED"; exit 1; }
