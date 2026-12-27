#!/bin/sh
# run_notify_silent_target_test.sh - one NOTIFY target that does not answer must not hold back the others (0.8).
#   ZONES zones change at once (karictl reload), notify-rate RATE, `notify explicit`.  The healthy target hears of every zone in about the time that notify-rate needs for all first messages, beside
#   a second healthy one, one that is silent over UDP (each NOTIFY is then tried once over TCP), one that is silent and `tcp-only`, one where nobody listens, and with two and six silent ones.
#   A target that answers gets all of them, none is left out: `tcp-only` after 200 ms, 1 s or 3.5 s, where every 25th exchange fails, or where every 25th zone gets no answer; and one that answers over TCP
#   but not over UDP, beside four silent ones that fill the lists.
#   After a reload what waits goes out with the new configuration: a target that says nothing because of a wrong key gets it without a further change.
#   A target that comes back gets what has waited for it.  What is not sent to a silent one (more than 1024 wait) is counted in the log, not told zone by zone.
# The targets are tests/notify_targets.pl on 127.0.0.1 and ::1 (`tcp-only` of the server statement is a matter of the address).  SKIP (exit 0) without ::1 or perl.  About 5 minutes.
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
SRV=""; TGT=""; FAILS=0
chmod 755 "$W"; USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
stop() { [ -z "$TGT" ] || kill "$TGT" 2>/dev/null; [ -z "$SRV" ] || { kari_kill_tree "$SRV"; wait "$SRV" 2>/dev/null; }; SRV=""; TGT=""
    ! grep -q 'Sanitizer\|runtime error' "$W/s.log" 2>/dev/null || fail "the server: $(grep -m 3 'Sanitizer\|runtime error\|SUMMARY' "$W/s.log")"; }
cleanup() { set +e; stop; rm -rf "$W"; }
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

begin "127.0.0.1 port $H; ::1 port $A;" "};" 60 "h=good:127.0.0.1:$H" "a=good:::1:$A"
healthy "two healthy targets" 2 h a; stop

begin "::1 port $A; 127.0.0.1 port $H;" "notify-retries 1; notify-retry-interval 1; };" 120 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
healthy "beside one that is silent over UDP" 2 h; stop

ZONES=1500
begin "::1 port $A; 127.0.0.1 port $H;" "}; server ::1 { tcp-only yes; };" 120 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
healthy "beside a silent one with tcp-only" 2 h
# (1024 wait for it; it is quiet after 15 s, and the zones that waited for that go on without it)
wait_for 30 grep -q "$NOTSENT" "$W/s.log"; n=$(grep -c "$NOTSENT" "$W/s.log")
[ "$n" -ge 1 ] && [ "$n" -le 2 ] && pass "what is not sent to it: $(sed -n 's/.*(notify.failed) \(::1 port .*\)/\1/p' "$W/s.log" | grep 'were not sent' | head -1)" || fail "$n lines say what is not sent to a silent one"
stop
ZONES=1000

begin "::1 port $A; 127.0.0.1 port $H;" "}; server ::1 { tcp-only yes; };" 120 "h=good:127.0.0.1:$H"
healthy "beside one where nobody listens" 2 h; stop

begin "::1 port $A; ::1 port $B; ::1 port $H;" "}; server ::1 { tcp-only yes; };" 120 "h=good:::1:$H" "a=mute:::1:$A" "b=mute:::1:$B"
healthy "two of three are silent, all with tcp-only" 3 h; stop

ports=""; set -- "h=slow50:::1:$H"
for i in 3 4 5 6 7 8; do q=$(kari_port $i $((16300 + i))); ports="$ports ::1 port $q;"; set -- "$@" "m$i=mute:::1:$q"; done
begin "$ports ::1 port $H;" "}; server ::1 { tcp-only yes; };" 120 "$@"
healthy "six of seven are silent, all with tcp-only" 7 h; stop

# A target that answers loses nothing.  (12 exchanges at a time, 48 when no other target waits)
begin "::1 port $A;" "}; server ::1 { tcp-only yes; };" 120 "a=slow200:::1:$A"
whole "a tcp-only target that answers after 200 ms" 40; stop
begin "::1 port $A;" "}; server ::1 { tcp-only yes; };" 120 "a=slow200f25:::1:$A"
whole "one that answers after 200 ms and fails for every 25th zone" 40; stop
ZONES=500
begin "::1 port $A;" "}; server ::1 { tcp-only yes; };" 120 "a=slow1000:::1:$A"
whole "one that answers after 1 s" 40; stop
begin "::1 port $A;" "}; server ::1 { tcp-only yes; };" 150 "a=slow3500:::1:$A"
whole "one that answers after 3.5 s" 90; stop
ZONES=2500
begin "::1 port $A;" "notify-tcp-timeout 5; }; server ::1 { tcp-only yes; };" 150 "a=slow0m10:::1:$A"
whole "one that says nothing for every 10th zone" 130; stop

# 1100 zones fill the lists of four silent targets.  Then 200 others change, which have one target more: it does not answer over UDP, and is asked over TCP for the first time
ZONES=1300; MOST=1100; WANT=200
four=""; set --
for i in 3 4 5 6; do q=$(kari_port $i $((16300 + i))); four="$four ::1 port $q;"; set -- "$@" "m=mute:::1:$q"; done
REST="$four 127.0.0.1 port $H;"
begin "$four" "notify-tcp-timeout 5; notify-retries 1; notify-retry-interval 1; }; server ::1 { tcp-only yes; };" 100 "h=deaf:127.0.0.1:$H" "$@"
wait_for 40 grep -q "$NOTSENT" "$W/s.log" || fail "the lists are not full"
zones 3 1101 1300; ctl reload > /dev/null
whole "one that answers over TCP and not over UDP, beside four silent ones with full lists" 90; stop
unset MOST WANT REST

ZONES=300
begin "::1 port $A key k1;" "notify-tcp-timeout 5; }; server ::1 { tcp-only yes; }; key \"k1\" { algorithm hmac-sha256; secret \"$SECRET\"; };" 100 "a=nokey:::1:$A"
wait_for 30 grep -q 'over TCP failed: timed out$' "$W/s.log" || fail "a wrong key: no NOTIFY has failed"
sed "s/::1 port $A key k1;/::1 port $A;/" "$W/s.conf" > "$W/n.conf" && mv "$W/n.conf" "$W/s.conf" && ctl reload > /dev/null || fail "karictl reload"
# (those that were in progress or had failed before are not made again)
wait_for 40 sh -c "[ \$(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' '$W/s.log') -ge $((ZONES - 14)) ]" &&
    pass "a wrong key is taken away, and a reload: $(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log") of $ZONES zones without a change of theirs" ||
    fail "after the reload: $(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log") of $ZONES zones"
stop
ZONES=1000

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

[ "$FAILS" -eq 0 ] && echo "run_notify_silent_target_test: all checks passed" || { echo "run_notify_silent_target_test: $FAILS check(s) FAILED"; exit 1; }
