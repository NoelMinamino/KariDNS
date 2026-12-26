#!/bin/sh
# run_notify_silent_target_test.sh - one NOTIFY target that does not answer must not hold back the others (0.8).
#   ZONES zones change at once (karictl reload), notify-rate RATE, `notify explicit`.  The healthy target hears of every zone in about the time that notify-rate needs for all first messages, beside
#   a second healthy one, one that is silent over UDP (each NOTIFY is then tried once over TCP), one that is silent and `tcp-only`, one where nobody listens, and with two silent ones of three.
#   A target with `tcp-only` that answers slowly gets all of them too, none is left out.
#   A target that comes back gets its NOTIFYs again.  The log does not grow with what is not sent.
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
zones() { # SERIAL
    perl -e 'my ($d, $n, $s) = @ARGV; for (1 .. $n) { open my $f, ">", "$d/$_.n" or die; print $f "\$TTL 60\n@ IN SOA ns h $s 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"; close $f; rename "$d/$_.n", "$d/$_" or die }' "$W/z" "$ZONES" "$1"
}
begin() { # also-notify list, more statements, seconds for the targets, targets...
    _an=$1; _st=$2; _max=$3; shift 3
    rm -rf "$W/z" "$W/ready" "$W/back" "$W/out"; mkdir "$W/z"; zones 1
    { echo "options { directory \"$W\"; pid-file \"none\"; $USER_OPT port $P; listen-on { 127.0.0.1; }; listen-on-v6 { ::1; }; notify explicit; notify-rate $RATE; also-notify { $_an }; $_st"
      echo "control-channel { socket \"$W/c.sock\"; secret \"$SECRET\"; algorithm hmac-sha256; };"
      perl -e 'print "zone \"z$_.test\" { type master; file \"$ARGV[0]/z/$_\"; };\n" for 1 .. $ARGV[1]' "$W" "$ZONES"; } > "$W/s.conf"
    perl "$DIR/notify_targets.pl" "$W" "$ZONES" "$_max" "$@" > "$W/out" 2> "$W/err" & TGT=$!
    wait_for 10 test -e "$W/ready" || { fail "the targets do not start: $(cat "$W/err")"; exit 1; }
    "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & SRV=$!
    wait_for 30 ctl status || { fail "the server does not start: $(tail -5 "$W/s.log")"; exit 1; }
    zones 2; ctl reload > /dev/null || fail "karictl reload"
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
once() { _c=$(grep -c 'is not sent (said once a minute)' "$W/s.log"); [ "$_c" -le "$2" ] && pass "$1: $_c line(s) say that NOTIFYs are not sent" || fail "$1: $_c lines say that NOTIFYs are not sent"; }

begin "127.0.0.1 port $H; ::1 port $A;" "};" 60 "h=good:127.0.0.1:$H" "a=good:::1:$A"
healthy "two healthy targets" 2 h a; stop

begin "::1 port $A; 127.0.0.1 port $H;" "notify-retries 1; notify-retry-interval 1; };" 120 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
healthy "beside one that is silent over UDP" 2 h; stop

begin "::1 port $A; 127.0.0.1 port $H;" "}; server ::1 { tcp-only yes; };" 120 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
healthy "beside a silent one with tcp-only" 2 h; once "a silent one with tcp-only" 3; stop

begin "::1 port $A; 127.0.0.1 port $H;" "}; server ::1 { tcp-only yes; };" 120 "h=good:127.0.0.1:$H"
healthy "beside one where nobody listens" 2 h; once "one where nobody listens" 3; stop

begin "::1 port $A; ::1 port $B; ::1 port $H;" "}; server ::1 { tcp-only yes; };" 120 "h=good:::1:$H" "a=mute:::1:$A" "b=mute:::1:$B"
healthy "two of three are silent, all with tcp-only" 3 h; stop

# 12 exchanges at a time and 200 ms each: 60 a second at most, less than notify-rate.  The zones wait for it, as long as it answers
begin "::1 port $A;" "}; server ::1 { tcp-only yes; };" 120 "a=slow:::1:$A"
wait "$TGT"; TGT=""; read -r _name _n _t < "$W/out"
[ "$_n" = "$ZONES" ] && ! grep -q 'is not sent' "$W/s.log" && pass "a slow one with tcp-only that answers: all $_n zones after $_t s, none left out" || fail "a slow one with tcp-only: $_n of $ZONES zones after $_t s; $(grep 'is not sent' "$W/s.log" | head -1)"
stop

# the silent one comes back: what still waits goes out, and all zones that change from then on.  (notify-tcp-timeout 2: its last exchange ends soon)
begin "::1 port $A; 127.0.0.1 port $H;" "notify-tcp-timeout 2; }; server ::1 { tcp-only yes; };" 90 "h=good:127.0.0.1:$H" "a=mute:::1:$A"
wait_for 30 grep -q 'is not sent (said once a minute)' "$W/s.log" || fail "comes back: it was never quiet"
touch "$W/back"
# (quiet until its first answer, which its next exchange brings)
wait_for 15 grep -q 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log" || fail "comes back: it gets no NOTIFY"
zones 3; ctl reload > /dev/null
all() { [ "$(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log")" -ge "$ZONES" ]; }
wait_for $((4 * ZONES / RATE + 20)) all && pass "a target that comes back gets the NOTIFYs of all zones again" ||
    fail "comes back: $(grep -c 'NOTIFY acknowledged by ::1 port .* over TCP' "$W/s.log") NOTIFYs of $ZONES zones answered"
stop

[ "$FAILS" -eq 0 ] && echo "run_notify_silent_target_test: all checks passed" || { echo "run_notify_silent_target_test: $FAILS check(s) FAILED"; exit 1; }
