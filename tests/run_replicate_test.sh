#!/bin/sh
# run_replicate_test.sh - zones of a feed from another server, with two real servers (0.8 B3; docs/karidns.md "Taking zones from other servers", docs/kdctl1-spec.md 13.5, 14.11).  U gives the feed, R takes
# it, and what R answers is compared with what U answers.
#   A  R is started before its key is enrolled, and has the zones as soon as it is; what changes, comes and goes at U; what karictl says and refuses
#   B  a restart of R without U, after a stop and after kill -9: every zone is there before the first query, with its settings, and nothing is fetched again
#   C  a zone { } of R that goes with a reload: it answers all the time, to those whom allow-query lets in, until U has said that it does not have it, or until U's version is there
#   D  whatever ends, and whenever, while zones change at U: R answers every zone all the time, and has the right versions in the end
#   E  the last `replicate` goes: so do the zones, and their copies
#   F  a feed that is larger than the memory of R: nothing ends, another feed goes on, and so do the answers
# SKIP (exit 0, with the reason) without FreeBSD, root or an OpenSSL with ML-KEM.  About 330 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"
ctrl_need
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
FAILS=0; CHECKS=0; LOOP=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
# the two servers: at U or at R the variables of lib_ctrl.sh are those of one of them
ctrl_setup; UW=$W; UP=$P; UCP=$CP; UPID=""
ctrl_setup; RW=$W; RP=$(kari_port 4 16914); RCP=$(kari_port 5 16915); RPID=""
at() { if [ "$1" = U ]; then W=$UW; P=$UP; CP=$UCP; PID=$UPID; else W=$RW; P=$RP; CP=$RCP; PID=$RPID; fi; shift; "$@"; }
start() { at "$1" ctrl_start && ctrl_answers z0.test; _r=$?; [ "$1" = U ] && UPID=$PID || RPID=$PID; return $_r; }
stop() { at "$1" ctrl_stop; [ "$1" = U ] && UPID="" || RPID=""; }
kill9() { at "$1" true; kari_kill_tree "$PID"; wait "$PID" 2>/dev/null; kari_kill_conf "$W/s.conf"; [ "$1" = U ] && UPID="" || RPID=""; }
end() {
    [ -n "$LOOP" ] && kill "$LOOP" 2>/dev/null
    at U ctrl_cleanup; at R ctrl_cleanup
}
trap end EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

N=30
zone() { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.%s\n' "$1" "$2" "${3:-80}"; }
large() { zone large.test "$1"; "$PERL" -e 'my $s = $ARGV[0] * 7919 + 1; for my $i (1..40000) { my $t = ""; for (1..8) { $s = ($s * 1103515245 + 12345) & 0x7fffffff; $t .= sprintf "%08x", $s } printf "n%d TXT \"%s\"\n", $i, $t }' "$1"; }
common() {
    cat <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; $1
  remote-control {
    listen-on port $CP { 127.0.0.1; }; permissions-ceiling { read; bulk-get; }; user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx"; bulk-rate-limit 100M;
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
EOC
}
uconf() { { common "zone-store none;"; echo 'publish-feed "all" { peers { "rep"; }; };'; for z in $ZONES; do echo "zone \"$z\" { type master; file \"$W/$z.zone\"; };"; done; } > "$W/s.conf"; }
TAKES="replicate \"all\" { upstreams { \"u\" 127.0.0.1 port $UCP; }; };"
rconf() { { common "zone-store \"$W/store\";"; echo "$1"; } > "$W/s.conf"; }
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
ask() { "$DAG" "@127.0.0.1" -p "$P" "$@" +tries=1 +time=2 2>/dev/null; }
www() { ask "www.$1" A +short; }
serial() { ask "$1" SOA +short | awk '{ print $3 }'; }
# until R has the serials of U for every zone, at most $1 seconds
right() {
    _i=0
    while :; do
        _bad=""
        for z in $ZONES; do at U true; _u=$(serial "$z"); at R true; [ "$(serial "$z")" = "$_u" ] && [ -n "$_u" ] || { _bad=$z; break; }; done
        [ -z "$_bad" ] && return 0
        [ $_i -ge $(($1 * 4)) ] && return 1
        sleep 0.25; _i=$((_i + 1))
    done
}
# until R says nothing of the zone any more
gone() { at R true; _i=0; while ask "$1" SOA +short | grep -q . && [ $_i -lt $(($2 * 5)) ]; do sleep 0.2; _i=$((_i + 1)); done; ! ask "$1" SOA +short | grep -q '^[^;]'; }
# every zone of the list is asked at R again and again: a line in $RW/loop.out for each question without an answer
loop_start() {
    : > "$RW/loop.out"; rm -f "$RW/loop.stop"
    ( while [ ! -e "$RW/loop.stop" ]; do for z in $1; do "$DAG" @127.0.0.1 -p "$RP" "www.$z" A +short +tries=1 +time=2 2>/dev/null | grep -q '^192' || echo "$(date +%T) $z" >> "$RW/loop.out"; echo >> "$RW/loop.n"; done; done ) & LOOP=$!
}
loop_end() { : > "$RW/loop.stop"; wait "$LOOP" 2>/dev/null; LOOP=""; [ ! -s "$RW/loop.out" ]; }

at U true
ZONES=large.test; large 1 > "$W/large.test.zone"
i=0; while [ $i -lt $N ]; do ZONES="$ZONES z$i.test"; zone z$i.test 1 > "$W/z$i.test.zone"; i=$((i + 1)); done
uconf; start U && ctrl_ready 'has its first complete set' 40 || { fail "U does not start: $(tail -5 "$UW/s.log")"; exit 1; }
at R rconf "$TAKES"
"$KARICHECK" conf "$RW/s.conf" > "$RW/kc.out" 2>&1; grep -q replicate "$RW/kc.out" && fail "karicheck conf: $(grep replicate "$RW/kc.out")"

echo "== A: the zones come, change and go"
start R || { fail "R does not start: $(tail -5 "$RW/s.log")"; exit 1; }
# the key of R is that of its karidns-ctrl, in the state directory
su -m "$CU" -c "'$RW/karidns-ctrl' keygen --state-dir '$RW/state' --name rep" > "$RW/keygen.out" 2>&1
_f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$RW/keygen.out")
at U ctrl_code --name rep --allow read,bulk-get --expect-fingerprint "$_f" || { fail "no code: $(cat "$UW/enroll.out")"; exit 1; }
echo "$CODE" | su -m "$CU" -c "'$RW/karidns-ctrl' enroll --state-dir '$RW/state' --server 127.0.0.1:$UCP --name u --timeout 20" > "$RW/client.out" 2>&1 || { fail "enroll: $(cat "$RW/client.out")"; exit 1; }
wait "$EPID"; EPID=""
_t=$(date +%s); right 70 && pass "$((N + 1)) zones $(($(date +%s) - _t)) s after the enrollment" || { fail "zones: $_bad"; exit 1; }
at R true
[ "$(ask large.test TXT n39999.large.test +short)" = "$(at U ask large.test TXT n39999.large.test +short)" ] && ask z3.test SOA | grep -q 'flags:.* aa' && pass "the data is that of U, and authoritative" || fail "the data: $(ask z3.test SOA | head -5)"
kc zonestatus z3.test > "$RW/zs.out" 2>&1; grep -q "^Feed: 'all', from upstream 'u'" "$RW/zs.out" && pass "zonestatus: $(grep Feed "$RW/zs.out")" || fail "zonestatus: $(cat "$RW/zs.out")"
for c in retransfer rollback reload; do kc "$c" z3.test > "$RW/kc.out" 2>&1; grep -q "comes from feed 'all'" "$RW/kc.out" || fail "$c: $(cat "$RW/kc.out")"; done
ask z3.test AXFR | grep -q 'www.z3.test' && fail "a zone without allow-transfer at U is given to anybody by R" || pass "who may transfer a zone goes with it"
at U true; zone z1.test 2 81 > "$W/z1.test.zone"; zone new.test 5 > "$W/new.test.zone"; ZONES="$ZONES new.test"; uconf; kc reload > /dev/null
_t=$(date +%s); right 30 && [ "$(at R www z1.test)" = 192.0.2.81 ] && pass "a change and a new zone after $(($(date +%s) - _t)) s" || fail "changes: $_bad"
at U true; ZONES=$(echo "$ZONES" | sed 's/ z2.test//'); uconf; kc reconfig > /dev/null
gone z2.test 20 && right 5 && pass "a zone that has left the feed" || fail "z2.test: $(at R serial z2.test)"

echo "== B: a restart without the upstream"
_i=0; while [ $_i -lt 100 ] && ! { at R kc zonestatus large.test; at R kc zonestatus new.test; at R kc zonestatus z1.test; } | grep -c 'Store: copy' | grep -q 3; do sleep 1; _i=$((_i + 1)); done
stop U
for how in stop kill9; do
    $how R; start R || fail "R does not start after $how: $(tail -5 "$RW/s.log")"
    _miss=""; at R true; for z in $ZONES; do www "$z" | grep -q '^192' || _miss="$_miss $z"; done
    [ -z "$_miss" ] && pass "after $how: every zone answers, without U" || fail "after $how: missing:$_miss"
    ask z3.test AXFR | grep -q 'www.z3.test' && fail "after $how: a transfer to anybody"
done
start U || fail "U does not start again"
kari_wait_log "$RW/s.log" 'have an upstream in use' 90 || fail "R does not find U again: $(tail -3 "$RW/s.log")"
at U true; zone z4.test 9 84 > "$W/z4.test.zone"; kc reload > /dev/null; right 40 && pass "U is back: R goes on" || fail "after the restart: $_bad"

echo "== C: a zone { } that goes"
zone own.test 7 > "$RW/own.zone"; zone moves.test 7 > "$RW/moves.zone"; chmod 644 "$RW"/*.zone
OWN="zone \"own.test\" { type master; file \"$RW/own.zone\"; }; zone \"moves.test\" { type master; file \"$RW/moves.zone\"; }; zone \"shut.test\" { type master; file \"$RW/own.zone\"; allow-query { 192.0.2.9; }; };"
at U true; zone moves.test 20 88 > "$W/moves.test.zone"; ZONES="$ZONES moves.test"; uconf; kc reload > /dev/null
at R rconf "$TAKES
$OWN"; kc reload > /dev/null
[ "$(www own.test)" = 192.0.2.80 ] && [ "$(serial moves.test)" = 7 ] && pass "the zones of the configuration of R answer" || fail "own.test: $(www own.test), moves.test $(serial moves.test)"
sleep 3; [ "$(serial moves.test)" = 7 ] && pass "a zone { } keeps its name against the feed" || fail "moves.test is $(serial moves.test)"
loop_start "own.test moves.test"; sleep 1
rconf "$TAKES"; kc reload > /dev/null
kc zonestatus own.test | grep -q '^Held-over: since' && pass "zonestatus says that a zone is held over" || fail "zonestatus: $(kc zonestatus own.test)"
[ -z "$(www shut.test)" ] && pass "allow-query of a zone that is held over still holds" || fail "shut.test is open to everybody"
right 30 && [ "$(at R serial moves.test)" = 20 ] && pass "the version of the feed takes the place of the old one" || fail "moves.test: $(at R serial moves.test)"
: > "$RW/loop.stop"; wait "$LOOP" 2>/dev/null; LOOP=""
grep moves "$RW/loop.out" && fail "moves.test was away" || pass "... and there was always an answer ($(wc -l < "$RW/loop.n" | tr -d ' ') questions)"
_t=$(date +%s); gone own.test 60 && pass "a zone that no feed has goes, $(($(date +%s) - _t)) s later" || fail "own.test stays: $(kc zonestatus own.test)"

echo "== D: whatever ends, and whenever"
SMALL=$(echo "$ZONES" | sed 's/large.test//')
v=10
for r in 1 2 3 4 5 6 7 8 9 10; do
    v=$((v + 1)); at U true; for i in 5 6 7 8; do zone z$i.test $v $r > "$W/z$i.test.zone"; done; large $v > "$W/large.test.zone"
    loop_start "$SMALL"
    kc reload > /dev/null
    sleep "$("$PERL" -e 'printf "%.2f", rand(3)')"
    case $((r % 5)) in
        1) _what="karidns-ctrl of R"; at R true; kill -9 "$(ctrl_pid karidns-ctrl)" ;;
        2) _what="karidns-ctrl of U"; at U true; kill -9 "$(ctrl_pid karidns-ctrl)" ;;
        3) _what="U"; kill9 U; sleep 2; start U || fail "U does not start again" ;;
        4) _what="R stands still for 12 s"; at R true; _p=$(ctrl_pid karidns-ctrl); kill -STOP "$_p"; sleep 12; kill -CONT "$_p" ;;
        0) _what="R"; : > "$RW/loop.stop"; wait "$LOOP" 2>/dev/null; kill9 R; start R || fail "R does not start again: $(tail -5 "$RW/s.log")"; loop_start "$SMALL" ;;
    esac
    if right 100; then _ok=1; else _ok=0; fi
    if loop_end; then [ $_ok = 1 ] && pass "round $r: $_what" || fail "round $r, $_what: $_bad: $(at R serial "$_bad"), U has $(at U serial "$_bad")"; else fail "round $r, $_what: without an answer: $(sort -u "$RW/loop.out" | head -3)"; fi
done
grep -E 'ctrl.feed.(wrong|room|refused)' "$RW/s.log" && fail "R complains" || true

echo "== E: the last replicate goes"
at R rconf ""; kc reload > /dev/null
[ -z "$(www z1.test)" ] && pass "the zones go with it" || fail "z1.test answers: $(www z1.test)"
_i=0; while [ $_i -lt 60 ] && ! { at R kc store -k; } | grep -q '^store.checkpoint.start_running_ms=0$'; do sleep 1; _i=$((_i + 1)); done      # (R has started in the last round: until then no copy is deleted)
sleep 4; stop R; at R rconf "$TAKES"; stop U; start R || fail "R does not start"
[ -z "$(www z1.test)" ] && pass "... and so have the copies" || fail "z1.test is back: $(www z1.test)"

echo "== F: a feed that is larger than the memory of R"
stop R
at U true; HUGE=""; i=0; while [ $i -lt 40 ]; do HUGE="$HUGE \"h$i.huge\";"; i=$((i + 1)); done
"$PERL" -e 'print "\$TTL 300\n\@ SOA ns1 h 1 3600 600 86400 60\n\@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.80\n"; my $t = "x" x 200; print "n$_ TXT \"$t$_\"\n" for 1 .. 40000' > "$W/huge.zone"
{ common "zone-store none;"; echo "publish-feed \"huge\" { peers { \"rep\"; }; zones { $HUGE }; }; publish-feed \"small\" { peers { \"rep\"; }; zones { \"z5.test\"; \"z6.test\"; }; };"
  for z in $ZONES; do echo "zone \"$z\" { type master; file \"$W/$z.zone\"; };"; done; for z in $(echo "$HUGE" | tr -d '";'); do echo "zone \"$z\" { type master; file \"$W/huge.zone\"; };"; done; } > "$W/s.conf"
start U && ctrl_ready 'has its first complete set' 60 2 || fail "U does not start: $(tail -3 "$UW/s.log")"
at R rconf "$(echo "$TAKES" | sed 's/"all"/"huge"/') $(echo "$TAKES" | sed 's/"all"/"small"/')"
sed -i '' 's/zone-store "[^"]*"/zone-store none/' "$RW/s.conf"
# what it needs at the start, and 200 MB more; the zones need about twice that
start R || fail "R does not start"
_v=$(ps ax -o vsz,command | awk -v c="$RW/s.conf" 'index($0, c) && !/awk/ { if ($1 > m) m = $1 } END { print m }'); stop R
_k=$KARIDNS; KARIDNS="$RW/limited"; printf '#!/bin/sh\nulimit -v %s\nexec "%s" "$@"\n' "$((_v + 200000))" "$_k" > "$KARIDNS"; chmod 755 "$KARIDNS"
start R || fail "R does not start with a limit: $(tail -5 "$RW/s.log")"
at R true
kari_wait_log "$RW/s.log" 'ctrl.feed.room' 90 && pass "it does not fit, and that is said: $(grep -m1 -o 'ctrl.feed.room.*' "$RW/s.log" | cut -c1-120)" || fail "no word of the memory: $(tail -3 "$RW/s.log")"
loop_start "z5.test"
at U true; zone z5.test 99 9 > "$W/z5.test.zone"; kc reload z5.test > /dev/null; at R true
_i=0; while [ "$(serial z5.test)" != 99 ] && [ $_i -lt 90 ]; do sleep 0.5; _i=$((_i + 1)); done
[ "$(serial z5.test)" = 99 ] && pass "the other feed goes on" || fail "z5.test: $(serial z5.test)"
sleep 20
loop_end && kari_alive "$RPID" && kc zonestatus z6.test | grep -q "^Feed: 'small'" && pass "and so do the answers and karictl" || fail "$(sort -u "$RW/loop.out" | head -3) $(kc zonestatus z6.test | head -2)"
[ "$(grep -c 'proc.died\|ctrl.link.broken' "$RW/s.log")" = 0 ] && [ "$(grep -c 'ctrl.feed.room' "$RW/s.log")" -le 3 ] && pass "nothing has ended, and the log is short" || fail "log: $(grep 'proc.died\|ctrl.link.broken\|ctrl.feed.room' "$RW/s.log" | cut -c1-160 | head -5)"
KARIDNS=$_k
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]
