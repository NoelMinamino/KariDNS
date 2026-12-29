#!/bin/sh
# run_replicate_ctrl_test.sh - karidns-ctrl takes the zones of a feed from another server, with real processes (0.8 B3; docs/kdctl1-spec.md 13.5, 14.11).  The upstream is a real server; in place
# of the server that takes the zones is tests/ctrl_sub_server.c, which starts karidns-ctrl, hashes every zone, and ends when a rule of the connection is broken.  karidns-ctrl is the one of the
# tests: a call that its sandbox refuses is a crash.  What an id has to be says `karicheck zone --content-id`, which shares no process with the server.
#   A  the server is started before its key is enrolled, and has the zones as soon as it is; changes, a zone that goes, new sockets
#   B  a bad path (tests/lib/udp_bad_path.pl): loss, duplicates, reordering, delay
#   C  karidns-ctrl here, karidns-ctrl there, the whole upstream and the path end or stop, at any moment, while zones change: no zone goes that shall stay, none is there in part, none that has
#      gone comes back, and in the end everything is right
# SKIP (exit 0, with the reason) without FreeBSD, root or an OpenSSL with ML-KEM.  About 200 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; CTRLTEST="${CTRLTEST:-$ROOT/karidns-ctrl-test}"; SUBSERVER="${SUBSERVER:-$ROOT/ctrl_sub_server}"
ctrl_need
[ -x "$CTRLTEST" ] && [ -x "$SUBSERVER" ] || kari_make -C "$ROOT" karidns-ctrl-test ctrl_sub_server > /dev/null || exit 1
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
FAILS=0; CHECKS=0; PATHPID=""; RPID=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
rpid() { pgrep -f "^$W/ctrl_sub_server "; }
path_end() { [ -n "$PATHPID" ] && { kill -CONT "$PATHPID"; kill "$PATHPID"; wait "$PATHPID"; } 2>/dev/null; PATHPID=""; }
# (su does not hand on a signal; the program ends with it all the same)
replica_end() {
    [ -n "$RPID" ] && { _p=$(rpid); kill -TERM "$_p"; wait "$RPID"; } 2>/dev/null; RPID=""
    _i=0; while [ -n "$(rpid)" ] && [ $_i -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done
    [ -z "$(rpid)" ] || fail "the replica does not end"
}
trap 'replica_end; path_end; [ $FAILS -eq 0 ] || { echo "--- the replica (tail)"; tail -40 "$W/r.out"; tail -20 "$W/r.err"; }; ctrl_cleanup' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
BP=$(kari_port 3 16913)
mkdir "$W/rep"; chown nobody "$W/rep"; chmod 755 "$W/rep"
cp "$CTRLTEST" "$W/karidns-ctrl-test"; cp "$SUBSERVER" "$W/ctrl_sub_server"; chmod 755 "$W/karidns-ctrl-test" "$W/ctrl_sub_server"

N=40
zone() { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.%s\n' "$1" "$2" "${3:-80}"; }
large() { zone large.test "$1"; "$PERL" -e 'my $s = $ARGV[0] * 7919 + 1; for my $i (1..60000) { my $t = ""; for (1..8) { $s = ($s * 1103515245 + 12345) & 0x7fffffff; $t .= sprintf "%08x", $s } printf "n%d TXT \"%s\"\n", $i, $t }' "$1"; }
conf() {
    { cat <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; zone-store none;
  remote-control {
    listen-on port $CP { 127.0.0.1; };
    permissions-ceiling { read; bulk-get; };
    user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx";
    bulk-rate-limit 100M;
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
publish-feed "all" { peers { "rep"; }; };
EOC
      for z in $ZONES; do echo "zone \"$z\" { type master; file \"$W/$z.zone\"; };"; done; } > "$W/s.conf"
}
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
ZONES=large.test; large 1 > "$W/large.test.zone"
i=0; while [ $i -lt $N ]; do ZONES="$ZONES z$i.test"; zone z$i.test 1 > "$W/z$i.test.zone"; i=$((i + 1)); done
conf

# what the replica should have: a line "NAME. ID" for each zone, sorted
wanted() { for z in $ZONES; do "$KARICHECK" zone --content-id "$z" "$W/s.conf" 2>/dev/null | sed -n "s/^\[CONTENT-ID\] \([0-9a-f]*\) .*/$z. \1/p"; done | sort; }
held() { grep -v '^manifest' "$W/rep/zones.all" 2>/dev/null | sort; }
# until the replica has exactly these, at most $1 seconds
right() {
    wanted > "$W/wanted"; _i=0
    while held > "$W/held"; ! cmp -s "$W/wanted" "$W/held" && [ $_i -lt $(($1 * 5)) ]; do sleep 0.2; _i=$((_i + 1)); done
    cmp -s "$W/wanted" "$W/held"
}
why() { diff "$W/wanted" "$W/held" | head -4 | cut -c1-100; tail -3 "$W/r.out"; }
# the replica, by way of this port
replica() { su -m nobody -c "exec '$W/ctrl_sub_server' '$W/cl/rep' '$W/karidns-ctrl-test' '$W/rep/zones' all 'ns1=127.0.0.1#$1'" > "$W/r.out" 2> "$W/r.err" & RPID=$!; }
rctrl() { pgrep -P "$(rpid)" -x karidns-ctrl-test | head -1; }
ups_ready() { ctrl_ready 'has its first complete set' 40 "${1:-1}"; }
alive() { kari_alive "$RPID" || { fail "the replica has ended: $(tail -2 "$W/r.err")"; exit 1; }; }

ctrl_start && ups_ready || { fail "the upstream does not start: $(tail -5 "$W/s.log")"; exit 1; }

echo "== A: a key that comes later, changes, new sockets"
mkdir "$W/cl/rep"; chown nobody "$W/cl/rep"; chmod 700 "$W/cl/rep"
replica "$CP"
kari_wait_log "$W/r.out" '^all link 0 0 there is no client.key' 20 && pass "without a key: the reason is said" || fail "without a key: $(tail -3 "$W/r.out")"
ctrl_peer rep rep read,bulk-get || { fail "no enrollment"; exit 1; }
_t=$(date +%s); right 70 && pass "$((N + 1)) zones $(($(date +%s) - _t)) s after the enrollment, each with the id of karicheck, and no new start" || fail "zones: $(why)"
[ "$(grep -c '^start' "$W/r.out")" = 1 ] || fail "karidns-ctrl was started again: $(grep -A1 '^end' "$W/r.out" | head -3)"
zone z1.test 2 81 > "$W/z1.test.zone"; zone z2.test 1 82 > "$W/z2.test.zone"; large 2 > "$W/large.test.zone"
ZONES="$ZONES new.test"; zone new.test 5 > "$W/new.test.zone"; conf; kc reload > /dev/null
right 30 && pass "changes, one with the same serial, and a new zone" || fail "changes: $(why)"
ZONES=$(echo "$ZONES" | sed 's/ z3.test//'); conf; kc reconfig > /dev/null
right 20 && grep -q '^all gone 1$' "$W/r.out" && pass "a zone that has left the feed" || fail "a zone that goes: $(why)"
kill -USR1 "$(rpid)"; sleep 1; zone z5.test 3 > "$W/z5.test.zone"; kc reload z5.test > /dev/null
right 20 && pass "over new sockets" || fail "new sockets: $(why)"
# the upstream takes no zones itself: its karidns-ctrl hears that at the start, and goes on without a word
[ "$(grep -c 'ready: remote control on' "$W/s.log")" = 1 ] && ! grep -Eq 'has closed its connection|ctrl.link' "$W/s.log" && pass "a server that takes no zones: its karidns-ctrl was started once" || fail "the upstream: $(grep -E 'ready: remote|closed its|ctrl.link' "$W/s.log" | head -4)"
grep -Eq '^(all (wrong|broke|cut)|end)' "$W/r.out" && fail "$(grep -E '^(all (wrong|broke|cut)|end)' "$W/r.out" | head -3)"
# the connection to the server here ends, or a rule of it is broken: karidns-ctrl ends (84), and the next one goes on
for _w in "is closed" "is broken"; do
    _n=$(grep -c '^end 84$' "$W/r.out"); kill -USR2 "$(rpid)"; zone z6.test $((_n + 7)) > "$W/z6.test.zone"; kc reload z6.test > /dev/null
    kari_wait_log "$W/r.out" '^end 84$' 10 $((_n + 1)) && right 30 && ! grep -q '^all gone 4' "$W/r.out" && pass "the connection to the server $_w: a new start, and every zone" || fail "the connection $_w: $(why)"
done
[ "$(grep -c 'ctrl.link.broken' "$W/r.err")" = 1 ] && pass "... and the reason is said for the broken one" || fail "ctrl.link.broken: $(tail -3 "$W/r.err")"
alive

echo "== B: a bad path"
replica_end
"$PERL" "$DIR/lib/udp_bad_path.pl" "$BP" "$CP" loss=5 dup=2 reorder=5 delay=10 > "$W/path.out" 2>&1 & PATHPID=$!
kari_wait_log "$W/path.out" ready 10 || fail "the bad path does not start: $(cat "$W/path.out")"
replica "$BP"
_t=$(date +%s); right 90 && pass "5 % loss: every zone after $(($(date +%s) - _t)) s" || fail "bad path: $(why)"
alive

echo "== C: whatever ends, and whenever"
v=10
for r in 1 2 3 4 5 6 7 8 9 10 11 12; do
    v=$((v + 1)); for i in 5 6 7 8; do zone z$i.test $v $r > "$W/z$i.test.zone"; done; large $v > "$W/large.test.zone"
    held > "$W/before"; _k=$(grep -c '^all zone' "$W/r.out"); _n=$(grep -c 'has its first complete set' "$W/s.log")
    kc reload > /dev/null
    # some of it has begun, or not yet
    sleep "$("$PERL" -e 'printf "%.2f", rand(4)')"
    case $((r % 4)) in
        1) _what="karidns-ctrl here"; kill -9 "$(rctrl)" ;;
        2) _what="karidns-ctrl there"; kill -9 "$(ctrl_pid karidns-ctrl)" ;;
        3) _what="the path, for 20 s"; kill -STOP "$PATHPID"; sleep 20; kill -CONT "$PATHPID" ;;
        0) _what="the upstream"; kari_kill_tree "$PID"; wait "$PID" 2>/dev/null; sleep 2; ctrl_start || fail "the upstream does not start again" ;;
    esac
    alive; held > "$W/now"
    [ "$(cut -d' ' -f1 "$W/before")" = "$(cut -d' ' -f1 "$W/now")" ] || fail "round $r, $_what: zones are missing: $(diff "$W/before" "$W/now" | cut -c1-60 | head -3)"
    if right 90; then pass "round $r: $_what ($(($(grep -c '^all zone' "$W/r.out") - _k)) zones came)"; else fail "round $r, $_what: $(why)"; fi
done
[ "$(grep -c '^all gone' "$W/r.out")" = 0 ] && pass "no zone has gone in all of this" || fail "zones have gone: $(grep '^all gone' "$W/r.out")"
grep -q '^all wrong' "$W/r.out" && fail "a zone that is not what its id says: $(grep '^all wrong' "$W/r.out" | head -2)"
_e=$(grep -c '^end -9$' "$W/r.out"); [ "$_e" = 3 ] && [ "$(grep -c '^end' "$W/r.out")" = 3 ] && pass "karidns-ctrl has ended three times, by its kills" || fail "ends: $(grep '^end' "$W/r.out" | sort | uniq -c)"
# a zone that has left while nobody could hear of it does not come back
kill -STOP "$PATHPID"; ZONES=$(echo "$ZONES" | sed 's/ z9.test//'); conf; kc reconfig > /dev/null; kill -9 "$(rctrl)"; sleep 2; kill -CONT "$PATHPID"
right 90 && ! grep -q '^z9' "$W/held" && pass "a zone that left the feed while the path was down" || fail "z9.test: $(why)"
alive
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]
