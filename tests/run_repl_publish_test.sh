#!/bin/sh
# run_repl_publish_test.sh - publish-feed with real processes (0.8 B3; docs/karidns.md "Giving zones to other servers", docs/kdctl1-spec.md 13.5, 14.10).  The peer is
# tests/ctrl_repl_client.c, which hashes everything that comes; what an id has to be says `karicheck zone --content-id`, which shares no process with the server.
#   A  zones of files: the manifest, and every zone whole with the id of karicheck; one with allow-transfer { none; }; one whose file is missing; who may not have a feed
#   B  what changes: a reload of one zone with the same serial, only a setting, a zone that is deleted and made again, a peer that is taken out, a feed that comes with a reload
#   C  karidns-ctrl is killed in the middle of a zone: the server drops what was under way, says everything to the next one, and DNS answers
#   D  karidns-ctrl stops reading in the middle of a zone: 30 s, then its connection ends; DNS and karictl go on meanwhile
# SKIP (exit 0, with the reason) without FreeBSD, root or an OpenSSL with ML-KEM.  About 150 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; REPL="${REPL:-$ROOT/ctrl_repl_client}"
ctrl_need
[ -x "$REPL" ] || kari_make -C "$ROOT" ctrl_repl_client > /dev/null || exit 1
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
FAILS=0; CHECKS=0
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
trap ctrl_cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
cp "$REPL" "$W/ctrl_repl_client"; chmod 755 "$W/ctrl_repl_client"

zone() { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A %s\n' "$1" "$2" "${3:-192.0.2.80}"; }
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
# repl PEER FEED OP...: what the peer says is in $W/repl.out, its status in $RC
repl() { _d=$1; _f=$2; shift 2; as_nobody "exec '$W/ctrl_repl_client' '$W/cl/$_d' ns1 '$_f' ${T:-40} $*" > "$W/repl.out" 2> "$W/repl.err"; RC=$?; }
said() { [ "$RC" = "$1" ] && grep -Eq "$2" "$W/repl.out" && pass "$3" || fail "$3: status $RC, $(head -5 "$W/repl.out" | cut -c1-300) $(head -3 "$W/repl.err")"; }
# the id that karicheck gives the zone with the configuration of the server
want() { "$KARICHECK" zone --content-id "$1" "$W/s.conf" 2>/dev/null | sed -n 's/^\[CONTENT-ID\] \([0-9a-f]*\) .*/\1/p'; }
id_of() { sed -n "s/^$1\. [0-9]* [0-9]* \([0-9a-f]*\)$/\1/p" "$W/repl.out"; }
right() { _w=$(want "$1"); [ -n "$_w" ] && [ "$(id_of "$1")" = "$_w" ]; }
head_id() { repl r1 all head; cat "$W/repl.out"; }
dns_ok() { "$DAG" @127.0.0.1 -p "$P" www.one.test A +short +tries=1 +time=2 2>/dev/null | grep -q '^192.0.2'; }

PEERS='"r1";'; ONE_SET=""; MORE=""; GONE_ZONE="zone \"gone.test\" { type master; file \"$W/gone.zone\"; };"; GONE=$GONE_ZONE
conf() {
    cat > "$W/s.conf" <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; zone-store none;
  remote-control {
    listen-on port $CP { 127.0.0.1; };
    permissions-ceiling { read; bulk-get; };
    user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx";
    bulk-rate-limit 1G;
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
zone "one.test" { type master; file "$W/one.zone"; $ONE_SET };
zone "none.test" { type master; file "$W/none.zone"; allow-transfer { none; }; allow-query { 127.0.0.0/8; }; };
zone "missing.test" { type master; file "$W/missing.zone"; };
zone "big.test" { type master; file "$W/big.zone"; };
$GONE
zone "copied.test" { type secondary; masters { 192.0.2.99; }; };
publish-feed "all" { peers { $PEERS }; };
publish-feed "some" { peers { "r2"; }; zones { "one.test"; }; };
$MORE
EOC
}
zone one.test 1 > "$W/one.zone"; zone none.test 7 > "$W/none.zone"; zone gone.test 3 > "$W/gone.zone"
# 30 MB of records that do not pack well
{ zone big.test 1; "$PERL" -e 'my $s = 12345; for my $i (1..300000) { my $t = ""; for (1..8) { $s = ($s * 1103515245 + 12345) & 0x7fffffff; $t .= sprintf "%08x", $s } printf "n%d TXT \"%s\"\n", $i, $t }'; } > "$W/big.zone"
conf
"$KARICHECK" conf "$W/s.conf" > "$W/kc.out" 2>&1; grep -q 'publish-feed' "$W/kc.out" && fail "karicheck conf: $(grep publish-feed "$W/kc.out")"
ctrl_start || { fail "the server does not start: $(tail -5 "$W/s.log")"; exit 1; }
ctrl_peer r1 r1 read,bulk-get && ctrl_peer r2 r2 read,bulk-get && ctrl_peer ro ro read || { fail "no peers"; exit 1; }

echo "== A: zones of files"
repl r1 all fetch
[ "$RC" = 0 ] && right one.test && right none.test && right gone.test && right big.test && pass "four zones have come, each with the id of karicheck ($(cat "$W/repl.err"))" || fail "fetch: status $RC, $(cut -c1-200 "$W/repl.out") $(head -3 "$W/repl.err")"
_ids=$(sort "$W/repl.out")
repl r1 all list; said 0 '^missing\.test\. unavailable$' "a zone whose file is missing is in the manifest, unavailable"
[ "$(grep -v unavailable "$W/repl.out" | sort)" = "$_ids" ] && pass "the manifest says the same serials, sizes and ids" || fail "the manifest is another one: $(cut -c1-200 "$W/repl.out")"
grep -q '^copied' "$W/repl.out" && fail "a secondary is in the feed" || pass "a secondary is not in the feed"
repl r2 some list; said 0 '^one\.test\. 1 ' "a feed with a list of zones"; [ "$(wc -l < "$W/repl.out")" -eq 1 ] || fail "more than one zone: $(cut -c1-200 "$W/repl.out")"
repl r2 all head; said 1 '^status 5$' "the feed of others: NOT_FOUND"
repl r2 nosuch head; said 1 '^status 5$' "... and so is one that does not exist"
repl ro all head; said 1 '^status 2$' "a peer without the right: DENIED"
_h=$(head_id); repl r1 all object 1 "$_h"; said 0 'octets$' "the root of the manifest"
repl r2 some object 1 "$_h"; said 1 'refused.*status 5$' "... which another peer does not get"
grep -q "\[CTRL\] feed 'all' has its first complete set: 5 zones, 1 of them unavailable; 1 of them has an allow-query of its own, which does not go with it" "$W/s.log" && pass "the log says that the feed is complete" || fail "the log: $(grep feed "$W/s.log")"

echo "== B: what changes"
_h=$(head_id); zone one.test 1 192.0.2.81 > "$W/one.zone"
(T=30 repl r1 all head "$_h" 20000; cp "$W/repl.out" "$W/head.out") & _x=$!
sleep 1; kc reload one.test > /dev/null; wait $_x
grep -Eq '^[0-9a-f]{96}$' "$W/head.out" && ! grep -q "$_h" "$W/head.out" && pass "a REPL_HEAD that waited hears of the change" || fail "head: $(cat "$W/head.out")"
repl r1 all changes "$_h"; said 0 '^one\.test\. 1 ' "the change: one zone, the same serial"; [ "$(wc -l < "$W/repl.out")" -eq 2 ] || fail "changes: $(cut -c1-200 "$W/repl.out")"
repl r1 all fetch one.test; right one.test && pass "... and the zone as it is now" || fail "one.test: $(cat "$W/repl.out")"
# next ID: the manifest that comes after this one, in $_n
next() { repl r1 all head "$1" 15000; _n=$(cat "$W/repl.out"); [ "$_n" != "$1" ] && [ "$RC" = 0 ]; }
_h=$(head_id); ONE_SET='allow-transfer { 192.0.2.7; };'; conf; kc reconfig > /dev/null
next "$_h" && repl r1 all fetch one.test && right one.test && pass "only a setting has changed: another id, that of karicheck" || fail "a setting: $(cut -c1-200 "$W/repl.out")"
_h=$(head_id); GONE=""; conf; kc reconfig > /dev/null; next "$_h"; repl r1 all changes "$_h"; said 0 '^gone\.test\. gone$' "a zone that is deleted"
_h=$(head_id); GONE=$GONE_ZONE; conf; kc reconfig > /dev/null; next "$_h"; repl r1 all fetch gone.test; right gone.test && pass "... and is there again" || fail "gone.test: $(cat "$W/repl.out")"
repl r1 all changes "$(printf '%096d' 0)"; said 1 '^status 7$' "changes since a manifest that nobody knows: PRECONDITION"
PEERS='"r2";'; MORE='publish-feed "late" { peers { "r1"; }; zones { "none.test"; }; };'; conf; kc reconfig > /dev/null
_i=0; while repl r1 late head; ! grep -Eq '^[0-9a-f]{96}$' "$W/repl.out" && [ $_i -lt 50 ]; do sleep 0.2; _i=$((_i + 1)); done
repl r1 late fetch; right none.test && pass "a feed that comes with a reload" || fail "late: $(cat "$W/repl.out")"
repl r1 all head; said 1 '^status 5$' "a peer that was taken out of a feed"
PEERS='"r1";'; MORE=""; conf; kc reconfig > /dev/null

spooled() { ls -l "$W/state/spool" 2>/dev/null | awk '{ n += $5 } END { print n + 0 }'; }
# The batch of big.test is being made: some of it is in the spool, and not all.  Another version of the zone each time, so that it is not there already
half_made() {
    { zone big.test "$1"; tail -n +7 "$W/big.zone"; } > "$W/big.new"; mv "$W/big.new" "$W/big.zone"; kc reload big.test > /dev/null
    _i=0; while repl r1 all list; ! grep -q "^big.test. $1 " "$W/repl.out" && [ $_i -lt 100 ]; do sleep 0.2; _i=$((_i + 1)); done
    (T=60 repl r1 all fetch big.test; echo "$RC $(head -1 "$W/repl.out")" > "$W/half.out") & _x=$!
    _s=$(spooled); _i=0; while [ $(($(spooled) - _s)) -lt 500000 ] && [ $_i -lt 2000 ]; do sleep 0.01; _i=$((_i + 1)); done
    [ $_i -lt 2000 ] || fail "nothing of the batch comes into the spool"
}
again() {   # a new karidns-ctrl has everything
    ctrl_ready 'ready: remote control on' 40 "$1" || fail "karidns-ctrl was not started again: $(tail -5 "$W/s.log")"
    repl r1 all fetch; [ "$RC" = 0 ] && right one.test && right big.test && pass "the next karidns-ctrl has every zone, with the right ids" || fail "after the restart: status $RC $(cut -c1-200 "$W/repl.out")"
}
echo "== C: karidns-ctrl is killed in the middle of a zone"
_n0=$(grep -c 'ready: remote control on' "$W/s.log")
half_made 2; kill -9 "$(ctrl_pid karidns-ctrl)"; dns_ok && pass "DNS answers" || fail "DNS after the kill"
wait $_x; grep -q '^0' "$W/half.out" && fail "the zone was there before the kill: $(cat "$W/half.out")" || pass "the peer gets no half zone: $(cat "$W/half.out")"
again $((_n0 + 1)); [ "$(ls "$W/state/spool" | wc -l)" -le 3 ] && pass "the spool of the old one is empty" || fail "spool: $(ls -l "$W/state/spool")"

echo "== D: karidns-ctrl stops reading in the middle of a zone"
half_made 3; _c=$(ctrl_pid karidns-ctrl); kill -STOP "$_c"; _t=$(date +%s); _ok=0
_i=0; while [ $_i -lt 10 ]; do dns_ok && kc status > /dev/null && _ok=$((_ok + 1)); _i=$((_i + 1)); sleep 0.5; done
[ $_ok = 10 ] && pass "DNS and karictl answer meanwhile" || fail "$_ok of 10 answers"
kari_wait_log "$W/s.log" 'has taken nothing of a zone for 30 s' 40 && _t=$(($(date +%s) - _t)) && [ $_t -ge 28 ] && pass "its connection ends after $_t s" || fail "no end after 40 s: $(tail -3 "$W/s.log")"
kill -CONT "$_c"; wait $_x; again $((_n0 + 2))
[ "$(grep -c 'first complete set' "$W/s.log")" -eq 3 ] || fail "a feed is complete for the first time more than once: $(grep feed "$W/s.log")"
grep -q 'ctrl.feed.incomplete' "$W/s.log" && fail "$(grep ctrl.feed.incomplete "$W/s.log")"
kari_alive "$PID" && dns_ok || fail "the server"
ctrl_stop || fail "the server does not end"
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]
