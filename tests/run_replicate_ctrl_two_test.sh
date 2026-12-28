#!/bin/sh
# run_replicate_ctrl_two_test.sh - karidns-ctrl takes two feeds from two servers that do not have the same, with real processes (0.8 B3; docs/kdctl1-spec.md 14.11, "The upstream in use").
# As tests/run_replicate_ctrl_test.sh: the upstreams are real servers, and tests/ctrl_sub_server.c is in place of the server that takes the zones.  Feed "all" is taken from ns1, and from ns2
# if ns1 is of no use; feed "few" the other way round.  The zones of the two servers differ, so that every state says from where it is.
#   A  ns1 ends and comes back; "few" does not notice
#   B  the file system with the state-dir of ns1 is nearly full: it gives its lists of zones and no zones.  After two minutes ns2 is used, and the reason is said.  (Without tmpfs: left out)
#   C  one of the upstreams or karidns-ctrl here ends, or one stands still, at any moment, while zones change: no zone goes that shall stay, and in the end everything is right
# SKIP (exit 0, with the reason) without FreeBSD, root or an OpenSSL with ML-KEM.  About 400 s.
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
FAILS=0; CHECKS=0; RPID=""; FULL=""; W1=""; W2=""; PID1=""; PID2=""; ME=1
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }

# the functions of lib_ctrl.sh are for one server: this is the one from here on
sel() {
    if [ "$ME" = 1 ]; then PID1=$PID; else PID2=$PID; fi
    ME=$1
    if [ "$ME" = 1 ]; then W=$W1; P=$P1; CP=$CP1; PID=$PID1; else W=$W2; P=$P2; CP=$CP2; PID=$PID2; fi
}
rpid() { pgrep -f "^$W1/ctrl_sub_server "; }
rctrl() { pgrep -P "$(rpid)" -x karidns-ctrl-test | head -1; }
replica_end() {
    [ -n "$RPID" ] && { _p=$(rpid); kill -TERM "$_p"; wait "$RPID"; } 2>/dev/null; RPID=""
    _i=0; while [ -n "$(rpid)" ] && [ $_i -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done
    [ -z "$(rpid)" ] || fail "the replica does not end"
}
cleanup() {
    [ -n "$W1" ] || return
    replica_end
    [ $FAILS -eq 0 ] || { echo "--- the replica (tail)"; grep -v ' fresh$' "$W1/r.out" | tail -40; tail -20 "$W1/r.err"; }
    [ -z "$W2" ] || { sel 2; ctrl_cleanup; }
    sel 1; [ -n "$PID" ] && { kari_kill_tree "$PID"; PID=""; }
    [ -z "$FULL" ] || { _i=0; while ! umount "$FULL" 2>/dev/null && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done; }
    ctrl_cleanup
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

ctrl_setup; W1=$W; P1=$P; CP1=$CP
if mount -t tmpfs -o size=96m tmpfs "$W1/state" 2> "$W1/mount.err"; then FULL=$W1/state; chown "$CU" "$FULL"; chmod 700 "$FULL"; fi
ctrl_setup; W2=$W; P2=$(kari_port 4 16914); CP2=$(kari_port 5 16915)
mkdir "$W1/rep"; chown nobody "$W1/rep"; chmod 755 "$W1/rep"
cp "$CTRLTEST" "$W1/karidns-ctrl-test"; cp "$SUBSERVER" "$W1/ctrl_sub_server"; chmod 755 "$W1/karidns-ctrl-test" "$W1/ctrl_sub_server"

zone() { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.%s\n' "$1" "$2" "$3"; }
large() { zone large.test "$1" "$2"; "$PERL" -e 'my $s = $ARGV[0] * 7919 + 1; for my $i (1..60000) { my $t = ""; for (1..8) { $s = ($s * 1103515245 + 12345) & 0x7fffffff; $t .= sprintf "%08x", $s } printf "n%d TXT \"%s\"\n", $i, $t }' "$1"; }
ALL="large.test"; i=0; while [ $i -lt 20 ]; do ALL="$ALL a$i.test"; i=$((i + 1)); done
FEW="f0.test f1.test f2.test f3.test f4.test"
# the zones that change, with this version, at the server that is selected; www says which one it is
write() { for z in a1.test a2.test f1.test f2.test; do zone $z "$1" "$ME" > "$W/$z.zone"; done; large "$1" "$ME" > "$W/large.test.zone"; }
conf() {
    { cat <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; zone-store none;
  remote-control {
    listen-on port $CP { 127.0.0.1; };
    permissions-ceiling { read; bulk-get; };
    user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx";
    bulk-rate-limit 60M;
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
publish-feed "all" { peers { "rep"; }; zones { $(printf '"%s"; ' $ALL)}; };
publish-feed "few" { peers { "rep"; }; zones { $(printf '"%s"; ' $FEW)}; };
EOC
      for z in $ALL $FEW; do echo "zone \"$z\" { type master; file \"$W/$z.zone\"; };"; done; } > "$W/s.conf"
}
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
change() { v=$((v + 1)); for k in 1 2; do sel $k; write $v; kc reload > /dev/null 2>&1; done; }

# does the replica hold the zones $3 ... of feed $2, and nothing else, as server $1 has them?  At most $4 seconds
wanted() { for z in $1; do "$KARICHECK" zone --content-id "$z" "$W/s.conf" 2>/dev/null | sed -n "s/^\[CONTENT-ID\] \([0-9a-f]*\) .*/$z. \1/p"; done | sort; }
held() { grep -v '^manifest' "$W1/rep/zones.$1" 2>/dev/null | sort; }
right() {
    sel "$1"; if [ "$2" = all ]; then wanted "$ALL" > "$W1/wanted"; else wanted "$FEW" > "$W1/wanted"; fi
    _t=$(date +%s); while held "$2" > "$W1/held"; ! cmp -s "$W1/wanted" "$W1/held"; do [ $(($(date +%s) - _t)) -lt "$3" ] || return 1; sleep 0.2; done
    TOOK=$(($(date +%s) - _t))
}
why() { diff "$W1/wanted" "$W1/held" | head -4 | cut -c1-100; grep ' link ' "$W1/r.out" | tail -3; }
link() { grep "^$1 link" "$W1/r.out" | tail -1 | cut -d' ' -f3-; }
alive() { kari_alive "$RPID" || { fail "the replica has ended: $(tail -2 "$W1/r.err")"; exit 1; }; }

v=1; i=0
for k in 1 2; do
    sel $k; for z in $ALL $FEW; do zone "$z" 1 $k > "$W/$z.zone"; done; write 1; conf
    ctrl_start && ctrl_ready 'has its first complete set' 40 2 || { fail "ns$k does not start: $(tail -5 "$W/s.log")"; exit 1; }
done
sel 1; mkdir "$W1/cl/rep"; chown nobody "$W1/cl/rep"; chmod 700 "$W1/cl/rep"
ctrl_peer rep rep read,bulk-get || { fail "no enrollment at ns1"; exit 1; }
_f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$W1/keygen.out")
sel 2; ctrl_code --name rep --allow read,bulk-get --expect-fingerprint "$_f" || { fail "no code of ns2: $(cat "$W/enroll.out")"; exit 1; }
echo "$CODE" | as_nobody "'$W1/karidns-ctrl' enroll --state-dir '$W1/cl/rep' --server 127.0.0.1:$CP2 --name ns2 --timeout 20" > "$W/client.out" 2>&1 || { fail "no enrollment at ns2: $(cat "$W/client.out")"; exit 1; }
wait "$EPID"; EPID=""
su -m nobody -c "exec '$W1/ctrl_sub_server' '$W1/cl/rep' '$W1/karidns-ctrl-test' '$W1/rep/zones' all,few:10 'ns1=127.0.0.1#$CP1' 'ns2=127.0.0.1#$CP2'" > "$W1/r.out" 2> "$W1/r.err" & RPID=$!

echo "== A: each feed from its first upstream; that one ends, and comes back"
right 1 all 60 && right 2 few 10 && [ "$(link all)" = "0 1 in use" ] && [ "$(link few)" = "0 1 in use" ] && pass "\"all\" is from ns1, \"few\" from ns2" || fail "the begin: $(why)"
sel 1; kari_kill_tree "$PID"; wait "$PID" 2>/dev/null; PID=""
right 2 all 120 && [ "$TOOK" -ge 40 ] && pass "ns1 has ended: \"all\" is as ns2 has it after $TOOK s" || fail "ns1 has ended: $(why)"
grep '^all link 0 0' "$W1/r.out" | grep -q 'no answer' && pass "... and the reason is said" || fail "the reason: $(why)"
sel 1; ctrl_start && right 1 all 150 && pass "ns1 is back: as ns1 has it after $TOOK s" || fail "ns1 is back: $(why)"
[ "$(grep -c '^few link' "$W1/r.out")" = 1 ] && ! grep -q '^few \(gone\|broke\|wrong\)' "$W1/r.out" && pass "\"few\" has not noticed" || fail "few: $(grep '^few' "$W1/r.out" | grep -v fresh | tail -3)"
alive

echo "== B: an upstream that gives its lists, and no zones"
if [ -n "$FULL" ]; then
    dd if=/dev/zero of="$FULL/fill" bs=1m count=48 2>/dev/null; change
    right 2 few 15 && pass "\"few\" is there after $TOOK s" || fail "few: $(why)"
    if right 2 all 170 && [ "$TOOK" -ge 90 ]; then pass "\"all\" is as ns2 has it after $TOOK s"; else fail "the disk of ns1 is full: $(why)"; fi
    grep -q '^all link 0 0 it gives its manifest, but not what is in it: zones: busy$' "$W1/r.out" && pass "... and the reason is said" || fail "the reason: $(why)"
    change; right 2 all 20 && right 2 few 10 && pass "the next change comes from ns2 at once" || fail "the next change: $(why)"
    rm -f "$FULL/fill"
    # what karidns-ctrl knows of its upstreams is gone with it: ns1 is the first one again
    kill -9 "$(rctrl)"; right 1 all 60 && right 2 few 10 && pass "there is room again: a new karidns-ctrl uses ns1" || fail "room again: $(why)"
else
    echo "SKIP: B: $(cat "$W1/mount.err")"
fi
alive

echo "== C: whatever ends, and whenever"
for r in 1 2 3 4 5 6; do
    for f in all few; do held $f | cut -d' ' -f1 > "$W1/before.$f"; done
    change; sleep "$("$PERL" -e 'printf "%.2f", rand(2)')"
    A=1; B=2
    case $r in
        1|5) _what="karidns-ctrl here"; kill -9 "$(rctrl)" ;;
        2) _what="ns2"; sel 2; kari_kill_tree "$PID"; wait "$PID" 2>/dev/null; PID=""; B=1 ;;
        3) _what="ns2 is back, and karidns-ctrl here"; sel 2; ctrl_start || fail "ns2 does not start again"; kill -9 "$(rctrl)" ;;
        4) _what="karidns-ctrl of ns1 stands still for 80 s"; sel 1; _c=$(ctrl_pid karidns-ctrl); kill -STOP "$_c"; sleep 80; kill -CONT "$_c" ;;
        6) _what="karidns-ctrl of both"; for k in 1 2; do sel $k; kill -9 "$(ctrl_pid karidns-ctrl)"; done ;;
    esac
    alive
    for f in all few; do
        held $f | cut -d' ' -f1 > "$W1/now"; cmp -s "$W1/before.$f" "$W1/now" || fail "round $r, $_what: zones of \"$f\" are missing: $(diff "$W1/before.$f" "$W1/now" | head -3)"
    done
    right $A all 200 && _a=$TOOK && right $B few 200 && pass "round $r: $_what (\"all\" from ns$A after $_a s, \"few\" from ns$B after $TOOK s)" || fail "round $r, $_what: $(why)"
done
grep -Eq '^(all|few) (gone|wrong)' "$W1/r.out" && fail "$(grep -E '^(all|few) (gone|wrong)' "$W1/r.out" | head -3)" || pass "no zone has gone in all of this, and none was wrong"
[ "$(grep -c '^end' "$W1/r.out")" = "$(grep -c '^end -9$' "$W1/r.out")" ] && ! grep -q "ctrl.link.broken" "$W1/r.err" && pass "karidns-ctrl has ended by its kills only" || fail "ends: $(grep '^end' "$W1/r.out" | sort | uniq -c); $(tail -3 "$W1/r.err")"
alive
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]
