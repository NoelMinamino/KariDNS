#!/bin/sh
# run_replicate_dead_origin_test.sh - the origin of a feed dies while a server catches up with it by steps (0.8 B3; docs/kdctl1-spec.md 13.5 "Which manifest may be taken"): three real servers, O gives
# 4000 zones, M takes them and gives them on, L takes them from O first and from M second.
#   1  karidns-ctrl of L stands still while 3000 zones change, and goes on; O is killed (-9) when L has some of them.  M has them all, and has heard of O before L did for the last time: L gets the rest there
#   2  O is back, and the same once more; now L is killed too, and starts from its copies
#   3  1500 zones are taken out at O by five reloads and come back by one.  M has not heard of the way back when O dies, but of what came after it: L goes on at M, and answers for every zone all the time
#   4  O dies when L has everything and has heard of it later than M; L starts again: M has the same list, and L goes on there, although what M knows is older
# SKIP (exit 0, with the reason) without FreeBSD, root, perl or an OpenSSL with ML-KEM.  About 480 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"
ctrl_need
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
at() { eval "W=\$W_$1; P=\$P_$1; CP=\$CP_$1; PID=\$PID_$1"; shift; "$@"; }
_n=0
for s in O M L; do
    ctrl_setup; P=$(kari_port $((_n * 2 + 1)) $((16911 + _n * 2))); CP=$(kari_port $((_n * 2 + 2)) $((16912 + _n * 2))); _n=$((_n + 1))
    eval "W_$s=\$W; P_$s=\$P; CP_$s=\$CP; PID_$s=''"
done
trap 'for s in O M L; do at $s ctrl_cleanup; done' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

common() {
    cat <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; zone-store $1;
  remote-control { listen-on port $CP { 127.0.0.1; }; permissions-ceiling { read; bulk-get; }; user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx"; }; };
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
EOC
}
start() { at "$1" ctrl_start; _r=$?; eval "PID_$1=\$PID"; [ $_r = 0 ] || { fail "$1 does not start: $(tail -5 "$W/s.log")"; exit 1; }; }
kill9() { at "$1" true; kari_kill_tree "$PID"; wait "$PID" 2>/dev/null; kari_kill_conf "$W/s.conf"; eval "PID_$1=''"; }
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
status() { at "$1" kc replstatus | cut -c1-300; }

N=4000; CHANGED=3000; NAME=a-somewhat-longer-name.test       # (the names are so long that an answer has some 600 changes)
# the files of the zones $1 to $2 with the serial $3
files() {
    "$PERL" -e 'my ($d, $a, $b, $s) = @ARGV; for my $i ($a .. $b) { my $n = sprintf "%s/z%04d.zone", $d, $i; open my $f, ">", "$n.new" or die; chmod 0644, $f;
        printf $f "\$TTL 300\n\@ SOA ns1 h %d 3600 600 86400 60\n\@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.%d\n", $s, $s; close $f; rename "$n.new", $n }' "$W_O" "$1" "$2" "$3"
}
# of the first $2 zones: how many has server $1 with the serial $3, and how many does it not answer
count() {
    at "$1" true
    "$PERL" -MIO::Socket::INET -e 'my ($port, $n, $want, $name) = @ARGV; my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port, Proto => "udp") or die; my ($ok, $no) = (0, 0);
        for my $i (0 .. $n - 1) {
            my ($q, $a) = (pack("n6", $i, 0, 1, 0, 0, 0) . join("", map { pack "C/a*", $_ } sprintf("z%04d", $i), split /\./, $name) . "\0" . pack("n2", 6, 1), "");
            for (1 .. 3) { $s->send($q); my $r = ""; vec($r, fileno($s), 1) = 1; next unless select($r, undef, undef, 1); $s->recv($a, 4096); last if length($a) > 12 && unpack("n", $a) == $i }
            if (length($a) < 40 || !unpack("n", substr($a, 6, 2))) { $no++; next }
            $ok++ if index($a, pack("N2", $want, 3600)) > 0;
        } print "$ok $no\n"' "$P" "$2" "$3" "$NAME"
}
# until server $1 has $5 of the first $3 zones with the serial $4, and answers all; at most $2 seconds
comes() { _until=$(($(date +%s) + $2)); while :; do _is=$(count "$1" "$3" "$4"); [ "$_is" = "$5 0" ] && return 0; [ "$(date +%s)" -lt $_until ] || { echo "  ($1: $_is)"; return 1; }; sleep 1; done; }

# O has the zones $1 to $2
zones() {
    at O true; { common none; echo 'publish-feed "all" { peers { "m"; "l"; }; };'; "$PERL" -e 'printf "zone \"z%04d.%s\" { type master; file \"%s/z%04d.zone\"; };\n", $_, $ARGV[2], $ARGV[3], $_ for $ARGV[0] .. $ARGV[1]' "$1" "$2" "$NAME" "$W"; } > "$W/s.conf"
}
files 0 $N 1; zones 0 $((N - 1))
at M true; { common "\"$W/store\""; echo "replicate \"all\" { upstreams { \"o\" 127.0.0.1 port $CP_O; }; };"; echo 'publish-feed "all" { peers { "l"; }; replicated "all"; };'; } > "$W/s.conf"
at L true; { common "\"$W/store\""; echo "replicate \"all\" { upstreams { \"o\" 127.0.0.1 port $CP_O; \"m\" 127.0.0.1 port $CP_M; }; };"; } > "$W/s.conf"
start O; start M
for pair in "O M m o" "O L l o" "M L l m"; do
    set -- $pair
    at "$2" true; _w=$W
    su -m "$CU" -c "'$_w/karidns-ctrl' keygen --state-dir '$_w/state' --name $3" > "$_w/keygen.out" 2>&1; _f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$_w/keygen.out")
    [ -n "$_f" ] && echo "$_f" > "$_w/fpr"; _f=$(cat "$_w/fpr")
    at "$1" ctrl_code --name "$3" --allow read,bulk-get --expect-fingerprint "$_f" || { fail "no code of $1: $(cat "$W/enroll.out")"; exit 1; }
    echo "$CODE" | su -m "$CU" -c "'$_w/karidns-ctrl' enroll --state-dir '$_w/state' --server 127.0.0.1:$CP --name $4 --timeout 20" > "$_w/client.out" 2>&1 || { fail "$2 at $1: $(cat "$_w/client.out")"; exit 1; }
    wait "$EPID"; EPID=""
done
start L
comes M 120 $N 1 $N && comes L 120 $N 1 $N && pass "M and L have the $N zones of O" || { fail "not all zones: $(status L) / $(status M)"; exit 1; }

# until L and M have heard of O once more (that is every 30 s), 40 s at most
age() { status "$1" | sed -n 's/^take .* confirmed \([0-9]*\) s ago.*/\1/p'; }
heard() {
    _l=$(age L); _m=$(age M); _hl=no; _hm=no; _until=$(($(date +%s) + 40))
    while [ $_hl$_hm != yesyes ] && [ "$(date +%s)" -lt $_until ]; do
        sleep 1; _a=$(age L); [ "${_a:-0}" -lt "${_l:-0}" ] && _hl=yes; _l=$_a; _a=$(age M); [ "${_a:-0}" -lt "${_m:-0}" ] && _hm=yes; _m=$_a
    done
}

# $CHANGED zones get the serial $1 while karidns-ctrl of L stands still; O dies when L has some of them
dies() {
    heard
    LC=$(at L ctrl_pid karidns-ctrl); kill -STOP "$LC"
    _g=0; while [ $_g -lt $CHANGED ]; do files $_g $((_g + 599)) "$1"; at O kc reload > /dev/null || fail "O does not reload"; _g=$((_g + 600)); sleep 1.5; done
    comes M 60 $CHANGED "$1" $CHANGED || { fail "M does not get them: $(status M)"; exit 1; }
    sleep 3
    kill -CONT "$LC"
    _i=0; while [ "$(count L 700 "$1")" = "0 0" ] && [ $_i -lt 200 ]; do sleep 0.1; _i=$((_i + 1)); done
    kill9 O; HAS=$(count L $CHANGED "$1"); HAS=${HAS% *}
    echo "O is killed, L has $HAS of $CHANGED"
    [ "$HAS" -gt 0 ] && [ "$HAS" -lt $CHANGED ] || echo "  (that was not in the middle: this run shows less)"
}

echo "== 1: O dies while L catches up"
dies 2
comes L 150 $CHANGED 2 $CHANGED && pass "L has all of them, from M" || fail "L stays behind: $(status L)"
comes L 1 $N 1 $((N - CHANGED)) && pass "and the others as before" || fail "zones are missing, or not as before"

echo "== 2: O is back, and dies once more, and so does L"
start O; files 0 0 3; at O kc reload > /dev/null
comes L 200 1 3 1 && comes M 60 1 3 1 && pass "changes of O come again" || fail "O is back, and L has nothing from it: $(status L)"
dies 4
kill9 L; start L
comes L 150 $CHANGED 4 $CHANGED && pass "L has all of them from M, after a start from its copies" || fail "L stays behind: $(status L)"

echo "== 3: zones go and come back at O, and M has seen only the one half of that"
start O; files 0 0 5; at O kc reload > /dev/null
comes L 200 1 5 1 && comes M 60 1 5 1 || fail "O is back, and L or M has nothing from it: $(status L) / $(status M)"
heard
for g in 300 600 900 1200 1500; do zones $g $((N - 1)); at O kc reconfig > /dev/null || fail "O does not take its configuration"; sleep 2; done
gone() { _until=$(($(date +%s) + $2)); while [ "$(count "$1" 1500 4)" != "$3" ]; do [ "$(date +%s)" -lt $_until ] || { echo "  ($1: $(count "$1" 1500 4))"; return 1; }; sleep 1; done; }
gone M 60 "0 1500" && gone L 60 "0 1500" || fail "the zones that O has no more are still there"
MC=$(at M ctrl_pid karidns-ctrl); kill -STOP "$MC"
zones 0 $((N - 1)); at O kc reconfig > /dev/null
gone L 60 "1499 0" && [ "$(count M 1500 4)" = "0 1500" ] && pass "1500 zones have gone, and are back at L and not at M" || fail "they are not back, or M has heard of it"
sleep 8
LC=$(at L ctrl_pid karidns-ctrl); kill -STOP "$LC"
zones 0 $N; at O kc reconfig > /dev/null; sleep 3; kill -CONT "$MC"
gone M 90 "1499 0" || fail "M does not go on: $(status M)"
kill9 O; kill -CONT "$LC"
LEAST=1500; _until=$(($(date +%s) + 120)); NEW=no
while [ "$(date +%s)" -lt $_until ]; do
    _is=$(count L 1500 4); _is=$((1500 - ${_is#* })); [ $_is -ge $LEAST ] || LEAST=$_is
    [ $NEW = no ] && [ "$(at L kc zonestatus "z$N.$NAME" | grep -c "^Feed:")" = 1 ] && NEW=yes && _until=$(($(date +%s) + 10))
done
[ $NEW = yes ] && pass "L goes on at M: it has the zone that came last" || fail "L does not go on at M: $(status L)"
[ $LEAST = 1500 ] && pass "and it has answered for every zone all the time" || fail "L answered only for $LEAST of 1500 zones in between"

echo "== 4: L starts again beside M, which has heard of O earlier"
start O; files 0 0 6; at O kc reload > /dev/null
comes L 200 1 6 1 && comes M 60 1 6 1 || fail "O is back, and L or M has nothing from it: $(status L) / $(status M)"
heard
LC=$(at L ctrl_pid karidns-ctrl); kill -STOP "$LC"
files 0 0 7; at O kc reload > /dev/null; comes M 60 1 7 1 || fail "M does not get it: $(status M)"
sleep 10; kill -CONT "$LC"
comes L 60 1 7 1 || fail "L does not get it: $(status L)"
sleep 4                                        # (it is in the store)
echo "  L has heard of O $(age L) s ago, M $(age M) s ago"
kill9 O; kill9 L; start L
_until=$(($(date +%s) + 100)); while :; do
    case "$(status L)" in *"from m (2 of 2), $((N + 1)) zones"*) pass "L goes on at M"; break ;; esac
    [ "$(date +%s)" -lt $_until ] || { fail "L has no list, although M has the one that it had: $(status L)"; break; }; sleep 1
done
[ $FAILS = 0 ]
