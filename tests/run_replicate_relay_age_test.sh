#!/bin/sh
# run_replicate_relay_age_test.sh - how old the zones of a feed are behind a relay (0.8 B3; docs/kdctl1-spec.md 13.5 "The age"): three real servers, O gives, M takes and gives on, L takes from M.
# The time of a zone ("Last-refresh" of karictl zonestatus) is the last moment when O was known to have this version.  O ends at a moment that is written down, and after that no server may show a later
# one, whatever happens:
#   1  L was away, and takes a new zone and a new version from M when O is gone already
#   2  M ends (kill -9) and starts again: it answers from its copies, has no list for L until it hears of O, and nobody deletes anything
#   3  L ends and starts again
#   4  O is back: the times of all zones go on, at M and at L
# SKIP (exit 0, with the reason) without FreeBSD, root, perl or an OpenSSL with ML-KEM.  About 200 s.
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
zone() { printf '$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.%s\n' "$2" "$2" > "$W_O/$1.zone"; chmod 644 "$W_O/$1.zone"; }
oconf() { { common none; echo 'publish-feed "all" { peers { "m"; }; };'; for z in "$@"; do echo "zone \"$z.test\" { type master; file \"$W/$z.zone\"; };"; done; } > "$W/s.conf"; }
start() { at "$1" ctrl_start; _r=$?; eval "PID_$1=\$PID"; [ $_r = 0 ] || { fail "$1 does not start: $(tail -5 "$W/s.log")"; exit 1; }; }
kill9() { at "$1" true; kari_kill_tree "$PID"; wait "$PID" 2>/dev/null; kari_kill_conf "$W/s.conf"; eval "PID_$1=''"; }
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
serial() { "$DAG" @127.0.0.1 -p "$P" "$1.test" SOA +short +tries=1 +time=2 2>/dev/null | awk '{ print $3 }'; }
# until server $1 has the zones $3 ... (NAME=SERIAL); at most $2 seconds
has() {
    at "$1" true; _until=$(($(date +%s) + $2)); shift 2
    for _z in "$@"; do
        while [ "$(serial "${_z%=*}")" != "${_z#*=}" ]; do [ "$(date +%s)" -lt $_until ] || { echo "  ($_z: $(serial "${_z%=*}"))"; return 1; }; sleep 0.2; done
    done
}
# the time of zone $2 at server $1, as a unix time; 0: there is none
time_of() { at "$1" kc zonestatus "$2.test" | "$PERL" -MTime::Local=timegm -ne 'if (/^Last-refresh: (\d+)-(\d+)-(\d+)[T ](\d+):(\d+):(\d+)/) { print timegm($6, $5, $4, $3, $2 - 1, $1); $k = 1; last } END { print 0 unless $k }'; }
# every zone at $1 has a time that is not after $2 and not before $3
not_after() {
    _bad=""; for z in $ZONES; do _is=$(time_of "$1" $z); [ "$_is" -le "$2" ] && [ "$_is" -ge "$3" ] || _bad="$_bad $z: $((_is - $2)) s after it"; done
    [ -z "$_bad" ] || { echo "  ($1:$_bad)"; return 1; }
}

ZONES="a b"; zone a 1; zone b 1
at O oconf a b
at M true; { common "\"$W/store\""; echo "replicate \"all\" { upstreams { \"o\" 127.0.0.1 port $CP_O; }; };"; echo 'publish-feed "all" { peers { "l"; }; replicated "all"; };'; } > "$W/s.conf"
at L true; { common "\"$W/store\""; echo "replicate \"all\" { upstreams { \"m\" 127.0.0.1 port $CP_M; }; };"; } > "$W/s.conf"
for pair in "O M m o" "M L l m"; do
    set -- $pair
    start "$1"; at "$2" true; _w=$W
    su -m "$CU" -c "'$_w/karidns-ctrl' keygen --state-dir '$_w/state' --name $3" > "$_w/keygen.out" 2>&1; _f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$_w/keygen.out")
    at "$1" ctrl_code --name "$3" --allow read,bulk-get --expect-fingerprint "$_f" || { fail "no code of $1: $(cat "$W/enroll.out")"; exit 1; }
    echo "$CODE" | su -m "$CU" -c "'$_w/karidns-ctrl' enroll --state-dir '$_w/state' --server 127.0.0.1:$CP --name $4 --timeout 20" > "$_w/client.out" 2>&1 || { fail "$2 at $1: $(cat "$_w/client.out")"; exit 1; }
    wait "$EPID"; EPID=""
done
start L
has L 60 a=1 b=1 && pass "L has the zones of O over M" || { fail "L has not: $(at L kc replstatus) / $(at M kc replstatus)"; exit 1; }
_t=$(date +%s); sleep 5
not_after L "$(date +%s)" $((_t - 100)) && pass "their times are those of a healthy way" || fail "the times at the start"

echo "== 1: L is away; a new version and a new zone come to M; O ends; L comes back"
at L ctrl_stop; PID_L=""
zone b 2; zone n 5; ZONES="a b n"; at O oconf a b n; at O kc reload > /dev/null || fail "O does not reload"
has M 60 a=1 b=2 n=5 || { fail "M has not the new ones: $(at M kc replstatus)"; exit 1; }
kill9 O; END=$(($(date +%s) + 1)); FIRST=$((END - 100))
sleep 20; start L
has L 60 a=1 b=2 n=5 && pass "L has them from M" || fail "L has not the new ones: $(at L kc replstatus)"
sleep 5
not_after M $END $FIRST && not_after L $END $FIRST && pass "no zone is younger than the end of O, at M and at L" || fail "a zone is too young, or too old"
# (seconds, rounded at each of the servers)
_bad=""; for z in b n; do _m=$(time_of M $z); _l=$(time_of L $z); [ "$_l" -le $((_m + 1)) ] && [ "$_l" -ge $((_m - 15)) ] || _bad="$_bad $z: M $_m L $_l"; done
[ -z "$_bad" ] && pass "the zones that came late have the time of M" || fail "another time than that of M:$_bad"

echo "== 2: M ends and starts again"
kill9 M; start M
has M 5 a=1 b=2 n=5 && pass "M answers from its copies" || fail "M: $(at M kc replstatus)"
sleep 45                                       # (more than the time between two FRESH)
at M kc replstatus | grep -q '^give all no-list' && pass "M gives no list before it has heard of O" || fail "M: $(at M kc replstatus)"
has M 1 a=1 b=2 n=5 && has L 1 a=1 b=2 n=5 && not_after M $END $FIRST && not_after L $END $FIRST && pass "all zones are there, and as old as before" || fail "after the start of M: $(at L kc replstatus)"

echo "== 3: L ends and starts again"
kill9 L; start L; has L 5 a=1 b=2 n=5; sleep 5
not_after L $END $FIRST && pass "as old as before" || fail "after the start of L"
at L kc replstatus | grep -q '^take all ok' && fail "L says that all is well: $(at L kc replstatus)" || pass "$(at L kc replstatus | cut -c1-200)"

echo "== 4: O is back"
BACK=$(date +%s); start O
_u=$((BACK + 150)); while :; do
    _bad=""; for s in M L; do for z in $ZONES; do [ "$(time_of $s $z)" -ge "$BACK" ] || _bad="$_bad $s:$z"; done; done
    [ -n "$_bad" ] && [ "$(date +%s)" -lt $_u ] || break; sleep 1
done
[ -z "$_bad" ] && pass "all times go on, after $(($(date +%s) - BACK)) s" || fail "not confirmed again:$_bad; $(at M kc replstatus) / $(at L kc replstatus)"
zone b 3; at O kc reload-zone b.test > /dev/null 2>&1 || at O kc reload b.test > /dev/null; has L 30 b=3 && pass "a change arrives" || fail "no change: $(at L kc replstatus)"
[ $FAILS = 0 ]
