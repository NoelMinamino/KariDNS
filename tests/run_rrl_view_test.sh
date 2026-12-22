#!/bin/sh
# run_rrl_view_test.sh - rate-limit counts every view apart (BIND 9.20: one table per view, bin/named/server.c configure_rrl()), and a view can have its own.
# One client address (127.0.0.1) is in two views: `match-clients { key ka; }` takes its signed queries, the next view the others.  `slip 1`: every limited
# answer comes back with TC=1, so nothing waits for a time-out.
#   1  rate-limit in options only: a flood in view a does not limit view b
#   2  the same after a reload that keeps the views, and after one that puts a view before them
#   3  a view's own limits replace options'; `rate-limit { };` in a view: no limit there
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}" KARICTL="${KARICTL:-$ROOT/karictl}" DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karictl dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-rrlview.XXXXXX")" || exit 1
chmod 755 "$W"
PORT=$(kari_port 0) PID="" PASSES=0 FAILS=0
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() { set +e; kari_kill_tree "$PID"; kari_kill_conf "$W/r.conf"; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

RUNAS="$(id -un)"; [ "$(id -u)" -eq 0 ] && RUNAS=nobody
SECRET=$(openssl rand -base64 32) KA=$(openssl rand -base64 32)
(umask 077; echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf")
{ printf '$TTL 300\n@ IN SOA ns host 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n'; for i in 1 2 3 4 5 6 7 8 9; do echo "w$i IN A 192.0.2.1$i"; done; } > "$W/a.zone"
conf() { # conf OPTIONS-RATE VIEW-A-RATE VIEW-B-RATE [VIEW-BEFORE]
    cat > "$W/r.new" <<EOC
options { directory "$W"; pid-file "none"; user "$RUNAS"; group "$(id -gn "$RUNAS")"; port $PORT; bind-address { 127.0.0.1; }; $1 };
key "ka" { algorithm hmac-sha256; secret "$KA"; };
control-channel { socket "$W/r.sock"; algorithm hmac-sha256; secret "$SECRET"; };
${4:-}
view "a" { match-clients { key ka; }; $2 zone "a.test" { type primary; file "a.zone"; }; };
view "b" { match-clients { any; }; $3 zone "a.test" { type primary; file "a.zone"; }; };
EOC
    mv "$W/r.new" "$W/r.conf"
}
# ask VIEW NAME COUNT : COUNT queries of the view; LIM of them were limited, GOT were answered in full
ask() {
    [ "$1" = a ] && set -- "$1" "$2" "$3" --key "ka:$KA"
    _n=$2 _c=$3; shift 3
    perl "$DIR/tsig_query.pl" --port "$PORT" --name "$_n.a.test" --type A --edns-version 0 "$@" --count "$_c" > "$W/out" 2>&1
    LIM=$(grep -c ' tc=1 ' "$W/out") GOT=$(grep -c ' tc=0 .* an=1 ' "$W/out")
}
flood() { # flood TEXT VIEW NAME [COUNT] : 40 queries one after the other, most are limited
    ask "$2" "$3" "${4:-40}"
    if [ "$LIM" -ge 20 ] && [ "$GOT" -ge 1 ]; then pass "$1: ${4:-40} queries, $LIM limited"; else fail "$1: ${4:-40} queries, $LIM limited, $GOT answered"; head -3 "$W/out"; fi
}
free() { # free TEXT VIEW NAME COUNT : none is limited
    ask "$2" "$3" "$4"
    if [ "$LIM" -eq 0 ] && [ "$GOT" -eq "$4" ]; then pass "$1: $4 queries, none limited"; else fail "$1: $4 queries, $LIM limited, $GOT answered"; head -3 "$W/out"; fi
}
reload() {
    "$KARICTL" -s "$W/r.sock" -f "$W/ctl.conf" reload 2>&1 | grep -q '^OK' || fail "karictl reload"
    kari_wait_log "$W/term" "reloaded successfully" 20 "$1" || fail "the reload is not logged"
}
R3='rate-limit { responses-per-second 3; window 60; slip 1; };'

conf "$R3" "" ""
"$KARIDNS" -f "$W/r.conf" > "$W/term" 2>&1 < /dev/null &
PID=$!
kari_wait_answer "$DAG" "$PORT" a.test 20 || { echo "FAIL: the server does not answer"; tail -20 "$W/term"; exit 1; }
flood "1: view a, limits of options" a w1 170      # (3/s: about 55 s until this account is above zero again; step 2 asks for it)
free "1: ... the same client and name in view b" b w1 3
flood "1: view b" b w2
free "1: ... the same client and name in view a" a w2 3

reload 1
flood "2: after a reload: view a" a w3
free "2: ... view b" b w3 3
ask a w1 3; [ "$LIM" -eq 3 ] && pass "2: the account of view a's first flood is still there" || fail "2: view a's first flood is forgotten ($LIM of 3 limited)"
conf "$R3" "" "" 'view "before" { match-clients { 192.0.2.9; }; };'
reload 2
ask a w1 3; [ "$LIM" -eq 3 ] && pass "2: ... and after one that puts a view before it" || fail "2: ... another view is first: $LIM of 3 limited"
flood "2: ... view a" a w4
free "2: ... view b" b w4 3

conf "$R3" 'rate-limit { responses-per-second 12; window 60; slip 1; };' 'rate-limit { };'
reload 3
free "3: view a with 12 instead of options' 3" a w5 12
ask a w5 200; [ "$LIM" -ge 10 ] && pass "3: ... and not more: $LIM of 200 limited" || fail "3: ... and not more: $LIM of 200 limited"      # (12/s: holds unless the 200 take over 15 s)
free "3: view b without a limit" b w5 60
if kill -0 "$PID" 2>/dev/null; then pass "the server is still running"; else fail "the server ended"; fi

echo "run_rrl_view_test.sh: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
