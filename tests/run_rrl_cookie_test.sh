#!/bin/sh
# run_rrl_cookie_test.sh - rate-limit and DNS cookies (docs/karidns.md "rate-limit"): 12 queries in a row over UDP, of each kind of answer and with each kind of cookie (rrl_cookie_probe.pl).
#
# The expected values are those of BIND 9.20: an answer to a query with a valid server cookie is not limited; an error is, whatever the cookie, and is never slipped; the slipped answer of a client
# that sent a client cookie is BADCOOKIE.  With a `named` of BIND 9.20 or later in the PATH the same cases go to it too (the lines "BIND").
# Two rules are not BIND's: all-per-second holds for every answer, with a cookie or without, and a cookie changes nothing for a program zone.
# The cookie that was given to 127.0.0.1 and comes from 127.0.0.2 (it does not count, and is answered BADCOOKIE) needs that address on lo0 (root adds and removes it).
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] || kari_make -C "$ROOT" karidns karictl >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-rrlcookie.XXXXXX")" || exit 1
chmod 755 "$W"
PORT=$(kari_port 0) BPORT=$(($(kari_port 0) + 1)) PID="" NPID="" ALIAS="" PASSES=0 FAILS=0
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
stop_all() { [ -n "$PID" ] && kari_kill_tree "$PID"; [ -n "$NPID" ] && { kill "$NPID"; wait "$NPID"; } 2>/dev/null; PID="" NPID=""; }
cleanup() { set +e; stop_all; kari_kill_conf "$W/k.conf"; [ -n "$ALIAS" ] && ifconfig lo0 inet 127.0.0.2 -alias; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

NAMED=$(command -v named 2>/dev/null)
[ -n "$NAMED" ] && "$NAMED" -v 2>/dev/null | grep -qE '^BIND 9\.(2[0-9]|[3-9][0-9])' || NAMED=""
[ -n "$NAMED" ] || echo "(no named of BIND 9.20 or later: KariDNS alone)"
RUNAS="$(id -un)"; [ "$(id -u)" -eq 0 ] && RUNAS=nobody
S=0123456789abcdef0123456789abcdef
SECRET=$(openssl rand -base64 32)
(umask 077; echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf")
: > "$W/resp.log"; [ "$RUNAS" = nobody ] && chown nobody "$W/resp.log"
printf '$TTL 300\n@ SOA ns h 1 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\nsub NS ns.sub\nns.sub A 192.0.2.5\n' > "$W/z"
cp "$W/z" "$W/zu"
cp "$DIR/plugins/dnstestscript.pl" "$W/prog.pl"
chmod 755 "$W/prog.pl"

# start RATE-LIMIT [OPTIONS]: the server (and named) with these
start() {
    stop_all
    cat > "$W/k.conf" <<EOC
options { directory "$W"; pid-file "none"; user "$RUNAS"; group "$(id -gn "$RUNAS")"; port $PORT; allow-program-zones yes; program-zone-mode free; bind-address { 127.0.0.1; }; cookie-secret "$S"; ${2:-} rate-limit { $1 }; };
control-channel { algorithm hmac-sha256; secret "$SECRET"; socket "$W/k.sock"; };
logging { channel resp { file "$W/resp.log"; severity info; }; category responses { resp; }; };
zone "upd.test" { type primary; file "$W/z"; allow-update { 127.0.0.1; }; };
zone "example.test" { type primary; file "$W/z"; };
zone "bad.test" { type primary; file "$W/none"; };
zone "prog.test" { type program; program "$W/prog.pl"; program-user "$RUNAS"; };
EOC
    : > "$W/term"
    "$KARIDNS" -f "$W/k.conf" >> "$W/term" 2>&1 < /dev/null &
    PID=$!
    up "$PORT" || { fail "the server does not answer"; tail -20 "$W/term"; exit 1; }
    [ -n "$NAMED" ] || return 0
    cat > "$W/n.conf" <<EOC
options { directory "$W"; port $BPORT; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile "$W/sk"; recursion no; dnssec-validation no; notify no;
    cookie-algorithm siphash24; cookie-secret "$S"; ${2:-} rate-limit { $1 }; };
controls { };
zone "upd.test" { type primary; file "$W/zu"; allow-update { 127.0.0.1; }; };
zone "example.test" { type primary; file "$W/z"; }; zone "bad.test" { type primary; file "$W/none"; };
EOC
    "$NAMED" -g -c "$W/n.conf" > "$W/n.log" 2>&1 & NPID=$!
    up "$BPORT" || { fail "named does not answer"; tail -20 "$W/n.log"; exit 1; }
}
up() { i=0; while kari_poll i 100 30; do perl "$DIR/rrl_cookie_probe.pl" "$1" up.example.test A none 1 2>/dev/null | grep -q 'full=1' && return 0; sleep 0.2; i=$((i + 1)); done; return 1; }
probe() { perl "$DIR/rrl_cookie_probe.pl" "$1" "$NAME" "$TYPE" "$COOKIE" 12 $S 2>&1; }
# holds RESULT CONDITION...: each "key>=n", "key<=n" or "key=n" (a key that is not in the result is 0)
holds() {
    perl -e 'my %r = map { split /=/ } grep { /^\w+=\d+$/ } split " ", shift; exit 1 if !%r;
             for (@ARGV) { my ($k, $o, $n) = /^(\w+)([<>]?=)(\d+)$/ or exit 2; my $v = $r{$k} // 0; exit 1 unless $o eq "=" ? $v == $n : $o eq ">=" ? $v >= $n : $v <= $n }' "$@"
}
rrl_counters() { echo "  the server: $("$KARICTL" -s "$W/k.sock" -f "$W/ctl.conf" stats 2>&1 | grep "^karidns_rrl_responses_total" | tr "\n" " ")"; }
# logged RCODE-NAME CONDITION TEXT: how many answers the response log says that of since it was last asked
LOG_AT=0
logged() {
    i=0; while kari_poll i 50 10 && [ "$(($(wc -l < "$W/resp.log") - LOG_AT))" -lt "$4" ]; do sleep 0.1; i=$((i + 1)); done
    N=$(tail -n +$((LOG_AT + 1)) "$W/resp.log" | grep -c -- "-> $1\$")
    if [ "$N" "$2" "$3" ]; then pass "the response log says $1 $N times"; else fail "the response log says $1 $N times (expected $2 $3)"; tail -n +$((LOG_AT + 1)) "$W/resp.log" | head -3; fi
}
log_from_here() { sleep 0.3; LOG_AT=$(wc -l < "$W/resp.log"); }
# expect TEXT CONDITION...: of the 12 answers.  ONLY=1: a rule that BIND does not have
expect() {
    _t=$1; shift
    sleep 2.2                                             # (window 1: the accounts are full again)
    OUT=$(probe "$PORT"); if holds "$OUT" "$@"; then pass "$_t: $OUT"; else fail "$_t: $OUT (expected $*)"; rrl_counters; fi
    if [ -n "$NAMED" ] && [ -z "$ONLY" ]; then
        OUT=$(probe "$BPORT"); if holds "$OUT" "$@"; then pass "BIND, $_t: $OUT"; else fail "BIND, $_t: $OUT (expected $*)"; fi
    fi
}
kinds() { for KIND in answer nodata nxdomain referral; do
    TYPE=A
    case $KIND in answer) NAME=www.example.test ;; nodata) NAME=www.example.test TYPE=AAAA ;; nxdomain) NAME=r%d.example.test ;; referral) NAME=h.sub.example.test ;; esac
    expect "$1, $KIND" $2
done; }
errors() { TYPE=A; for KIND in refused:5 servfail:2; do
    [ "$KIND" = refused:5 ] && NAME=www.other.test || NAME=www.bad.test
    expect "$1, ${KIND%:*}" "rcode${KIND#*:}>=1" "rcode${KIND#*:}<=5" "none>=7" full=0 tc=0 badcookie=0
done; }
# 2 a second: 2 answers of 12, or some more when the host stands still between two queries
FEW="full>=1 full<=5"
R="responses-per-second 2; nodata-per-second 2; nxdomains-per-second 2; referrals-per-second 2; errors-per-second 2; window 1;"
ONLY=""

echo "== slip 1"
start "$R slip 1;"
COOKIE=none;   kinds "no cookie" "$FEW tc>=7 badcookie=0 none=0 odd=0"; errors "no cookie"
COOKIE=client; kinds "a client cookie alone" "$FEW tc=0 badcookie>=7 none=0 odd=0"; errors "a client cookie alone"
COOKIE=valid;  kinds "a valid cookie" "full=12"; errors "a valid cookie"
NAME=www.example.test TYPE=A
for COOKIE in made made-3500 made+200; do expect "a cookie of a server with the same cookie-secret ($COOKIE)" full=12; done
for COOKIE in wrong short made-3700 made+400 other; do expect "no valid cookie ($COOKIE) is answered BADCOOKIE" badcookie=12 full=0 odd=0; done
if ! ifconfig lo0 2>/dev/null | grep -q 'inet 127\.0\.0\.2 ' && [ "$(uname -s)" != Linux ] && ifconfig lo0 inet 127.0.0.2/32 alias 2>/dev/null; then ALIAS=1; fi
if [ -n "$ALIAS" ] || [ "$(uname -s)" = Linux ] || ifconfig lo0 | grep -q 'inet 127\.0\.0\.2 '; then
    COOKIE=carried; expect "the cookie of another address does not count" badcookie=12 full=0 odd=0
else echo "(no 127.0.0.2 on lo0: the cookie that is carried to another address left out)"; fi
export EDNS_VERSION=1; COOKIE=none; expect "BADVERS is not limited" rcode16=12; unset EDNS_VERSION
NAME=x TYPE=none COOKIE=client; expect "a query for a cookie alone is not limited" full=12
echo "== other opcodes"
for COOKIE in none client valid wrong; do
    TYPE=notify NAME=example.test; expect "NOTIFY is not limited, cookie: $COOKIE" none=0 tc=0 badcookie=0
    TYPE=update NAME=example.test; expect "a refused UPDATE is not limited, cookie: $COOKIE" none=0 tc=0 badcookie=0
    TYPE=update NAME=upd.test;     expect "UPDATE is not limited, cookie: $COOKIE" full=12
done
TYPE=status NAME=example.test COOKIE=valid; expect "another opcode (NOTIMP) is an error" "rcode4>=1" "rcode4<=5" "none>=7"
echo "== the response log says what is sent"
ONLY=1 NAME=www.example.test TYPE=A
log_from_here; COOKIE=client; expect "a client cookie alone" $FEW "badcookie>=7"; logged BADCOOKIE -ge 7 12
log_from_here; COOKIE=wrong;  expect "a wrong cookie" badcookie=12; logged BADCOOKIE -eq 12 12
log_from_here; export EDNS_VERSION=1; COOKIE=none; expect "BADVERS" rcode16=12; logged BADVERS -eq 12 12; unset EDNS_VERSION
ONLY=1 NAME=www.prog.test TYPE=A
for COOKIE in none valid; do expect "a program zone is limited, cookie: $COOKIE" $FEW "tc>=7" none=0 badcookie=0 odd=0; done
ONLY=""

echo "== slip 2, slip 0"
start "$R slip 2;"
NAME=www.example.test TYPE=A
COOKIE=none;   expect "slip 2, no cookie" $FEW "tc>=3" "none>=3" badcookie=0
COOKIE=client; expect "slip 2, a client cookie alone" $FEW "badcookie>=3" "none>=3" tc=0 odd=0
COOKIE=valid;  expect "slip 2, a valid cookie" full=12
start "$R slip 0;"
COOKIE=client; expect "slip 0, a client cookie alone" $FEW "none>=7" tc=0 badcookie=0
COOKIE=valid;  expect "slip 0, a valid cookie" full=12

echo "== require-server-cookie, log-only, exempt-clients"
start "$R slip 1;" "require-server-cookie yes;"
COOKIE=client; expect "require-server-cookie: BADCOOKIE is not limited" badcookie=12 odd=0
COOKIE=valid;  expect "require-server-cookie, a valid cookie" full=12
start "$R slip 1; log-only yes;"
COOKIE=client; expect "log-only" full=12
start "$R slip 1; exempt-clients { 127.0.0.0/8; };"
COOKIE=client; expect "exempt-clients" full=12

echo "== all-per-second: for everybody"
ONLY=1
start "all-per-second 2; window 1; slip 1;"
COOKIE=none;   expect "all-per-second, no cookie" $FEW "tc>=7" none=0 badcookie=0 odd=0
COOKIE=client; expect "all-per-second, a client cookie alone (a cookie would not help it: TC=1)" $FEW "tc>=7" none=0 badcookie=0 odd=0
COOKIE=valid;  expect "all-per-second, a valid cookie" "full<=5" "tc>=7" none=0 badcookie=0 odd=0
COOKIE=wrong;  expect "all-per-second, BADCOOKIE" "badcookie>=1" "badcookie<=5" "none>=7" tc=0 odd=0
TYPE=update NAME=upd.test COOKIE=none; expect "all-per-second, UPDATE is not limited" full=12
TYPE=A NAME=www.example.test
start "responses-per-second 2; all-per-second 6; window 1; slip 1;"
COOKIE=none;   expect "both, no cookie: the rate of the kind" $FEW "tc>=7" none=0
COOKIE=valid;  expect "both, a valid cookie: all-per-second alone" "full>=4" "full<=9" "tc>=3" none=0

grep -qE 'Sanitizer|runtime error' "$W/term" && fail "sanitizer report"
echo "run_rrl_cookie_test: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
