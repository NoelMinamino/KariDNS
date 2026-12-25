#!/bin/sh
# run_ctrl_fake_test.sh - the test double tests/webadmin/fake_karidns_ctrl.pl keeps the contract of the real karidns-ctrl (0.8 B1; docs/karidns-ctrl.md): both get the same command
# lines, requests and profiles, and have to end with the same status, write nothing to standard output in the same cases, and give the same members in the lines that need no
# server (no-answer).  Then what only the double can show without a server: answers from its table, pages, the next key of a server in two runs, an enrollment.
# SKIP (exit 0, with the reason) without perl; the comparison without karidns-ctrl or an OpenSSL with ML-KEM.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$DIR/.."
. "$DIR/lib_proc.sh"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"
FAKE="perl $DIR/webadmin/fake_karidns_ctrl.pl"
perl -MJSON::PP -e 1 2>/dev/null || { echo "SKIP: no perl with JSON::PP"; exit 0; }
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-ctrl-fake.XXXXXX")"; trap 'rm -rf "$W"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILS=0; N=0
pass() { N=$((N + 1)); echo "PASS: $*"; }
fail() { N=$((N + 1)); FAILS=$((FAILS + 1)); echo "FAIL: $*"; }
export FAKE_KARIDNS_CTRL="$W/fake"; mkdir "$W/fake"; mkdir -m 700 "$W/st"
REAL=""
if [ -x "$CTRLBIN" ] && "$CTRLBIN" --self-test > /dev/null 2>&1; then REAL=1
else echo "SKIP: karidns-ctrl is not built, or its OpenSSL has no ML-KEM: only the double is looked at"; [ -z "${KARIDNS_REQUIRE_MLDSA:-}" ] || exit 1; fi
FPR=0123456789abcdef0123456789abcdef
[ -z "$REAL" ] || FPR=$("$CTRLBIN" keygen --name w --state-dir "$W/st" | sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p')
PORT=$(kari_port 1 16921)
mkdir -p -m 700 "$W/st/servers"
perl -e 'print qq({"v":1,"name":"ns1","addr":"127.0.0.1:$ARGV[0]","pk":") . "Q" x 3456 . qq(","locator":"00112233445566778899aabbccddeeff","key_fpr":"$ARGV[1]","approved":true}\n)' "$PORT" "$FPR" > "$W/st/servers/ns1"
chmod 600 "$W/st/servers/ns1"
echo ns1 > "$W/fake/silent"

# both ARGS...: standard input is $W/in; the same status, and as many lines of output
both() {
    $FAKE "$@" < "$W/in" > "$W/f.out" 2> "$W/f.err"; _f=$?; _r=""
    [ -n "$REAL" ] || return 0
    "$CTRLBIN" "$@" < "$W/in" > "$W/r.out" 2> "$W/r.err"; _r=$?
    [ $_f = $_r ] && [ "$(wc -l < "$W/f.out" | tr -d ' ')" = "$(wc -l < "$W/r.out" | tr -d ' ')" ]
}
C="call --server ns1 --state-dir $W/st --timeout 1"
: > "$W/r.err"; : > "$W/in"
_n=0
while IFS= read -r _a <&5; do
    _n=$((_n + 1))
    # shellcheck disable=SC2086
    both $_a || fail "command line '$_a': $_f and $_r: $(cat "$W/f.err" "$W/r.err")"
    [ "$_f" = 2 ] && [ ! -s "$W/f.out" ] || fail "command line '$_a': status $_f"
done 5<<EOT
call
nonsense
call --server
call --server=
call --server ns1 --server ns1 --state-dir $W/st
call --server ns1 --profile-fd 3 --state-dir $W/st
call --server ns1 --profile-out-fd 4 --state-dir $W/st
call --profile-fd 2 --state-dir $W/st
call --profile-fd 9 --profile-out-fd 9 --state-dir $W/st
call --server ns1 --timeout 0 --state-dir $W/st
call --server ns1 --timeout 601 --state-dir $W/st
call --server ns1 --timeout x --state-dir $W/st
call --server nobody --state-dir $W/st
call --server .hidden --state-dir $W/st
call --server ns1 --name x --state-dir $W/st
call ns1
enroll --server 192.0.2.1 --state-dir $W/st
enroll --server ns1.example.test --name x --state-dir $W/st
keygen --state-dir $W/st
keygen --name a/b --state-dir $W/st
EOT
pass "$_n wrong command lines"
_n=0
while IFS= read -r _l <&5; do
    _n=$((_n + 1)); printf '{"id":"a","op":"status"}\n%s\n' "$_l" > "$W/in"
    # shellcheck disable=SC2086
    both $C || fail "request $_l: $_f and $_r: $(cat "$W/f.err" "$W/r.err")"
    [ "$_f" = 2 ] && [ ! -s "$W/f.out" ] && grep -q 'line 2: ' "$W/f.err" || fail "request $_l: status $_f, $(cat "$W/f.err")"
    [ -z "$REAL" ] || grep -q 'line 2: ' "$W/r.err" || fail "request $_l, the real one: $(cat "$W/r.err")"
done 5<<'EOT'
{}
nonsense
{"id":"1"}
{"op":"status"}
{"id":1,"op":"status"}
{"id":"","op":"status"}
{"id":"a","op":"status"}
{"id":"1","op":"stop"}
{"id":"1","op":"key-rotate"}
{"id":"1","op":"status","op":"status"}
{"id":"1","op":"status","zone":"example.test"}
{"id":"1","op":"status","froce":true}
{"id":"1","op":"status","x":{}}
{"id":"1","op":"status"} x
{"id":"1","op":"status",}
{"id":"1","op":"zonestatus"}
{"id":"1","op":"zonestatus","zone":""}
{"id":"1","op":"zonestatus","zone":7}
{"id":"1","op":"zonestatus","zone":null}
{"id":"1","op":"zonestatus","zone":"example.test","force":true}
{"id":"1","op":"zonestatus","zone":"example.test","view":""}
{"id":"1","op":"reload","force":true}
{"id":"1","op":"reload-zone","zone":"example.test","force":1}
{"id":"1","op":"reload-zone","zone":"example.test","if_serial":4294967296}
{"id":"1","op":"reload-zone","zone":"example.test","if_serial":-1}
{"id":"1","op":"reload-zone","zone":"example.test","if_serial":1.5}
{"id":"1","op":"reload-zone","zone":"example.test","request_id":"00112233445566778899aabbccddeeff"}
{"id":"1","op":"reload-zone","zone":"example.test","request_id":"0011","if_instance":"00112233445566778899aabbccddeeff"}
{"id":"1","op":"result"}
{"id":"1","op":"result","query_request_id":"zz112233445566778899aabbccddeeff"}
{"id":"1","op":"obspage","limit":0}
{"id":"1","op":"obspage","limit":100001}
{"id":"1","op":"obspage","cursor":"***"}
{"id":"1","op":"obspage","cursor":""}
{"id":"1","op":"obspage","all":"yes"}

EOT
pass "$_n wrong requests"
# shellcheck disable=SC2086
: > "$W/in"; both $C && [ "$_f" = 2 ] && pass "no request at all: 2" || fail "no request at all: $_f and $_r"
cat > "$W/in" <<'EOT'
{"id":"1","op":"hello"}
 { "id" : "2" , "op" : "reload-zone" , "zone" : "ex\u0061mple.test" , "view" : "internal" , "force" : true , "if_serial" : 4294967295 } 
{"id":"\u3042","op":"rollback","zone":"example.test","local":false,"request_id":"00112233445566778899AABBCCDDEEFF","if_instance":"00112233445566778899aabbccddeeff"}
{"id":"4","op":"obspage","pattern":"*.test","limit":100000,"cursor":"AAAA","all":true}
{"id":"5","op":"result","query_request_id":"00112233445566778899aabbccddeeff"}
{"id":"6","op":"stats"}
EOT
# (a request_id that was not given is random: its length is compared)
members() { perl -MJSON::PP -ne 'my $d = JSON::PP->new->utf8->decode($_); $d->{request_id} = length $d->{request_id} if $d->{id} ne "\x{3042}"; print JSON::PP->new->utf8->canonical->encode($d), "\n"' "$1"; }
# shellcheck disable=SC2086
both $C && [ "$_f" = 9 ] && [ "$(grep -c '"status":"no-answer"' "$W/f.out")" = 6 ] && pass "a server that is silent: 9, and a line for each request" || fail "silent: $_f and $_r: $(cat "$W/f.out" "$W/f.err" "$W/r.err")"
if [ -n "$REAL" ]; then
    members "$W/f.out" > "$W/f.m"; members "$W/r.out" > "$W/r.m"
    cmp -s "$W/f.m" "$W/r.m" && pass "the lines are the same, member by member" || fail "the lines differ: $(diff "$W/f.m" "$W/r.m")"
fi

# ---- the double alone
: > "$W/fake/silent"
perl -MJSON::PP -e 'print JSON::PP->new->encode({ "ns1/reload-zone/example.test" => { status => "ok", text => "reloaded" }, "reload-zone" => { status => "not-found", text => "zone not found" },
    status => { status => "ok", data => { zones => 12 } }, obspage => { page => 3, data => { rows => [ map { { zone => "z$_.test", view => "default" } } 1 .. 8 ] } } })' > "$W/fake/answers.json"
# shellcheck disable=SC2086
fake() { printf '%s\n' "$@" | $FAKE $C > "$W/f.out" 2> "$W/f.err"; }
fake '{"id":"1","op":"reload-zone","zone":"example.test"}' '{"id":"2","op":"status"}' && grep -q '"id":"1".*"status":"ok".*"text":"reloaded"' "$W/f.out" && grep -q '"zones":12' "$W/f.out" && pass "answers from the table" || fail "table: $(cat "$W/f.out" "$W/f.err")"
fake '{"id":"1","op":"reload-zone","zone":"other.test"}'; [ $? = 1 ] && grep -q '"status":"not-found"' "$W/f.out" && pass "one that is not ok: 1" || fail "not ok: $(cat "$W/f.out" "$W/f.err")"
grep -q '"server":"ns1".*"zone":"other.test"' "$W/fake/requests.jsonl" && pass "requests.jsonl has what was sent" || fail "requests.jsonl: $(cat "$W/fake/requests.jsonl")"
fake '{"id":"1","op":"obspage","all":true}' && [ "$(grep -c '"more":true' "$W/f.out")" = 2 ] && [ "$(wc -l < "$W/f.out" | tr -d ' ')" = 3 ] && [ "$(grep -o '"zone"' "$W/f.out" | wc -l | tr -d ' ')" = 8 ] \
    && ! tail -1 "$W/f.out" | grep -q 'next_cursor\|"more"' && pass "all pages" || fail "all pages: $(cat "$W/f.out" "$W/f.err")"
fake '{"id":"1","op":"obspage"}'; _c=$(sed -n 's/.*"next_cursor":"\([^"]*\)".*/\1/p' "$W/f.out")
fake "{\"id\":\"1\",\"op\":\"obspage\",\"cursor\":\"$_c\"}" && grep -q 'z4.test' "$W/f.out" && ! grep -q 'z3.test' "$W/f.out" && pass "a page, and the next one" || fail "next page: $(cat "$W/f.out" "$W/f.err")"
perl -e 'print qq({"pk":") . "B" x 3456 . qq(","locator":"ffeeddccbbaa99887766554433221100"})' > "$W/fake/next.ns1"
byfd() { echo '{"id":"1","op":"status"}' | $FAKE call --profile-fd 3 --profile-out-fd 4 --state-dir "$W/st" 3< "$1" 4> "$2" > "$W/f.out" 2> "$W/f.err"; }
byfd "$W/st/servers/ns1" "$W/p1" && grep -q '"next":{' "$W/p1" && [ ! -e "$W/fake/acked.ns1" ] && byfd "$W/p1" "$W/p2" && ! grep -q '"next":' "$W/p2" && grep -q '"locator":"ffeedd' "$W/p2" && [ -s "$W/fake/acked.ns1" ] \
    && pass "the next key of the server: handed out in one run, confirmed in the next" || fail "next key: $(cut -c1-120 "$W/p1" "$W/p2" 2>&1) $(cat "$W/f.err")"
echo 'AAAAAAAA BBBBBBBB CCCCCCCC DDDDDDDD EEEEEEEE FFFFFFFF GGGGGGGG 22222222' > "$W/fake/code"
$FAKE enroll --server 192.0.2.7 --name ns7 --profile-out-fd 4 --state-dir "$W/st" < "$W/fake/code" 4> "$W/p3" > "$W/f.out" 2>&1 && [ "$(wc -l < "$W/p3" | tr -d ' ')" = 2 ] && tail -1 "$W/p3" | grep -q '"approved":true' \
    && tail -1 "$W/p3" | grep -q '"addr":"192.0.2.7:954"' && pass "an enrollment: the profile twice, and the last one counts" || fail "enroll: $(cat "$W/f.out"; cut -c1-100 "$W/p3")"
echo "$N checks, $FAILS failed"
if [ "$FAILS" -eq 0 ]; then echo "PASS: run_ctrl_fake_test"; exit 0; fi
echo "FAIL: run_ctrl_fake_test"; exit 1
