#!/bin/sh
# run_ctrl_bulk_test.sh - bulk transfers of the remote control channel over real sockets (0.8 B1; docs/kdctl1-spec.md 13, 18.1 E2, I1, I3, I5).  This version has no type of object, so the server
# is karidns-ctrl-test, which has the one of the tests, and the client is tests/ctrl_bulk_client.c with the client code of karidns-ctrl.
#   A  both directions on a clean path: objects of 0 octets to 64 MiB, every octet compared; bulk-rate-limit is kept; the rights
#   B  a bad path (tests/lib/udp_bad_path.pl): 1, 3 and 10 % loss with duplicates, reordering and delay
#      and a long one, where the window has to grow
#   C  cut: the client is killed in the middle of a put and of a get, and goes on where it was; another object starts from 0; karidns-ctrl is killed in the middle
#   D  beside a transfer: another peer gets its answers, DNS answers; a peer that is revoked in the middle
# An ordinary karidns-ctrl refuses every transfer.  SKIP (exit 0, with the reason) without FreeBSD, root or an OpenSSL with ML-KEM.  About 120 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; CTRLTEST="${CTRLTEST:-$ROOT/karidns-ctrl-test}"; BULK="${BULK:-$ROOT/ctrl_bulk_client}"
ctrl_need
[ -x "$CTRLTEST" ] && [ -x "$BULK" ] || kari_make -C "$ROOT" karidns-ctrl-test ctrl_bulk_client > /dev/null || exit 1
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
FAILS=0; CHECKS=0; PATHPID=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
bad_path_end() { [ -n "$PATHPID" ] && { kill "$PATHPID" 2>/dev/null; wait "$PATHPID" 2>/dev/null; }; PATHPID=""; }
trap 'bad_path_end; ctrl_cleanup' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
BP=$(kari_port 3 16914)
cp "$BULK" "$W/ctrl_bulk_client"; chmod 755 "$W/ctrl_bulk_client"
cp "$CTRLTEST" "$W/karidns-ctrl"; chown root:wheel "$W/karidns-ctrl"; chmod 755 "$W/karidns-ctrl"
MB=1048576

# bulk PEER PROFILE put|get SIZE SEED CHUNK SECONDS: the line of the client is in $OUT, its status in $RC
bulk() {
    _d=$1; shift; _f=""; [ "$2" = get ] && _f="'$W/cl/$_d.$4'"
    OUT=$(as_nobody "exec '$W/ctrl_bulk_client' '$W/cl/$_d' $* $_f" 2>&1); RC=$?
}
whole() { [ $RC = 0 ] && case $OUT in complete*) true ;; *) false ;; esac; }
secs() { echo "$OUT" | sed -n 's/.*seconds=\([0-9]*\)\..*/\1/p'; }
start_of() { echo "$OUT" | sed -n 's/.* start=\([0-9]*\) .*/\1/p'; }
# the same peer and key by way of the bad path: a profile that names its port
bad_path() {
    bad_path_end
    : > "$W/path.out"
    "$PERL" "$DIR/lib/udp_bad_path.pl" "$BP" "$CP" "$@" > "$W/path.out" 2>&1 & PATHPID=$!
    kari_wait_log "$W/path.out" ready 10 || fail "the bad path does not start: $(cat "$W/path.out")"
    sed "s/:$CP\"/:$BP\"/; s/\"name\":\"ns1\"/\"name\":\"bad\"/" "$W/cl/web1/servers/ns1" > "$W/cl/web1/servers/bad"; chown nobody "$W/cl/web1/servers/bad"; chmod 600 "$W/cl/web1/servers/bad"
}

ctrl_conf "" "bulk-rate-limit 200M;"
ctrl_start || { fail "the server does not start: $(tail -5 "$W/s.log")"; exit 1; }
ctrl_peer web1 web1 read,notify && ctrl_peer ro ro read || { fail "no peers"; exit 1; }

echo "== A: a clean path"
for s in 0 1 16384 16385 5000001 $((64 * MB)); do
    _c=65536; [ $s -le 16385 ] && _c=16384
    bulk web1 ns1 put $s 7 $_c 120; _p=$OUT; whole || { fail "put of $s octets: $OUT"; continue; }
    bulk web1 ns1 get $s $((s + 3)) $_c 120; whole && pass "$s octets, there and back: put $_p, get $OUT" || fail "get of $s octets: $OUT"
done
_t=$(secs); [ "$_t" -ge 2 ] && [ "$_t" -le 60 ] && pass "64 MiB take $_t s: bulk-rate-limit (200 Mbit/s: 2.6 s at least)" || fail "64 MiB in $_t s"
echo "karidns-ctrl, put and get of 64 MiB:"; grep 'test: numbers' "$W/s.log" | tail -2 | sed 's/.*numbers: /  /'
bulk ro ns1 put 16384 1 16384 20; [ $RC = 1 ] && echo "$OUT" | grep -q '^aborted status=2 ' && pass "a put without the right: denied" || fail "put without the right: $OUT"
bulk ro ns1 get 16384 1 16384 20; whole && pass "... and a get with its right" || fail "get of the other peer: $OUT"

echo "== B: a bad path"
for l in 1 3 10; do
    bad_path loss=$l dup=2 late=5 delay=5 seed=$l
    bulk web1 bad put $((4 * MB)) $l 65536 200; _p=$OUT; whole || { fail "put with $l % loss: $OUT"; continue; }
    bulk web1 bad get $((4 * MB)) $((l + 100)) 65536 200; whole || { fail "get with $l % loss: $OUT"; continue; }
    grep 'test: numbers' "$W/s.log" | tail -2 | sed 's/.*numbers: /  /'
    bad_path_end; pass "4 MiB with $l % loss, duplicates and reordering: put $_p, get $OUT ($(tail -1 "$W/path.out"))"
done

echo "== B2: a long path (50 ms)"
bad_path delay=25 seed=5
for _o in put get; do
    bulk web1 bad $_o $((32 * MB)) 5 65536 100; whole || { fail "$_o over a long path: $OUT"; continue; }
    grep 'test: numbers' "$W/s.log" | tail -1 | sed 's/.*numbers: /  /'
    # 3 s on a quiet host; 24 s with a window that does not grow
    _t=$(secs); [ "$_t" -le 15 ] && pass "32 MiB, $_o: $OUT" || fail "32 MiB, $_o, in $_t s: $OUT"
done
bad_path_end; tail -1 "$W/path.out"

echo "== C: cut"
rate() {   # rate N[M]: bulk-rate-limit, which is what the server sends
    sed -i '' "s/bulk-rate-limit [0-9]*M/bulk-rate-limit $1M/" "$W/s.conf"; "$KARICTL" -c "$W/ctl.conf" reload > /dev/null
    _i=0; while [ "$(ctrl_show bulk-rate-limit)" != "${1}000000" ] && [ $_i -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done
}
come() { _i=0; while [ "$(stat -f %z "$W/cl/web1.$1" 2>/dev/null || echo 0)" -lt 5000000 ] && [ $_i -lt 600 ]; do sleep 0.1; _i=$((_i + 1)); done; }      # some 5 MB of the object SEED have come
rate 20
killed() {   # killed put|get MIB SEED: the client is killed when some 5 MB have gone over
    _f=""; [ "$1" = get ] && _f="'$W/cl/web1.$3'"; _r=$(ctrl_show received)
    as_nobody "exec '$W/ctrl_bulk_client' '$W/cl/web1' ns1 $1 $(($2 * MB)) $3 65536 120 $_f" > "$W/cut.out" 2>&1 & _x=$!
    _i=0; while [ $_i -lt 300 ] && [ ! -s "$W/cut.out" ]; do
        if [ "$1" = get ]; then [ "$(stat -f %z "$W/cl/web1.$3" 2>/dev/null || echo 0)" -gt 5000000 ] && break; else [ $(($(ctrl_show received) - _r)) -gt 4500 ] && break; fi
        sleep 0.1; _i=$((_i + 1)); done
    pkill -9 -f "ctrl_bulk_client $W/cl/web1 ns1 $1"; wait $_x 2>/dev/null
    [ ! -s "$W/cut.out" ] || fail "the $1 was over before it was killed: $(cat "$W/cut.out")"
}
killed get 32 21; rate 200
bulk web1 ns1 get $((32 * MB)) 21 65536 120; whole && [ "$(start_of)" -gt 5 ] && pass "a get goes on after kill -9 of the client: $OUT" || fail "get after a cut: $OUT"
killed put 128 22
# the server learns from the silence that this client is gone (30 s, spec 11.2), and keeps what has come
kari_wait_log "$W/s.log" 'test: bulk put ended: aborted, resume at [1-9]' 60 && pass "the server ends the put of a client that is gone, and keeps its chunks" || fail "the put did not end: $(grep 'test: bulk' "$W/s.log" | tail -3)"
bulk web1 ns1 put $((128 * MB)) 22 65536 200; whole && [ "$(start_of)" -gt 5 ] && pass "a put goes on after kill -9 of the client: $OUT" || fail "put after a cut: $OUT"
bulk web1 ns1 put $((8 * MB)) 23 65536 120; whole && [ "$(start_of)" = 0 ] && pass "another object starts from 0" || fail "another object: $OUT"
rate 20; _old=$(ctrl_pid karidns-ctrl)
(bulk web1 ns1 get $((32 * MB)) 24 65536 100; echo "$RC $OUT" > "$W/lost.out") & _x=$!
come 24; kill -9 "$_old"; _i=0; while [ "$(ctrl_pid karidns-ctrl)" = "$_old" ] || [ -z "$(ctrl_pid karidns-ctrl)" ] || [ "$(ctrl_show backend-link 2>/dev/null)" != 1 ]; do sleep 0.2; _i=$((_i + 1)); [ $_i -lt 150 ] || break; done
wait $_x; grep -Eq '^1 (lost|aborted)' "$W/lost.out" && pass "karidns-ctrl killed: the client gives up: $(cat "$W/lost.out")" || fail "after kill -9 of karidns-ctrl: $(cat "$W/lost.out")"
rate 200; bulk web1 ns1 get $((32 * MB)) 24 65536 120; whole && [ "$(start_of)" -gt 5 ] && pass "... and goes on with the next one: $OUT" || fail "with the next karidns-ctrl: $OUT"

echo "== D: beside a transfer"
(bulk web1 ns1 get $((128 * MB)) 31 1048576 120; echo "$RC $OUT" > "$W/side.out") & _x=$!
sleep 1; _ok=0; _i=0; while [ $_i -lt 5 ]; do
    echo '{"id":"1","op":"status"}' | ctrl_call ro > "$W/call.out" 2>&1 && _ok=$((_ok + 1)); "$DAG" @127.0.0.1 -p "$P" www.ex.test A +short +tries=1 +time=1 2>/dev/null | grep -q '^192.0.2.80$' || fail "DNS beside a transfer"
    _i=$((_i + 1)); done
[ ! -s "$W/side.out" ] || echo "(the transfer was over before the last question)"
wait $_x; [ $_ok = 5 ] && grep -q '^0 complete' "$W/side.out" && pass "another peer has 5 of 5 answers beside a transfer of 128 MiB: $(cat "$W/side.out")" || fail "$_ok of 5 answers; $(cat "$W/side.out") $(cat "$W/call.out")"
rate 20; (bulk web1 ns1 get $((32 * MB)) 32 65536 100; echo "$RC $OUT" > "$W/rev.out") & _x=$!
come 32; remote revoke web1 > "$W/a.out" 2>&1; wait $_x
grep -Eq '^1 (lost|aborted)' "$W/rev.out" && kari_wait_log "$W/s.log" 'test: bulk get ended: aborted' 5 2 && pass "a peer that is revoked in the middle gets nothing more: $(cat "$W/rev.out")" || fail "revoked: $(cat "$W/rev.out" "$W/a.out")"
echo '{"id":"1","op":"status"}' | ctrl_call ro > "$W/call.out" 2>&1 && pass "... and the others go on" || fail "after the revocation: $(cat "$W/call.out")"
ctrl_stop
cp "$CTRLBIN" "$W/karidns-ctrl"; chown root:wheel "$W/karidns-ctrl"; chmod 755 "$W/karidns-ctrl"
ctrl_start && { bulk ro ns1 get 16384 1 16384 20; echo "$OUT" | grep -q '^aborted status=5 ' && pass "the karidns-ctrl that is installed has no object" || fail "an ordinary karidns-ctrl: $OUT"; }
ctrl_stop || fail "the server does not end"
echo "$CHECKS checks, $FAILS failed"
[ "$FAILS" -eq 0 ] && { echo "PASS: run_ctrl_bulk_test"; exit 0; }
echo "FAIL: run_ctrl_bulk_test"; exit 1
