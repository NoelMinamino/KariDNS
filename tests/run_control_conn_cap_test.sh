#!/bin/sh
# ==============================================================================
# tests/run_control_conn_cap_test.sh - the control socket caps its connections (review of 2026-12-11, R2-2)
# ==============================================================================
# A client of the control socket (root, the run user, an allow-group member) could open any number of connections and, by
# authenticating and staying busy, keep them: every one is a descriptor of the process, shared with the TCP clients, the
# broker's connections and the database loader (RLIMIT_NOFILE).  The server now keeps at most 64 open (CTRL_CLIENTS_MAX):
#  1. 64 authenticated connections are held (tests/lib_ctl_hold.pl); 3 more are closed at once, without a challenge
#  2. meanwhile the server answers DNS over UDP and TCP, and karictl gets no challenge; the log says why (WARNING, once a second at most).
#     The held connections send nothing (every command ends a control connection), so the server keeps them for 15 s after their
#     authentication: steps 1 and 2 must end within that, and the holder reports that all 64 were still open when step 2 ended
#  3. once the held connections are closed, karictl works again (bounded wait)
# The EMFILE pause of the control socket is tested in tests/test_server_core.c (test_control_connection_cap_and_emfile), where the
# descriptors of a child can be used up.  SKIP without perl (Digest::SHA, IO::Socket::UNIX).
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"

perl -MDigest::SHA -MIO::Socket::UNIX -e 1 2>/dev/null || { echo "SKIP: perl with Digest::SHA and IO::Socket::UNIX is not installed"; exit 0; }
for b in karidns dag karictl; do
    [ -x "$ROOT/$b" ] || kari_make -C "$ROOT" "$b"
done
KARIDNS="$ROOT/karidns"
DAG="$ROOT/dag"
KARICTL="$ROOT/karictl"
CAP=64

W="$(mktemp -d /tmp/ctl_cap.XXXXXX)"
chmod 755 "$W"
PORT=$(kari_port 0 $((26000 + $$ % 5000)))
SERVER_PID=""
HOLD_PID=""
cleanup() {
    set +e
    [ -n "$HOLD_PID" ] && { touch "$W/go"; kill "$HOLD_PID" 2>/dev/null; wait "$HOLD_PID" 2>/dev/null; }
    [ -n "$SERVER_PID" ] && kari_kill_tree "$SERVER_PID"
    kari_kill_conf "$W/karidns.conf"
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

fail() {
    echo "[FAIL] $*"
    [ -f "$W/server.log" ] && { echo "--- server log (tail) ---"; tail -20 "$W/server.log"; }
    exit 1
}

SECRET="dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl"
cat > "$W/cap.zone" <<EOF
\$ORIGIN cap.test.
\$TTL 60
@    IN SOA ns1 hostmaster 1 3600 600 86400 60
@    IN NS  ns1
ns1  IN A   192.0.2.1
www  IN A   192.0.2.80
EOF
chmod 644 "$W/cap.zone"
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"nobody\";"
cat > "$W/karidns.conf" <<EOF
options { port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$W/ctl.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "cap.test" { type primary; file "$W/cap.zone"; };
EOF
chmod 644 "$W/karidns.conf"
kari_ctl_conf "$DIR/karictl-test.conf" "$W/karictl.conf" "$W/ctl.sock"

"$KARIDNS" -f "$W/karidns.conf" > "$W/server.log" 2>&1 &
SERVER_PID=$!
kari_wait_tcp_port "$PORT" 15 || fail "the server did not start"
kari_wait_answer "$DAG" "$PORT" cap.test 15 || fail "the server does not answer"
i=0
until "$KARICTL" -c "$W/karictl.conf" -t 5 status > "$W/ctl.txt" 2>&1; do
    i=$((i + 1)); [ "$i" -lt 50 ] || { cat "$W/ctl.txt"; fail "karictl status does not work before the test"; }
    sleep 0.2
done
echo "[OK] server up, karictl status works"

# 1. the cap
perl "$DIR/lib_ctl_hold.pl" --sock "$W/ctl.sock" --secret "$SECRET" --hold "$CAP" --extra 3 --status "$W/hold.txt" --go "$W/go" > "$W/hold.err" 2>&1 &
HOLD_PID=$!
i=0
while [ ! -f "$W/hold.txt" ]; do
    i=$((i + 1)); [ "$i" -lt 300 ] || { cat "$W/hold.err"; fail "the holder did not report within 60 s"; }
    kill -0 "$HOLD_PID" 2>/dev/null || { cat "$W/hold.err"; fail "the holder ended without a report"; }
    sleep 0.2
done
R=$(cat "$W/hold.txt")
[ "$R" = "HELD $CAP EXTRA eof eof eof" ] || fail "with $CAP connections held: '$R' (expected 'HELD $CAP EXTRA eof eof eof': the connections beyond the cap closed without a challenge)"
echo "[OK] $CAP control connections held, 3 more closed at once without a challenge"

# 2. karictl refused; DNS still answered; the log line (all while the 64 are held: checked after this step)
if "$KARICTL" -c "$W/karictl.conf" -t 5 status > "$W/ctl.txt" 2>&1; then fail "karictl status worked beyond the cap: $(cat "$W/ctl.txt")"; fi
grep -q "Failed to receive challenge" "$W/ctl.txt" || fail "karictl beyond the cap: $(cat "$W/ctl.txt")"
"$DAG" @127.0.0.1 -p "$PORT" www.cap.test A +nohexdump +time=10 +tries=2 > "$W/q.txt" 2>&1 || true
grep -E -q "^www\.cap\.test\.[[:space:]]+60[[:space:]]+IN[[:space:]]+A[[:space:]]+192\.0\.2\.80$" "$W/q.txt" || { cat "$W/q.txt"; fail "no UDP answer while the control connections are held"; }
"$DAG" @127.0.0.1 -p "$PORT" www.cap.test A +tcp +nohexdump +time=10 +tries=2 > "$W/q.txt" 2>&1 || true
grep -E -q "^www\.cap\.test\.[[:space:]]+60[[:space:]]+IN[[:space:]]+A[[:space:]]+192\.0\.2\.80$" "$W/q.txt" || { cat "$W/q.txt"; fail "no TCP answer while the control connections are held"; }
kari_wait_log "$W/server.log" "\[Control\] $CAP control connections are open (the most there can be): a new connection was closed at once" 5 ||
    fail "no log line for the closed connections"
echo "[OK] DNS answered over UDP and TCP; karictl beyond the cap: 'Failed to receive challenge'; the log says why"

# 3. the held connections go: karictl works again
touch "$W/go"
wait "$HOLD_PID" || true
HOLD_PID=""
E=$(cat "$W/hold.txt.end" 2>/dev/null || echo "no report")
[ "$E" = "OPEN $CAP" ] || fail "when step 2 ended the held connections were '$E' (expected 'OPEN $CAP': steps 1 and 2 ran while all of them were held)"
echo "[OK] all $CAP held connections were still open when step 2 ended"
i=0
until "$KARICTL" -c "$W/karictl.conf" -t 5 status > "$W/ctl.txt" 2>&1; do
    i=$((i + 1)); [ "$i" -lt 50 ] || { cat "$W/ctl.txt"; fail "karictl status does not work after the held connections were closed"; }
    sleep 0.2
done
echo "[OK] karictl status works again once the held connections are closed"

echo "[PASS] control connection cap"
exit 0
