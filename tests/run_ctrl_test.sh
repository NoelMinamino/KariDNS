#!/bin/sh
# run_ctrl_test.sh - the remote control channel from end to end (0.8 B1): karidns with remote-control, karictl remote on its host, karidns-ctrl as the client (docs/karidns-ctrl.md).
#   A  karicheck conf and the start of the server refuse: no program, users that something else has, a port that is taken, a directory of the admin socket that others can write;
#      what is only wrong for the channel (the state directory, a damaged peers file) does not stop DNS; without remote-control there is no process
#   B  enrollment: the question on a terminal (a pty) with y, n and nothing; a terminal that is lost, then `approve` with a wrong and the right fingerprint; `cancel`; a fingerprint
#      and a public key given in advance; no terminal; a second window; a name that is taken
#   C  karidns-ctrl call: the answers and the exit status, rights and permissions-ceiling, a wrong line sends nothing, a profile over descriptors, two calls at once, no key or
#      code in an argument list, in an output or in the log
#   D  rotation of the key of the client and of that of the server (both can be cut off by kill -9 and are finished later), --drop-pending, --finish with a peer that has not
#      confirmed; revocation, which survives a restart; support-report leaves the names out
# SKIP (exit 0, with the reason) without FreeBSD, root or an OpenSSL with ML-KEM.  About 60 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"
ctrl_need
FAILS=0; CHECKS=0
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
trap ctrl_cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
dns_ok() { "$DAG" @127.0.0.1 -p "$P" www.ex.test A +short +tries=1 +time=2 2>/dev/null | grep -q '^192.0.2.80$'; }

echo "== A"
# refuses TEXT SED: the configuration changed with SED: karicheck and karidns both say TEXT, and the server does not start
refuses() {
    ctrl_conf; sed -i '' "$2" "$W/s.conf"
    "$KARICHECK" conf "$W/s.conf" > "$W/kc.out" 2>&1; _kc=$?
    "$KARIDNS" -f -c "$W/s.conf" > "$W/r.log" 2>&1 & PID=$!
    _i=0; while kari_alive $PID && [ $_i -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done
    if kari_alive $PID; then kari_kill_tree $PID; _rc=0; else wait $PID; _rc=$?; fi; PID=""
    grep -q "$1" "$W/r.log" && [ $_rc -ne 0 ] || { fail "the start, $1: status $_rc, $(grep -v Zone "$W/r.log" | tail -2)"; return; }
    [ "${3:-}" = only-start ] || { [ $_kc -ne 0 ] && grep -q "$1" "$W/kc.out"; } || { fail "karicheck, $1: status $_kc, $(tail -3 "$W/kc.out")"; return; }
    pass "refused: $1"
}
refuses "karidns-ctrl-none" "s|/karidns-ctrl\";|/karidns-ctrl-none\";|"
refuses "does not exist" "s|user \"$CU\"; tx-user|user \"no-such-user\"; tx-user|"
refuses "must be two users" "s|tx-user \"$TU\"|tx-user \"$CU\"|"
refuses "karidns runs as" "s|tx-user \"$TU\"|tx-user \"nobody\"|"
chmod 777 "$W/run"; refuses "admin-socket" ""; chmod 755 "$W/run"
perl -MIO::Socket::INET -e '$s = IO::Socket::INET->new(Proto => "udp", LocalAddr => "127.0.0.1", LocalPort => $ARGV[0]) or die; $| = 1; print "up\n"; sleep 60' "$CP" > "$W/taken" & TAKEN=$!
kari_wait_log "$W/taken" up 5; refuses "cannot bind UDP 127.0.0.1 port $CP" "" only-start; kill $TAKEN; wait $TAKEN 2>/dev/null
ctrl_conf; sed -i '' '/^control-channel/d' "$W/s.conf"; su -m nobody -c "'$KARIDNS' -f -c '$W/s.conf'" > "$W/r.log" 2>&1; [ $? -ne 0 ] && grep -q 'started as root' "$W/r.log" && pass "refused: not started as root" || fail "not as root: $(tail -2 "$W/r.log")"
ctrl_conf; chmod 755 "$W/state"
"$KARICHECK" conf "$W/s.conf" > "$W/kc.out" 2>&1 && fail "karicheck accepts a state directory of mode 0755" || { grep -q 'must have mode 0700' "$W/kc.out" && pass "karicheck: the mode of the state directory" || fail "$(cat "$W/kc.out")"; }
: > "$W/s.log"; "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!
ctrl_ready 'karidns-ctrl.*exited (status=80' 20 && dns_ok && pass "a state directory with a wrong mode: no remote control, and DNS answers" || fail "$(tail -4 "$W/s.log")"
chmod 700 "$W/state"
# (root can look into it, the user of karidns-ctrl cannot)
mkdir -p "$W/shut/state"; chown "$CU" "$W/shut/state"; chmod 700 "$W/shut" "$W/shut/state"; sed "s|state-dir \"$W/state\"|state-dir \"$W/shut/state\"|" "$W/s.conf" > "$W/shut.conf"
"$KARICHECK" conf "$W/shut.conf" > "$W/kc.out" 2>&1 && fail "karicheck accepts a state directory that its user cannot reach" || { grep -q 'cannot be opened by its user: Permission denied' "$W/kc.out" && pass "karicheck: a state directory below one that its user cannot enter" || fail "$(cat "$W/kc.out")"; }
ctrl_ready 'ready: remote control on' 20 && pass "... and it comes up when that is right again" || fail "not up again: $(tail -4 "$W/s.log")"
ctrl_stop; sed -n '/remote-control {/,/^  };/!p' "$W/s.conf" > "$W/p.conf"; mv "$W/p.conf" "$W/s.conf"
"$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!
_i=0; while ! dns_ok && [ $_i -lt 50 ]; do sleep 0.2; _i=$((_i + 1)); done
dns_ok && [ -z "$(ctrl_pid karidns-ctrl)$(ctrl_pid karidns-ctrl-tx)" ] && ! grep -q CTRL "$W/s.log" && pass "without remote-control: no process, no line" || fail "without remote-control: $(grep CTRL "$W/s.log")"
ctrl_stop

echo "== B"
ctrl_conf
"$KARICHECK" conf "$W/s.conf" > "$W/kc.out" 2>&1 && grep -q "Listening (remote control, UDP) on: 127.0.0.1:$CP" "$W/kc.out" && pass "karicheck accepts the configuration" || fail "karicheck: $(cat "$W/kc.out")"
ctrl_start && pass "the server is up" || { fail "no start: $(tail "$W/s.log")"; exit 1; }
# tty_enroll NAME: `karictl remote enroll` on a terminal of its own; $CODE; its keyboard is descriptor 6
tty_enroll() {
    rm -f "$W/kbd" "$W/tty.out"; mkfifo "$W/kbd"
    script -q -t 0 "$W/tty.out" "$KARICTL" -c "$W/ctl.conf" remote enroll --name "$1" < "$W/kbd" > /dev/null 2>&1 & EPID=$!
    exec 6> "$W/kbd"
    kari_wait_log "$W/tty.out" '^  [A-Z2-7]\{8\} ' 10
    CODE=$(tr -d '\r' < "$W/tty.out" | sed -n 's/^  \([A-Z2-7 ]\{71\}\)$/\1/p')
}
hang_up() { exec 6>&-; _i=0; while kari_alive "$EPID" && [ $_i -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done; kari_kill_tree "$EPID"; wait "$EPID" 2>/dev/null; EPID=""; }
client_enroll() { : > "$W/client.out"; echo "$CODE" | ctrl_client "$1" enroll --server "$CIP:$CP" --name ns1 --timeout "${2:-20}" > "$W/client.out" 2>&1 & CL=$!; }
tty_enroll web1; echo y >&6              # typed before there is anything to compare: no answer
client_enroll web1
kari_wait_log "$W/tty.out" 'Approve? \[y/N\]' 10 && kari_wait_log "$W/client.out" 'Fingerprint of this host' 10
_f1=$(sed -n 's/.*Fingerprint of this host: //p' "$W/client.out"); _f2=$(tr -d '\r' < "$W/tty.out" | sed -n 's/.*Key fingerprint: //p')
[ -n "$_f1" ] && [ "$_f1" = "$_f2" ] && pass "both hosts show the same fingerprint" || fail "fingerprints: '$_f1' and '$_f2'"
remote peers | grep -q web1 && fail "enrolled before the answer"
echo y >&6; wait $CL; _rc=$?; hang_up
[ $_rc = 0 ] && remote peers | grep -q '^web1' && grep -q "Enrolled" "$W/client.out" && pass "y: enrolled" || fail "y: status $_rc $(cat "$W/client.out" "$W/tty.out")"
for _a in n ''; do
    tty_enroll web2; client_enroll web2; kari_wait_log "$W/tty.out" 'Approve? \[y/N\]' 10
    echo "$_a" >&6; wait $CL; _rc=$?; hang_up
    [ $_rc != 0 ] && ! remote peers | grep -q '^web2' && pass "'$_a': not enrolled (the client ends with $_rc)" || fail "'$_a': status $_rc $(cat "$W/client.out")"
done
tty_enroll web2; client_enroll web2 40; kari_wait_log "$W/tty.out" 'Approve? \[y/N\]' 10 && kari_wait_log "$W/client.out" 'Fingerprint of this host' 10
_f1=$(sed -n 's/.*Fingerprint of this host: //p' "$W/client.out")
kill -9 $(pgrep -P "$EPID"); hang_up      # (the karictl below script(1), and no other)
remote show | grep -q '^enrollment-peer *web2' && pass "a lost terminal: the enrollment waits" || fail "a lost terminal: $(remote show | grep enroll)"
remote approve web2 "0000 0000 0000 0000 0000 0000 0000 0000" > "$W/a.out" 2>&1 && fail "approve with another fingerprint" || pass "approve with another fingerprint is refused ($(cat "$W/a.out"))"
remote approve web2 "$_f1" > "$W/a.out" 2>&1; wait $CL && remote peers | grep -q '^web2' && pass "approve with the right one" || fail "approve: $(cat "$W/a.out" "$W/client.out")"
ctrl_code --name x < /dev/null && fail "an enrollment without a terminal"
wait "$EPID"; [ $? = 2 ] && grep -q 'no terminal to ask' "$W/enroll.out" && pass "no terminal, no fingerprint: refused before a code exists" || fail "$(cat "$W/enroll.out")"
ctrl_client web3 keygen --name web3 --pubkey-out "'$W/cl/web3.pub'" > "$W/keygen.out" 2>&1 && [ "$(stat -f %z "$W/cl/web3.pub")" = 2592 ] || fail "keygen --pubkey-out: $(cat "$W/keygen.out")"
ctrl_code --name web3 --allow read,notify --pubkey "$W/cl/web3.pub"
remote enroll --name y --expect-fingerprint 00000000000000000000000000000000 > "$W/a.out" 2>&1 && fail "a second window" || pass "one window at a time ($(cat "$W/a.out"))"
client_enroll web3; wait $CL; _rc=$?; wait "$EPID" && [ $_rc = 0 ] && remote peers | grep -A1 '^web3' | grep -q 'read notify\|read,notify' && pass "the public key given in advance: no question" || fail "pubkey: $(cat "$W/enroll.out" "$W/client.out")"
EPID=""
remote enroll --name web1 --expect-fingerprint 00000000000000000000000000000000 > "$W/a.out" 2>&1 && fail "a name twice" || pass "a name that is taken ($(cat "$W/a.out"))"
ctrl_code --name z --expect-fingerprint 00000000000000000000000000000000; remote cancel > /dev/null 2>&1; wait "$EPID"; [ $? = 1 ] && pass "cancel closes the window, and the other karictl says so" || fail "cancel: $(cat "$W/enroll.out")"
EPID=""

echo "== C"
call() { _d=$1; shift; ctrl_call "$_d" "$@" > "$W/call.out" 2> "$W/call.err"; echo $? > "$W/rc"; }
got() { RC=$(cat "$W/rc"); }        # (the call is a part of a pipe, and so in a shell of its own)
expect() { [ "$RC" = "$1" ] && grep -q "$2" "$W/call.out" && pass "$3" || fail "$3: status $RC, $(cat "$W/call.out" "$W/call.err")"; }
echo '{"id":"1","op":"hello"}' | call web1; got; expect 0 '"status":"ok"' "hello"
printf '{"id":"1","op":"hello"}\n{"id":"b","op":"status"}\n{"id":"c","op":"reload"}\n' | call web1; got
expect 1 '"id":"1".*"status":"ok"' "three requests in one run"
grep -q '"id":"b".*"status":"ok".*"zones":1,.*"ctrl_handshakes":' "$W/call.out" && pass "an operation of the DNS process, with the counters of karidns-ctrl" || fail "status: $(cat "$W/call.out")"
grep -q '"id":"c".*"status":"denied"' "$W/call.out" && pass "a right that the peer does not have: denied" || fail "reload: $(cat "$W/call.out")"
_h=$(ctrl_show handshakes)
printf '{"id":"1","op":"hello"}\n{"id":"2","op":"stop"}\n' | call web1; got
[ $RC = 2 ] && [ ! -s "$W/call.out" ] && [ "$(ctrl_show handshakes)" = "$_h" ] && pass "one wrong line: status 2, and nothing was sent" || fail "a wrong line: $RC $(cat "$W/call.out" "$W/call.err")"
echo '{"id":"1","op":"hello"}' | ctrl_client web1 call --server nobody > "$W/call.out" 2>&1; [ $? = 2 ] && pass "a server without a profile: 2" || fail "$(cat "$W/call.out")"
mkdir -m 700 "$W/cl/fd"; cp "$W/cl/web1/client.key" "$W/cl/fd/"; chown -R nobody "$W/cl/fd"
echo '{"id":"1","op":"hello"}' | su -m nobody -c "'$W/karidns-ctrl' call --state-dir '$W/cl/fd' --profile-fd 3 --profile-out-fd 4 3< '$W/cl/web1/servers/ns1' 4> '$W/cl/fd/out'" > "$W/call.out" 2>&1; RC=$?
expect 0 '"status":"ok"' "the profile over a descriptor"
(echo '{"id":"1","op":"hello"}' | ctrl_call web1 > "$W/two.a" 2>&1; echo $? >> "$W/two.a") & _x=$!
echo '{"id":"1","op":"hello"}' | call web1; got; wait $_x; [ $RC = 0 ] && [ "$(tail -1 "$W/two.a")" = 0 ] && pass "two calls at once wait for each other" || fail "two calls: $RC $(cat "$W/two.a")"
sed "s/\"permissions-ceiling\"//; s/permissions-ceiling { [^}]*}/permissions-ceiling { notify; }/" "$W/s.conf" > "$W/n.conf"; mv "$W/n.conf" "$W/s.conf"
"$KARICTL" -c "$W/ctl.conf" reload > /dev/null 2>&1; _i=0; while [ "$(ctrl_show permissions-ceiling)" != notify ] && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done
echo '{"id":"1","op":"status"}' | call web1; got; expect 1 '"status":"denied"' "a lower permissions-ceiling after a reload: denied"
ctrl_conf; "$KARICTL" -c "$W/ctl.conf" reload > /dev/null 2>&1; _i=0; while [ "$(ctrl_show permissions-ceiling)" = notify ] && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done
echo '{"id":"1","op":"status"}' | call web1; got; expect 0 '"status":"ok"' "... and back"
_seed=$(perl -e 'local $/; open F, "<", $ARGV[0]; binmode F; my $d = <F>; print unpack("H*", substr($d, 8, 32))' "$W/cl/web1/client.key")
_code=$(echo "$CODE" | tr -d ' ')
[ ${#_seed} = 64 ] && ! grep -riq "$_seed" "$W/s.log" "$W/call.out" "$W/client.out" "$W/two.a" && ! tr -d ' ' < "$W/s.log" | grep -q "$_code" && pass "no key and no code in the log or in an output" || fail "a key or a code is in a log"

echo "== D"
_k1=$(remote peers | grep -A2 '^web1' | sed -n 's/  key *//p')
ctrl_client web1 rotate --server ns1 > "$W/rot.out" 2>&1 && _k2=$(remote peers | grep -A2 '^web1' | sed -n 's/  key *//p') && [ "$_k1" != "$_k2" ] && pass "the client has a new key" || fail "rotate: $(cat "$W/rot.out")"
echo '{"id":"1","op":"hello"}' | call web1; got; expect 0 '"status":"ok"' "... and uses it"
remote rotate --server-key > "$W/a.out" 2>&1 && [ "$(ctrl_show next-server-key)" != - ] && pass "a new key for the server" || fail "rotate --server-key: $(cat "$W/a.out")"
remote rotate --server-key --finish > "$W/a.out" 2>&1 && fail "finished before the peers know the new key" || { grep -q 'have not confirmed' "$W/a.out" && pass "--finish waits for the peers: $(cut -c1-80 "$W/a.out")"; }
ctrl_client web1 rotate --server ns1 > "$W/rot.out" 2>&1; _rc=$?
[ $_rc != 0 ] && pass "a client cannot rotate its key meanwhile" || fail "KEY_ROTATE while the server has a next key: $(cat "$W/rot.out")"
_p=$(ctrl_pid karidns-ctrl); kill -9 "$_p"; _i=0; while [ "$(ctrl_pid karidns-ctrl)" = "$_p" ] || ! remote show > /dev/null 2>&1; do sleep 0.1; _i=$((_i + 1)); [ $_i -lt 150 ] || break; done
[ "$(ctrl_show next-server-key)" != - ] && pass "the rotation is still there after kill -9" || fail "the next key is gone"
for _c in web1 web2; do echo '{"id":"1","op":"hello"}' | call $_c; got; expect 0 '"status":"ok"' "$_c learns the new key"; done
remote peers | grep -A7 '^web1' | grep -q 'new server key confirmed' && pass "web1 has confirmed it" || fail "$(remote peers)"
remote rotate --server-key --finish --force > "$W/a.out" 2>&1 && grep -q 'enrolled again: web3' "$W/a.out" && pass "--finish --force names the peer that is lost" || fail "--finish --force: $(cat "$W/a.out")"
for _c in web1 web2; do echo '{"id":"1","op":"hello"}' | call $_c; got; expect 0 '"status":"ok"' "$_c with the new key of the server"; done
echo '{"id":"1","op":"hello"}' | call web3 --timeout 3; got; [ $RC = 9 ] && grep -q '"status":"no-answer"' "$W/call.out" && pass "web3 hears nothing: 9" || fail "web3: $RC $(cat "$W/call.out")"
"$KARICTL" -c "$W/ctl.conf" support-report -c "$W/s.conf" -o "$W/rep.txt" > "$W/a.out" 2>&1 && grep -q 'karictl remote show' "$W/rep.txt" && grep -q '^handshakes ' "$W/rep.txt" && ! grep -q 'web[12]' "$W/rep.txt" && ! grep -qi "$(ctrl_show server-key)" "$W/rep.txt" && pass "support-report has the counters, no name and no fingerprint" || fail "support-report: $(cat "$W/a.out"; grep -n 'web[12]' "$W/rep.txt" | head -3)"
remote revoke web1 > "$W/a.out" 2>&1 && echo '{"id":"1","op":"hello"}' | call web1 --timeout 3; got; [ $RC = 9 ] && pass "revoked: 9" || fail "revoke: $(cat "$W/a.out") $RC"
ctrl_stop && pass "the server ends" || fail "the server does not end"
[ -z "$(kari_conf_pids "$W/s.conf")" ] && ! pgrep -f "$W/karidns-ctrl" > /dev/null && pass "no process is left" || fail "left: $(pgrep -lf "$W")"
ctrl_start || fail "no second start: $(tail "$W/s.log")"
echo '{"id":"1","op":"hello"}' | call web1 --timeout 3; got; [ $RC = 9 ] && pass "... also after a restart" || fail "revoked, after a restart: $RC"
echo '{"id":"1","op":"hello"}' | call web2; got; expect 0 '"status":"ok"' "the other peer is served after the restart"
_f=$(ctrl_client web1 keygen --name web1 2>/dev/null | sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p'); ctrl_code --name web1 --expect-fingerprint "$_f" && client_enroll web1 5 && wait $CL
[ $? != 0 ] && ! remote peers | grep -q '^web1' && pass "the revoked key cannot be enrolled again" || fail "the revoked key was enrolled again"
remote cancel > /dev/null 2>&1; wait "$EPID" 2>/dev/null; EPID=""
perl -e 'open F, "+<", $ARGV[0] or die; binmode F; seek F, 20, 0; read F, my $b, 2; seek F, 20, 0; print F ~$b; close F' "$W/state/peers"; ctrl_stop
: > "$W/s.log"; "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!
ctrl_ready 'karidns-ctrl.*exited (status=80' 20 && dns_ok && grep -q '(ctrl.state)' "$W/s.log" && pass "a damaged peers file: no remote control (nobody is let in by guess), and DNS answers" || fail "damaged peers: $(tail -4 "$W/s.log")"
ctrl_stop
echo "$CHECKS checks, $FAILS failed"
if [ "$FAILS" -eq 0 ]; then echo "PASS: run_ctrl_test"; exit 0; fi
echo "FAIL: run_ctrl_test"; exit 1
