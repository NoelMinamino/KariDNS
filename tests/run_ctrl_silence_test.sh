#!/bin/sh
# run_ctrl_silence_test.sh - who is not authenticated hears nothing from the port of karidns-ctrl (0.8 B1; docs/kdctl1-spec.md 18.1, groups A - G and K).
#
# Silence is measured outside the daemon: a packet capture on lo0 sees every datagram that leaves the control port and every ICMP error.  tests/ctrl_forge.c is the attacker; it
# has the keys of a real client, so that what it sends gets as far as anybody can get.  Each case stands between two genuine handshakes of another client, which the capture
# must show whole (6 datagrams, 6,724 octets): a capture that is blind or a daemon that is dead is a failure and never silence.  In between are compared
#   the datagrams from the port and the ICMP errors (0), the reason of each drop in `karictl remote show`, the counters of what was sent, handshakes and sessions, writes to
#   the state files and the files themselves, slots left over, the process ids, and the lines in the log.
# First of all the checks are tried on a daemon that does answer (a hook of karidns-ctrl-test): they must notice it.
#
#   A  noise of every length, first datagrams of other protocols; no daemon, or one that is being started: no ICMP either
#   B  header, length, tag, locator, parts, copies, order; bodies that are wrong under a genuine signature
#   C  floods: junk, false tags, false signatures, single fragments from many addresses; false DATA for a session
#   D  replays: at once, after kill -9, after a restart of the server, without the replay record, from another address; copies in a race
#   E  signatures of another key or another use; a client that is revoked, also in an open session; enrollment without a window, with a used code, with a second key
#   F  octets sent and received, IPv4 and IPv6
#   G  clocks: 119 s and 121 s beside, one hour, a server whose clock goes back
#   K  the user of the helper cannot open the files of the daemon; the helper connects the shared socket; records that the helper must not send
#
# CTRL_LONG=1 also waits for a lost replay record with the real constant (250 s).  SKIP without FreeBSD, root, tcpdump or an OpenSSL with ML-KEM.  About 4 minutes.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"
CTRLTEST="${CTRLTEST:-$ROOT/karidns-ctrl-test}"; CTRLSHORT="${CTRLSHORT:-$ROOT/karidns-ctrl-short}"; TXTEST="${TXTEST:-$ROOT/karidns-ctrl-tx-test}"; FORGE="${FORGE:-$ROOT/ctrl_forge}"
ctrl_need
command -v tcpdump >/dev/null 2>&1 || { echo "SKIP: no tcpdump"; exit 0; }
[ -x "$CTRLTEST" ] && [ -x "$CTRLSHORT" ] && [ -x "$TXTEST" ] && [ -x "$FORGE" ] || kari_make -C "$ROOT" karidns-ctrl-test karidns-ctrl-short karidns-ctrl-tx-test ctrl_forge >/dev/null || exit 1
FAILS=0; CHECKS=0; CAP=""; ALIAS=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
V6=""; ifconfig lo0 2>/dev/null | grep -q 'inet6 ::1 ' && { V6=1; ADDRS="127.0.0.1; ::1;"; }
finish() {
    set +e
    [ -n "$CAP" ] && kill "$CAP" 2>/dev/null
    [ -n "$ALIAS" ] && ifconfig lo0 -alias 127.0.0.2
    ctrl_cleanup
}
trap finish EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
if ! ifconfig lo0 | grep -q 'inet 127.0.0.2 '; then ifconfig lo0 alias 127.0.0.2/32 && ALIAS=1; fi       # the address of the attacker: an answer to it stays on lo0

# ---- the capture ----
capture() {
    [ -n "$CAP" ] && { kill "$CAP"; wait "$CAP" 2>/dev/null; }
    : > "$W/cap.txt"
    : > "$W/cap.err"
    tcpdump -i lo0 -n -l -q --immediate-mode "(udp and src port $CP) or icmp or icmp6" > "$W/cap.txt" 2> "$W/cap.err" &
    CAP=$!
    kari_wait_log "$W/cap.err" 'listening on' 10 || { fail "tcpdump does not start: $(cat "$W/cap.err")"; exit 1; }
}
from_port() { grep -c "\.$CP > " "$W/cap.txt"; }                                                         # datagrams that left the control port
icmp() { grep -c "udp port $CP" "$W/cap.txt"; }                                                          # "... udp port N unreachable"
octets() { awk -v p=".$CP" 'index($3, p) == length($3) - length(p) + 1 && length($3) > length(p) { n += $NF } END { print n + 0 }' "$W/cap.txt"; }
wait_port() { _i=0; while [ "$(from_port)" -lt "$1" ] && [ $_i -lt 200 ]; do sleep 0.1; _i=$((_i + 1)); done; }      # (up to 20 s: an fsync of the daemon can take seconds on a busy host)

forge() { "$FORGE" --to "${TO:-127.0.0.1}#$CP" "$@"; }                                                   # with no key
victim() { forge --dir "$W/f_vic" --server ns1 --from 127.0.0.2 "$@"; }                                  # with the key of the client "vic"
val() { echo " $1" | sed -n "s/.* $2=\([0-9]*\).*/\1/p" | tail -1; }

# a genuine handshake of the client "ctl", and the capture sees all of it (the positive control)
good() {
    _n=$(from_port); _o=$(octets)
    _r=$(forge --dir "$W/f_ctl" --server ns1 --wait 20000 --want 6 good | tail -1)
    wait_port $((_n + 6))
    [ "$(($(from_port) - _n))" = 6 ] && [ "$(($(octets) - _o))" = 6724 ] && [ "$_r" = "sent=6 bytes=7200 back=6 back-bytes=6724" ] && return 0
    BLIND="the genuine handshake is not seen as it should be: $_r; captured $(($(from_port) - _n)) datagrams, $(($(octets) - _o)) octets"
    return 1
}

state() { (cd "$W/state" && for f in peers server.key replay; do stat -f '%N %m %z' $f; md5 -q $f; done) 2>/dev/null; }
# what the kernel has lost: at a full socket, and before that at the full input queue of the loopback interface (256 datagrams for the whole host; netisr, "ip" and "ip6" of netstat -Q),
# where no counter of UDP sees it.  A sender that is faster than the queue is emptied has no error for it
overflow() {
    { netstat -s -p udp; netstat -Q; } | awk '/dropped due to full socket buffers/ { n += $1 } /^Workstreams/ { w = 1 } w && ($3 == "ip" || $3 == "ip6") { n += $8 } END { print n + 0 }'
}
show_file() { remote show > "$1" 2>/dev/null; }
item() { awk -v k="$2" '$1 == k { print $2 }' "$1"; }
grew() { echo $(($(item "$W/s1" "$1") - $(item "$W/s0" "$1"))); }

# silent NAME "drop-REASON[+REASON...]=NUMBER|any ..." COMMAND...  : NUMBER drops for one of these reasons, and nothing else happens
silent() {
    _name=$1; _want=$2; shift 2
    WHY=""; BLIND=""
    good || WHY=$BLIND
    sleep 0.1
    show_file "$W/s0"; _st=$(state); _c0=$(from_port); _i0=$(icmp); _ov=$(overflow); _l0=$(grep -c '\[CTRL\]' "$W/s.log")
    _p0="$(ctrl_pid karidns-ctrl) $(ctrl_pid karidns-ctrl-tx)"
    _out=$("$@" 2>&1); _sent=$(val "$_out" sent)
    sleep "${QUIET:-3}"                    # longer than a slot lives (2 s) and than anything is repeated (1 s)
    show_file "$W/s1"
    [ -n "$_sent" ] && [ "$_sent" -gt 0 ] || WHY="$WHY; nothing was sent: $_out"
    [ "$(from_port)" = "$_c0" ] || WHY="$WHY; $(($(from_port) - _c0)) datagrams left the port"
    [ "$(icmp)" = "$_i0" ] || WHY="$WHY; $(($(icmp) - _i0)) ICMP errors"
    [ "$(state)" = "$_st" ] || WHY="$WHY; a state file has changed"
    [ "$(ctrl_pid karidns-ctrl) $(ctrl_pid karidns-ctrl-tx)" = "$_p0" ] || WHY="$WHY; the processes are others"
    [ "$(grew sessions)" -le 0 ] || WHY="$WHY; $(grew sessions) new sessions"
    for _k in handshakes state-writes tx-datagrams-handshake tx-datagrams-session tx-queue-full; do
        [ "$(grew $_k)" = 0 ] || WHY="$WHY; $_k grew by $(grew $_k)"
    done
    [ "$(item "$W/s1" slots)" = 0 ] || WHY="$WHY; $(item "$W/s1" slots) slots are left"
    _lost=$(($(overflow) - _ov)); _got=$(grew received)
    [ $((_got + _lost)) -ge "${_sent:-0}" ] && [ "$_got" -le "${_sent:-0}" ] || WHY="$WHY; $_sent sent, $_got received, $_lost lost by the kernel"
    _named=" "
    for _w in $_want; do
        _sum=0
        for _k in $(echo "${_w%=*}" | tr '+' ' '); do _k="drop-${_k#drop-}"; _named="$_named$_k "; _sum=$((_sum + $(grew "$_k"))); done
        case "${_w#*=}" in
            any) [ "$_sum" -gt 0 ] || WHY="$WHY; no $_w" ;;
            *) [ "$_sum" -le "${_w#*=}" ] && [ $((_sum + _lost)) -ge "${_w#*=}" ] || WHY="$WHY; $_w, but $_sum" ;;
        esac
    done
    for _k in $(awk '/^drop-/ { print $1 }' "$W/s1"); do case "$_named" in *" $_k "*) ;; *) [ "$(grew "$_k")" = 0 ] || WHY="$WHY; $_k=$(grew "$_k") was not expected" ;; esac; done
    _l=$(($(grep -c '\[CTRL\]' "$W/s.log") - _l0)); [ "$_l" -le "${LINES_OK:-1}" ] || WHY="$WHY; $_l lines in the log"
    good || WHY="$WHY; afterwards: $BLIND"
    if [ -z "$WHY" ]; then [ -n "${TRY:-}" ] || pass "$_name ($_sent sent, 0 back)"; return 0; fi
    [ -n "${TRY:-}" ] || fail "$_name: ${WHY#; }"
    return 1
}
# answered NAME COMMAND...: one answer (6 datagrams), whatever comes twice
answered() {
    _name=$1; shift; WHY=""
    good || WHY=$BLIND
    _c0=$(from_port); _o0=$(octets)
    _out=$("$@" 2>&1); wait_port $((_c0 + 6)); sleep 1            # (and no second one)
    [ "$(($(from_port) - _c0))" = 6 ] && [ "$(($(octets) - _o0))" = 6724 ] || WHY="$WHY; $(($(from_port) - _c0)) datagrams, $(($(octets) - _o0)) octets"
    good || WHY="$WHY; afterwards: $BLIND"
    if [ -z "$WHY" ]; then pass "$_name"; else fail "$_name: ${WHY#; } ($_out)"; fi
}
no_answer() {      # NAME COMMAND...: nothing leaves, whatever the counters say (used where the server has just been started)
    _name=$1; shift
    _c0=$(from_port); _i0=$(icmp)
    _out=$("$@" 2>&1); sleep 1.5
    [ "$(from_port)" = "$_c0" ] && [ "$(icmp)" = "$_i0" ] && [ "$(val "$_out" sent)" -gt 0 ] && pass "$_name" || fail "$_name: $(($(from_port) - _c0)) datagrams, $(($(icmp) - _i0)) ICMP errors ($_out)"
}

ctrl_again() {     # waits until the pair is up again: PID-BEFORE [SECONDS]
    _i=0
    while { [ -z "$(ctrl_pid karidns-ctrl)" ] || [ "$(ctrl_pid karidns-ctrl)" = "$1" ] || ! remote show > /dev/null 2>&1; } && [ $_i -lt $((${2:-20} * 10)) ]; do sleep 0.1; _i=$((_i + 1)); done
    remote show > /dev/null 2>&1
}
serve_with() {     # PROGRAM [HELPER]: the server with these two, and the two clients ("ctl": the control, "vic": whose keys the attacker has)
    ctrl_stop
    cp "$1" "$W/karidns-ctrl"; cp "${2:-$CTRLTX}" "$W/karidns-ctrl-tx"; chmod 755 "$W/karidns-ctrl" "$W/karidns-ctrl-tx"
    rm -rf "$W/state"; mkdir "$W/state"; chown "$CU" "$W/state"; chmod 700 "$W/state"
    ctrl_start || { fail "the server does not start with $1: $(tail -5 "$W/s.log")"; exit 1; }
    for _n in ctl vic; do client "$_n"; done
    capture
}
client() {         # NAME: a client that is enrolled, and a copy of its keys for the attacker
    rm -rf "$W/cl/$1" "$W/f_$1"
    ctrl_peer "$1" "$1" read || { fail "the client $1 cannot be enrolled"; exit 1; }
    cp -R "$W/cl/$1" "$W/f_$1"; chown -R root "$W/f_$1"
}
CB="$CTRLBIN"
hook() { echo "$1" > "$W/state/.t"; chmod 644 "$W/state/.t"; mv "$W/state/.t" "$W/state/test"; sleep "${2:-1.2}"; }       # (read in every turn of the loop, and there is one each second)

ctrl_conf
echo "== the checks notice a daemon that answers"
serve_with "$CTRLTEST" "$TXTEST"
silent "a daemon that keeps the rules: noise" "format+locator+data=1502" forge --from 127.0.0.2 lengths_plain
hook "leak=1"
TRY=1
if silent "leak" "format=any" forge --from 127.0.0.2 --wait 100 probes; then fail "a daemon that answers every drop was not noticed"; else case "$WHY" in *"datagrams left the port"*) pass "an answer to what is dropped is noticed (${WHY#; })" ;; *) fail "noticed, but not the datagrams: $WHY" ;; esac; fi
TRY=""
hook "leak=0"
kill -STOP "$CAP"
if TRY=1 silent "blind" "format=any" forge --from 127.0.0.2 --wait 100 probes; then fail "a capture that sees nothing was taken for silence"; else pass "a capture that sees nothing is not silence"; fi
TRY=""
kill -CONT "$CAP"; capture

hook "clock=119"
for _t in 119 122; do                    # (the server is ahead: the same as a client that is behind, and the last timestamp of this one stays right)
    _c0=$(from_port); victim good > /dev/null; [ $_t = 122 ] || wait_port $((_c0 + 6)); sleep 1; _c0=$(($(from_port) - _c0))
    [ $_c0 = $([ $_t = 119 ] && echo 6 || echo 0) ] && pass "G1 $_t s behind: $_c0 datagrams" || fail "G1 $_t s behind: $_c0 datagrams"
    hook "clock=122"
done
hook "clock=0"

echo "== K: the helper"
hook "forbidden=1"
_c0=$(from_port); sleep 1
[ "$(from_port)" = "$_c0" ] && grep -q 'egress helper: .*not sent' "$W/s.log" && pass "K3 records with a wrong type, length or destination do not leave, and the log says so" || fail "K3: $(($(from_port) - _c0)) datagrams; $(grep 'egress helper' "$W/s.log" | tail -2)"
hook "forbidden=0" 0
_a=$(ctrl_pid karidns-ctrl)
for _f in server.key peers replay; do su -m "$TU" -c "cat '$W/state/$_f'" > /dev/null 2>&1 && fail "K1 the user of the helper can read $_f"; done
su -m "$TU" -c "ls '$W/state'" > /dev/null 2>&1 && fail "K1 the user of the helper can list the state directory" || pass "K1 the user of the helper can open none of the files of the daemon"
for _u in "$TU" "$CU" nobody; do su -m "$_u" -c "'$KARICTL' -s '$W/run/adm.sock' remote show" > "$W/adm.out" 2>&1 && fail "E5 $_u can use the admin socket"; done
grep -q 'Permission denied' "$W/adm.out" && pass "E5 only root can use the admin socket" || fail "E5: $(cat "$W/adm.out")"
for _s in USR1 USR2; do                    # the helper calls connect() on the shared socket; ... and undoes it at once
    _a=$(ctrl_pid karidns-ctrl); kill -$_s "$(ctrl_pid karidns-ctrl-tx)"
    if ctrl_again "$_a" && grep -q '(ctrl.socket)' "$W/s.log" && good; then pass "K2 SIG$_s: a socket that was connected is replaced, and clients are served again"; else fail "K2 SIG$_s: $BLIND $(grep '\[CTRL\]' "$W/s.log" | tail -4)"; fi
done
[ "$(icmp)" = 0 ] && pass "K2 no ICMP error meanwhile" || fail "K2 $(icmp) ICMP errors"

echo "== A, B, C, E: the daemon as it is shipped"
serve_with "$CTRLBIN"
silent "A1 noise of every length" "format+locator+data=1502" forge --from 127.0.0.2 lengths_plain
silent "A1 real headers cut off or too long, and unknown locators" "format+locator=501" forge --from 127.0.0.2 lengths_real
silent "A2 first datagrams of DNS, DTLS, QUIC, WireGuard, NTP, SNMP, SIP, STUN ..." "format=60" forge --from 127.0.0.2 probes
[ -z "$V6" ] || TO=::1 silent "A1 noise over IPv6" "format+locator+data=1502" forge lengths_plain
silent "B1 each octet of the header, and wrong lengths" "format=216 locator=16" victim header
silent "B2 an unknown locator" "locator=6" victim locator
silent "B2 a false tag" "tag=6" victim tag
silent "B4 five of six fragments" "" victim part
answered "B3 copies, equal and with other contents: one answer" victim copies
answered "B5 backwards, half of it lost and sent again: one answer" victim order
for _m in 3 16; do                         # (the answer goes to the address whose copy was whole first, so it is counted in the daemon)
    sleep 1; show_file "$W/s0"; victim race $_m > /dev/null; show_file "$W/s1"
    _i=0; while [ $_m = 3 ] && [ "$(grew tx-datagrams-handshake)" -lt 6 ] && [ $_i -lt 100 ]; do sleep 0.2; show_file "$W/s1"; _i=$((_i + 1)); done
    sleep 1; show_file "$W/s1"
    _t=$(grew tx-datagrams-handshake)
    { [ "$_t" = 6 ] || { [ "$_t" = 0 ] && [ $_m = 16 ]; }; } && good && pass "D8 each fragment from $_m other addresses too: at most one answer ($_t datagrams)" || fail "D8 $_m copies: $_t datagrams $BLIND"
done
_n=0; _bad=""
while :; do                                # 14 of them, in one case: a signature check for some, never an answer
    _c0=$(from_port); _r=$(victim --wait 100 body $_n); [ $? = 3 ] && break
    sleep 0.4; [ "$(from_port)" = "$_c0" ] || _bad="$_bad $_n"
    _n=$((_n + 1))
done
[ $_n = 14 ] && [ -z "$_bad" ] && good && pass "B6 14 wrong bodies under a genuine signature: 0 back" || fail "B6 of $_n bodies these were answered:$_bad $BLIND"
silent "E1 a signature that is false" "signature=1" victim sig
silent "E1 a signature for another use" "signature=1" victim context
silent "E1 a signature of another key" "signature=1" victim stranger
silent "G1 121 s behind" "time=6" victim time -121
silent "G1 121 s ahead" "time=6" victim time 121
client late
late() { forge --dir "$W/f_late" --server ns1 --from 127.0.0.2 "$@"; }
answered "G1 119 s ahead" late time 119
silent "G1 (a timestamp older than the last one)" "time=6" victim time -119
silent "C DATA for sessions that nobody has" "data=300" victim data 300
silent "E4 an enrollment without a window" "format+locator=8" forge --dir "$W/f_vic" --server ns1 --from 127.0.0.2 enroll "$(sed -n 's/^  \([A-Z2-7 ]\{71\}\)$/\1/p' "$W/enroll.out")"
QUIET=4
silent "C4 20,000 datagrams of junk" "locator=any" victim junk 20000
silent "C4 20,000 with a known locator and false tags" "tag+budget=any" victim tags 20000
silent "C2 40 false signatures" "signature+verify-budget+budget=any slot+tag+time=0" victim sig 40
silent "C1 2,000 single fragments with right tags from 2,000 addresses" "budget+slot=any" victim slots 2000
QUIET=3

echo "== C7, D5, E2: an open session"
mkfifo "$W/s.in"
open_session() { victim session < "$W/s.in" > "$W/s.out" 2>&1 & SP=$!; exec 7> "$W/s.in"; kari_wait_log "$W/s.out" '^up' 10; }
ask() { _k=$(grep -c "$2" "$W/s.out"); echo "$1" >&7; kari_wait_log "$W/s.out" "$2" 8 $((_k + 1)); }
open_session && ask hello '^answer' && pass "a session, and an answer in it" || fail "no session: $(cat "$W/s.out")"
show_file "$W/s0"; _c0=$(from_port)
ask "forge 200" '^forged'
_i=0; show_file "$W/s1"; while [ "$(grew drop-data)" -le 0 ] && [ $_i -lt 100 ]; do sleep 0.1; show_file "$W/s1"; _i=$((_i + 1)); done
sleep 0.5; show_file "$W/s1"               # (a window for an answer that must not come)
[ "$(from_port)" = "$_c0" ] && [ "$(grew drop-data)" -gt 0 ] && good && ask hello '^answer' && pass "C7 200 false DATA for this session: 0 back; other clients are served, and the session goes on" || fail "C7: $(($(from_port) - _c0)) datagrams, drop-data $(grew drop-data) $BLIND $(tail -1 "$W/s.out")"
_c0=$(from_port); ask replay '^replayed'; sleep 1.5
[ "$(from_port)" = "$_c0" ] && ask hello '^answer' && pass "D5 every datagram of the session once more, from another address: 0 back" || fail "D5: $(($(from_port) - _c0)) datagrams"
victim keep "$W/m.revoked" > /dev/null
remote revoke vic > "$W/revoke.out" 2>&1 || fail "revoke: $(cat "$W/revoke.out")"
_c0=$(from_port)
ask hello '^none'; echo quit >&7; exec 7>&-; wait "$SP"
[ "$(from_port)" = "$_c0" ] && pass "E2 from the end of \`revoke\` on nothing in the open session" || fail "E2 $(($(from_port) - _c0)) datagrams in the open session"
silent "E2 a handshake with the revoked key" "locator=6" victim replay "$W/m.revoked"

echo "== D: replays"
client vic
answered "D1 a genuine message" victim save "$W/m1"
silent "D1 the same at once" "time=6" victim replay "$W/m1"
silent "D1 the same from its own address" "time=6" forge replay "$W/m1"
victim keep "$W/m2" > /dev/null
answered "D6 a message that was caught, from another address" forge replay "$W/m2"
silent "D6 the real one afterwards" "time=6" victim replay "$W/m2"
_a=$(ctrl_pid karidns-ctrl); kill -9 "$_a"
no_answer "A3 while there is no daemon: 0 back, no ICMP" forge --from 127.0.0.2 --wait 50 probes
ctrl_again "$_a" && silent "D2 a replay after kill -9" "time=6" victim replay "$W/m2" || fail "karidns-ctrl does not come back: $(tail -5 "$W/s.log")"
_a=$(ctrl_pid karidns-ctrl); kill -TERM "$_a"; ctrl_again "$_a" && silent "D2 a replay after a clean restart" "time=6" victim replay "$W/m2" || fail "karidns-ctrl does not come back after SIGTERM"
ctrl_stop && ctrl_start && silent "D2 a replay after a restart of the server" "time=6" victim replay "$W/m2" || fail "the server does not start again"
answered "D2 and a new message is answered" victim good

echo "== E4, E9: enrollment"
EN="$W/f_vic"
en() { forge --dir "$EN" --server ns1 --from 127.0.0.2 --wait 400 "$@"; }
en_answer() { echo "$1" | grep -q 'EN2 is genuine'; }
_f=$(ctrl_client third keygen --name third 2>&1 | sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p')
ctrl_code --name third --expect-fingerprint "$_f" || fail "no code: $(cat "$W/enroll.out")"
FPR_CODE=$CODE
_c0=$(from_port); _r=$(en enroll "$(echo "$CODE" | sed 's/^......../AAAAAAAA/')" 2>&1); [ "$(from_port)" = "$_c0" ] && pass "E4 a code that is not the right one" || fail "E4 a wrong code: $_r"
_c0=$(from_port); _r=$(en enroll-other "$CODE" 2>&1); kari_wait_log "$W/s.log" '(ctrl.alert)' 10; sleep 0.5
[ "$(from_port)" = "$_c0" ] && ! remote peers | grep -q '^third' && grep -q '(ctrl.alert)' "$W/s.log" && pass "E9 the right code with a key that was not announced: 0 back, CRIT, nobody enrolled" || fail "E9: $(($(from_port) - _c0)) datagrams, $_r; $(remote peers)"
wait "$EPID"; [ $? -ne 0 ] && pass "E9 karictl says that it failed" || fail "E9 karictl: $(cat "$W/enroll.out")"
EPID=""
_c0=$(from_port); en enroll "$FPR_CODE" > /dev/null 2>&1; sleep 0.5; [ "$(from_port)" = "$_c0" ] && pass "E4 the window is closed then" || fail "E4 the window is still open"

echo "== F: octets"
F4=$(forge --dir "$W/f_ctl" --server ns1 --wait 20000 --want 6 good | tail -1)
F6="sent=6 bytes=7200 back=6 back-bytes=6724"
[ -z "$V6" ] || F6=$(TO=::1 forge --dir "$W/f_ctl" --server ns1 --wait 20000 --want 6 good | tail -1)
[ "$F4" = "sent=6 bytes=7200 back=6 back-bytes=6724" ] && [ "$F6" = "$F4" ] && pass "F1 a handshake: 7,200 octets in, 6,724 out, over IPv4${V6:+ and IPv6}" || fail "F1: $F4 / $F6"
for _t in 127.0.0.1 ${V6:+::1}; do
    _f=$(ctrl_client e4 keygen --name e4 2>&1 | sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p'); cp -R "$W/f_vic" "$W/f_e4"; cp "$W/cl/e4/client.key" "$W/f_e4/client.key"
    ctrl_code --name e4 --expect-fingerprint "$_f"
    _r=$(TO=$_t forge --dir "$W/f_e4" --server ns1 --wait 1500 enroll "$CODE" 2>&1)
    [ "$(echo "$_r" | tail -1)" = "sent=8 bytes=9600 back=8 back-bytes=9524" ] && en_answer "$_r" && pass "F1 an enrollment to $_t: 9,600 octets in, 9,524 out" || fail "F1 enrollment: $_r"
    remote cancel > /dev/null 2>&1; kill "$EPID" 2>/dev/null; wait "$EPID" 2>/dev/null; EPID=""; rm -rf "$W/cl/e4" "$W/f_e4"
done

echo "== D4: one copy of the replay record is damaged, with the real window: the message is still new enough for the clock"
restart() {        # kill -9, and a new start of the whole server (the manager alone would wait longer each time)
    kill -9 "$(ctrl_pid karidns-ctrl)"; ctrl_stop; ${1:-true}; ctrl_start || fail "the server does not come back: $(tail -5 "$W/s.log")"
}
damage() { perl -e 'open F, "+<", $ARGV[0] or die; binmode F; my $n = (-s F) / 2; for my $h (@ARGV[1 .. $#ARGV]) { seek F, $h * $n, 0; print F "\xff" x $n } close F' "$W/state/replay" "$@"; }
# one copy of the record of the client "vic", the last one that was written or the other one: 512 records of 64 octets in each half, and in each: locator (16), last_ts (8), seq (8)
one_copy() {
    perl -e 'my ($file, $which, $prof) = @ARGV; local $/; open P, "<", $prof or die; <P> =~ /"locator":"([0-9a-f]{32})"/ or die; my $loc = pack "H*", $1;
        open F, "+<", $file or die; binmode F; my $d = <F>;
        for my $i (0 .. 511) { my @o = ($i * 64, 32768 + $i * 64); next if grep { substr($d, $_, 16) ne $loc } @o; my @q = map { unpack "Q>", substr($d, $_ + 24, 8) } @o;
            my $at = $o[($q[1] > $q[0]) == ($which eq "newer") ? 1 : 0]; seek F, $at + 20, 0; print F ~substr($d, $at + 20, 4); close F; exit 0 }
        die "no such record\n"' "$W/state/replay" "$1" "$W/f_vic/servers/ns1" || fail "the record of the client was not found"
}
newer() { one_copy newer; }
older() { one_copy older; }
both() { damage 0 1; }
gone() { rm "$W/state/replay"; }
short() { truncate -s 1000 "$W/state/replay"; }
for _h in newer older; do
    remote revoke vic > /dev/null 2>&1; client vic
    victim --wait 20000 --want 6 save "$W/m3" | grep -q "back=6" || fail "D4 $_h: the message that is sent again later was not answered"
    restart $_h
    silent "D4 the $_h copy damaged: a message that had been answered" "time=6" victim replay "$W/m3"
    remote show | grep -q "^recovery *vic," && pass "D4 ... its client waits for the end of the recovery, and the other one does not" || fail "D4 $_h: no recovery: $(remote show | grep recovery)"
    silent "D4 ... and a new message of this client" "time=6" victim good
done
echo "== D3, D4, D7, G: a replay record that is damaged, writes that fail, clocks (a build with a window of 3 s)"
serve_with "$CTRLSHORT"
for _h in newer both gone short; do
    victim --wait 20000 --want 6 save "$W/m3" | grep -q "back=6" || fail "D4 $_h: the message that is sent again later was not answered"
    restart $_h
    no_answer "D4 replay record, $_h: a message that had been answered" victim replay "$W/m3"
    _t0=$(date +%s); no_answer "D4 ... and a new one of this client during the wait" victim good
    _i=0; while :; do _r=$(victim --wait 1000 --want 6 good | tail -1); case "$_r" in *back=6*) break ;; esac; _i=$((_i + 1)); [ $_i -lt 40 ] || break; sleep 0.7; done
    _t=$(($(date +%s) - _t0)); [ $_i -lt 40 ] && [ $_t -ge 13 ] && [ $_t -le 25 ] && pass "D4 ... which is served again after 2W + 10 s ($_t s of 16)" || fail "D4 ... served again after $_t s: $_r"
    no_answer "D4 ... and the old message still not" victim replay "$W/m3"
done
hook "die-after-persist=1"
no_answer "D3 killed between the write and the answer" victim save "$W/m4"
hook "" 0; ctrl_stop; ctrl_start; no_answer "D3 ... then the same message" victim replay "$W/m4"
hook "fail-replay=1"
no_answer "D7 the record cannot be written" victim save "$W/m5"
restart; no_answer "D7 ... and the same message after a crash" victim replay "$W/m5"
hook "clock=-3600"; restart
no_answer "G1 the server's clock is one hour behind: a genuine message" victim good
hook ""; restart
_i=0; while :; do _r=$(victim --wait 1000 --want 6 good | tail -1); case "$_r" in *back=6*) break ;; esac; _i=$((_i + 1)); [ $_i -lt 40 ] || break; sleep 0.7; done
[ $_i -lt 40 ] && pass "G1 its clock is right again: the client is served" || fail "G1 not served: $_r"
hook "clock=3600"
victim time 3600 > /dev/null; sleep 0.5
_old=$(sed -n 's/.*"locator":"\([0-9a-f]*\)".*/\1/p' "$W/cl/vic/servers/ns1")
hook ""
no_answer "G2 an answer was given one hour ahead: the client is locked out" victim good
remote peers > "$W/rc.out" 2>&1
awk '/^[^ ]/ { p = $1 } p == "vic" && /^  out until +20/ { v = 1 } p == "ctl" && /out until/ { c = 1 } END { exit !(v && !c) }' "$W/rc.out" && pass "G2 \`karictl remote peers\` says until when, and says it of this one only" || fail "G2 out until: $(cat "$W/rc.out")"
sleep 4                                    # (longer than the window)
no_answer "G2 and it stays locked out: handshakes of that hour may have been recorded" victim good
remote remove vic > "$W/rc.out" 2>&1; rm -rf "$W/f_old"; mv "$W/f_vic" "$W/f_old"; rm "$W/cl/vic/servers/ns1"
ctrl_peer vic vic read && pass "G2 removed, and enrolled again with the same key" || fail "G2 the peer cannot be enrolled again: $(cat "$W/rc.out")"
cp -R "$W/cl/vic" "$W/f_vic"; chown -R root "$W/f_vic"
cmp -s "$W/f_vic/client.key" "$W/f_old/client.key" && ! grep -q "$_old" "$W/f_vic/servers/ns1" && [ -n "$_old" ] || fail "G2 another key, or the same locator"
answered "G2 it is served" victim good
no_answer "G2 ... and nothing that was made for the time before" forge --dir "$W/f_old" --server ns1 --from 127.0.0.2 good
no_answer "G2 (a message for later)" victim time 1800

if [ "${CTRL_LONG:-0}" = 1 ]; then
    echo "== D4 with the real constant"
    serve_with "$CTRLBIN"
    victim save "$W/m3" > /dev/null; restart gone; _t0=$(date +%s)
    while [ $(($(date +%s) - _t0)) -lt 235 ]; do
        _c0=$(from_port); victim --wait 200 replay "$W/m3" > /dev/null; victim --wait 200 good > /dev/null
        [ "$(from_port)" = "$_c0" ] || { fail "D4 an answer during the wait of 250 s, after $(($(date +%s) - _t0)) s"; break; }
        sleep 5
    done
    _i=0; while :; do _r=$(victim --wait 1000 --want 6 good | tail -1); case "$_r" in *back=6*) break ;; esac; _i=$((_i + 1)); [ $_i -lt 40 ] || break; sleep 1; done
    _t=$(($(date +%s) - _t0)); [ $_i -lt 40 ] && [ $_t -ge 245 ] && [ $_t -le 262 ] && pass "D4 served again after $_t s of 250" || fail "D4 after $_t s: $_r"
fi

[ "$(grep -c 'KariDNS.*\[CTRL\]' "$W/s.log")" -lt 400 ] || fail "$(grep -c '\[CTRL\]' "$W/s.log") lines in the log"
ctrl_stop || fail "the server does not stop"
echo "$CHECKS checks, $FAILS failed"
if [ "$FAILS" -eq 0 ]; then echo "PASS: run_ctrl_silence_test"; exit 0; fi
echo "FAIL: run_ctrl_silence_test"; exit 1
