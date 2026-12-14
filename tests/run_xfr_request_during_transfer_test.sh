#!/bin/sh
# ==============================================================================
# run_xfr_request_during_transfer_test.sh
#
# What asks for a refresh of a secondary zone while a transfer of that zone runs is served right after it, as BIND does (DNS_ZONEFLG_NEEDREFRESH).
#  1. NOTIFY: the primary (tests/mock_xfr_notify.pl, mode hold) sends serial 11 and stops in the middle of the transfer; it goes on to serial 12 and
#     says so with a NOTIFY, which is answered; the transfer of 11 ends.  The secondary has 12 within seconds (its refresh time is an hour).
#  2. karictl retransfer: the same with the transfer of serial 13, after whose start the primary goes back to serial 5: the command takes the
#     primary's zone whatever its serial, so the secondary ends with 5.
# Needs perl.
# ==============================================================================
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karictl dag >/dev/null || exit 1
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl not found"; exit 0; }

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-xfrduring.XXXXXX")"
chmod 755 "$W"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
M="perl $DIR/mock_xfr_notify.pl"
PS=$(kari_port 0 $((32000 + $$ % 3000)))
PM=$(kari_port 1 $((35500 + $$ % 3000)))
SECRET="cDEwLXhmci1ub3RpZnktdGVzdC1jb250cm9sLWtleQ=="
PIDS=""
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
    rm -f "$W/hold"
    kari_kill_tree $PIDS
    kari_kill_conf "$W/s.conf"
    if [ "$FAILS" -ne 0 ]; then echo "--- primary"; cat "$W/m.log"; echo "--- s.log (tail)"; tail -25 "$W/s.log" 2>/dev/null; fi
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

cat > "$W/s.conf" <<EOF
options { port $PS; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$W/s.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "h.test" { type slave; masters { 127.0.0.1 port $PM; }; };
EOF
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"
chmod 600 "$W/ctl.conf"
CS="$KARICTL -s $W/s.sock -f $W/ctl.conf"

serial() { "$DAG" @127.0.0.1 -p "$PS" h.test SOA +short +nohexdump +time=1 +tries=2 2>/dev/null | awk '{ print $3; exit }'; }
# wait_serial N : the secondary serves serial N within 15 s
wait_serial() {
    _i=0
    while [ $_i -lt 75 ]; do [ "$(serial)" = "$1" ] && return 0; sleep 0.2; _i=$((_i + 1)); done
    return 1
}
set_serial() { echo "$1" > "$W/serial.new"; mv "$W/serial.new" "$W/serial"; }

set_serial 10
$M xfr-primary --port "$PM" --zone h.test --mode hold --state "$W" --log "$W/m.log" & PIDS="$PIDS $!"
kari_wait_log "$W/m.log" "READY port=" 15 || { fail "the mock primary did not start"; exit 1; }
"$KARIDNS" -f "$W/s.conf" > "$W/s.log" 2>&1 & PIDS="$PIDS $!"
wait_serial 10 && pass "the first transfer: serial 10" || { fail "the first transfer did not come (serial '$(serial)')"; exit 1; }

# --- 1. a NOTIFY during a transfer
: > "$W/hold"
set_serial 11
$M notify --port "$PS" --name h.test | grep -q 'rcode=0' && pass "NOTIFY of serial 11 is taken" || fail "NOTIFY of serial 11"
kari_wait_log "$W/m.log" "HELD serial=11" 15 || { fail "the transfer of serial 11 did not start"; exit 1; }
set_serial 12
$M notify --port "$PS" --name h.test | grep -q 'rcode=0' && pass "NOTIFY of serial 12 is taken while serial 11 is being transferred" || fail "NOTIFY of serial 12"
# (two turns of the control thread's 1 s timer with the request there and the transfer running: where it was lost)
sleep 3
rm -f "$W/hold"
wait_serial 12 && pass "serial 12 is there right after the transfer of 11" || fail "the NOTIFY that came during the transfer is lost (serial '$(serial)', refresh time 3600 s)"

# --- 2. karictl retransfer during a transfer
set_serial 13
: > "$W/hold"
$M notify --port "$PS" --name h.test > /dev/null
kari_wait_log "$W/m.log" "HELD serial=13" 15 || { fail "the transfer of serial 13 did not start"; exit 1; }
set_serial 5
$CS retransfer h.test | grep -q '^OK' && pass "karictl retransfer is taken while serial 13 is being transferred" || fail "karictl retransfer"
sleep 3
rm -f "$W/hold"
wait_serial 5 && pass "the primary's zone is there after the transfer of 13, whatever its serial" || fail "the retransfer that came during the transfer is lost (serial '$(serial)')"

echo "=== run_xfr_request_during_transfer_test: $FAILS check(s) failed ==="
[ "$FAILS" -eq 0 ]
