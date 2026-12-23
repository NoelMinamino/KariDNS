#!/bin/sh
# ==============================================================================
# run_ixfr_missing_record_test.sh
#
# An IXFR that deletes records the secondary does not have (ixfr-missing-record).  The primary (tests/mock_xfr_notify.pl, mode missing) sends serial 10 by
# AXFR; the IXFR to serial 11 replaces www A and deletes two records that no version of the zone had.
#  1. karicheck conf: both values, a wrong value, and the note for a primary zone.
#  2. d.test, without the option (ignore, as BIND 9.20): the rest of the IXFR is applied, no AXFR follows, the log has one WARNING with the number and
#     the first record.
#  3. a.test, ixfr-missing-record axfr: a WARNING, and the whole zone comes by AXFR at once (its retry time is 600 s).
# Needs perl.
# ==============================================================================
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICHECK="${KARICHECK:-$ROOT/karicheck}"
DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICHECK" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karicheck dag >/dev/null || exit 1
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl not found"; exit 0; }

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-ixfrmiss.XXXXXX")"
chmod 755 "$W"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
M="perl $DIR/mock_xfr_notify.pl"
PS=$(kari_port 0 $((32000 + $$ % 3000)))
PM=$(kari_port 1 $((35500 + $$ % 3000)))
PIDS=""
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
    kari_kill_tree $PIDS
    kari_kill_conf "$W/s.conf"
    if [ "$FAILS" -ne 0 ]; then echo "--- primary"; cat "$W/m.log" 2>/dev/null; echo "--- s.log (tail)"; tail -25 "$W/s.log" 2>/dev/null; fi
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

cat > "$W/s.conf" <<EOF
options { port $PS; bind-address { 127.0.0.1; }; pid-file "none"; zone-store none; $USER_OPT };
zone "d.test" { type slave; masters { 127.0.0.1 port $PM; }; primary-settings no; };
zone "a.test" { type slave; masters { 127.0.0.1 port $PM; }; primary-settings no; ixfr-missing-record axfr; };
EOF

q() { "$DAG" @127.0.0.1 -p "$PS" "$1" "$2" +short +nohexdump +time=${3:-10} +tries=2 2>/dev/null; }
# wait_serial ZONE N : the secondary serves serial N of the zone within 20 s
wait_serial() {
    _i=0
    while kari_poll _i 150; do [ "$(q "$1" SOA 1 | awk '{ print $3; exit }')" = "$2" ] && return 0; sleep 0.2; _i=$((_i + 1)); done
    return 1
}
sent() { grep -c "^SENT zone=$1 qtype=$2 serial=$3" "$W/m.log"; }

# --- 1. the configuration
"$KARICHECK" conf "$W/s.conf" > "$W/kc" 2>&1 && pass "karicheck conf takes ixfr-missing-record axfr" || { fail "karicheck conf:"; cat "$W/kc"; }
echo 'options { ixfr-missing-record maybe; };' > "$W/bad.conf"
if "$KARICHECK" conf "$W/bad.conf" > "$W/kc" 2>&1; then fail "karicheck conf took ixfr-missing-record maybe"
elif grep -q "expected ignore or axfr" "$W/kc"; then pass "a wrong value is an error that names the right ones"
else fail "the error of a wrong value:"; cat "$W/kc"; fi
printf '$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n' > "$W/p.zone"
cat > "$W/pri.conf" <<EOF
options { ixfr-missing-record ignore; };
zone "p.test" { type master; file "$W/p.zone"; ixfr-missing-record axfr; };
EOF
"$KARICHECK" conf "$W/pri.conf" > "$W/kc" 2>&1
grep -q "ixfr-missing-record.*have no effect in a primary zone" "$W/kc" && pass "karicheck conf says that it has no effect in a primary zone" || { fail "karicheck conf says nothing for a primary zone:"; cat "$W/kc"; }

# --- the secondary
echo 10 > "$W/serial"
$M xfr-primary --port "$PM" --mode missing --state "$W" --log "$W/m.log" & PIDS="$PIDS $!"
kari_wait_log "$W/m.log" "READY port=" 15 || { fail "the mock primary did not start"; exit 1; }
"$KARIDNS" -f "$W/s.conf" > "$W/s.log" 2>&1 & PIDS="$PIDS $!"
for z in d.test a.test; do
    wait_serial $z 10 && pass "$z: the first transfer, serial 10" || { fail "$z: the first transfer did not come"; exit 1; }
done
echo 11 > "$W/serial.new"; mv "$W/serial.new" "$W/serial"
for z in d.test a.test; do $M notify --port "$PS" --name $z | grep -q 'rcode=0' || fail "$z: NOTIFY"; done

# --- 2. ignore
wait_serial d.test 11 && pass "ignore: serial 11 is served" || fail "ignore: serial 11 did not come"
[ "$(q www.d.test A)" = 192.0.2.81 ] && [ -z "$(q full.d.test A)" ] && pass "ignore: the rest of the IXFR is applied" || fail "ignore: www '$(q www.d.test A)' full '$(q full.d.test A)'"
[ "$(sent d.test 252 11)" -eq 0 ] && [ "$(sent d.test 251 11)" -ge 1 ] && pass "ignore: no AXFR followed" || fail "ignore: $(sent d.test 252 11) AXFR, $(sent d.test 251 11) IXFR"
n=$(grep -c "zone 'd.test.'.*that the zone does not have" "$W/s.log")
[ "$n" -eq 1 ] && grep -q "zone 'd.test.': the IXFR from serial 10 to 11 deletes 2 record(s) that the zone does not have, the first is gone.d.test. A" "$W/s.log" \
    && pass "ignore: one line in the log, with the number and the first record" || { fail "ignore: $n line(s) in the log"; grep "does not have" "$W/s.log"; }

# --- 3. axfr
wait_serial a.test 11 && pass "axfr: serial 11 is served" || fail "axfr: serial 11 did not come"
[ "$(q www.a.test A)" = 192.0.2.81 ] && [ "$(q full.a.test A)" = 192.0.2.99 ] && pass "axfr: the whole zone came by AXFR" || fail "axfr: www '$(q www.a.test A)' full '$(q full.a.test A)'"
grep -q "zone 'a.test.': the IXFR deletes a record that the zone does not have (gone.a.test. A); asking for a full transfer" "$W/s.log" \
    && grep -q "sent an IXFR that deletes a record we do not have, retrying with AXFR" "$W/s.log" && pass "axfr: the log says why" || fail "axfr: the log does not say why"

echo "=== run_ixfr_missing_record_test: $FAILS check(s) failed ==="
[ "$FAILS" -eq 0 ]
