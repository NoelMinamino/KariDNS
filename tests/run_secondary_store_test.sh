#!/bin/sh
# ==============================================================================
# tests/run_secondary_store_test.sh - the secondaries keep what they transferred in the zone store (0.7)
# ==============================================================================
# Integration test.  A primary and a secondary on 127.0.0.1; the secondary has
# options { zone-store "<dir>"; } and no database block (D1).  Zones have REFRESH 2 / RETRY 1 and EXPIRE 8 or 20 where their expiry is looked at, else an hour, with
# min-refresh-time 1, min-retry-time 1 as tests/run_zone_type_secondary_test.sh.
#
#  1. restart with the primary down: the stored copy is answered at the first query, no transfer, zonestatus "Store: copy"
#  2. the expire clock is not reset by a restart (RFC 1034 §4.3.5): (a) expired while stopped -> SERVFAIL + EDE 24 at once (EDE 3 with
#     serve-stale); (b) not yet expired -> expires on the original schedule
#  3. an up-to-date-only zone (from `file`, never transferred) keeps its expire clock across a restart (M2)
#  4. IXFR on a stored base after a restart
#  5. the downstream EXPIRE option after a restart is the remaining time (RFC 7314 §3)
#  6. slave -> master + reconfig: the copy is deleted by the GC; master -> slave starts without a copy
#  7. file vs store (D7): a retransfer to a lower serial, then a restart with the older high-serial file: the store wins; a newer file
#     with a greater serial wins
#  8. disk full (KARIDNS_TEST_XFR_PUT_FAIL: the appends of the store fail, store_put_ex(NO_DEGRADE) runs): the put fails, a restart serves the previous copy
#  9. a kill between the install and the put (KARIDNS_TEST_XFR_KILL_BEFORE_PUT): the previous copy, then a refresh
# 10. an unclean stop and a start under another boot id (store_repair): the copy is restored
# 11. quarantine (damaged superblocks): the ERROR line, the server starts, the zone transfers again
# 11b. (0.8) the store directory is gone: the WARNING store.new with the number of the secondaries; also at the first start, not at a restart
# 12. catalog zones (RFC 9432): restart with the primary down -> catalog and members answered; the catalog's copy unusable at the
#     restart -> the members' copies are kept (GC exemption) and restored when the catalog arrives; a change of ownership with the same
#     unique-id across a restart keeps the copy; a unique-id change while stopped resets that member; (0.8) a broken catalog over a restart
#     does not cost the members their copies, also with a second catalog, and what the good one does not list goes then
# 16. zone-store none: no store; a config-only server: the store is made, Capsicum on, no ECAPMODE
# 17. secondary-stale-max: EDE 3 up to the limit, then SERVFAIL + EDE 24 and the stale-limit ERROR
# R1. (P4) the settings the primary sent are kept in settings.dat: in force at once after a restart, no whole transfer; R2 when the cap is reached (KARIDNS_TEST_XFR_RX_CAP)
# D9. the `[Zone] (zone.expired) secondary-expired:` lines (expired, still-expired, refreshed, summary above 20 zones)
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"

# the server with the test knobs (KARIDNS_TEST_XFR_*, KARIDNS_TEST_STALE_LOG_INTERVAL, KARIDNS_TEST_STORE_BOOT_ID): they are compiled only into the test build, ./karidns-evict (make evict; ./karidns
# of `make coverage` has them too), never into the release binary (-DKARIDNS_TEST_EVICT)
has_hook() { [ -x "$1" ] && grep -q 'KARIDNS_TEST_XFR_RESTORE_HOLD_MS' "$1" 2>/dev/null; }
for b in karicheck dag karictl; do
    [ -x "$ROOT/$b" ] || kari_make -C "$ROOT" "$b"
done
if has_hook "$ROOT/karidns"; then KARIDNS="$ROOT/karidns"; else
    [ -x "$ROOT/karidns-evict" ] || kari_make -C "$ROOT" karidns-evict
    KARIDNS="$ROOT/karidns-evict"
fi
has_hook "$KARIDNS" || { echo "SKIP: $KARIDNS has no test knobs (make evict)"; exit 0; }
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"      # (the sanitizer build leaks what a SIGKILL'd test never frees; no effect on a build without ASan)
KARICHECK="$ROOT/karicheck"
DAG="$ROOT/dag"
KARICTL="$ROOT/karictl"

W="$(mktemp -d "${TMPDIR:-/tmp}/secstore.XXXXXX")"
chmod 755 "$W"
PPORT=$(kari_port 0 $((25000 + $$ % 5000)))
SPORT=$((PPORT + 1))
PPID_=""
SPID=""

cleanup() {
    _st=$?
    set +e
    # (a command that failed under set -e ends the script with no [FAIL] line: CI 2026-11-25 and main on the 8-CPU Xeon test server, 1 of 11 runs, after "D9 ... the counters".  Say where, and what the servers said)
    if [ "$_st" != 0 ] && [ -z "${FAILED:-}" ]; then
        echo "[FAIL] the script stopped with status $_st after the step \"${LASTPASS:-}\" (a command failed under set -e)"
        [ -f "$W/s.log" ] && tail -20 "$W/s.log" | sed 's/^/    s: /'
        [ -f "$W/p.log" ] && tail -10 "$W/p.log" | sed 's/^/    p: /'
        command -v proc_state > /dev/null && proc_state "$W/secondary.conf"
    fi
    [ -n "$PPID_" ] && kari_kill_tree "$PPID_"
    [ -n "$SPID" ] && kari_kill_tree "$SPID"
    kari_kill_conf "$W/primary.conf" "$W/secondary.conf"
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

NPASS=0
LASTPASS="(none)"; FAILED=""
pass() { NPASS=$((NPASS + 1)); LASTPASS=$*; echo "[OK] $*"; }
fail() {
    FAILED=1
    echo "[FAIL] $*"
    [ -f "$W/q.txt" ] && sed 's/^/    q: /' "$W/q.txt"
    [ -f "$W/s.log" ] && tail -40 "$W/s.log" | sed 's/^/    s: /'
    exit 1
}

USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"nobody\";"
SECRET="dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl"

# LONG: the EXPIRE of the zones whose expiry is not looked at.  Their copies are answered after restarts with the primary down, and on a loaded host a stop and a start take longer than 20 s together
LONG=3600
# zone <name> <serial> <expire> [extra]: a zone file of the primary
zone() {
    cat > "$W/p/$1.zone.tmp" <<EOF
\$ORIGIN $1.
\$TTL 60
@    IN SOA ns1 hostmaster $2 2 1 $3 60
@    IN NS  ns1
ns1  IN A   192.0.2.1
www  IN A   192.0.2.$(( $2 % 200 + 1 ))
${4:-}
EOF
    mv "$W/p/$1.zone.tmp" "$W/p/$1.zone"
}
mkdir -p "$W/p" "$W/s"
zone sec.test 1 20
zone exp.test 1 8
zone file.test 5 $LONG
zone gc.test 1 $LONG
zone d7.test 50 $LONG
zone m1.test 1 $LONG
zone m2.test 1 $LONG
zone ri.test 1 $LONG
zone h1.test 1 $LONG
for i in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21; do zone "s$i.test" 1 4; done
catalog() { # serial m2-unique-id [extra]
    cat > "$W/p/cat.test.zone" <<EOF
\$ORIGIN cat.test.
\$TTL 60
@ IN SOA ns1 hostmaster $1 2 1 $LONG 60
@ IN NS ns1
ns1 IN A 192.0.2.1
version IN TXT "2"
u1.zones IN PTR m1.test.
$2.zones IN PTR m2.test.
${3:-}
EOF
}
catalog 1 u2
cat > "$W/p/cat2.test.zone" <<EOF
\$ORIGIN cat2.test.
\$TTL 60
@ IN SOA ns1 hostmaster 1 2 1 $LONG 60
@ IN NS ns1
ns1 IN A 192.0.2.1
version IN TXT "2"
EOF

pzone() { echo "zone \"$1\" { type primary; file \"$W/p/$1.zone\"; allow-transfer { 127.0.0.1; }; $2 };"; }
write_primary() { # [extra zones]
    {
        echo "options { port $PPORT; bind-address { 127.0.0.1; }; pid-file \"none\"; $USER_OPT };"
        for z in sec.test exp.test file.test gc.test d7.test m1.test m2.test ri.test h1.test; do pzone "$z" ""; done
        for i in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21; do pzone "s$i.test" ""; done
        pzone cat.test "catalog-zone yes;"
        pzone cat2.test "catalog-zone yes;"
    } > "$W/primary.conf"
}
write_primary

# (sec.test takes no settings from its primary: its refresh after a restore is an IXFR; the others take them, and their first refresh after a restore is a whole transfer, R2)
szone() { _ps=""; [ "$1" = sec.test ] && _ps="primary-settings no;"; echo "zone \"$1\" { type secondary; masters { 127.0.0.1 port $PPORT; }; $_ps $2 };"; }
# write_secondary <options extra> <zones...>: the secondary's configuration (zone-store "$W/store" unless the extra says otherwise)
write_secondary() {
    _opt="$1"
    shift
    {
        echo "options { port $SPORT; bind-address { 127.0.0.1; }; pid-file \"none\"; min-refresh-time 1; min-retry-time 1; $USER_OPT $_opt };"
        echo "control-channel { socket \"$W/ctl.sock\"; algorithm hmac-sha256; secret \"$SECRET\"; };"
        for z in "$@"; do echo "$z"; done
    } > "$W/secondary.conf"
}
printf 'socket "%s";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$W/ctl.sock" "$SECRET" > "$W/karictl.conf"
chmod 600 "$W/karictl.conf"
ctl() { "$KARICTL" -f "$W/karictl.conf" "$@" 2>&1; }
STORE="zone-store \"$W/store\";"

start_primary() {
    port_free "$PPORT" "$W/primary.conf"
    "$KARIDNS" -f "$W/primary.conf" > "$W/p.log" 2>&1 &
    PPID_=$!
    kari_wait_answer "$DAG" "$PPORT" sec.test. 15 || { cat "$W/p.log"; fail "the primary did not start"; }
}
# wait_gone PID CONF: PID is reaped and no process of CONF is left (the next start must not meet the old control socket); fails after 10 s
# (kari_conf_pids used to miss the name karidns-evict, the build this test runs: this wait and kari_kill_conf saw no process, and a start could meet the control socket of
# a Backend of the old instance that was still there, "Another KariDNS instance is already running")
wait_gone() {
    [ -z "$1" ] || wait "$1" 2>/dev/null || true
    _wg=0
    while [ -n "$(kari_conf_pids "$2")" ]; do
        _wg=$((_wg + 1))
        kari_poll _wg 100 || { proc_state "$2"; fail "a process of $2 did not exit"; }
        sleep 0.1
    done
    return 0
}
# proc_state CONF: the processes of CONF and the holders of a control socket (for a failure)
proc_state() {
    echo "processes of $1:"
    for _p in $(kari_conf_pids "$1"); do ps -ww -o pid,ppid,stat,etime,comm -p "$_p" | tail -n +2; done
    echo "sockets named ctl.sock (the server binds it by its directory: sockstat shows the name only):"
    sockstat -u 2>/dev/null | grep -F " ctl.sock" || true
}
# port_free PORT CONF: no socket is bound to 127.0.0.1:PORT/udp any more; else the holders and the processes of CONF are printed and the test fails.  A start beside a
# server of the previous step that is still there shares its port (SO_REUSEPORT): queries and karictl could reach the old one.  Rows 5 and 6 of the CI flakes
# (check 8 served the serial the old instance had in memory, check 12 read the counters of the old one) are read as that, before #231 made wait_gone() see the
# karidns-evict processes; this says so if it happens again.
port_free() {
    _pf=$(sockstat -4 -P udp -p "$1" 2>/dev/null | awk -v a="127.0.0.1:$1" 'NR > 1 && $6 == a')
    [ -z "$_pf" ] && return 0
    echo "port $1/udp is still held:"; printf '%s\n' "$_pf"; proc_state "$2"
    fail "a server of the previous step still holds port $1"
}
stop_primary() { _sp=$PPID_; [ -n "$PPID_" ] && kari_kill_tree "$PPID_"; PPID_=""; kari_kill_conf "$W/primary.conf"; wait_gone "$_sp" "$W/primary.conf"; }
# start_secondary [env...]: the log of this run is $W/s.log (the one before is appended to $W/s.all)
start_secondary() {
    port_free "$SPORT" "$W/secondary.conf"
    [ -f "$W/s.log" ] && cat "$W/s.log" >> "$W/s.all"
    env "$@" "$KARIDNS" -f "$W/secondary.conf" > "$W/s.log" 2>&1 &
    SPID=$!
    i=0
    while ! ctl -t 5 status > /dev/null 2>&1; do
        i=$((i + 1))
        kari_poll i 200 || fail "the secondary did not start"
        kill -0 "$SPID" 2>/dev/null || { tail -n 5 "$W/s.log"; proc_state "$W/secondary.conf"; fail "the secondary exited"; }
        sleep 0.1
    done
}
stop_secondary() { _ss=$SPID; [ -n "$SPID" ] && kari_kill_tree "$SPID"; SPID=""; kari_kill_conf "$W/secondary.conf"; wait_gone "$_ss" "$W/secondary.conf"; }

q() { # name type [dag options]
    _n=$1; _t=$2; shift 2
    kari_dag_retry "$DAG" @127.0.0.1 -p "$SPORT" "$_n" "$_t" +nohexdump +norec +time=10 +tries=1 "$@" > "$W/q.txt" 2>&1 || true
}
serial_of() { q "$1" SOA +time=1; awk -v z="$1." '$4 == "SOA" && $1 == z { print $7 }' "$W/q.txt"; }
# The checkpoint of a start runs behind the answers, seconds on a slow disk: a copy that is written meanwhile is put off until it is over, and is not written when the server stops before that
settled() {
    _st=0
    while kari_poll _st 600 120; do
        case "$(ctl -t 5 store -k 2>/dev/null | sed -n 's/^store.checkpoint.start_running_ms=//p')" in ""|0) return 0 ;; esac
        sleep 0.2; _st=$((_st + 1))
    done
}
wait_serial() { # zone serial seconds
    i=0
    while kari_poll i $(($3 * 5)) $(($3 + 60)); do
        [ "$(serial_of "$1")" = "$2" ] && { settled; return 0; }
        sleep 0.2
        i=$((i + 1))
    done
    return 1
}
xfr() { ctl -t 5 store -k | awk -F= -v k="$1" '$1 == k { print $2 }'; }
wait_copies() { # zone ...: each has a stored copy (the records are counted with those of the zones that were there before)
    settled
    for _wz in "$@"; do
        i=0; until ctl -t 5 zonestatus "$_wz" | grep -q "^Store: copy serial"; do i=$((i + 1)); kari_poll i 50 || return 1; sleep 0.2; done
    done
}
wait_xfr_ge() { # key value seconds
    settled
    i=0
    while kari_poll i $(($3 * 5)) $(($3 + 60)); do
        v=$(xfr "$1")
        [ -n "$v" ] && [ "$v" -ge "$2" ] && return 0
        sleep 0.2
        i=$((i + 1))
    done
    return 1
}

for c in primary secondary; do
    write_secondary "$STORE" "$(szone sec.test '')"
    "$KARICHECK" conf "$W/$c.conf" > "$W/kc.txt" 2>&1 || { cat "$W/kc.txt"; fail "karicheck rejected $c.conf"; }
done

# --- karicheck: zone-store and the reserved view name -------------------------------------------------------------------------
cat > "$W/bad1.conf" <<EOF
options { zone-store "/nonexistent/a"; database { driver sqlite3; database-file "/nonexistent/z.db"; store "/nonexistent/b"; }; };
EOF
cat > "$W/bad2.conf" <<EOF
view "_karidns-xfr" { match-clients { any; }; };
EOF
"$KARICHECK" conf "$W/bad1.conf" > "$W/kc.txt" 2>&1 && fail "karicheck accepted zone-store and a different database store"
grep -q "name different stores" "$W/kc.txt" || { cat "$W/kc.txt"; fail "karicheck: no message for zone-store vs database store"; }
"$KARICHECK" conf "$W/bad2.conf" > "$W/kc.txt" 2>&1 && fail "karicheck accepted the reserved view name"
grep -q "is reserved" "$W/kc.txt" || { cat "$W/kc.txt"; fail "karicheck: no message for the reserved view name"; }
pass "karicheck: zone-store against a different database store, and the view name _karidns-xfr, are errors"

ALLZ="$(szone sec.test '') $(szone exp.test '')"
# =========================================================================================================== 1, 2, 5, D9
start_primary
write_secondary "$STORE serve-stale no;" "$(szone sec.test '')" "$(szone exp.test '')" "$(szone file.test "file \"$W/s/file.test.zone\";")"
# file.test: the secondary's own file, of the primary's serial, two days old: never transferred, only up to date (M2)
sed 's/^www .*/www  IN A   192.0.2.6/' "$W/p/file.test.zone" > "$W/s/file.test.zone"
touch -t "$(date -v-2d +%Y%m%d%H%M 2>/dev/null || date -d '2 days ago' +%Y%m%d%H%M)" "$W/s/file.test.zone"
TSTART=$(date +%s)                                          # (2b: every refresh of sec.test comes after this)
start_secondary
wait_serial sec.test 1 10 || fail "sec.test was not transferred"
wait_serial exp.test 1 10 || fail "exp.test was not transferred"
wait_xfr_ge xfr.puts 2 10 || fail "the copies were not stored (xfr.puts $(xfr xfr.puts))"
wait_xfr_ge xfr.puts_uptodate 1 10 || fail "the up-to-date-only file.test was not stored whole (xfr.puts_uptodate $(xfr xfr.puts_uptodate))"
ctl zonestatus sec.test > "$W/zs.txt"
grep -q "^Store: copy serial 1, " "$W/zs.txt" || { cat "$W/zs.txt"; fail "zonestatus has no Store: copy line"; }
grep -q "^Last-refresh: 20" "$W/zs.txt" || { cat "$W/zs.txt"; fail "zonestatus has no Last-refresh line"; }
[ -d "$W/store" ] || fail "the config-only server made no store directory"
grep -q "ECAPMODE" "$W/s.log" && fail "ECAPMODE in the log of the config-only server"
# 0.8: a store that is made anew although secondaries rely on it is a WARNING with their number; it is normal at a first start, and the line says so
kari_wait_log "$W/s.log" "(store.new) the zone store in $W/store is new and empty: 3 secondary zone(s) of the configuration start without a stored copy\. This is normal at the first start" 5 ||
    { grep "Store" "$W/s.log" | head -5; fail "no store.new line at the first start"; }
kari_wait_log "$W/s.log" "the zone store is on for the copies of the secondary zones (no database block): created$" 5 || fail "the line of the new store: $(grep 'zone store is on' "$W/s.log")"      # (no "first use" behind the WARNING)
pass "a config-only secondary stores its copies (zone-store, the reserved view; no ECAPMODE); zonestatus shows the copy; the up-to-date-only zone is stored whole"
sleep 2
TKILLP=$(date +%s)
stop_primary
stop_secondary
sleep 9                                                     # exp.test (EXPIRE 8) expires while both are stopped; sec.test (EXPIRE 20) does not
T0=$(date +%s)
start_secondary KARIDNS_TEST_STALE_LOG_INTERVAL=2
q www.sec.test A
grep -q "status: NOERROR" "$W/q.txt" && grep -q "192.0.2.2" "$W/q.txt" || fail "1: the stored copy of sec.test was not answered at the first query after the restart"
grep -q "Successfully transferred" "$W/s.log" && fail "1: a transfer after the restart (the primary is down)"
grep -q "(store.new)" "$W/s.log" && fail "1: a store.new line at a start on a store that is there"
kari_wait_log "$W/s.log" "secondaries: [0-9]* restored (1 expired while stopped)" 5 || fail "1: no start summary line of the restore"
ctl zonestatus sec.test > "$W/zs.txt"
grep -q "^Store: copy serial 1" "$W/zs.txt" || { cat "$W/zs.txt"; fail "1: zonestatus after the restart"; }
pass "1: restart with the primary down: the copy is answered at once, no transfer"
# 5: the EXPIRE option is the time left of the restored deadline (RFC 7314 §3).  Asked right after the restart, before the checks that wait: the deadline is 20 s after a
# refresh before the stop.  The value is compared with the deadline zonestatus shows and the clock around the query, not with the time of the start: a start can take seconds
# (a loaded disk: 7.6 s in store_open() was seen), and in the last second the time left is 0.
ctl zonestatus sec.test > "$W/zs.txt"
DL=$(sed -n 's/.* Expires: \([0-9TZ:-]*\).*/\1/p' "$W/zs.txt" | perl -MTime::Local=timegm -ne 'print timegm($6, $5, $4, $3, $2 - 1, $1) if /^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)Z/')
[ -n "$DL" ] && [ "$DL" -ge $((TSTART + 20)) ] && [ "$DL" -le $((TKILLP + 20)) ] ||
    { cat "$W/zs.txt"; fail "5: the deadline after the restart ($DL) is not that of a refresh before the stop ($((TSTART + 20))..$((TKILLP + 20))): the restart reset the clock?"; }
TQ0=$(date +%s)
q sec.test SOA +expire
TQ1=$(date +%s)
EXP=$(sed -n 's/^; EXPIRE: \([0-9]*\).*/\1/p' "$W/q.txt")
LO=$((DL - TQ1)); [ "$LO" -ge 0 ] || LO=0
[ -n "$EXP" ] && [ "$EXP" -ge "$LO" ] && [ "$EXP" -le $((DL - TQ0)) ] ||
    { grep -E "status:|EXPIRE|EDE" "$W/q.txt"; fail "5: EXPIRE option '$EXP' after the restart (time left $((DL - TQ1))..$((DL - TQ0)) s; deadline $DL, queried $TQ0..$TQ1, restart at $T0)"; }
pass "5: the EXPIRE option after the restart is the time left ($EXP s)"
# R1 (P4): exp.test took the settings of its primary (Extended AXFR v3); they were kept in settings.dat with the copy and are in force at once, the primary down
ctl zonestatus exp.test > "$W/zs.txt"
grep -q "settings=primary" "$W/zs.txt" && grep -q "^Store: copy serial 1, .*, the settings of the primary kept$" "$W/zs.txt" || { cat "$W/zs.txt"; fail "R1: the settings of the primary of exp.test are not in force after the restart"; }
[ "$(xfr xfr.rx_restored)" -ge 1 ] || fail "R1: xfr.rx_restored $(xfr xfr.rx_restored)"
pass "R1: the settings the primary sent are restored with the copy (in force with the primary down)"
q exp.test SOA
grep -q "status: SERVFAIL" "$W/q.txt" && grep -q "EDE: 24" "$W/q.txt" || fail "2a: exp.test expired while stopped is not SERVFAIL + EDE 24 at once"
# (the line is the tick's, not the restore thread's: it comes at the first tick after the restore, through the rate limit of the event lines)
kari_wait_log "$W/s.log" "\[Zone\] (zone.expired) secondary-expired: expired zone 'exp.test.' view '[^']*' expired while stopped at" 5 || fail "D9: no 'expired while stopped' line"
pass "2a: a zone that expired while stopped answers SERVFAIL + EDE 24 from the first query"
# (P4, 4.5) karictl status counts it (the gauge of the tick's walk: waited for)
i=0; until ctl -t 5 status | grep -q "^secondaries expired: 1 (0 serving stale, 1 SERVFAIL)$"; do i=$((i + 1)); kari_poll i 50 || { ctl -t 5 status | grep "secondaries expired"; fail "status: no 'secondaries expired: 1 (0 serving stale, 1 SERVFAIL)'"; }; sleep 0.2; done
pass "status: secondaries expired: 1 (0 serving stale, 1 SERVFAIL)"
q file.test SOA
grep -q "status: NOERROR" "$W/q.txt" || fail "3: the up-to-date-only zone lost its expire clock (its file is two days old)"
pass "3: the up-to-date-only zone keeps its expire clock across the restart"
kari_wait_log "$W/s.log" "secondary-expired: still-expired zone 'exp.test.'" 6 || fail "D9: no hourly still-expired line (interval 2 s for the test)"
# 2b: sec.test expires on its original schedule: 20 s after the last refresh, not 20 s after the restart
# (the deadline is DL of check 5; when the checks above took past it, the expiry is seen at the first query of this loop)
TL=$(date +%s)
DUE=$DL; [ "$TL" -le "$DUE" ] || DUE=$TL
i=0
while :; do
    q www.sec.test A +time=1                                 # (the time of the expiry is measured here: a lost query must not add 10 s to it)
    grep -q "status: SERVFAIL" "$W/q.txt" && break
    i=$((i + 1))
    kari_poll i 150 || fail "2b: sec.test did not expire"
    sleep 0.2
done
T1=$(date +%s)
[ "$T1" -ge "$DL" ] && [ "$T1" -le $((DUE + 3)) ] || fail "2b: sec.test expired at $T1, $((T1 - TKILLP)) s after the primary went away (deadline $DL, watched from $TL)"
# (the lower bound, #203 review: no expiry before the deadline of the last successful refresh, which came after the first start: EXPIRE 20 from then at the earliest, a second of rounding)
[ $((T1 - TSTART)) -ge 19 ] || fail "2b: sec.test expired $((T1 - TSTART)) s after the first start (EXPIRE 20 after its last refresh): too early"
pass "2b: a zone not yet expired at the restart expires on its original schedule ($((T1 - TKILLP)) s after the primary went away, $((T1 - TSTART)) s after the first start)"
start_primary
wait_serial exp.test 1 10 || fail "exp.test was not refreshed when the primary came back"
kari_wait_log "$W/s.log" "secondary-expired: refreshed zone 'exp.test.' view '[^']*' serving again, serial 1" 10 || fail "D9: no refreshed line"
pass "D9: expired / still-expired / refreshed lines with the fixed prefix"
# 4: IXFR on the stored base
zone sec.test 2 $LONG "new IN A 192.0.2.99"
kill -HUP "$PPID_"
wait_serial sec.test 2 10 || fail "4: sec.test did not move to serial 2"
grep -q "IXFR started.*serial 1 -> 2\|IXFR.*1 -> 2" "$W/p.log" || { grep -i "xfr" "$W/p.log" | tail -5; fail "4: the refresh from the restored copy was not an IXFR"; }
pass "4: IXFR from the restored copy (serial 1 -> 2)"
stop_secondary

# =========================================================================================================== 8, 9, 10
# 8: no room for the put (the fault knob of the tests): the old copy and its state stay
zone sec.test 3 $LONG
kill -HUP "$PPID_"
start_secondary KARIDNS_TEST_XFR_PUT_FAIL=1000
wait_serial sec.test 3 10 || fail "8: sec.test did not move to serial 3"
wait_xfr_ge xfr.put_nospc 1 60 || fail "8: the put did not fail"
kari_wait_log "$W/s.log" "no room for the copy of secondary zone" 5 || fail "8: no WARNING for the put without room"
stop_secondary
stop_primary
start_secondary
[ "$(serial_of sec.test)" = 2 ] || { ctl store -k | grep "^xfr\." | tr "\n" " "; echo; grep -v "^\s*$" "$W/s.log" | tail -25; fail "8: after the put without room the restart does not serve the previous copy (serial $(serial_of sec.test))"; }
pass "8: a put without room keeps the previous copy; the restart serves it"
stop_secondary
# 9: killed between the install of serial 3 and its put
start_primary
start_secondary KARIDNS_TEST_XFR_KILL_BEFORE_PUT=sec.test.
i=0
while kill -0 "$SPID" 2>/dev/null && [ "$i" -lt 900 ]; do sleep 0.1; i=$((i + 1)); done      # (the put comes after the checkpoint of the start)
grep -q "KARIDNS_TEST_XFR_KILL_BEFORE_PUT" "$W/s.log" || fail "9: the kill point was not reached"
stop_secondary
stop_primary
start_secondary
[ "$(serial_of sec.test)" = 2 ] || fail "9: after a kill between install and put the restart does not serve the previous copy"
start_primary
wait_serial sec.test 3 10 || fail "9: no refresh after the restart"
wait_xfr_ge xfr.puts 1 10 || fail "9: the copy was not stored by the refresh"
pass "9: a kill between the install and the put: the previous copy, then the refresh"
# 10: an unclean stop (kill -9 right after the put) and a start under another boot id: the derived tables are rebuilt, the copy is good
stop_secondary
start_secondary KARIDNS_TEST_STORE_BOOT_ID=4242
[ "$(serial_of sec.test)" = 3 ] || fail "10: the copy after a start under another boot id"
[ "$(xfr store.recovery.rebuilt)" = 1 ] || fail "10: the store did not rebuild its tables under another boot id"
pass "10: an unclean stop and another boot id: the tables are rebuilt, the copy is restored"
stop_secondary

# =========================================================================================================== R1, and R2 with request-ixfr no
# R1 (P4): the settings the primary sent are kept in settings.dat with the copy: a restart puts them in force at once and asks for nothing more (with request-ixfr no the refresh is a SOA
# query that finds the same serial: up to date, no transfer).  R2: the cap of received texts reached (KARIDNS_TEST_XFR_RX_CAP=0 keeps none): the copy says its settings are not kept, and
# after a restart a zone with request-ixfr no asks for the whole zone once all the same (the SOA check's "same serial" must not end the refresh as up to date, and the state of the copy keeps
# its XFR_SF_RX_LOST bit meanwhile)
rix() { grep -c "transfer of .ri.test/IN.: Extended AXFR started (serial 1)" "$W/p.log" || true; }
[ -n "$PPID_" ] || start_primary
write_secondary "$STORE" "$(szone ri.test 'request-ixfr no;')"
start_secondary
wait_serial ri.test 1 10 || fail "R2/ri: ri.test was not transferred"
settled; i=0; until ctl -t 5 zonestatus ri.test | grep -q "settings=primary"; do i=$((i + 1)); kari_poll i 50 || fail "R2/ri: the settings of the primary are not in force after the transfer"; sleep 0.2; done
settled; i=0; until ctl -t 5 zonestatus ri.test | grep -q "^Store: copy serial 1, .*, the settings of the primary kept$"; do i=$((i + 1)); kari_poll i 50 || { ctl -t 5 zonestatus ri.test; fail "R1/ri: the copy and its settings were not stored"; }; sleep 0.2; done
stop_secondary
RI0=$(rix)
start_secondary
wait_serial ri.test 1 10 || fail "R1/ri: the restored copy is not answered"
ctl zonestatus ri.test | grep -q "settings=primary" || { ctl zonestatus ri.test; fail "R1/ri: the settings of the primary are not in force at once after the restart"; }
SW0=$(xfr xfr.state_writes)
wait_xfr_ge xfr.state_writes $((SW0 + 2)) 15 || fail "R1/ri: no up-to-date refresh after the restart (xfr.state_writes $(xfr xfr.state_writes))"
[ "$(rix)" = "$RI0" ] || { grep "ri.test" "$W/p.log" | tail -5; fail "R1/ri: the restored copy asked for the whole zone although its settings were kept"; }
[ "$(xfr xfr.rx_restored)" = 1 ] && [ "$(xfr xfr.rx_lost)" = 0 ] || fail "R1/ri: xfr.rx_restored $(xfr xfr.rx_restored) xfr.rx_lost $(xfr xfr.rx_lost)"
pass "R1: the settings of the primary come back from settings.dat with the copy; the refreshes after the restart are SOA checks, no whole transfer"
stop_secondary
# (a new settings text: one that settings.dat has already is found there whatever the cap; the cap is on new texts)
sed -i.bak '/"ri.test"/s/allow-transfer { 127.0.0.1; }/allow-transfer { 127.0.0.1; 192.0.2.99; }/' "$W/primary.conf"
grep -q '"ri.test".*192.0.2.99' "$W/primary.conf" || fail "R2/ri: the primary's configuration was not changed"
stop_primary
start_primary
start_secondary KARIDNS_TEST_XFR_RX_CAP=0
ctl retransfer ri.test > "$W/rc.txt" || { cat "$W/rc.txt"; fail "karictl retransfer ri.test"; }
settled; i=0; until ctl -t 5 zonestatus ri.test | grep -q "^Store: copy serial 1, .*, the settings of the primary not kept (a restart asks for the whole zone)$"; do i=$((i + 1)); kari_poll i 50 || { ctl -t 5 zonestatus ri.test; fail "R2/ri: the copy without its settings was not stored"; }; sleep 0.2; done
[ "$(xfr xfr.rx_capped)" -ge 1 ] || fail "R2/ri: xfr.rx_capped $(xfr xfr.rx_capped)"
kari_wait_log "$W/s.log" "settings.dat holds as many settings received from primaries as it may" 5 || fail "R2/ri: no WARNING for the cap"
stop_secondary
RI0=$(rix)
start_secondary
wait_serial ri.test 1 10 || fail "R2/ri: the restored copy is not answered"
i=0
while [ "$(grep -c "transfer of .ri.test/IN.: Extended AXFR started (serial 1)" "$W/p.log" || true)" -le "$RI0" ]; do
    i=$((i + 1)); kari_poll i 100 || { grep "ri.test" "$W/p.log" | tail -5; fail "R2/ri: the restored copy of a zone with request-ixfr no did not ask for the whole zone (the SOA check ended the refresh as up to date)"; }
    sleep 0.2
done
settled; i=0; until ctl -t 5 zonestatus ri.test | grep -q "settings=primary"; do i=$((i + 1)); kari_poll i 50 || fail "R2/ri: the settings of the primary are not in force after the restart's whole transfer"; sleep 0.2; done
[ "$(xfr xfr.rx_lost)" = 1 ] || fail "R2/ri: xfr.rx_lost $(xfr xfr.rx_lost)"
settled; i=0; until ctl -t 5 zonestatus ri.test | grep -q "^Store: copy serial 1, .*, the settings of the primary kept$"; do i=$((i + 1)); kari_poll i 50 || { ctl -t 5 zonestatus ri.test; fail "R2/ri: the whole transfer (no cap now) did not keep the settings"; }; sleep 0.2; done
stop_secondary
pass "R2: the cap reached: request-ixfr no: the restored copy asks for the whole zone (the SOA check is skipped) and the settings of the primary are in force again (and kept from then on)"

# =========================================================================================================== the tick skips what waits for its restore; the safety net
# KARIDNS_TEST_XFR_RESTORE_HOLD_MS: the restore thread is stalled (no progress) before its first pass.  The workers start after the budget of 5 s (D4) with the entry still pending:
#  (a) the tick does not refresh it (M4 a: no serial-0 AXFR before the restore decided; M4 b: no transfer that a late restore would overwrite) - the primary is at serial 2, the copy at 1,
#      and a zone that the tick refreshed would answer serial 2 long before the restore comes; (b) KARIDNS_TEST_XFR_RESTORE_NET_MS: a restore that makes no progress for that long is given up on
#      by the tick (R2'): ERROR with the count, the zone transfers, and the restore that comes later does not replace the transferred version (RS_HAS_VERSION / the pending bit is gone)
write_secondary "$STORE" "$(szone h1.test '')"
start_secondary
wait_serial h1.test 1 10 || fail "tick: h1.test was not transferred"
settled; i=0; until ctl -t 5 zonestatus h1.test | grep -q "^Store: copy serial 1"; do i=$((i + 1)); kari_poll i 50 || fail "tick: the copy was not stored"; sleep 0.2; done
stop_secondary
zone h1.test 2 $LONG
kill -HUP "$PPID_"
sleep 1
H0=$(grep -c "transfer of .h1.test/IN." "$W/p.log" || true)
start_secondary KARIDNS_TEST_XFR_RESTORE_HOLD_MS=10000
ctl zonestatus h1.test | grep -q "^Store: restore pending" || fail "tick: h1.test is not restore pending while the restore is held"
sleep 2                                                     # (a tick that did not skip the entry would have refreshed it by now: the first tick starts it at once)
[ "$(grep -c "transfer of .h1.test/IN." "$W/p.log" || true)" = "$H0" ] || fail "tick: the primary was asked for h1.test while its restore was pending"
[ "$(xfr xfr.restored)" = 0 ] || fail "tick: restored before the hold ended"
q h1.test SOA +time=2
grep -q "status: NOERROR" "$W/q.txt" && fail "tick: h1.test is answered while its restore is pending and nothing was transferred"
wait_serial h1.test 2 20 || fail "tick: h1.test was not refreshed after the restore"
[ "$(xfr xfr.restored)" = 1 ] || fail "tick: the copy was not restored (xfr.restored $(xfr xfr.restored))"
pass "tick: an entry that waits for its restore is not refreshed (no transfer before the copy is restored), then restored and refreshed"
stop_secondary
zone h1.test 3 $LONG
kill -HUP "$PPID_"
sleep 1
start_secondary KARIDNS_TEST_XFR_RESTORE_HOLD_MS=13000 KARIDNS_TEST_XFR_RESTORE_NET_MS=1500
kari_wait_log "$W/s.log" "the restore of the stored secondaries made no progress for 30 s; 1 zone(s) refresh without their stored copy" 5 || fail "net: no ERROR from the safety net"
wait_serial h1.test 3 8 || fail "net: h1.test did not transfer after the safety net gave up on the restore"
[ "$(xfr xfr.restore_timeouts)" = 1 ] || fail "net: xfr.restore_timeouts"
kari_wait_log "$W/s.log" "\[Store\] secondaries: [0-9]* restored" 15 || fail "net: the held restore never ran"
sleep 1
[ "$(serial_of h1.test)" = 3 ] || fail "net: a late restore replaced the transferred version (serial $(serial_of h1.test))"
[ "$(xfr xfr.restored)" = 0 ] || fail "net: the late restore installed a copy (xfr.restored $(xfr xfr.restored))"
pass "R2': a stuck restore is given up on by the tick (one ERROR with the count, the zone transfers); the restore that comes late changes nothing"
stop_secondary

# =========================================================================================================== 7 (D7)
# d7.test: the secondary's file has serial 100; the primary's zone went down to 50 (a new primary): karictl retransfer takes 50
sed "s/ 50 2 1 $LONG 60/ 100 2 1 $LONG 60/" "$W/p/d7.test.zone" > "$W/s/d7.test.zone"
touch -t "$(date -v-1d +%Y%m%d%H%M 2>/dev/null || date -d '1 day ago' +%Y%m%d%H%M)" "$W/s/d7.test.zone"
write_secondary "$STORE" "$(szone sec.test '')" "$(szone d7.test "file \"$W/s/d7.test.zone\";")"
start_secondary
wait_serial d7.test 100 10 || fail "7: the file of d7.test was not loaded"
ctl retransfer d7.test > "$W/rc.txt" || { cat "$W/rc.txt"; fail "karictl retransfer"; }
wait_serial d7.test 50 10 || fail "7: karictl retransfer did not take the lower serial"
settled; i=0; until ctl -t 5 zonestatus d7.test | grep -q "^Store: copy serial 50"; do i=$((i + 1)); kari_poll i 50 || fail "7: the retransfer was not stored"; sleep 0.2; done
stop_secondary
stop_primary
start_secondary
[ "$(serial_of d7.test)" = 50 ] || fail "7: the old file with the higher serial won against the newer copy (serial $(serial_of d7.test))"
stop_secondary
sleep 2                                                                                  # (the file's time is compared with the copy's in whole seconds: the stops no longer sleep, so the file must come at least a second later)
sed "s/ 50 2 1 $LONG 60/ 101 2 1 $LONG 60/" "$W/p/d7.test.zone" > "$W/s/d7.test.zone"        # a newer file with a greater serial
start_secondary
[ "$(serial_of d7.test)" = 101 ] || fail "7: a newer file with a greater serial did not win"
[ "$(xfr xfr.file_won)" = 1 ] || fail "7: xfr.file_won"
pass "7: D7: a retransfer to a lower serial beats the older high-serial file; a newer file with a greater serial wins"
stop_secondary

# =========================================================================================================== 6 (GC)
start_primary
cp "$W/p/gc.test.zone" "$W/s/gc.test.zone"      # (the secondary reads its file at the start: the Backend opens the directory then, a reconfig reads beneath it)
write_secondary "$STORE" "$(szone sec.test '')" "$(szone gc.test "file \"$W/s/gc.test.zone\";")"
start_secondary
wait_serial gc.test 1 10 || fail "6: gc.test was not transferred"
wait_xfr_ge xfr.records 2 10 || fail "6: gc.test was not stored"
R0=$(xfr xfr.records)
write_secondary "$STORE" "$(szone sec.test '')" "zone \"gc.test\" { type primary; file \"$W/s/gc.test.zone\"; };"
G0=$(xfr xfr.gc_deleted)
ctl reconfig > "$W/rc.txt" || { cat "$W/rc.txt"; fail "karictl reconfig"; }
wait_xfr_ge xfr.gc_deleted $((G0 + 1)) 10 || fail "6: the copy of the zone that became a primary was not deleted"
[ "$(xfr xfr.records)" -lt "$R0" ] || fail "6: xfr.records did not go down"
write_secondary "$STORE" "$(szone sec.test '')" "$(szone gc.test '')"
ctl reconfig > "$W/rc.txt" || { cat "$W/rc.txt"; fail "karictl reconfig"; }
wait_serial gc.test 1 10 || fail "6: gc.test as a secondary again did not transfer"
ctl zonestatus gc.test | grep -q "^Store: " || fail "6: zonestatus of gc.test"
pass "6: slave -> master: the copy is deleted (diff GC); master -> slave starts without a copy and transfers"
stop_secondary

# =========================================================================================================== 17, D9 summary
write_secondary "$STORE serve-stale yes;" "$(szone exp.test 'secondary-stale-max 3;')"
start_secondary
wait_serial exp.test 1 10 || fail "17: exp.test was not transferred"
stop_primary
i=0
while :; do
    q www.exp.test A +time=1                                 # (the stale answers last 3 s: a lost query must not take them all)
    grep -q "EDE: 3" "$W/q.txt" && break
    i=$((i + 1)); kari_poll i 100 || fail "17: exp.test did not expire"; sleep 0.2
done
grep -q "status: NOERROR" "$W/q.txt" || fail "17: serve-stale before the limit"
i=0
while :; do
    q www.exp.test A
    grep -q "status: SERVFAIL" "$W/q.txt" && break
    i=$((i + 1)); kari_poll i 50 || fail "17: secondary-stale-max 3 did not end the stale answers"; sleep 0.2
done
grep -q "EDE: 24" "$W/q.txt" || fail "17: SERVFAIL past secondary-stale-max without EDE 24"
kari_wait_log "$W/s.log" "secondary-expired: stale-limit zone 'exp.test.' view '[^']*' expired for .*, secondary-stale-max 3s reached: answering SERVFAIL (EDE 24) from now on" 5 ||
    fail "17: no stale-limit ERROR"
pass "17: secondary-stale-max: EDE 3 up to the limit, then SERVFAIL + EDE 24 and the stale-limit line"
stop_secondary
# D9: more than 20 expired zones: one summary line instead of the per-zone lines (the event lines above 20 a minute are counted in it)
start_primary
write_secondary "$STORE serve-stale yes; transfers-per-ns 64; transfers-in 64;" "$(szone exp.test 'secondary-stale-max 3;')" \
    "$(for i in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21; do szone "s$i.test" ''; done)"
start_secondary KARIDNS_TEST_STALE_LOG_INTERVAL=2
wait_serial exp.test 1 10 || fail "D9: exp.test was not transferred"
# (every one of them: a zone that the primary has not sent when it stops never expires, and with 20 or fewer there is no summary: flake row 30)
for i in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21; do wait_serial "s$i.test" 1 20 || fail "D9: s$i.test was not transferred"; done
stop_primary
kari_wait_log "$W/s.log" "secondary-expired: summary: 22 zone(s) expired (21 serving stale, 1 SERVFAIL), oldest '" 20 || {
    grep "secondary-expired:" "$W/s.log" | tail -n 4; echo "secondary.expired_zones=$(xfr secondary.expired_zones)"; fail "D9: no summary line above 20 expired zones"; }
[ "$(xfr secondary.expired_zones)" = 22 ] || fail "D9: secondary.expired_zones"
q www.s01.test A
grep -q "EDE: 3" "$W/q.txt" || fail "D9: a stale answer of s01.test"
[ "$(xfr secondary.stale_answers)" -ge 1 ] || fail "D9: secondary.stale_answers"
pass "D9: the summary line above 20 expired zones; the counters"
stop_secondary

# =========================================================================================================== 12 (catalog)
start_primary
CATZ="zone \"cat.test\" { type secondary; masters { 127.0.0.1 port $PPORT; }; catalog-zone yes; };"
CAT2Z="zone \"cat2.test\" { type secondary; masters { 127.0.0.1 port $PPORT; }; catalog-zone yes; };"
write_secondary "$STORE" "$CATZ" "$CAT2Z"
start_secondary
wait_serial m1.test 1 15 || fail "12: the member m1.test was not transferred"
wait_serial m2.test 1 15 || fail "12: the member m2.test was not transferred"
wait_copies cat.test m1.test m2.test || fail "12: the catalog and its members were not stored"
stop_secondary
stop_primary
start_secondary
[ "$(serial_of m1.test)" = 1 ] && [ "$(serial_of m2.test)" = 1 ] && [ "$(serial_of cat.test)" = 1 ] || fail "12: catalog and members after a restart with the primary down"
pass "12: catalog and members are answered after a restart with the primary down"
stop_secondary
# the catalog's copy cannot be used at the restart (a byte of its image changed): the members are not made, their copies are kept
perl -e '
    my ($dir) = @ARGV;
    opendir(my $d, $dir) or die;
    for my $f (grep { /^seg\./ } readdir($d)) {
        open(my $h, "+<", "$dir/$f") or die; binmode $h; local $/; my $b = <$h>;
        my $p = index($b, "c.cat.test");
        next if $p < 0;
        my $o = $p + 160; substr($b, $o, 1) = chr(ord(substr($b, $o, 1)) ^ 0x55);
        seek($h, 0, 0); print $h $b; close $h; print "damaged $f at $o\n"; exit 0;
    }
    exit 1;' "$W/store" > /dev/null || fail "12: the catalog's record was not found in the segments"
start_secondary
q m1.test SOA
grep -q "status: REFUSED\|status: SERVFAIL" "$W/q.txt" || fail "12: a member was made though the catalog's copy is unusable"
[ "$(xfr xfr.restore_bad)" = 1 ] || fail "12: xfr.restore_bad"
[ "$(xfr xfr.gc_deleted)" = 0 ] || fail "12: the GC deleted the members' copies while the catalog had not refreshed"
start_primary
wait_serial cat.test 1 15 || fail "12: the catalog was not transferred"
wait_xfr_ge xfr.restored 3 15 || { ctl store -k | grep "^xfr\." | tr "\n" " "; echo; grep -v "^\s*$" "$W/s.log" | grep -v "store -k" | tail -25; fail "12: the members were not restored from their kept copies when the catalog arrived"; }
[ "$(xfr xfr.restore_identity)" = 0 ] || fail "12: identity mismatch of a member"
pass "12: the catalog's copy unusable at the restart: the members' copies are kept and restored when the catalog arrives"
# a change of ownership with the same unique-id (RFC 9432 §4.3.1), then a restart: the copy is kept
catalog 2 u2 "coo.u1.zones IN PTR cat2.test."
cat >> "$W/p/cat2.test.zone" <<EOF
u1.zones IN PTR m1.test.
EOF
sed -i.bak "s/hostmaster 1 2 1 $LONG 60/hostmaster 2 2 1 $LONG 60/" "$W/p/cat2.test.zone"
kill -HUP "$PPID_"
wait_serial cat.test 2 10 || fail "12: catalog serial 2"
wait_serial cat2.test 2 10 || fail "12: cat2 serial 2"
kari_wait_log "$W/s.log" "CoO transfer: retained state for 'm1.test.'" 10 || fail "12: no change of ownership"
stop_secondary
stop_primary
start_secondary
[ "$(serial_of m1.test)" = 1 ] || fail "12: m1.test after the change of ownership and a restart"
[ "$(xfr xfr.restore_identity)" = 0 ] || fail "12: the change of ownership with the same unique-id lost the copy"
pass "12: a change of ownership with the same unique-id keeps the member's copy across a restart"
stop_secondary
# a new unique-id while stopped (RFC 9432 §5.4: a removal and a new member): that member's copy goes when the catalog says so
catalog 3 u2new "coo.u1.zones IN PTR cat2.test."
start_primary
T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
start_secondary
wait_serial cat.test 3 15 || fail "12: catalog serial 3"
# (or the copy of the new member is over it already: both are put off while the checkpoint of the start runs, and a put needs no delete before it)
saved12() { ctl zonestatus m2.test | sed -n 's/^Store: copy .* saved \([^ ,]*\).*/\1/p' | awk -v t="$T0" '{ r = ($1 >= t) } END { exit !r }'; }
i=0; until [ "$(xfr xfr.gc_deleted)" -ge 1 ] || saved12; do i=$((i + 1)); kari_poll i 75 || break; sleep 0.2; done
[ $i -lt 75 ] || { ctl store -k | grep "^xfr\." | tr "\n" " "; echo; grep -v "^\s*$" "$W/s.log" | tail -25; fail "12: the member with a new unique-id kept the old copy"; }      # (0.8: the old member leaves its catalog: its copy goes then, not when the new one looks for a copy)
wait_serial m2.test 1 15 || fail "12: the reset member did not transfer"
pass "12: a unique-id change while stopped resets that member (its old copy is deleted)"
stop_secondary
# 0.8: a broken catalog (no version record) comes, the server is started again, and one refresh of it ends: the members are not made, their copies stay (they were deleted, and the members had no data when
# the good catalog was back while their primary was away)
cat12() { # zone serial version-lines members...: a catalog zone file
    _cz=$1; _cs=$2; _cv=$3; shift 3
    {
        printf '$ORIGIN %s.\n$TTL 60\n@ IN SOA ns1 hostmaster %s 1 1 %s 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' "$_cz" "$_cs" "$LONG"
        [ "$_cv" = 0 ] || printf 'version IN TXT "2"\n'
        for _m in "$@"; do printf 'u%s.zones IN PTR %s.test.\n' "$_m" "$_m"; done
    } > "$W/p/$_cz.zone"
}
primary12() { # the primary again, without the zones of the members when $1 is "away"
    stop_primary
    write_primary
    [ "${1:-}" != away ] || sed -i.bak -e '/^zone "m1.test"/d' -e '/^zone "m2.test"/d' -e '/^zone "h1.test"/d' "$W/primary.conf"
    start_primary
}
refreshed12() { # zone: a refresh of the secondary has ended since the start, and a pass over the copies after it
    settled
    _a=0
    while kari_poll _a 100; do
        ctl zonestatus "$1" > "$W/zs.txt" 2>&1
        _l=$(sed -n 's/^Last-refresh: \([^ ]*\).*/\1/p' "$W/zs.txt")
        [ -n "$_l" ] && [ "$_l" != never ] && [ "$(date -u -j -f %Y-%m-%dT%H:%M:%SZ "$_l" +%s 2>/dev/null || date -u -d "$_l" +%s 2>/dev/null || echo 0)" -gt "$T12" ] && { sleep 1; return 0; }
        sleep 0.2
        _a=$((_a + 1))
    done
    return 1
}
STORE12="zone-store \"$W/store12\";"
for z in m1 m2 h1; do zone $z.test 1 $LONG; done
cat12 cat.test 10 1 m1 m2 h1
cat12 cat2.test 10 1
primary12
write_secondary "$STORE12" "$CATZ"
start_secondary
for z in m1 m2 h1; do wait_serial $z.test 1 15 || fail "12: the member $z.test was not transferred"; done
wait_copies cat.test m1.test m2.test || fail "12: the catalog and its members were not stored"
cat12 cat.test 11 0 m1
kill -HUP "$PPID_"
wait_serial cat.test 11 15 || fail "12: the broken catalog was not transferred"
[ "$(serial_of m1.test)" = 1 ] && [ "$(serial_of m2.test)" = 1 ] || fail "12: a broken catalog took its members away while the server runs"
stop_secondary
primary12 away
start_secondary
T12=$(date +%s)
refreshed12 cat.test || { cat "$W/zs.txt"; fail "12: no refresh of the broken catalog after the restart"; }
q m1.test SOA; grep -q "status: REFUSED" "$W/q.txt" || fail "12: a member of a broken catalog was made at the start"
[ "$(xfr xfr.gc_deleted)" = 0 ] && [ "$(xfr xfr.records)" = 4 ] || fail "12: the copies of the members of a broken catalog were deleted (xfr.gc_deleted $(xfr xfr.gc_deleted), xfr.records $(xfr xfr.records))"
cat12 cat.test 12 1 m1 m2
kill -HUP "$PPID_"
wait_serial cat.test 12 15 || fail "12: the good catalog was not transferred"
wait_serial m1.test 1 10 && wait_serial m2.test 1 10 || fail "12: the members do not answer from their copies (their primary does not have them)"
wait_xfr_ge xfr.gc_deleted 1 15 && [ "$(xfr xfr.records)" = 3 ] || fail "12: the copy of a member that the good catalog does not list stayed (xfr.records $(xfr xfr.records))"
pass "12: a broken catalog, a restart, the good one with the members' primary away: they answer from their copies, and the copy of the one that has left goes"
stop_secondary
# two catalog zones, the second one stays broken: nobody knows which copies are its members'; taken out of the configuration, it holds nothing any more
cat12 cat.test 13 1 m1 h1
cat12 cat2.test 13 1 m2
primary12
write_secondary "$STORE12" "$CATZ" "$CAT2Z"
start_secondary
for z in m1 m2 h1; do wait_serial $z.test 1 15 || fail "12: two catalogs: the member $z.test was not transferred"; done
wait_xfr_ge xfr.records 5 10 || fail "12: two catalogs: the copies"
cat12 cat2.test 14 0 m2
kill -HUP "$PPID_"
wait_serial cat2.test 14 15 || fail "12: the broken second catalog was not transferred"
stop_secondary
cat12 cat.test 14 1 m1
primary12 away
start_secondary
T12=$(date +%s)
wait_serial cat.test 14 15 || fail "12: the first catalog, serial 14"
refreshed12 cat2.test || fail "12: no refresh of the broken second catalog"
[ "$(serial_of m1.test)" = 1 ] || fail "12: the member of the good catalog"
q m2.test SOA; grep -q "status: REFUSED" "$W/q.txt" || fail "12: the member of the broken second catalog was made"
recs12() { [ "$(xfr xfr.records)" = "$1" ]; }
settled; i=0; until recs12 4; do i=$((i + 1)); kari_poll i 50 || break; sleep 0.2; done
recs12 4 || fail "12: the copies while the second catalog is broken: xfr.records $(xfr xfr.records), want 4 (cat, cat2, m1, m2; h1 left the good catalog while it runs)"
write_secondary "$STORE12" "$CATZ"
ctl reconfig > "$W/q.txt" 2>&1 || fail "12: reconfig without the second catalog"
i=0; while kari_poll i 100 && ! recs12 2; do sleep 0.1; i=$((i + 1)); done
recs12 2 || fail "12: the second catalog is out of the configuration: xfr.records $(xfr xfr.records), want 2 (cat, m1)"
[ "$(serial_of m1.test)" = 1 ] || fail "12: the member of the good catalog after the reconfiguration"
pass "12: two catalogs, one broken since the start: the copies wait for it, and go when it is taken out of the configuration"
stop_secondary

# =========================================================================================================== 11 (quarantine)
dd if=/dev/urandom of="$W/store/super.a" bs=512 count=8 conv=notrunc 2>/dev/null
dd if=/dev/urandom of="$W/store/super.b" bs=512 count=8 conv=notrunc 2>/dev/null
write_secondary "$STORE" "$(szone sec.test '')"
start_secondary
kari_wait_log "$W/s.log" "secondaries: the store was quarantined: 1 secondary zone(s) start without their copy" 5 || fail "11: no ERROR line after the quarantine"
wait_serial sec.test 3 15 || fail "11: sec.test did not transfer after the quarantine"
grep -q "(store.new)" "$W/s.log" && fail "11: a store.new line beside the lines of the quarantine"
pass "11: damaged superblocks: the store is quarantined (ERROR), the server starts, the zone transfers again"
stop_secondary
# 11b (0.8). the directory of the store is gone (removed, or its file system is not mounted): a WARNING with the number of the secondaries and what to look at
mv "$W/store" "$W/store.away"
start_secondary
kari_wait_log "$W/s.log" "(store.new) the zone store in $W/store is new and empty: 1 secondary zone(s) .*check that its file system is mounted" 5 || fail "11b: no store.new line for a store that is gone"
wait_serial sec.test 3 15 || fail "11b: sec.test did not transfer into the new store"
stop_secondary
rm -rf "$W/store"; mv "$W/store.away" "$W/store"
start_secondary
wait_serial sec.test 3 15 || fail "11b: sec.test is not answered from the store that came back"
grep -q "(store.new)" "$W/s.log" && fail "11b: a store.new line at the start on the store that came back"
pass "11b: a store that is gone: the WARNING store.new names the secondaries and the cause to look for; no line when it is back"
stop_secondary

# =========================================================================================================== 16
write_secondary "zone-store none;" "$(szone sec.test '')"
rm -rf "$W/store"
start_secondary
wait_serial sec.test 3 10 || fail "16: zone-store none: no transfer"
[ -d "$W/store" ] && fail "16: zone-store none made a store"
ctl zonestatus sec.test | grep -q "^Store: off" || fail "16: zonestatus with zone-store none"
pass "16: zone-store none: no store, the secondary works as before"
stop_secondary
# R2 (test 19): a zone-store that cannot be used (a file) is an ERROR and a start without the store; a secondary that a reconfiguration adds transfers (no pending bit)
echo x > "$W/notadir"
write_secondary "zone-store \"$W/notadir\";" "$(szone sec.test '')"
start_secondary
wait_serial sec.test 3 10 || fail "19: no transfer with an unusable zone-store"
kari_wait_log "$W/s.log" "the zone store is off: .*the secondary zones are kept in memory only" 5 || fail "19: no ERROR for the unusable zone-store"
write_secondary "zone-store \"$W/notadir\";" "$(szone sec.test '')" "$(szone gc.test '')"
ctl reconfig > "$W/rc.txt" || { cat "$W/rc.txt"; fail "karictl reconfig"; }
wait_serial gc.test 1 10 || fail "19: the secondary a reconfiguration added did not transfer"
grep -q "ECAPMODE" "$W/s.log" && fail "19: ECAPMODE"
pass "19: an unusable zone-store: a start without the store (ERROR), and a secondary added by reconfig transfers"
stop_secondary
stop_primary

echo "[PASS] secondary store: $NPASS checks"
exit 0
