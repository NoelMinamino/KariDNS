#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
P1=$(kari_port 0 10055); P2=$(kari_port 1 10056); P3=$(kari_port 2 10057); P4=$(kari_port 3 10058)
ROOT="$DIR/.."
BIN="$ROOT/karidns"
DAG="$ROOT/dag"

[ -x "$BIN" ] && [ -x "$DAG" ] || {
    echo "[*] Building targets..."
    kari_make -C "$ROOT" karidns dag
}

CONF_LIMITED="$DIR/query_log_rate_limit_limited.conf"
CONF_UNLIMITED="$DIR/query_log_rate_limit_unlimited.conf"
LOG_LIMITED="/tmp/karidns_queries_limited.log"
LOG_UNLIMITED="/tmp/karidns_queries_unlimited.log"
ZONE_FILE="$DIR/zones/example_rate_limit.jp.zone"

mkdir -p "$DIR/zones"

cat << 'EOF' > "$ZONE_FILE"
$ORIGIN example.jp.
$TTL 86400
@           IN SOA   ns1.example.jp. hostmaster.example.jp. 2026090401 7200 3600 1209600 86400
@           IN NS    ns1.example.jp.
ns1         IN A     192.0.2.1
www         IN A     192.0.2.100
EOF

# Configuration 1: query-log-max-qps 30 (rate limited to 30 queries/sec)
cat << EOF > "$CONF_LIMITED"
options {
    port $P1;
    bind-address { 127.0.0.1; };
    query-log-max-qps 30;
    user "nobody";
    group "nobody";
};
logging {
    channel qlog {
        file "$LOG_LIMITED";
        print-time yes;
        print-category yes;
    };
    category queries { qlog; };
};
zone "example.jp" {
    type master;
    file "$ZONE_FILE";
};
EOF

# Configuration 2: max-qps 0 (unlimited logging)
cat << EOF > "$CONF_UNLIMITED"
options {
    port $P2;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};
logging {
    channel qlog_unlimited {
        file "$LOG_UNLIMITED";
        max-qps 0;
        print-time yes;
        print-category yes;
    };
    category queries { qlog_unlimited; };
};
zone "example.jp" {
    type master;
    file "$ZONE_FILE";
};
EOF

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    echo "[*] Cleaning up test processes and temp files..."
    kari_kill_tree "${PID_LIMITED:-}" "${PID_UNLIMITED:-}" "${PID_TWO:-}"
    rm -f "$CONF_LIMITED" "$CONF_UNLIMITED" "$LOG_LIMITED" "$LOG_UNLIMITED" "$ZONE_FILE" "$BATCH"
    rm -f "$DIR"/server_limited.log "$DIR"/server_unlimited.log "$DIR"/server_two.log "$DIR"/query_log_rate_limit_two.conf /tmp/karidns_queries_slow.log /tmp/karidns_queries_fast.log
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

BATCH="$DIR/query_log_rate_limit_batch.txt"

# wait_served PORT: until the zone answers (a zone that is not loaded yet answers SERVFAIL; on a slow host that takes longer than a fixed sleep)
wait_served() {
    _ws_st=$(kari_soa_status "$DAG" "$1" example.jp 30)
    case "$_ws_st" in "NOERROR "*) return 0 ;; esac
    echo "[FAIL] the zone example.jp was not served on port $1 within 30 s ($_ws_st)"
    return 1
}

# send_queries PORT COUNT: COUNT queries for www.example.jp A from ONE dag process (a batch file), so that they go out within a fraction of a second
# even on a slow host (one process per query took seconds on a Raspberry Pi 4: several of the limiter's one-second windows passed, and a correct limiter
# wrote more lines than the bound of the test).  Sets SENT_OK (answers with NOERROR) and SEND_WINDOWS (the one-second windows the sending can touch:
# whole seconds from before the first query to after the last, plus one).
send_queries() {
    seq 1 "$2" | sed 's/.*/www.example.jp A/' > "$BATCH"
    _sq_t0=$(date +%s)
    SENT_OK=$("$DAG" -f "$BATCH" @127.0.0.1 -p "$1" +tries=1 +time=5 +nohexdump 2>/dev/null | grep -c "status: NOERROR" || true)
    _sq_t1=$(date +%s)
    SEND_WINDOWS=$((_sq_t1 - _sq_t0 + 1))
}

# wait_log_stable LOGFILE: until the query logger thread has written everything (the line count did not change for 0.5 s; at most 20 s).  The thread
# writes behind the workers: a fixed sleep is too short on a slow host and wasteful on a fast one.
wait_log_stable() {
    _wl_prev=-1; _wl_i=0
    while [ "$_wl_i" -lt 40 ]; do
        _wl_n=$(wc -l < "$1" 2>/dev/null | tr -d ' ')
        [ "${_wl_n:-0}" = "$_wl_prev" ] && [ "${_wl_n:-0}" -gt 0 ] && return 0
        _wl_prev=${_wl_n:-0}; sleep 0.5; _wl_i=$((_wl_i + 1))
    done
    echo "[FAIL] the log $1 is empty or still grows after 20 s"; exit 1
}

# max_per_second LOGFILE: the most lines the log has for one second of its time stamp (print-time yes: "02-Dec-2026 10:21:11.715 queries: ...")
max_per_second() {
    awk '{ s = $1 " " substr($2, 1, 8); c[s]++; if (c[s] > m) m = c[s] } END { print m + 0 }' "$1"
}

# The workers count per wall-clock second (limit / workers each), so query-log-max-qps L lets L lines through in a second at most.  A line is
# time-stamped a few microseconds after its second was counted: one admitted just before a second boundary can carry the next second's stamp, so the
# check allows a third more than the limit in one stamped second.  A limiter that is broken (none, or counting too much) puts the queries into a second
# or two, far above that, but only when they were sent faster than the limit allows: check_fast_enough LIMIT COUNT fails the test when the sending
# (SEND_WINDOWS) was so slow that COUNT queries could not show the difference.
check_fast_enough() {
    _cf_max=$(( $1 * 4 / 3 ))
    if [ "$2" -le $(( _cf_max * (SEND_WINDOWS + 1) )) ]; then
        echo "[FAIL] $2 queries were sent over $SEND_WINDOWS second(s): too slow to tell a limit of $1 a second from none (the host is overloaded)"
        return 1
    fi
}

# -------------------------------------------------------------
# Test 1: Rate-limited query logging (max-qps 30)
# -------------------------------------------------------------
echo "[*] Starting KariDNS with query-log-max-qps = 30 on port $P1..."
rm -f "$LOG_LIMITED" "$DIR/server_limited.log"
"$BIN" -f -c "$CONF_LIMITED" > "$DIR/server_limited.log" 2>&1 &
PID_LIMITED=$!
wait_served "$P1" || exit 1

echo "[*] Sending 300 queries from one process to 127.0.0.1:$P1..."
send_queries "$P1" 300
SUCCESS_COUNT=$SENT_OK

echo "[*] Completed $SUCCESS_COUNT / 300 queries successfully (sent within $SEND_WINDOWS one-second window(s))."
if [ "$SUCCESS_COUNT" -ne 300 ]; then
    echo "[FAIL] Expected 300 successful DNS queries, but got $SUCCESS_COUNT"
    if [ -f "$DIR/server_limited.log" ]; then
        echo "--- server_limited.log ---"
        cat "$DIR/server_limited.log"
    fi
    exit 1
fi

# Wait for background query logger thread to finish writing
wait_log_stable "$LOG_LIMITED"

if [ ! -f "$LOG_LIMITED" ]; then
    echo "[FAIL] Log file $LOG_LIMITED was not created!"
    exit 1
fi

LINE_COUNT=$(wc -l < "$LOG_LIMITED" | tr -d ' ')
PEAK=$(max_per_second "$LOG_LIMITED")
echo "[*] Log lines written with rate-limiting: $LINE_COUNT (out of 300 queries), at most $PEAK in one second"

# With max-qps = 30 no second of the log may have more than 30 lines (a third more is allowed for a stamp across a second boundary), however long the
# sending took; and the sending must have been fast enough for a limiter that does not work to show (300 lines in a second or two).
check_fast_enough 30 300 || exit 1
if [ "$PEAK" -gt 40 ]; then
    echo "[FAIL] Rate limiter failed to throttle queries log! Expected <= 40 lines in one second (limit 30), got $PEAK ($LINE_COUNT in all)"
    exit 1
fi

if [ "$LINE_COUNT" -eq 0 ]; then
    echo "[FAIL] No queries were logged at all!"
    exit 1
fi

echo "[OK] Rate-limiting successfully throttled query logging ($LINE_COUNT lines logged for 300 queries, at most $PEAK in a second)."

kari_kill_tree "$PID_LIMITED"
wait "$PID_LIMITED" 2>/dev/null || true
PID_LIMITED=""
sleep 2

# -------------------------------------------------------------
# Test 2: Unlimited query logging (max-qps 0)
# -------------------------------------------------------------
echo "[*] Starting KariDNS with max-qps = 0 (unlimited) on port $P2..."
rm -f "$LOG_UNLIMITED" "$DIR/server_unlimited.log"
"$BIN" -f -c "$CONF_UNLIMITED" > "$DIR/server_unlimited.log" 2>&1 &
PID_UNLIMITED=$!
wait_served "$P2" || exit 1

echo "[*] Sending 60 queries to 127.0.0.1:$P2..."
send_queries "$P2" 60
SUCCESS_COUNT2=$SENT_OK

echo "[*] Completed $SUCCESS_COUNT2 / 60 queries successfully."
if [ "$SUCCESS_COUNT2" -ne 60 ]; then
    echo "[FAIL] Expected 60 successful DNS queries, but got $SUCCESS_COUNT2"
    if [ -f "$DIR/server_unlimited.log" ]; then
        echo "--- server_unlimited.log ---"
        cat "$DIR/server_unlimited.log"
    fi
    exit 1
fi

wait_log_stable "$LOG_UNLIMITED"

if [ ! -f "$LOG_UNLIMITED" ]; then
    echo "[FAIL] Log file $LOG_UNLIMITED was not created!"
    exit 1
fi

# the lines of the 60 queries (the SOA query of wait_served is logged too)
LINE_COUNT2=$(grep -c "query: www.example.jp. IN A" "$LOG_UNLIMITED" || true)
echo "[*] Log lines written with unlimited logging: $LINE_COUNT2 (out of 60 queries)"

if [ "$LINE_COUNT2" -ne 60 ]; then
    echo "[FAIL] Expected all 60 queries to be logged with max-qps 0, got $LINE_COUNT2"
    exit 1
fi

echo "[OK] Unlimited query logging logged all $LINE_COUNT2 queries."
# -------------------------------------------------------------
# Test 3: two channels in `category queries`, each with its own max-qps.  The workers admit what the most generous channel allows and the
# logger holds each channel to its own limit, whatever the order of the channels in the category (the first channel alone used to decide for all).
# -------------------------------------------------------------
for ORDER in "slow; fast;" "fast; slow;"; do
    case "$ORDER" in "slow; fast;") TPORT=$P3 ;; *) TPORT=$P4 ;; esac
    CONF_TWO="$DIR/query_log_rate_limit_two.conf"
    LOG_SLOW="/tmp/karidns_queries_slow.log"
    LOG_FAST="/tmp/karidns_queries_fast.log"
    rm -f "$LOG_SLOW" "$LOG_FAST"
    cat << EOF > "$CONF_TWO"
options {
    port $TPORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};
logging {
    channel slow { file "$LOG_SLOW"; max-qps 20; print-time yes; };
    channel fast { file "$LOG_FAST"; max-qps 2000; print-time yes; };
    category queries { $ORDER };
};
zone "example.jp" {
    type master;
    file "$ZONE_FILE";
};
EOF
    echo "[*] Starting KariDNS with channels slow (max-qps 20) and fast (max-qps 2000), category queries { $ORDER } on port $TPORT..."
    "$BIN" -f -c "$CONF_TWO" > "$DIR/server_two.log" 2>&1 &
    PID_TWO=$!
    wait_served $TPORT || exit 1
    send_queries $TPORT 300
    SUCCESS_COUNT3=$SENT_OK
    wait_log_stable "$LOG_SLOW"
    wait_log_stable "$LOG_FAST"
    kari_kill_tree "$PID_TWO"
    wait "$PID_TWO" 2>/dev/null || true
    SLOW_LINES=$(wc -l < "$LOG_SLOW" 2>/dev/null | tr -d ' ')
    FAST_LINES=$(wc -l < "$LOG_FAST" 2>/dev/null | tr -d ' ')
    echo "[*] $SUCCESS_COUNT3 / 300 queries answered (sent within $SEND_WINDOWS one-second window(s)); slow channel: ${SLOW_LINES:-0} lines, fast channel: ${FAST_LINES:-0} lines"
    if [ "$SUCCESS_COUNT3" -ne 300 ]; then
        echo "[FAIL] Expected 300 successful DNS queries, but got $SUCCESS_COUNT3"
        cat "$DIR/server_two.log"
        exit 1
    fi
    # the slow channel is held to 20 lines a second, whatever the order of the channels: the logger thread counts the seconds when it writes, later than
    # the stamp of a line, so a burst stamped in one second can fill the logger's windows of two seconds; the bound is 20 lines for each window the sending
    # touched plus the two around it (the 300 queries must be far above it: check_fast_enough).  The fast channel gets (nearly) all.
    SLOW_MAX=$((20 * (SEND_WINDOWS + 2)))
    check_fast_enough 20 300 || exit 1
    if [ "${SLOW_LINES:-0}" -eq 0 ] || [ "${SLOW_LINES:-0}" -gt "$SLOW_MAX" ]; then
        echo "[FAIL] category queries { $ORDER }: the slow channel (max-qps 20) has ${SLOW_LINES:-0} lines (expected 1..$SLOW_MAX for $SEND_WINDOWS sending second(s))"
        exit 1
    fi
    if [ "${FAST_LINES:-0}" -lt 240 ]; then
        echo "[FAIL] category queries { $ORDER }: the fast channel (max-qps 2000) has ${FAST_LINES:-0} lines (expected at least 240 of 300)"
        exit 1
    fi
    echo "[OK] category queries { $ORDER }: each channel was held to its own limit (slow ${SLOW_LINES}, fast ${FAST_LINES})."
    rm -f "$LOG_SLOW" "$LOG_FAST" "$CONF_TWO" "$DIR/server_two.log"
done


echo "[ALL TESTS PASSED]"
