#!/bin/sh
# FreeBSD Native Stress Test Script for KariDNS (dag version, using pgrep)

set -u

export ASAN_OPTIONS=abort_on_error=1
export UBSAN_OPTIONS=abort_on_error=1:print_stacktrace=1
export TSAN_OPTIONS=halt_on_error=1

# スクリプトのディレクトリを基準にプロジェクトルートへ移動
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.."

CONF_FILE="tests/karidns-test.conf"
# Absolute path on the server command line, so cleanup and the leftover checks
# see only this instance and not other karidns processes on the host.
# The test edits the zone for 60 s and writes its logs: they live in a private directory under TMPDIR (a copy of tests/zones and of the configuration), never in the tree.
T=$(mktemp -d "${TMPDIR:-/tmp}/kari_stress.XXXXXX") || exit 1
PORT=$(kari_port 0 10053)
kari_private_zones "$(pwd)" "$T" "$PORT" || { echo "Error: cannot copy the zone files"; exit 1; }
SERVER_CONF="$T/karidns.conf"
CTL_CONF="tests/karictl-test.conf"
chmod 0600 "$CTL_CONF" 2>/dev/null || true
ZONE_FILE="$T/zones/example.com.zone"
ZONE_NAME="example.com"

if [ ! -f "$CONF_FILE" ]; then
    echo "Error: Configuration file $CONF_FILE not found."
    exit 1
fi
if [ ! -f "$ZONE_FILE" ]; then
    echo "Error: Zone file $ZONE_FILE not found."
    echo "       Please create a dummy zone file for the stress test."
    exit 1
fi

# 終了時のクリーンアップ処理（確実なプロセスの一掃）
cleanup() {
    ./karictl -f "$CTL_CONF" stop >/dev/null 2>&1
    sleep 1
    kari_kill_tree "${TSAN_PID:-}" "${ASAN_PID:-}"
    kari_kill_conf "$SERVER_CONF"
    # X-08: only the dnsperf this test started (another dnsperf on the host must survive)
    [ -n "${DNSPERF_PID:-}" ] && kill -9 "$DNSPERF_PID" 2>/dev/null
    [ -n "${IXFR_CLIENT_PID:-}" ] && kill -9 "$IXFR_CLIENT_PID" 2>/dev/null
    rm -rf "$T"
    return 0
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

echo "=========================================="
echo "Phase 1: TSan Data Race Test (reload + IXFR concurrency)"
echo "=========================================="

if [ ! -f "./karidns-tsan" ]; then
    echo "Error: karidns-tsan not found. Please run 'make tsan' first."
    exit 1
fi

./karidns-tsan -f "$SERVER_CONF" 2> "$T/tsan_error.log" &
TSAN_PID=$!
sleep 2

# バックグラウンドで猛烈なクエリ負荷をかける
dnsperf -s 127.0.0.1 -p "$PORT" -d tests/test_queries.txt -l 60 > "$T/dnsperf_tsan.log" 2>&1 &
DNSPERF_PID=$!

# 並行してIXFR/AXFRを要求するクライアント（dag）を回す
(
  i=0
  while kill -0 $DNSPERF_PID 2>/dev/null; do
    OLD_SERIAL=$((2024010100 + (i % 40)))
    ./dag +tcp +nohexdump "@127.0.0.1" -p "$PORT" "$ZONE_NAME" "ixfr=$OLD_SERIAL" >/dev/null 2>&1
    i=$((i + 1))
  done
) &
IXFR_CLIENT_PID=$!

echo "Sending reload commands for 60 seconds (Modifying zone file continuously)..."
n=1
while kill -0 $DNSPERF_PID 2>/dev/null; do
    NEW_SERIAL=$((2024010100 + n))
    OLD_HOST="stress-$((n - 1))"
    NEW_HOST="stress-$n"

    # FreeBSDネイティブの sed (-i '' と拡張正規表現 -E) を使用してインプレース置換
    #sed -i '' -E -e "s/^[0-9]{10} ; serial/${NEW_SERIAL} ; serial/" "$ZONE_FILE"
    sed -i '' -E -e "s/^([[:space:]]*)[0-9]{10}([[:space:]]*;.*serial.*)/\1${NEW_SERIAL}\2/" "$ZONE_FILE"
    sed -i '' -E -e "/^${OLD_HOST} /d" "$ZONE_FILE"
    echo "${NEW_HOST} IN A 10.0.0.$((n % 255))" >> "$ZONE_FILE"

    ./karictl -f "$CTL_CONF" reload > /dev/null 2>&1
    n=$((n + 1))
    sleep 1
done

wait $DNSPERF_PID 2>/dev/null
kill $IXFR_CLIENT_PID 2>/dev/null

# dnsperfの完了率をチェック (100%または90%台の完了を許容)
if ! grep -E -q "Queries completed:.*(100(\.00)?%|9[0-9]\.)" "$T/dnsperf_tsan.log"; then
    echo "TSan Test WARNING: dnsperf completion rate looks low; the server may have hung."
    grep "Queries completed" "$T/dnsperf_tsan.log"
fi

echo "Stopping karidns cleanly via karictl stop..."
./karictl -f "$CTL_CONF" stop > /dev/null 2>&1

# 正常終了を最大5秒待機
for _wait_i in $(seq 1 50); do
    if ! kill -0 $TSAN_PID 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if kill -0 $TSAN_PID 2>/dev/null; then
    echo "TSan Test WARNING: karidns did not exit after 'karictl stop'; forcing kill."
    kill -TERM $TSAN_PID 2>/dev/null
    sleep 1
    kari_kill_tree "$TSAN_PID"
fi

# このテストで起動したインスタンスの残骸 (backend / router 等の子プロセスを含む) を検知する
LEFT=$(kari_conf_pids "$SERVER_CONF")
if [ -n "$LEFT" ]; then
    echo "TSan Test FAILED: a karidns-tsan process is still running after shutdown."
    for p in $LEFT; do ps -ww -o pid=,command= -p "$p"; done
    exit 1
fi

if grep -q "WARNING: ThreadSanitizer: data race" "$T/tsan_error.log"; then
    echo "TSan Test FAILED: Data race detected."
    cat "$T/tsan_error.log"
    exit 1
else
    echo "TSan Test PASSED."
fi

echo ""
echo "=========================================="
echo "Phase 2: ASan/UBSan Memory & UB Test"
echo "=========================================="

if [ ! -f "./karidns-asan" ]; then
    echo "Error: karidns-asan not found. Please run 'make asan' first."
    exit 1
fi

./karidns-asan -f "$SERVER_CONF" 2> "$T/asan_error.log" &
ASAN_PID=$!
sleep 2

# Fuzzingツールの呼び出しを `dag` に修正済み
for BREAK_CASE in compression-loop label-too-long tcp-length-overclaim \
                  oversized-qname truncated-question opt-rdlen=100; do
    EXTRA_FLAGS=""
    case "$BREAK_CASE" in
        tcp-length-overclaim) EXTRA_FLAGS="--tcp" ;;
    esac
    echo "Running dag --break $BREAK_CASE"
    ./dag example.com A @127.0.0.1 -p "$PORT" $EXTRA_FLAGS --break "$BREAK_CASE" >/dev/null 2>&1
done

sleep 2

if ! kill -0 $ASAN_PID 2>/dev/null; then
    echo "ASan Test FAILED: Process crashed."
    cat "$T/asan_error.log"
    exit 1
fi

./karictl -f "$CTL_CONF" stop > /dev/null 2>&1

# 正常終了を最大5秒待機
for _wait_i in $(seq 1 50); do
    if ! kill -0 $ASAN_PID 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if kill -0 $ASAN_PID 2>/dev/null; then
    kill -TERM $ASAN_PID 2>/dev/null
    sleep 1
    kari_kill_tree "$ASAN_PID"
fi

LEFT=$(kari_conf_pids "$SERVER_CONF")
if [ -n "$LEFT" ]; then
    echo "ASan Test FAILED: a karidns-asan process is still running after shutdown."
    for p in $LEFT; do ps -ww -o pid=,command= -p "$p"; done
    exit 1
fi

if grep -E -q "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer)" "$T/asan_error.log"; then
    echo "ASan/UBSan Test FAILED: issue detected."
    cat "$T/asan_error.log"
    exit 1
else
    echo "ASan/UBSan Test PASSED."
fi

echo "All stress tests passed successfully."
