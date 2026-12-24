#!/bin/sh
set -e
. "$(dirname "$0")/lib_proc.sh"

# The test edits the zone (an appended $INCLUDE) and writes a ktrace file and logs: all of it goes to a private directory under TMPDIR (a copy of tests/zones and of the
# configuration), never into the tree (run as root it used to leave the tracked zone file changed or root-owned, and karidns.trace and the log behind).
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
T=$(mktemp -d "${TMPDIR:-/tmp}/kari_capsicum.XXXXXX") || exit 1
PORT=$(kari_port 0 10053)
kari_private_zones "$ROOT" "$T" "$PORT" || { echo "[FAIL] cannot copy the zone files"; exit 1; }
ZD="$T/zones"
CONF="$T/karidns.conf"
LOG="$T/server_capsicum.log"
TRACE="$T/karidns.trace"

# 1. 本番ビルドでサーバーとdagを構築 (Capsicumを有効にするため)
[ -x karidns ] && [ -x dag ] && [ -x karictl ] || kari_make karidns dag karictl

# 1.5. テスト用ディレクトリを事前に作成・キャッシュさせるための準備
mkdir -p "$ZD/capsicum_include_test/dir1"
echo "; empty" > "$ZD/capsicum_include_test/dir1/empty.inc"
ln -sfn dir1 "$ZD/capsicum_include_test/dir2"
# 起動時に dir2 をアクセスさせてキャッシュに乗せる
echo "\$INCLUDE capsicum_include_test/dir2/empty.inc" > "$ZD/capsicum_include_test/dir1/init.inc"

echo "\$INCLUDE capsicum_include_test/dir1/init.inc" >> "$ZD/example.com.zone"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    if [ -n "$SERVER_PID" ]; then
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        sleep 0.5 2>/dev/null || true
        kari_kill_tree "$SERVER_PID"
    fi
    rm -rf "$T" 2>/dev/null || true
}
SERVER_PID=""
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# 2. ktrace を用いてシステムコールをトレースしながらサーバーを起動
ktrace -f "$TRACE" ./karidns -f "$CONF" > "$LOG" 2>&1 &
SERVER_PID=$!
sleep 1 # 起動待ち

# 3. サーバープロセスが正常に起動したか確認
if ! kill -0 $SERVER_PID 2>/dev/null; then
    echo "[FAIL] Server failed to start. Log output:"
    cat "$LOG"
    exit 1
fi

# 4. dagでAXFRを実行し、応答中に出現したレコードタイプを集計
# ゾーン設定にてTSIGが必須(tsig-key "transfer-key";)となっているため、
# まずはTSIG無しでREFUSEDされることを確認し、次にTSIGありで正常応答を得る。
echo "Running AXFR transfer without TSIG (expect REFUSED)..."
# +yaml: like dig, dag prints a refused transfer as "; Transfer failed." in text mode; YAML keeps the RCODE
noauth_output=$(./dag example.com AXFR @127.0.0.1 -p "$PORT" +tcp +yaml 2>&1 || true)
# RFC 5936 §5 は拒否の RCODE を決めていない。方針による拒否は REFUSED (RFC 1035 §4.1.1)。
# NOTAUTH は TSIG のエラー (RFC 8945 §5.2) のときだけで、署名のない要求には TSIG を付けない。
if ! echo "$noauth_output" | grep -q "status: REFUSED" || echo "$noauth_output" | grep -q "ANY[[:space:]]*TSIG"; then
    echo "[FAIL] AXFR without TSIG was not refused! TSIG-required ACL may be broken."
    echo "$noauth_output"
    exit 1
fi
echo "[OK] AXFR without TSIG correctly refused."

echo "Running AXFR transfer with TSIG..."
axfr_output=$(./dag example.com AXFR @127.0.0.1 -p "$PORT" -y transfer-key:dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl +tcp)
actual_types=$(echo "$axfr_output" | grep -oE '[[:space:]]IN[[:space:]]+[A-Z0-9\-]+[[:space:]]' | awk '{print $2}' | sort -u)

# 5. サーバープロセスがまだ生きているか確認(クラッシュ検出)
if ! kill -0 $SERVER_PID 2>/dev/null; then
    echo "[FAIL] Server crashed during AXFR. Log output:"
    cat "$LOG"

    echo "Checking kdump for ECAPMODE/TRAP_CAP..."
    kdump -f "$TRACE" | grep -E 'ECAPMODE|TRAP_CAP' || true
    exit 1
fi

# 6. ktraceログから Capsicum 違反 (ECAPMODE) を機械的にチェック
echo "Checking for hidden ECAPMODE violations in ktrace..."
if kdump -f "$TRACE" | grep -E 'ECAPMODE|TRAP_CAP'; then
    echo "[FAIL] ECAPMODE or TRAP_CAP detected in system call trace! Sandbox violation occurred."
    exit 1
fi

# 期待される型がすべてAXFR応答に含まれているか突き合わせる (再利用)
expected_types=$(grep -E '^[^[:space:]]*[[:space:]]+(IN[[:space:]]+)?[A-Z0-9\-]+[[:space:]]' "$ZD/example.com.zone" \
    "$ZD/example.com.hosts" "$ZD/example.com.dnskey" \
    | grep -v '^[[:space:]]*;' \
    | awk '{for(i=1;i<=NF;i++) if ($i=="IN") {print $(i+1); break}}' \
    | sort -u)

echo "$expected_types" > "$T/expected.txt"
echo "$actual_types" > "$T/actual.txt"
missing=$(comm -23 "$T/expected.txt" "$T/actual.txt")

if [ -n "$missing" ]; then
    echo "[FAIL] The following record types were in the zone file but missing from the AXFR response:"
    echo "$missing"
    exit 1
fi

echo "[OK] Capsicum round-trip test passed: no ECAPMODE/TRAP_CAP violations, all record types present, server did not crash."

# 7. SIGHUPによるゾーンリロード時の $INCLUDE 循環検出 (シンボリックリンク経由)
echo "Testing circular \$INCLUDE via symlink in Capsicum mode..."

# dir1/common.inc に、dir2/common.incをインクルードさせる(これで循環が発生する)
echo "\$INCLUDE capsicum_include_test/dir2/common.inc" > "$ZD/capsicum_include_test/dir1/common.inc"

# root zoneに $INCLUDE dir1/common.inc を追記
echo "\$INCLUDE capsicum_include_test/dir1/common.inc" >> "$ZD/example.com.zone"

chmod 0600 tests/karictl-test.conf 2>/dev/null || true
./karictl -f tests/karictl-test.conf reload example.com. || true
kari_wait_log "$LOG" 'Circular $INCLUDE detected' 15 || true

# $LOG で "Circular $INCLUDE detected" を確認
if ! grep -q "Circular \$INCLUDE detected" "$LOG"; then
    echo "[FAIL] Circular \$INCLUDE via symlink was not detected in Capsicum mode."
    exit 1
fi
echo "[OK] Circular \$INCLUDE correctly detected."
