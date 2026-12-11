#!/bin/sh
set -e

# ==============================================================================
# KariDNS karictl reload & reconfig Behavior Test Suite
#
# Verifies:
# 1. Unchanged zones are skipped during 'reconfig' (mtime match).
# 2. Changed zones are reloaded during 'reconfig', while unchanged zones are skipped.
# 3. Full 'reload' (no args) re-reads karidns.conf and adds new zones.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# The configuration below drops privileges to user "nobody", and karidns refuses to start when a non-root process is told to
# switch to another user.  Run as a normal user, the server never started and the first karictl call ended the test through
# set -e with no message (rc=1); say why instead.
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: needs root (the server drops to user \"nobody\"; a non-root karidns refuses that, uid $(id -u))"
    exit 0
fi

[ -x "$ROOT_DIR/karidns" ] && [ -x "$ROOT_DIR/karictl" ] && [ -x "$ROOT_DIR/dag" ] || {
    echo "=== Building karidns, karictl, and dag with make ==="
    [ -x "$ROOT_DIR/karidns" ] && [ -x "$ROOT_DIR/karictl" ] && [ -x "$ROOT_DIR/dag" ] || kari_make -C "$ROOT_DIR" karidns karictl dag
}

KARIDNS="$ROOT_DIR/karidns"
KARICTL="$ROOT_DIR/karictl"
DAG="$ROOT_DIR/dag"

FAILED=0
PORT=$(kari_port 0 $((21000 + $$ % 8000)))
TMP_DIR="/tmp/karictl_reload_reconfig_test_$$"
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    kari_kill_tree "${SERVER_PID:-}"
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

log_tail() {
    echo "  Log tail:"
    tail -n 20 "$TMP_DIR/karidns.log" | sed 's/^/    /'
}

# ctl COMMAND: run karictl; on failure print its output and the server log and stop (the later steps need the command done).
ctl() {
    if ! _ctl_out=$("$KARICTL" -f "$TMP_DIR/karictl.conf" "$@" 2>&1); then
        echo "FAILED"
        echo "  karictl $*: $_ctl_out"
        log_tail
        exit 1
    fi
}

# wait_a NAME WANT: wait until NAME A answers WANT under +short, 30 tries 0.5 s apart (each try waits at most 1 s for an answer,
# so about 15 s on a server that answers, 45 s at most); prints the last answer seen.  A reload is applied
# asynchronously, so one query right after karictl returned may still see the old data.
wait_a() {
    _wa_i=0
    while [ "$_wa_i" -lt 30 ]; do
        _wa_out=$("$DAG" @127.0.0.1 -p "$PORT" "$1" A +short +nohexdump +time=1 +tries=1 2>&1 || true)
        [ "$_wa_out" = "$2" ] && break
        sleep 0.5; _wa_i=$((_wa_i + 1))
    done
    echo "$_wa_out"
}

# Prepare initial zone files
cat << 'EOF' > "$TMP_DIR/zone1.example.com.zone"
$TTL 300
@ IN SOA ns1.zone1.example.com. hostmaster.zone1.example.com. (
    2026090101 ; Serial
    3600       ; Refresh
    600        ; Retry
    86400      ; Expire
    300        ; Minimum
)
@       IN NS   ns1.zone1.example.com.
ns1     IN A    127.0.0.1
www     IN A    192.0.2.1
EOF

cat << 'EOF' > "$TMP_DIR/zone2.example.com.zone"
$TTL 300
@ IN SOA ns1.zone2.example.com. hostmaster.zone2.example.com. (
    2026090101 ; Serial
    3600       ; Refresh
    600        ; Retry
    86400      ; Expire
    300        ; Minimum
)
@       IN NS   ns1.zone2.example.com.
ns1     IN A    127.0.0.1
app     IN A    192.0.2.2
EOF

# Prepare configuration
cat << EOF > "$TMP_DIR/karidns.conf"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};

control-channel {
    socket "$TMP_DIR/ctl.sock";
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};

view "default" {
    match-clients { any; };
    zone "zone1.example.com" {
        type master;
        file "$TMP_DIR/zone1.example.com.zone";
    };
    zone "zone2.example.com" {
        type master;
        file "$TMP_DIR/zone2.example.com.zone";
    };
};
EOF

cat << EOF > "$TMP_DIR/karictl.conf"
socket "$TMP_DIR/ctl.sock";
key "karictl" {
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};
EOF
chmod 600 "$TMP_DIR/karictl.conf"   # karictl refuses a karictl.conf with the secret that others can read

# Start local test server
"$KARIDNS" -f "$TMP_DIR/karidns.conf" > "$TMP_DIR/karidns.log" 2>&1 &
SERVER_PID=$!
if ! kari_wait_answer "$DAG" "$PORT" zone1.example.com.; then
    echo "FAILED: the server did not answer on port $PORT within 15 s"
    log_tail
    exit 1
fi

echo "=== 1. Testing 'reconfig' when zone files are UNCHANGED ==="
echo -n "Test: 'reconfig' skips reload for unchanged zones (mtime match) ... "
ctl reconfig
kari_wait_log "$TMP_DIR/karidns.log" "zone 'zone1\.example\.com\.' file unchanged (mtime match), skipping reload" 15 || true
kari_wait_log "$TMP_DIR/karidns.log" "zone 'zone2\.example\.com\.' file unchanged (mtime match), skipping reload" 15 || true
if grep -q "zone 'zone1\.example\.com\.' file unchanged (mtime match), skipping reload" "$TMP_DIR/karidns.log" && \
   grep -q "zone 'zone2\.example\.com\.' file unchanged (mtime match), skipping reload" "$TMP_DIR/karidns.log"; then
    echo "OK"
else
    echo "FAILED"
    log_tail
    FAILED=$((FAILED + 1))
fi

echo "=== 2. Testing 'reconfig' when ONLY ONE zone file is CHANGED ==="
sleep 1 # Ensure timestamp advances
cat << 'EOF' > "$TMP_DIR/zone1.example.com.zone"
$TTL 300
@ IN SOA ns1.zone1.example.com. hostmaster.zone1.example.com. (
    2026090102 ; Serial (updated)
    3600
    600
    86400
    300
)
@       IN NS   ns1.zone1.example.com.
ns1     IN A    127.0.0.1
www     IN A    192.0.2.100 ; Updated IP
EOF

echo -n "Test: 'reconfig' reloads only changed zone1 and skips unchanged zone2 ... "
ctl reconfig
# Step 1 already logged one "zone2 ... unchanged" line: this reconfig must add a second one.  The startup load logged one
# "Reload successful" line for zone1 (step 1 skipped it): this reconfig must add a second one too.
R1=0; kari_wait_log "$TMP_DIR/karidns.log" "Reload successful for 'zone1\.example\.com\.'" 15 2 && R1=1
S2=0; kari_wait_log "$TMP_DIR/karidns.log" "zone 'zone2\.example\.com\.' file unchanged (mtime match), skipping reload" 15 2 && S2=1
OUT1=$(wait_a www.zone1.example.com 192.0.2.100)
if [ "$OUT1" = "192.0.2.100" ] && [ "$R1" -eq 1 ] && [ "$S2" -eq 1 ]; then
    echo "OK"
else
    echo "FAILED"
    echo "  Query result for zone1: $OUT1 (expected 192.0.2.100); second zone1 reload logged: $R1; second zone2 skip logged: $S2"
    log_tail
    FAILED=$((FAILED + 1))
fi

echo "=== 3. Testing full 'reload' (no args) when a NEW ZONE is added to karidns.conf ==="
cat << 'EOF' > "$TMP_DIR/zone3.example.com.zone"
$TTL 300
@ IN SOA ns1.zone3.example.com. hostmaster.zone3.example.com. (
    2026090101 ; Serial
    3600
    600
    86400
    300
)
@       IN NS   ns1.zone3.example.com.
ns1     IN A    127.0.0.1
api     IN A    192.0.2.33
EOF

cat << EOF > "$TMP_DIR/karidns.conf"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};

control-channel {
    socket "$TMP_DIR/ctl.sock";
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};

view "default" {
    match-clients { any; };
    zone "zone1.example.com" {
        type master;
        file "$TMP_DIR/zone1.example.com.zone";
    };
    zone "zone2.example.com" {
        type master;
        file "$TMP_DIR/zone2.example.com.zone";
    };
    zone "zone3.example.com" {
        type master;
        file "$TMP_DIR/zone3.example.com.zone";
    };
};
EOF

echo -n "Test: Full 'reload' (no args) re-reads karidns.conf and loads newly added zone3 ... "
ctl reload
OUT3=$(wait_a api.zone3.example.com 192.0.2.33)
if [ "$OUT3" = "192.0.2.33" ]; then
    echo "OK"
else
    echo "FAILED"
    echo "  Query result for zone3: $OUT3 (expected 192.0.2.33)"
    log_tail
    FAILED=$((FAILED + 1))
fi

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL KARICTL RELOAD / RECONFIG TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED TESTS FAILED!"
    exit 1
fi
