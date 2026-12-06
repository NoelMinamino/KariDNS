#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
PORT_A=$(kari_port 0 10053)
PORT_B=$(kari_port 10 10054)
PORT_C=$(kari_port 20 10055)
PORT_D=$(kari_port 30 10056)
PORT_E=$(kari_port 40 10057)
ROOT="$DIR/.."
BIN="$ROOT/karidns"
DAG="$ROOT/dag"

[ -x "$ROOT/karidns" ] && [ -x "$ROOT/dag" ] || {
    echo "[*] Building targets..."
    [ -x "$ROOT/karidns" ] && [ -x "$ROOT/dag" ] || kari_make -C "$ROOT" karidns dag
}

TMP_DIR="$(mktemp -d /tmp/karidns_sibling_test.XXXXXX)"

CONF_YES="$TMP_DIR/sibling_yes.conf"
CONF_INDOMAIN="$TMP_DIR/sibling_indomain.conf"
CONF_NO="$TMP_DIR/sibling_no.conf"

ZONE_JP="$TMP_DIR/example.jp.zone"
ZONE_COM="$TMP_DIR/example.com.zone"
ZONE_NET="$TMP_DIR/example.net.zone"

cat << 'EOF' > "$ZONE_JP"
$ORIGIN example.jp.
$TTL 86400
@           IN SOA   ns1.example.jp. hostmaster.example.jp. 2026090401 7200 3600 1209600 86400
@           IN NS    ns1.v6.example.com.
@           IN NS    ns1.sub.example.net.
@           IN NS    ns1.city.example.jp.
ns1.city    IN A     192.0.2.15
EOF

cat << 'EOF' > "$ZONE_COM"
$ORIGIN example.com.
$TTL 86400
@           IN SOA   ns1.example.com. hostmaster.example.com. 2026090401 7200 3600 1209600 86400
@           IN NS    ns1.example.com.
ns1         IN A     127.0.0.1
ns1.v6      IN A     192.0.2.86
ns1.v6      IN AAAA  2001:db8:1::86
EOF

cat << 'EOF' > "$ZONE_NET"
$ORIGIN example.net.
$TTL 86400
@           IN SOA   ns1.example.net. hostmaster.example.net. 2026090401 7200 3600 1209600 86400
@           IN NS    ns1.example.net.
ns1         IN A     127.0.0.1
ns1.sub     IN A     192.0.2.60
ns1.sub     IN AAAA  2001:db8:2::60
EOF

# Configuration 1: additional-from-auth yes (default)
cat << EOF > "$CONF_YES"
options {
    port ${PORT_A};
    bind-address { 127.0.0.1; };
    additional-from-auth yes;
    user "nobody";
    group "nobody";
};
zone "example.jp" {
    type master;
    file "$ZONE_JP";
};
zone "example.com" {
    type master;
    file "$ZONE_COM";
};
zone "example.net" {
    type master;
    file "$ZONE_NET";
};
EOF

# Configuration 2: additional-from-auth in-domain
cat << EOF > "$CONF_INDOMAIN"
options {
    port ${PORT_B};
    bind-address { 127.0.0.1; };
    additional-from-auth in-domain;
    user "nobody";
    group "nobody";
};
zone "example.jp" {
    type master;
    file "$ZONE_JP";
};
zone "example.com" {
    type master;
    file "$ZONE_COM";
};
zone "example.net" {
    type master;
    file "$ZONE_NET";
};
EOF

# Configuration 3: additional-from-auth no
cat << EOF > "$CONF_NO"
options {
    port ${PORT_C};
    bind-address { 127.0.0.1; };
    additional-from-auth no;
    user "nobody";
    group "nobody";
};
zone "example.jp" {
    type master;
    file "$ZONE_JP";
};
zone "example.com" {
    type master;
    file "$ZONE_COM";
};
zone "example.net" {
    type master;
    file "$ZONE_NET";
};
EOF

ZONE_PARENT="$TMP_DIR/example-parent.test.zone"
ZONE_SIBLING="$TMP_DIR/example-sibling.test.zone"
CONF_SIBLING="$TMP_DIR/sibling_dynamic.conf"

cat << 'EOF' > "$ZONE_PARENT"
$ORIGIN example-parent.test.
$TTL 1800
@           IN SOA   ns1.city.example-parent.test. hostmaster.example-parent.test. 2026090501 7200 3600 1209600 1800
@           IN NS    ns-ext.example.org.
@           IN NS    ns1.city.example-parent.test.
@           IN NS    ns-sibling.v6.example-sibling.test.
ns-ext.example.org. IN A 192.0.2.88
ns-ext.example.org. IN AAAA 2001:db8:1::88
ns1.city    IN A     192.0.2.61
EOF

cat << 'EOF' > "$ZONE_SIBLING"
$ORIGIN example-sibling.test.
$TTL 1800
@           IN SOA   ns1.example-sibling.test. hostmaster.example-sibling.test. 2026090501 7200 3600 1209600 1800
@           IN NS    ns1.example-sibling.test.
ns-sibling.v6    IN A     198.51.100.226
ns-sibling.v6    IN AAAA  2001:db8:2::226
EOF

cat << EOF > "$CONF_SIBLING"
options {
    port ${PORT_D};
    bind-address { 127.0.0.1; };
    additional-from-auth yes;
    user "nobody";
    group "nobody";
};
zone "example-parent.test" {
    type master;
    file "$ZONE_PARENT";
};
zone "example-sibling.test" {
    type master;
    file "$ZONE_SIBLING";
};
EOF

ZONE_OVR_INDOMAIN="$TMP_DIR/ovr-indomain.test.zone"
ZONE_OVR_NO="$TMP_DIR/ovr-no.test.zone"
ZONE_OVR_YES="$TMP_DIR/ovr-yes.test.zone"

cat << 'EOF' > "$ZONE_OVR_INDOMAIN"
$ORIGIN ovr-indomain.test.
$TTL 86400
@           IN SOA   ns1.ovr-indomain.test. hostmaster.ovr-indomain.test. 2026090401 7200 3600 1209600 86400
@           IN NS    ns1.v6.example.com.
@           IN NS    ns1.city.ovr-indomain.test.
ns1.city    IN A     192.0.2.15
EOF

cat << 'EOF' > "$ZONE_OVR_NO"
$ORIGIN ovr-no.test.
$TTL 86400
@           IN SOA   ns1.ovr-no.test. hostmaster.ovr-no.test. 2026090401 7200 3600 1209600 86400
@           IN NS    ns1.v6.example.com.
@           IN NS    ns1.city.ovr-no.test.
ns1.city    IN A     192.0.2.15
EOF

cat << 'EOF' > "$ZONE_OVR_YES"
$ORIGIN ovr-yes.test.
$TTL 86400
@           IN SOA   ns1.ovr-yes.test. hostmaster.ovr-yes.test. 2026090401 7200 3600 1209600 86400
@           IN NS    ns1.v6.example.com.
@           IN NS    ns1.city.ovr-yes.test.
ns1.city    IN A     192.0.2.15
EOF

CONF_OVERRIDE="$TMP_DIR/sibling_override.conf"
cat << EOF > "$CONF_OVERRIDE"
options {
    port ${PORT_E};
    bind-address { 127.0.0.1; };
    additional-from-auth yes;
    user "nobody";
    group "nobody";
};
zone "example.com" {
    type master;
    file "$ZONE_COM";
};
zone "ovr-indomain.test" {
    type master;
    file "$ZONE_OVR_INDOMAIN";
    additional-from-auth in-domain;
};
zone "ovr-no.test" {
    type master;
    file "$ZONE_OVR_NO";
    additional-from-auth no;
};
zone "ovr-yes.test" {
    type master;
    file "$ZONE_OVR_YES";
};
EOF

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    echo "[*] Cleaning up test processes..."
    kari_kill_tree "${SERVER_PID_YES:-}"
    kari_kill_tree "${SERVER_PID_IN:-}"
    kari_kill_tree "${SERVER_PID_NO:-}"
    kari_kill_tree "${SERVER_PID_SIBLING:-}"
    kari_kill_tree "${SERVER_PID_OVERRIDE:-}"
    rm -rf "$TMP_DIR" 2>/dev/null || true
    rm -f "$DIR"/server_sibling_*.log
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

sleep 1

# -------------------------------------------------------------
# Test 1: additional-from-auth yes (BIND compatible)
# -------------------------------------------------------------
echo "[*] Starting KariDNS with additional-from-auth yes on port ${PORT_A}..."
$BIN -f -c "$CONF_YES" > "$DIR/server_sibling_yes.log" 2>&1 &
SERVER_PID_YES=$!
sleep 2

if ! kill -0 "$SERVER_PID_YES" 2>/dev/null; then
    echo "[FAIL] Server (yes) failed to start. Log output:"
    cat "$DIR/server_sibling_yes.log" 2>/dev/null || true
    exit 1
fi

echo "[*] Querying NS example.jp on port ${PORT_A}..."
OUT_YES=$($DAG NS example.jp @127.0.0.1 -p ${PORT_A})
echo "$OUT_YES"

# Verify Answer section
if ! echo "$OUT_YES" | grep -q "ns1.v6.example.com"; then
    echo "[FAIL] NS record ns1.v6.example.com missing in Answer!"
    exit 1
fi
if ! echo "$OUT_YES" | grep -q "ns1.sub.example.net"; then
    echo "[FAIL] NS record ns1.sub.example.net missing in Answer!"
    exit 1
fi
if ! echo "$OUT_YES" | grep -q "ns1.city.example.jp"; then
    echo "[FAIL] NS record ns1.city.example.jp missing in Answer!"
    exit 1
fi

# Verify Additional section (all 5 records must be present)
if ! echo "$OUT_YES" | grep -q "ns1.v6.example.com.*192.0.2.86"; then
    echo "[FAIL] Sibling glue A record for ns1.v6.example.com missing in Additional!"
    exit 1
fi
if ! echo "$OUT_YES" | grep -q "ns1.v6.example.com.*2001:db8:1::86"; then
    echo "[FAIL] Sibling glue AAAA record for ns1.v6.example.com missing in Additional!"
    exit 1
fi
if ! echo "$OUT_YES" | grep -q "ns1.sub.example.net.*192.0.2.60"; then
    echo "[FAIL] Sibling glue A record for ns1.sub.example.net missing in Additional!"
    exit 1
fi
if ! echo "$OUT_YES" | grep -q "ns1.sub.example.net.*2001:db8:2::60"; then
    echo "[FAIL] Sibling glue AAAA record for ns1.sub.example.net missing in Additional!"
    exit 1
fi
if ! echo "$OUT_YES" | grep -q "ns1.city.example.jp.*192.0.2.15"; then
    echo "[FAIL] In-domain A record for ns1.city.example.jp missing in Additional!"
    exit 1
fi

echo "[PASS] Test 1: additional-from-auth yes returned all 5 Additional records!"

kari_kill_tree "$SERVER_PID_YES"
SERVER_PID_YES=""
sleep 1

# -------------------------------------------------------------
# Test 2: additional-from-auth in-domain
# -------------------------------------------------------------
echo "[*] Starting KariDNS with additional-from-auth in-domain on port ${PORT_B}..."
$BIN -f -c "$CONF_INDOMAIN" > "$DIR/server_sibling_indomain.log" 2>&1 &
SERVER_PID_IN=$!
sleep 2

if ! kill -0 "$SERVER_PID_IN" 2>/dev/null; then
    echo "[FAIL] Server (in-domain) failed to start. Log output:"
    cat "$DIR/server_sibling_indomain.log" 2>/dev/null || true
    exit 1
fi

echo "[*] Querying NS example.jp on port ${PORT_B}..."
OUT_IN=$($DAG NS example.jp @127.0.0.1 -p ${PORT_B})
echo "$OUT_IN"

# In-domain record must be present
if ! echo "$OUT_IN" | grep -q "ns1.city.example.jp.*192.0.2.15"; then
    echo "[FAIL] In-domain A record for ns1.city.example.jp missing in Additional!"
    exit 1
fi

# Sibling domain records must NOT be present
if echo "$OUT_IN" | grep -q "192.0.2.86"; then
    echo "[FAIL] Sibling domain record 192.0.2.86 leaked in in-domain mode!"
    exit 1
fi
if echo "$OUT_IN" | grep -q "192.0.2.60"; then
    echo "[FAIL] Sibling domain record 192.0.2.60 leaked in in-domain mode!"
    exit 1
fi

echo "[PASS] Test 2: additional-from-auth in-domain returned ONLY in-domain glue!"

kari_kill_tree "$SERVER_PID_IN"
SERVER_PID_IN=""
sleep 1

# -------------------------------------------------------------
# Test 3: additional-from-auth no
# -------------------------------------------------------------
echo "[*] Starting KariDNS with additional-from-auth no on port ${PORT_C}..."
$BIN -f -c "$CONF_NO" > "$DIR/server_sibling_no.log" 2>&1 &
SERVER_PID_NO=$!
sleep 2

if ! kill -0 "$SERVER_PID_NO" 2>/dev/null; then
    echo "[FAIL] Server (no) failed to start. Log output:"
    cat "$DIR/server_sibling_no.log" 2>/dev/null || true
    exit 1
fi

echo "[*] Querying NS example.jp on port ${PORT_C}..."
OUT_NO=$($DAG NS example.jp @127.0.0.1 -p ${PORT_C})
echo "$OUT_NO"

# No address records in Additional section
if echo "$OUT_NO" | grep -E "192.0.2.15|192.0.2.86|192.0.2.60"; then
    echo "[FAIL] Address records were returned in Additional section when additional-from-auth is no!"
    exit 1
fi

echo "[PASS] Test 3: additional-from-auth no returned 0 Additional address records!"

kari_kill_tree "$SERVER_PID_NO"
SERVER_PID_NO=""
sleep 1

# -------------------------------------------------------------
# Test 4: Sibling domain dynamic resolution with example domains
# -------------------------------------------------------------
echo "[*] Starting KariDNS for example-parent.test & example-sibling.test on port ${PORT_D}..."
$BIN -f -c "$CONF_SIBLING" > "$DIR/server_sibling_dyn.log" 2>&1 &
SERVER_PID_SIBLING=$!
sleep 2

if ! kill -0 "$SERVER_PID_SIBLING" 2>/dev/null; then
    echo "[FAIL] Server (sibling dynamic) failed to start. Log output:"
    cat "$DIR/server_sibling_dyn.log" 2>/dev/null || true
    exit 1
fi

echo "[*] Querying NS example-parent.test on port ${PORT_D}..."
OUT_SIBLING=$($DAG NS example-parent.test @127.0.0.1 -p ${PORT_D})
echo "$OUT_SIBLING"

# Verify all Additional records
if ! echo "$OUT_SIBLING" | grep -q "status: NOERROR"; then
    echo "[FAIL] NS example-parent.test did not return NOERROR!"
    exit 1
fi
# ns-ext.example.org. A/AAAA in the example-parent.test zone file are out-of-zone data (RFC 1034 §4.2):
# the loader ignores them with a warning (R-27, as BIND does), so they are not served as glue.
if echo "$OUT_SIBLING" | grep -q "ns-ext.example.org.*192.0.2.88\|ns-ext.example.org.*2001:db8:1::88"; then
    echo "[FAIL] Out-of-zone address records for ns-ext.example.org were served in Additional!"
    exit 1
fi
if ! grep -q "ignoring out-of-zone data 'ns-ext.example.org.' A" "$DIR/server_sibling_dyn.log"; then
    echo "[FAIL] The server did not log the ignored out-of-zone record ns-ext.example.org!"
    exit 1
fi
if ! echo "$OUT_SIBLING" | grep -q "ns1.city.example-parent.test.*192.0.2.61"; then
    echo "[FAIL] A record for ns1.city.example-parent.test missing in Additional!"
    exit 1
fi
if ! echo "$OUT_SIBLING" | grep -q "ns-sibling.v6.example-sibling.test.*198.51.100.226"; then
    echo "[FAIL] Sibling A record for ns-sibling.v6.example-sibling.test missing in Additional!"
    exit 1
fi
if ! echo "$OUT_SIBLING" | grep -q "ns-sibling.v6.example-sibling.test.*2001:db8:2::226"; then
    echo "[FAIL] Sibling AAAA record for ns-sibling.v6.example-sibling.test missing in Additional!"
    exit 1
fi

echo "[PASS] Test 4: Sibling domain (ns-sibling.v6.example-sibling.test A/AAAA) successfully resolved in Additional!"

kari_kill_tree "$SERVER_PID_SIBLING"
SERVER_PID_SIBLING=""
sleep 1

# -------------------------------------------------------------
# Test 5: Zone-level additional-from-auth override
# -------------------------------------------------------------
echo "[*] Starting KariDNS with zone-level additional-from-auth overrides on port ${PORT_E}..."
$BIN -f -c "$CONF_OVERRIDE" > "$DIR/server_sibling_ovr.log" 2>&1 &
SERVER_PID_OVERRIDE=$!
sleep 2

if ! kill -0 "$SERVER_PID_OVERRIDE" 2>/dev/null; then
    echo "[FAIL] Server (zone override) failed to start. Log output:"
    cat "$DIR/server_sibling_ovr.log" 2>/dev/null || true
    exit 1
fi

echo "[*] Querying NS ovr-indomain.test on port ${PORT_E}..."
OUT_OVR_IN=$($DAG NS ovr-indomain.test @127.0.0.1 -p ${PORT_E})
echo "$OUT_OVR_IN"
if ! echo "$OUT_OVR_IN" | grep -q "ns1.city.ovr-indomain.test.*192.0.2.15"; then
    echo "[FAIL] In-domain glue missing for ovr-indomain.test!"
    exit 1
fi
if echo "$OUT_OVR_IN" | grep -q "192.0.2.86"; then
    echo "[FAIL] Sibling glue present for ovr-indomain.test with additional-from-auth in-domain!"
    exit 1
fi

echo "[*] Querying NS ovr-no.test on port ${PORT_E}..."
OUT_OVR_NO=$($DAG NS ovr-no.test @127.0.0.1 -p ${PORT_E})
echo "$OUT_OVR_NO"
if echo "$OUT_OVR_NO" | grep -E "192.0.2.15|192.0.2.86"; then
    echo "[FAIL] Address records returned for ovr-no.test with additional-from-auth no!"
    exit 1
fi

echo "[*] Querying NS ovr-yes.test on port ${PORT_E}..."
OUT_OVR_YES=$($DAG NS ovr-yes.test @127.0.0.1 -p ${PORT_E})
echo "$OUT_OVR_YES"
if ! echo "$OUT_OVR_YES" | grep -q "ns1.city.ovr-yes.test.*192.0.2.15"; then
    echo "[FAIL] In-domain glue missing for ovr-yes.test!"
    exit 1
fi
if ! echo "$OUT_OVR_YES" | grep -q "ns1.v6.example.com.*192.0.2.86"; then
    echo "[FAIL] Sibling glue missing for ovr-yes.test (inherited yes)!"
    exit 1
fi

echo "[PASS] Test 5: Zone-level additional-from-auth overrides successfully verified!"

kari_kill_tree "$SERVER_PID_OVERRIDE"
SERVER_PID_OVERRIDE=""

echo "[ALL PASS] Sibling domain Additional glue test suite passed successfully!"
exit 0

