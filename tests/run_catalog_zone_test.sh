#!/bin/sh
set -e

echo "[+] Starting Catalog Zone tests..."

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
PORT=$(kari_port 0 53530)
BIN_DIR="$SCRIPT_DIR/.."
ZONES_DIR="$SCRIPT_DIR/zones"
# the workspace is under TMPDIR, not in the tree: karidns runs as root in the suite and its files would be left behind root-owned

echo "[*] Building required binaries (karidns, karictl, dag, karicheck)..."
[ -x "$BIN_DIR/karidns" ] && [ -x "$BIN_DIR/karictl" ] && [ -x "$BIN_DIR/dag" ] && [ -x "$BIN_DIR/karicheck" ] || kari_make -C "$BIN_DIR" karidns karictl dag karicheck

# Setup workspace (readable by "nobody", which the server drops to)
TEST_DIR_ABS=$(mktemp -d "${TMPDIR:-/tmp}/karidns-catalog.XXXXXX") || exit 1
chmod 755 "$TEST_DIR_ABS"
cd "$TEST_DIR_ABS"

# Trap for cleanup and automatic kdump on failure
cleanup() {
    EXIT_CODE=$?
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    kari_kill_tree "${SERVER_PID:-}"
    if [ $EXIT_CODE -ne 0 ]; then
        echo "[-] Test failed with exit code $EXIT_CODE"
        if [ -f ktrace.out ] && which kdump >/dev/null 2>&1; then
            echo "=== [KDUMP TRACE (Last 100 lines)] ==="
            kdump -f ktrace.out 2>/dev/null | tail -n 100 || true
            echo "======================================"
        fi
        if [ -f karidns.log ]; then
            echo "=== [KARIDNS LOG (Last 50 lines)] ==="
            tail -n 50 karidns.log || true
            echo "====================================="
        fi
    fi
    cd "$SCRIPT_DIR"
    rm -rf "$TEST_DIR_ABS"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# Create a master catalog zone file
cat << 'EOF' > catalog.zone
$ORIGIN catalog.example.com.
$TTL 3600
@ IN SOA ns1.example.com. admin.example.com. 1 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
zone1.zones IN PTR example.net.
zone2.zones IN PTR example.org.
EOF

# Create the config file
cat << EOF > karidns.conf
options { not-ready-answer servfail;
    port ${PORT};
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};

control-channel {
    socket "${TEST_DIR_ABS}/ctl.sock";
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};

view "default" {
    match-clients { any; };
    zone "catalog.example.com" {
        type master;
        file "${TEST_DIR_ABS}/catalog.zone";
        catalog-zone yes;
    };
};
EOF

cat << EOF > karictl.conf
socket "${TEST_DIR_ABS}/ctl.sock";
key "karictl" {
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};
EOF
chmod 600 karictl.conf

# Build & Run with ktrace if available
if which ktrace >/dev/null 2>&1; then
    echo "[+] Running karidns under ktrace (-di)..."
    ktrace -di -f ktrace.out "$BIN_DIR/karidns" -f karidns.conf > karidns.log 2>&1 &
else
    "$BIN_DIR/karidns" -f karidns.conf > karidns.log 2>&1 &
fi
SERVER_PID=$!
kari_wait_answer "$BIN_DIR/dag" "$PORT" catalog.example.com. || true   # the checks below report a server that did not start

# Check if member zones are mapped and resolve
echo "[+] Checking if initial catalog members are resolvable..."
# we expect the slave zones to attempt an AXFR (but since there's no real master they might fail)
# Wait, the catalog slave zones need a master to transfer from! The config parser uses the catalog's masters.
# In our karidns.conf, the catalog zone is master, it has no masters to copy.
# Wait, if catalog zone is master and has no masters, the slaves will have no masters. They will be empty.
# But they should at least reply with REFUSED or SERVFAIL or SOA?
# Wait, let's look at `create_new_zone_entry`. It just creates the zone entry. If it has no records, it replies REFUSED or SERVFAIL.
echo "Checking logs to see if membership was processed..."
grep "Processed membership for 'catalog.example.com.', desired members: 2" karidns.log || { echo "Failed to process membership"; kill $SERVER_PID; exit 1; }

echo "[+] Checking dag resolution for example.net (should be SERVFAIL because empty member)"
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 example.net. SOA > dag_output.txt 2>&1
cat dag_output.txt
grep "status: SERVFAIL" dag_output.txt || { echo "Failed: example.net did not return SERVFAIL"; kill $SERVER_PID; exit 1; }

echo "[+] Checking dag resolution for example.org (should be SERVFAIL)"
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 example.org. SOA | grep "status: SERVFAIL" || { echo "Failed: example.org did not return SERVFAIL"; kill $SERVER_PID; exit 1; }

echo "[+] Checking dag resolution for edu.example (should be REFUSED because it's not a member yet)"
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 edu.example. SOA | grep "status: REFUSED" || { echo "Failed: edu.example did not return REFUSED"; kill $SERVER_PID; exit 1; }

# Now let's update the catalog zone (add zone3, remove zone1)
cat << 'EOF' > catalog.zone
$ORIGIN catalog.example.com.
$TTL 3600
@ IN SOA ns1.example.com. admin.example.com. 2 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
zone2.zones IN PTR example.org.
zone3.zones IN PTR edu.example.
EOF

"$BIN_DIR/karictl" -f karictl.conf reload
kari_wait_log karidns.log "Processed membership for 'catalog.example.com.', desired members: 2" 30 2 || true
# the line of the first load is in the log already: the reload adds a second one
[ "$(grep -c "Processed membership for 'catalog.example.com.', desired members: 2" karidns.log)" -ge 2 ] || { echo "Failed to process membership after reload"; kill $SERVER_PID; exit 1; }

echo "[+] Checking dag resolution after update"
OUT=$("$BIN_DIR/dag" -p ${PORT} @127.0.0.1 example.net. SOA)
echo "$OUT" | grep "status: REFUSED" || { echo "Failed: example.net should be REFUSED now"; echo "$OUT"; cat karidns.log; kill $SERVER_PID; exit 1; }
OUT=$("$BIN_DIR/dag" -p ${PORT} @127.0.0.1 example.org. SOA)
echo "$OUT" | grep "status: SERVFAIL" || { echo "Failed: example.org should still be SERVFAIL"; echo "$OUT"; kill $SERVER_PID; exit 1; }
OUT=$("$BIN_DIR/dag" -p ${PORT} @127.0.0.1 edu.example. SOA)
echo "$OUT" | grep "status: SERVFAIL" || { echo "Failed: edu.example should be SERVFAIL now"; echo "$OUT"; kill $SERVER_PID; exit 1; }

# Run concurrent reload + something else to test race conditions
echo "[+] Testing race condition (concurrent full reload vs catalog delta update)"
PIDS=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    "$BIN_DIR/karictl" -f karictl.conf reload &
    PIDS="$PIDS $!"
done
wait $PIDS
sleep 1

# Check resolution still intact after race condition test
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 edu.example. SOA | grep "status: SERVFAIL" || { echo "Failed: edu.example broken after race test"; kill $SERVER_PID; exit 1; }


echo "[+] Phase 0 Unique-ID Test: Changing unique-id of example.org..."
sed -i '' -e 's/zone2\.zones/zone2_new\.zones/' catalog.zone
"$BIN_DIR/karictl" -f karictl.conf reload
kari_wait_log karidns.log "Added new member 'example.org.' (unique-id: zone2_new)" 30 || true
grep "Added new member 'example.org.' (unique-id: zone2_new)" karidns.log || {
    echo "Failed: example.org was not added correctly as a new member after unique-id change"; cat karidns.log; kill $SERVER_PID; exit 1; 
}
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 example.org. SOA > dag_out.txt || true
grep "status: SERVFAIL" dag_out.txt || { echo "Failed: example.org broke after unique-id change"; cat dag_out.txt; kill $SERVER_PID; exit 1; }

echo "[+] Phase 1 Group Test: Adding an orphaned group to catalog.zone and testing karicheck..."
echo 'group.orphan.zones IN TXT "testgroup"' >> catalog.zone
"$BIN_DIR/karicheck" zones karidns.conf > karicheck_out.txt 2>&1
grep "Orphaned group TXT record" karicheck_out.txt || { echo "Failed: karicheck did not detect orphaned group TXT record"; cat karicheck_out.txt; kill $SERVER_PID; exit 1; }
echo "[+] karicheck properly detected orphaned group."

echo "[+] Phase 2 CoO Test: Setting up two catalog zones for transfer..."
cat << EOF > karidns.conf
options { not-ready-answer servfail;
    port ${PORT};
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};

control-channel {
    socket "${TEST_DIR_ABS}/ctl.sock";
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};

view "default" {
    match-clients { any; };
    zone "catalog1.example.com" {
        type master;
        file "${TEST_DIR_ABS}/catalog1.zone";
        catalog-zone yes;
        allow-update { 127.0.0.1; };
    };
    zone "catalog2.example.com" {
        type master;
        file "${TEST_DIR_ABS}/catalog2.zone";
        catalog-zone yes;
    };
};
EOF

cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 1 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
abc.zones IN PTR coo-test.test.
EOF

cat << EOF > catalog2.zone
\$ORIGIN catalog2.example.com.
@ IN SOA ns1.example.com. admin.example.com. 1 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
EOF

"$BIN_DIR/karictl" -f karictl.conf reconfig
sleep 1

# Verify coo-test.test is loaded (returns SERVFAIL instead of REFUSED because it has no records)
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 coo-test.test. SOA > dag_out.txt || true
grep "status: SERVFAIL" dag_out.txt || { echo "Failed: coo-test.test not loaded by catalog1"; cat dag_out.txt; kill $SERVER_PID; exit 1; }

echo "[+] CoO Test: catalog2 tries to steal coo-test.test (collision expected)..."
cat << EOF > catalog2.zone
\$ORIGIN catalog2.example.com.
@ IN SOA ns1.example.com. admin.example.com. 2 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
xyz.zones IN PTR coo-test.test.
EOF

"$BIN_DIR/karictl" -f karictl.conf reload catalog2.example.com
kari_wait_log karidns.log "Name collision for 'coo-test.test.' between 'catalog1.example.com.' and 'catalog2.example.com.'" 30 || true

# RFC 9432 §4.3.1: without a coo property in catalog1 pointing to catalog2, the claim is
# ignored and the member stays with catalog1 (same unique-id, still served)
grep "Name collision for 'coo-test.test.' between 'catalog1.example.com.' and 'catalog2.example.com.'. Ignoring." karidns.log || { echo "Failed: collision without coo not reported"; cat karidns.log; kill $SERVER_PID; exit 1; }
if grep -q "CoO transfer: .*'coo-test.test.'" karidns.log; then
    echo "Failed: member migrated to catalog2 without a coo property"; cat karidns.log; kill $SERVER_PID; exit 1
fi
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 coo-test.test. SOA > dag_out.txt || true
grep "status: SERVFAIL" dag_out.txt || { echo "Failed: coo-test.test no longer loaded after the ignored claim"; cat dag_out.txt; kill $SERVER_PID; exit 1; }
echo "[+] CoO Test: claim without coo ignored"

echo "[+] CoO Test: Initiating valid transfer (adding coo PTR to catalog1)..."
cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 2 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
abc.zones IN PTR coo-test.test.
coo.abc.zones IN PTR catalog2.example.com.
EOF

"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
sleep 1

echo "[+] CoO Test: Triggering evaluation on catalog2 (transfer should succeed)..."
cat << EOF > catalog2.zone
\$ORIGIN catalog2.example.com.
@ IN SOA ns1.example.com. admin.example.com. 3 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
xyz.zones IN PTR coo-test.test.
EOF

"$BIN_DIR/karictl" -f karictl.conf reload catalog2.example.com
sleep 1

echo "[+] CoO Test: Verifying transfer... Removing from catalog1 should NOT delete the zone."
cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 3 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
EOF

"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
sleep 1

# If the zone was correctly transferred to catalog2, removing it from catalog1 shouldn't kill it.
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 coo-test.test. SOA > dag_out.txt || true
grep "status: SERVFAIL" dag_out.txt || { echo "Failed: coo-test.test was deleted even though catalog2 should own it"; cat dag_out.txt; kill $SERVER_PID; exit 1; }

# Verify that State Reset was properly executed (unique-ids changed)
grep "evicted old state for 'coo-test.test.' (old unique-id: abc, new unique-id: xyz)" karidns.log || { echo "Failed: State reset eviction log missing"; cat karidns.log; kill $SERVER_PID; exit 1; }
echo "[+] CoO transfer (State Reset) successfully verified!"

echo "[+] Phase 3 CoO State Retention Test: Transferring with identical unique-id..."
cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 4 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
retain.zones IN PTR state-retain.test.
coo.retain.zones IN PTR catalog2.example.com.
EOF

"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
sleep 1

# Trigger transfer on catalog2 with SAME unique-id 'retain'
cat << EOF > catalog2.zone
\$ORIGIN catalog2.example.com.
@ IN SOA ns1.example.com. admin.example.com. 4 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
xyz.zones IN PTR coo-test.test.
retain.zones IN PTR state-retain.test.
EOF

"$BIN_DIR/karictl" -f karictl.conf reload catalog2.example.com
kari_wait_log karidns.log "retained state for 'state-retain.test.' (unique-id: retain), owner catalog1.example.com. -> catalog2.example.com." 30 || true

# Verify retention log
grep "retained state for 'state-retain.test.' (unique-id: retain), owner catalog1.example.com. -> catalog2.example.com." karidns.log || { echo "Failed: State retention log missing"; cat karidns.log; kill $SERVER_PID; exit 1; }

# Remove from catalog1 to confirm it doesn't drop
cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 5 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
EOF

"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
sleep 1

"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 state-retain.test. SOA > dag_out.txt || true
grep "status: SERVFAIL" dag_out.txt || { echo "Failed: state-retain.test dropped after retention transfer"; cat dag_out.txt; kill $SERVER_PID; exit 1; }

echo "[+] CoO transfer (State Retention) successfully verified!"

echo "[+] Phase 4: Large Catalog Zone Benchmark (5,000 members)..."
cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 10 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
EOF

awk 'BEGIN { for (i = 1; i <= 5000; i++) printf "m%d.zones IN PTR member%d.example.net.\n", i, i }' >> catalog1.zone

START_MS=$(date +%s000)
"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
END_MS=$(date +%s000)
echo "[Benchmark] Initial load (5,000 members): $((END_MS - START_MS)) ms"
sleep 1

"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member1.example.net. SOA | grep "status: SERVFAIL" || { echo "Failed: member1 not loaded"; kill $SERVER_PID; exit 1; }
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member2500.example.net. SOA | grep "status: SERVFAIL" || { echo "Failed: member2500 not loaded"; kill $SERVER_PID; exit 1; }
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member5000.example.net. SOA | grep "status: SERVFAIL" || { echo "Failed: member5000 not loaded"; kill $SERVER_PID; exit 1; }
echo "[+] Initial 5,000 members loaded successfully."

# Delta update benchmark: replace 1,000 members
cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 11 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
EOF

awk 'BEGIN { for (i = 1; i <= 1000; i++) printf "new_m%d.zones IN PTR new-member%d.example.net.\n", i, i; for (i = 1001; i <= 5000; i++) printf "m%d.zones IN PTR member%d.example.net.\n", i, i }' >> catalog1.zone

DELTA_START_MS=$(date +%s000)
"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
DELTA_END_MS=$(date +%s000)
echo "[Benchmark] Delta update (1,000 member swap out of 5,000): $((DELTA_END_MS - DELTA_START_MS)) ms"
sleep 1

"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member1.example.net. SOA | grep "status: REFUSED" || { echo "Failed: member1 was not removed"; kill $SERVER_PID; exit 1; }
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 new-member1.example.net. SOA | grep "status: SERVFAIL" || { echo "Failed: new-member1 not loaded"; kill $SERVER_PID; exit 1; }
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member5000.example.net. SOA | grep "status: SERVFAIL" || { echo "Failed: member5000 broken"; kill $SERVER_PID; exit 1; }
echo "[+] Large catalog zone delta update (5,000 members) verified successfully!"

echo "[+] Phase 5: RFC 9432 §5.1 Broken Catalog Zone Detection Tests..."
# Test 5.1: Duplicate PTR records for the same unique-N
cp "$ZONES_DIR/catalog_duplicate_ptr.zone" catalog1.zone
"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
kari_wait_log karidns.log "\[Catalog\] (catalog.broken) .* has 2 PTR records (RFC 9432 requires exactly 1); catalog zone is broken" 30 || true
grep "\[Catalog\] (catalog.broken) .* has 2 PTR records (RFC 9432 requires exactly 1); catalog zone is broken" karidns.log || {
    echo "Failed: duplicate PTR on same unique-N was not detected as broken catalog zone"; cat karidns.log; kill $SERVER_PID; exit 1;
}
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member1.example.net. SOA | grep "status: REFUSED" || { echo "Failed: member1 should be REFUSED on broken catalog"; kill $SERVER_PID; exit 1; }
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member2.example.net. SOA | grep "status: REFUSED" || { echo "Failed: member2 should be REFUSED on broken catalog"; kill $SERVER_PID; exit 1; }
echo "[+] Test 5.1 (Duplicate PTR on same unique-N) successfully rejected."

# Test 5.2: Different unique-N pointing to the same target domain
cp "$ZONES_DIR/catalog_duplicate_target.zone" catalog1.zone
"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
kari_wait_log karidns.log "\[Catalog\] (catalog.broken) .* is referenced by both 'node1' and 'node2' labels; catalog zone is broken" 30 || true
grep "\[Catalog\] (catalog.broken) .* is referenced by both 'node1' and 'node2' labels; catalog zone is broken" karidns.log || {
    echo "Failed: duplicate target domain across labels was not detected as broken catalog zone"; cat karidns.log; kill $SERVER_PID; exit 1;
}
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member1.example.net. SOA | grep "status: REFUSED" || { echo "Failed: member1 should be REFUSED on duplicate target catalog"; kill $SERVER_PID; exit 1; }
echo "[+] Test 5.2 (Duplicate target domain across unique-N) successfully rejected."

# Test 5.3: Valid catalog zone regression test
cp "$ZONES_DIR/catalog_valid.zone" catalog1.zone
"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
sleep 1
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member1.example.net. SOA | grep "status: SERVFAIL" || { echo "Failed: member1 should be loaded in valid catalog"; kill $SERVER_PID; exit 1; }
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member2.example.net. SOA | grep "status: SERVFAIL" || { echo "Failed: member2 should be loaded in valid catalog"; kill $SERVER_PID; exit 1; }
echo "[+] Test 5.3 (Valid catalog zone) successfully loaded."

# An UPDATE (RFC 2136) of a primary catalog zone: its members follow it, as with BIND
member_is() {  # NAME STATUS
    for _ in $(seq 1 50); do
        "$BIN_DIR/dag" -p ${PORT} @127.0.0.1 "$1" SOA | grep -q "status: $2" && return 0
        sleep 0.2
    done
    echo "Failed: $1 should be $2 after the UPDATE of the catalog zone"; kill $SERVER_PID; exit 1
}
member_is member77.example.net. REFUSED
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 catalog1.example.com --update-add "node77.zones.catalog1.example.com 300 IN PTR member77.example.net." | grep "status: NOERROR" || { echo "Failed: the UPDATE of the catalog zone"; kill $SERVER_PID; exit 1; }
member_is member77.example.net. SERVFAIL
member_is member1.example.net. SERVFAIL
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 catalog1.example.com --update-del "node77.zones.catalog1.example.com PTR" | grep "status: NOERROR" || { echo "Failed: the second UPDATE of the catalog zone"; kill $SERVER_PID; exit 1; }
member_is member77.example.net. REFUSED
echo "[+] Test 5.4 (the members follow an UPDATE of the catalog zone) passed."

# Clean up catalog1 before final checks
cat << EOF > catalog1.zone
\$ORIGIN catalog1.example.com.
@ IN SOA ns1.example.com. admin.example.com. 20 3600 1800 604800 86400
@ IN NS ns1.example.com.
version IN TXT "2"
EOF
"$BIN_DIR/karictl" -f karictl.conf reload catalog1.example.com
sleep 1

# Clean up
if kill -0 $SERVER_PID 2>/dev/null; then
    echo "[+] Server is still running, cascading removal didn't crash."
else
    echo "[-] Server crashed during cascading removal!"
    exit 1
fi

echo "[+] Verifying dag resolution (all former members should be REFUSED)"
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member1.example.net. SOA | grep "status: REFUSED" || { echo "Failed: member1 should be REFUSED"; kill $SERVER_PID; exit 1; }
"$BIN_DIR/dag" -p ${PORT} @127.0.0.1 member2.example.net. SOA | grep "status: REFUSED" || { echo "Failed: member2 should be REFUSED"; kill $SERVER_PID; exit 1; }

kill $SERVER_PID
wait $SERVER_PID || true

echo "[+] Catalog Zone tests passed!"
exit 0
