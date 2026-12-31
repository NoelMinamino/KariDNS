#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
BIN="$DIR/../karidns-asan"
KARICTL="$DIR/../karictl-asan"
DAG="$DIR/../dag"

[ -x dag ] || kari_make dag
[ -x karidns-asan ] || kari_make asan
[ -x karictl-asan ] || kari_make karictl-asan
if [ ! -x "$BIN" ]; then
    echo "failed: karidns-asan not found."
    exit 1
fi


# own port, control socket and working directory: the shared tests/karidns-test.conf binds 10053 and the default control socket
PORT=$(kari_port 0 10053)
TMP_DIR="/tmp/dynamic_update_test_$$"
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"
CONF="$TMP_DIR/dynamic_update_test.conf"
CTL_CONF="$TMP_DIR/karictl.conf"
kari_ctl_conf "$DIR/karictl-test.conf" "$CTL_CONF" "$TMP_DIR/ctl.sock"

cat <<EOF > "$CONF"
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
key "test-key" {
    algorithm hmac-sha256;
    secret "C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y=";
};
key "wrong-key" {
    algorithm hmac-sha256;
    secret "D+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y=";
};
zone "dynupdate.test" {
    type master;
    file "$DIR/zones/dynupdate.test.zone";
    allow-update { test-key; };
};
EOF

# server.log, out.txt and res.txt go to the test's own directory
cd "$TMP_DIR"

echo "[*] Starting KariDNS on port $PORT..."
$BIN -f -c "$CONF" > server.log 2>&1 &
SERVER_PID=$!
kari_wait_answer "$DAG" "$PORT" dynupdate.test. || true   # the checks below report a server that did not start

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    echo "[*] Stopping KariDNS (PID $SERVER_PID)..."
    kari_kill_tree "${SERVER_PID:-}"
    [ -n "${NAMED_PID:-}" ] && kari_kill_tree "$NAMED_PID"
    cd /
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

check_asan_log() {
    if grep -qE "(AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:)" server.log; then
        echo "[FAIL] AddressSanitizer/UndefinedBehaviorSanitizer error detected in server.log:"
        cat server.log
        exit 1
    fi
}


echo "[*] Initial query check..."
$DAG test.dynupdate.test. TXT @127.0.0.1 -p $PORT +short > out.txt || true
if ! grep -q "initial" out.txt; then
    echo "[FAIL] Initial test.dynupdate.test TXT not found."
    cat out.txt
    cat "$CONF" || true
    cat server.log || true
    exit 1
fi

echo "[*] 1. Unauthorized UPDATE (No TSIG): REFUSED, no TSIG (RFC 2136 §3.3)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --update-add 'new1.dynupdate.test 300 A 192.0.2.4' +nohexdump > out.txt 2>&1 || true
if ! grep -q "status: REFUSED" out.txt || grep -q "ANY[[:space:]]*TSIG" out.txt; then
    echo "[FAIL] Unsigned UPDATE: expected REFUSED without TSIG."
    cat out.txt
    exit 1
fi
$DAG new1.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "192.0.2.4" res.txt; then
    echo "[FAIL] Unauthorized UPDATE succeeded!"
    exit 1
fi

# tsig_line <owner> <error>: the response's TSIG RR (dag prints "owner 0 ANY TSIG alg time fudge macsize [mac] id error otherlen")
tsig_line() {
    grep -E "^$1\.[[:space:]]+0[[:space:]]+ANY[[:space:]]+TSIG[[:space:]]+hmac-sha256\..*[[:space:]]$2[[:space:]]+[0-9]+" out.txt
}

echo "[*] 2. UPDATE signed with a defined key that allow-update does not list: REFUSED, signed with that key (RFC 8945 §5.3)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --update-add 'new1.dynupdate.test 300 A 192.0.2.5' +nohexdump -y hmac-sha256:wrong-key:D+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
if ! grep -q "status: REFUSED" out.txt || ! tsig_line wrong-key NOERROR > /dev/null || grep -q "Couldn't verify" out.txt; then
    echo "[FAIL] Valid but not allowed key: expected REFUSED signed with wrong-key."
    cat out.txt
    exit 1
fi
$DAG new1.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "192.0.2.5" res.txt; then
    echo "[FAIL] Wrong TSIG UPDATE succeeded!"
    exit 1
fi

echo "[*] 2b. UPDATE signed with an unknown key: NOTAUTH, BADKEY, unsigned, key name echoed (RFC 8945 §5.2.1)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --update-add 'new1.dynupdate.test 300 A 192.0.2.5' +nohexdump -y hmac-sha256:no-such-key:D+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
if ! grep -q "status: NOTAUTH" out.txt || ! tsig_line no-such-key BADKEY | grep -qE "[[:space:]]0[[:space:]]+[0-9]+[[:space:]]+BADKEY"; then
    echo "[FAIL] Unknown key: expected NOTAUTH with TSIG error BADKEY and MAC size 0."
    cat out.txt
    exit 1
fi

echo "[*] 2c. UPDATE signed with the allowed key name but a wrong secret: NOTAUTH, BADSIG, unsigned (RFC 8945 §5.2.2)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --update-add 'new1.dynupdate.test 300 A 192.0.2.5' +nohexdump -y hmac-sha256:test-key:D+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
if ! grep -q "status: NOTAUTH" out.txt || ! tsig_line test-key "BADSIG" | grep -qE "[[:space:]]0[[:space:]]+[0-9]+[[:space:]]+BADSIG"; then
    echo "[FAIL] Wrong secret: expected NOTAUTH with TSIG error BADSIG and MAC size 0."
    cat out.txt
    exit 1
fi
$DAG new1.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "192.0.2.5" res.txt; then
    echo "[FAIL] Wrong TSIG UPDATE succeeded!"
    exit 1
fi

echo "[*] 3. Authorized UPDATE (Add Record with prereq)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --prereq-nxdomain "new-host.dynupdate.test" --update-add 'new.dynupdate.test 300 A 192.0.2.7' +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
$DAG new.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if ! grep -q "192.0.2.7" res.txt; then
    echo "[FAIL] Authorized UPDATE failed to add record."
    exit 1
fi
check_asan_log

echo "[*] 3.5. Authorized UPDATE Double (Slot Reuse Cache Validation)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --update-add 'new.dynupdate.test 300 A 192.0.2.8' +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
$DAG new.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if ! grep -q "192.0.2.8" res.txt; then
    echo "[FAIL] Authorized UPDATE (Double) failed to update record or cache corrupted."
    exit 1
fi
$DAG dynupdate.test. SOA @127.0.0.1 -p $PORT +short > res.txt
if ! grep -q "ns1.dynupdate.test." res.txt; then
    echo "[FAIL] SOA record corrupted after double update!"
    exit 1
fi
check_asan_log

echo "[*] 4. Prerequisite Failure (NXDOMAIN)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --prereq-nxdomain "test.dynupdate.test" --update-add 'new2.dynupdate.test 300 A 198.51.100.5' +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
if ! grep -q "YXDOMAIN" out.txt; then
    echo "[!] Note: dag output: $(cat out.txt)"
fi
$DAG new2.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "198.51.100.5" res.txt; then
    echo "[FAIL] Prerequisite was ignored!"
    exit 1
fi
check_asan_log

echo "[*] 4.5. Prerequisite Failure (RFC 2136 NOTZONE - Out of Zone Prerequisite)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --prereq-nxdomain "out-of-zone.example.com" --update-add 'new-invalid.dynupdate.test 300 A 198.51.100.6' +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
if ! grep -q "NOTZONE" out.txt; then
    echo "[FAIL] Expected NOTZONE for out-of-zone prerequisite, output:"
    cat out.txt
    exit 1
fi
$DAG new-invalid.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "198.51.100.6" res.txt; then
    echo "[FAIL] Out-of-zone prerequisite UPDATE added record!"
    exit 1
fi
echo "[+] RFC 2136 §3.2.5 Out-of-zone prerequisite correctly rejected with NOTZONE."
check_asan_log

echo "[*] 5. Authorized UPDATE (Delete Record)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --prereq-nxdomain "new-host.dynupdate.test" --update-del 'new.dynupdate.test A' +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
$DAG new.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "192.0.2.7" res.txt; then
    echo "[FAIL] Authorized UPDATE failed to delete record."
    exit 1
fi
check_asan_log

echo "[*] 6. Authorized UPDATE (Add Record for ephemeral test)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --update-add 'new1.dynupdate.test 300 A 192.0.2.4' +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true

echo "[*] 6.5. In-flight ADD and Tombstone Logic test (3RR)..."
# 3RR test: Delete ALL -> Add -> Delete EXACT
$DAG dynupdate.test a @127.0.0.1 -p $PORT --update-del 'inflight.dynupdate.test ANY' --update-add 'inflight.dynupdate.test 300 A 10.0.0.1' --update-del-exact 'inflight.dynupdate.test 0 A 10.0.0.1' +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true

# Verify it was successfully deleted (or never became visible)
$DAG inflight.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "10.0.0.1" res.txt; then
    echo "[FAIL] In-flight ADD or Tombstone logic failed. Record persisted."
    exit 1
fi
check_asan_log

echo "[*] 6.8. RFC 2136 Reject Meta-type TYPE=255 (ANY) in UPDATE ADD (FORMERR validation)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --break update-meta-type=255 +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
if ! grep -q "status: FORMERR" out.txt && ! grep -q "FORMERR" out.txt; then
    echo "[FAIL] Expected FORMERR for TYPE=255 in UPDATE ADD, output:"
    cat out.txt
    exit 1
fi
echo "[+] TYPE=255 ANY in UPDATE ADD successfully rejected with FORMERR."
check_asan_log

echo "[*] 6.9. RFC 2136 Reject Meta-type TYPE=41 (OPT) in UPDATE ADD (FORMERR validation)..."
$DAG dynupdate.test a @127.0.0.1 -p $PORT --break update-meta-type=41 +nohexdump-response -y hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y= > out.txt 2>&1 || true
if ! grep -q "status: FORMERR" out.txt && ! grep -q "FORMERR" out.txt; then
    echo "[FAIL] Expected FORMERR for TYPE=41 in UPDATE ADD, output:"
    cat out.txt
    exit 1
fi
echo "[+] TYPE=41 OPT in UPDATE ADD successfully rejected with FORMERR."
check_asan_log

echo "[*] 8. RFC 2136 §3 semantics (R-01, R-11): RCODE and zone content..."
TK="hmac-sha256:test-key:C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y="
# upd EXPECTED_STATUS ZONE ARGS... : send an UPDATE signed with test-key and check the RCODE
upd() {
    _want=$1; _zone=$2; shift 2
    $DAG "$_zone" @127.0.0.1 -p $PORT +nohexdump -y "$TK" "$@" > out.txt 2>&1 || true
    if ! grep -q "opcode: UPDATE, status: $_want" out.txt; then
        echo "[FAIL] expected $_want for UPDATE $*"
        cat out.txt
        exit 1
    fi
}
soa_serials() {
    $DAG dynupdate.test. SOA @127.0.0.1 -p $PORT +short +nohexdump | awk '{print $3}' | tr '\n' ' '
}
# R-01: an SOA with a newer serial replaces the SOA (one SOA, that serial, not incremented again)
upd NOERROR dynupdate.test --update-add 'dynupdate.test 3600 IN SOA ns1.dynupdate.test. admin.dynupdate.test. 2026071900 3600 1800 604800 86400'
[ "$(soa_serials)" = "2026071900 " ] || { echo "[FAIL] R-01: SOA after update: $(soa_serials)"; exit 1; }
# an older serial is ignored
upd NOERROR dynupdate.test --update-add 'dynupdate.test 3600 IN SOA ns1.dynupdate.test. admin.dynupdate.test. 2026071800 3600 1800 604800 86400'
[ "$(soa_serials)" = "2026071900 " ] || { echo "[FAIL] older SOA serial was applied: $(soa_serials)"; exit 1; }
# prerequisites only: NOERROR, serial unchanged (RFC 2136 §3.6)
upd NOERROR dynupdate.test --prereq-yxdomain test.dynupdate.test
[ "$(soa_serials)" = "2026071900 " ] || { echo "[FAIL] prerequisite-only UPDATE changed the serial: $(soa_serials)"; exit 1; }
# R-11 a: owner outside the zone -> NOTZONE
upd NOTZONE dynupdate.test --update-add 'x.other.test 300 IN A 192.0.2.9'
# R-11 b: CNAME next to other data is ignored, the rest of the update is applied
upd NOERROR dynupdate.test --update-add 'test.dynupdate.test 300 IN CNAME ns1.dynupdate.test' --update-add 'r11b.dynupdate.test 300 IN A 192.0.2.21'
$DAG test.dynupdate.test. CNAME @127.0.0.1 -p $PORT +short +nohexdump > res.txt
[ ! -s res.txt ] || { echo "[FAIL] R-11 b: CNAME added next to TXT"; cat res.txt; exit 1; }
$DAG r11b.dynupdate.test. A @127.0.0.1 -p $PORT +short +nohexdump > res.txt
grep -qx "192.0.2.21" res.txt || { echo "[FAIL] R-11 b: the update RR after the ignored CNAME was not applied"; exit 1; }
# only RRSIG and NSEC may share the owner of a CNAME (BIND 9.20.32): a KEY is other data, each is ignored next to the other
cname_key_updates() { # port
    for u in 'ky.dynupdate.test 300 IN KEY 256 3 8 AwEAAcbJ' 'ky.dynupdate.test 300 IN CNAME ns1.dynupdate.test' \
             'cn.dynupdate.test 300 IN CNAME ns1.dynupdate.test' 'cn.dynupdate.test 300 IN KEY 256 3 8 AwEAAcbJ'; do
        $DAG dynupdate.test a @127.0.0.1 -p "$1" +nohexdump -y "$TK" --update-add "$u" > out.txt 2>&1 || true
        grep -q "opcode: UPDATE, status: NOERROR" out.txt || { echo "[FAIL] UPDATE $u (port $1)"; cat out.txt; return 1; }
    done
}
cname_key_data() { # port
    for n in ky cn; do
        for t in CNAME KEY; do
            echo "$n $t: $($DAG $n.dynupdate.test. $t @127.0.0.1 -p "$1" +short +nohexdump | tr '\n' ' ')"
        done
    done
}
cname_key_updates $PORT
cname_key_data $PORT > res.txt
printf '%s\n' 'ky CNAME: ' 'ky KEY: 256 3 8 AwEAAcbJ ' 'cn CNAME: ns1.dynupdate.test. ' 'cn KEY: ns1.dynupdate.test. ' > want.txt
cmp -s res.txt want.txt || { echo "[FAIL] KEY beside CNAME:"; diff want.txt res.txt || true; exit 1; }
# the same updates to named (the rule is that of BIND 9.20.32)
NAMED=${NAMED:-named}
if command -v "$NAMED" >/dev/null 2>&1 && "$NAMED" -v 2>/dev/null | perl -ne 'exit(/^BIND 9\.20\.(\d+)/ && $1 >= 32 ? 0 : 1)'; then
    NPORT=$(kari_port 1 $((PORT + 1)))
    mkdir "$TMP_DIR/named"
    cp "$DIR/zones/dynupdate.test.zone" "$TMP_DIR/named/zone"
    cat > "$TMP_DIR/named.conf" <<EOF
options { directory "$TMP_DIR/named"; listen-on port $NPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none;
          session-keyfile "$TMP_DIR/named/session.key"; recursion no; notify no; dnssec-validation no; };
controls { };
key "test-key" { algorithm hmac-sha256; secret "C+Cxy/p+lR2oHn+o8K2ZlJ2C/lH1X4Q+N/k/mN9mN2Y="; };
zone "dynupdate.test" { type primary; file "zone"; allow-update { key "test-key"; }; };
EOF
    NAMED_USER=""
    [ "$(id -u)" = "0" ] && { chown -R nobody "$TMP_DIR/named"; NAMED_USER="-u nobody"; }
    # shellcheck disable=SC2086
    "$NAMED" -g $NAMED_USER -c "$TMP_DIR/named.conf" > named.log 2>&1 &
    NAMED_PID=$!
    kari_wait_log named.log "all zones loaded" 15 && kari_wait_answer "$DAG" "$NPORT" dynupdate.test. || { echo "[FAIL] named did not start"; tail -20 named.log; exit 1; }
    cname_key_updates "$NPORT"
    cname_key_data "$NPORT" > named.txt
    cmp -s res.txt named.txt || { echo "[FAIL] KEY beside CNAME, named differs:"; diff named.txt res.txt || true; exit 1; }
    kari_kill_tree "$NAMED_PID"
    NAMED_PID=""
    echo "[+] KEY beside CNAME: as named."
else
    echo "[SKIP] KEY beside CNAME against named: BIND 9.20.32 is not installed"
fi
# R-11 c: deleting the apex NS RRset is ignored
upd NOERROR dynupdate.test --update-del 'dynupdate.test NS'
$DAG dynupdate.test. NS @127.0.0.1 -p $PORT +short +nohexdump > res.txt
grep -qx "ns1.dynupdate.test." res.txt || { echo "[FAIL] R-11 c: apex NS deleted"; exit 1; }
# R-11 d: value-dependent prerequisite must match the whole RRset
upd NOERROR dynupdate.test --update-add 'r11d.dynupdate.test 300 IN A 192.0.2.31' --update-add 'r11d.dynupdate.test 300 IN A 192.0.2.32'
upd NXRRSET dynupdate.test --prereq=yxrrset:r11d.dynupdate.test:A:192.0.2.31 --update-add 'r11d-sub.dynupdate.test 300 IN A 192.0.2.33'
$DAG r11d-sub.dynupdate.test. A @127.0.0.1 -p $PORT +short +nohexdump > res.txt
[ ! -s res.txt ] || { echo "[FAIL] R-11 d: update applied after a subset prerequisite"; exit 1; }
# R-11 f: zone section naming a name below the zone apex -> NOTAUTH
upd NOTAUTH sub.dynupdate.test --update-add 'x.sub.dynupdate.test 300 IN A 192.0.2.9'
# batch 11: RESINFO is a singleton type (RFC 9606 section 3; BIND lib/dns/rdataslab.c DNS_R_SINGLETON): an UPDATE that would give a name a
# second, different RESINFO fails as a whole (BIND lib/ns/update.c replaces_p() does not name RESINFO, so it is not replaced); the same RR
# again changes nothing
upd NOERROR dynupdate.test --update-add 'ri.dynupdate.test 300 IN RESINFO "qnamemin"'
upd NOERROR dynupdate.test --update-add 'ri.dynupdate.test 300 IN RESINFO "qnamemin"'
upd SERVFAIL dynupdate.test --update-add 'ri.dynupdate.test 300 IN RESINFO "exterr=15-17"' --update-add 'ri2.dynupdate.test 300 IN A 192.0.2.41'
$DAG ri.dynupdate.test. RESINFO @127.0.0.1 -p $PORT +short +nohexdump > res.txt
grep -q qnamemin res.txt && ! grep -q exterr res.txt || { echo "[FAIL] RESINFO singleton: the refused UPDATE changed the zone"; cat res.txt; exit 1; }
$DAG ri2.dynupdate.test. A @127.0.0.1 -p $PORT +short +nohexdump > res.txt
[ ! -s res.txt ] || { echo "[FAIL] RESINFO singleton: the other record of the refused UPDATE was applied"; exit 1; }
upd NOERROR dynupdate.test --update-del 'ri.dynupdate.test RESINFO' --update-add 'ri.dynupdate.test 300 IN RESINFO "exterr=15-17"'
$DAG ri.dynupdate.test. RESINFO @127.0.0.1 -p $PORT +short +nohexdump > res.txt
grep -q exterr res.txt && ! grep -q qnamemin res.txt || { echo "[FAIL] RESINFO singleton: delete and add in one UPDATE"; cat res.txt; exit 1; }
echo "[+] RESINFO singleton checked."
echo "[+] RFC 2136 §3 semantics checked."
check_asan_log

echo "[*] 7. Reload Server to check ephemeral behavior..."
$KARICTL -f "$CTL_CONF" reload
sleep 1

echo "[*] Checking if added record is gone..."
$DAG new1.dynupdate.test. A @127.0.0.1 -p $PORT +short > res.txt
if grep -q "192.0.2.4" res.txt; then
    echo "[FAIL] Record persisted after reload! It should be ephemeral."
    exit 1
fi
check_asan_log

echo "[OK] Dynamic Update tests passed!"
echo "=== server.log ==="
cat server.log || true
exit 0
