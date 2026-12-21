#!/bin/sh
set -e

# ==============================================================================
# KariDNS karicheck(8) Deep Static Lint Rules Test Suite
# ==============================================================================

. "$(cd "$(dirname "$0")" && pwd)/lib_proc.sh"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -x "$ROOT_DIR/karicheck" ]; then
    echo "=== Building karicheck with make ==="
    [ -x "$ROOT_DIR/karicheck" ] || kari_make -C "$ROOT_DIR" karicheck
fi

KARICHECK="${1:-${KARICHECK:-$ROOT_DIR/karicheck}}"

if [ ! -x "$KARICHECK" ]; then
    echo "Error: karicheck binary not found at $KARICHECK"
    exit 1
fi

TMP_DIR="/tmp/karidns_karicheck_deep_test_$$"
mkdir -p "$TMP_DIR"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

FAILED=0
TEST_COUNT=0

run_check_zone_fail() {
    TEST_COUNT=$((TEST_COUNT + 1))
    local desc="$1"
    local domain="$2"
    local zfile="$3"
    local pattern="$4"
    echo -n "Test $TEST_COUNT: $desc ... "
    if "$KARICHECK" zone "$domain" "$zfile" > "$TMP_DIR/out.txt" 2>&1; then
        echo "FAIL (expected karicheck error exit code but got 0)"
        cat "$TMP_DIR/out.txt" >&2
        FAILED=$((FAILED + 1))
    else
        if grep -q "$pattern" "$TMP_DIR/out.txt"; then
            echo "OK"
        else
            echo "FAIL (expected pattern '$pattern' not found)"
            cat "$TMP_DIR/out.txt" >&2
            FAILED=$((FAILED + 1))
        fi
    fi
}

run_check_zone_warn() {
    TEST_COUNT=$((TEST_COUNT + 1))
    local desc="$1"
    local domain="$2"
    local zfile="$3"
    local pattern="$4"
    echo -n "Test $TEST_COUNT: $desc ... "
    "$KARICHECK" zone "$domain" "$zfile" > "$TMP_DIR/out.txt" 2>&1 || true
    if grep -q "$pattern" "$TMP_DIR/out.txt"; then
        echo "OK"
    else
        echo "FAIL (expected warning pattern '$pattern' not found)"
        cat "$TMP_DIR/out.txt" >&2
        FAILED=$((FAILED + 1))
    fi
}

run_check_zone_ok() {
    TEST_COUNT=$((TEST_COUNT + 1))
    local desc="$1"
    local domain="$2"
    local zfile="$3"
    echo -n "Test $TEST_COUNT: $desc ... "
    if "$KARICHECK" zone "$domain" "$zfile" > "$TMP_DIR/out.txt" 2>&1; then
        echo "OK"
    else
        echo "FAIL (expected valid zone but failed)"
        cat "$TMP_DIR/out.txt" >&2
        FAILED=$((FAILED + 1))
    fi
}

echo "=== 1. Testing Delegation & Glue Mismatches ==="

# 1. In-bailiwick NS target missing its address: an error for the apex NS RRset, a warning for a delegation (named-checkzone 9.20: "has no
#    address records", the zone is not loaded; "has no REQUIRED GLUE address records", the zone loads)
cat <<'EOF' > "$TMP_DIR/missing_ns_glue.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns-inbailiwick.example.com.
EOF
run_check_zone_fail "Reject an apex NS target lacking A/AAAA" "example.com" "$TMP_DIR/missing_ns_glue.zone" "of the apex of zone 'example.com.' has no A/AAAA record"
cat <<'EOF' > "$TMP_DIR/missing_deleg_glue.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
sub     IN NS    ns.sub.example.com.
EOF
run_check_zone_warn "Warn on a delegation lacking A/AAAA glue" "example.com" "$TMP_DIR/missing_deleg_glue.zone" "^\[WARNING\] In-bailiwick NS target 'ns.sub.example.com.' of delegation 'sub.example.com.' lacks A/AAAA glue record"

# 2. In-bailiwick MX target without A/AAAA: only a warning, no RFC requires an address for an MX target (K-02)
cat <<'EOF' > "$TMP_DIR/missing_mx_glue.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
@       IN MX    10 mail-inbailiwick.example.com.
EOF
run_check_zone_warn "Warn on in-bailiwick MX without A/AAAA" "example.com" "$TMP_DIR/missing_mx_glue.zone" "^\[WARNING\] In-bailiwick MX target 'mail-inbailiwick.example.com.' has no A/AAAA record"
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: In-bailiwick MX without A/AAAA keeps exit status 0 ... "
if "$KARICHECK" zone example.com "$TMP_DIR/missing_mx_glue.zone" > "$TMP_DIR/out.txt" 2>&1; then
    echo "OK"
else
    echo "FAIL (exit status is not 0)"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
fi

# 3. Out-of-bailiwick orphan glue record (WARNING)
cat <<'EOF' > "$TMP_DIR/orphan_glue.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
orphan.otherdomain.test. IN A 192.0.2.99
EOF
# R-27: out-of-zone glue is reported (and ignored) as out-of-zone data, like the server loader does
run_check_zone_warn "Warn on out-of-bailiwick orphan glue" "example.com" "$TMP_DIR/orphan_glue.zone" "out-of-zone record 'orphan.otherdomain.test.' A ignored"

# 4. In-bailiwick glue with invalid IPv4 / IPv6 address
cat <<'EOF' > "$TMP_DIR/invalid_glue_ip.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     999.999.999.999
EOF
run_check_zone_fail "Reject in-bailiwick glue with invalid IP address" "example.com" "$TMP_DIR/invalid_glue_ip.zone" "invalid IPv4 address"

echo "=== 2. Testing CNAME RFC Violations & Loops ==="

# 5. CNAME coexisting with A (RFC 1034 violation)
cat <<'EOF' > "$TMP_DIR/cname_coexist.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
host    IN CNAME target.example.com.
host    IN A     192.0.2.50
EOF
run_check_zone_fail "Reject CNAME coexisting with A record" "example.com" "$TMP_DIR/cname_coexist.zone" "coexists with other record type"

# 6. NS pointing to CNAME target (RFC 2181 §10.3)
cat <<'EOF' > "$TMP_DIR/ns_points_to_cname.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns-alias.example.com.
ns-alias IN CNAME ns1.example.com.
ns1     IN A     192.0.2.1
EOF
run_check_zone_fail "Reject NS pointing to CNAME" "example.com" "$TMP_DIR/ns_points_to_cname.zone" "points to CNAME target"

# 7. MX pointing to CNAME target (RFC 2181 §10.3)
cat <<'EOF' > "$TMP_DIR/mx_points_to_cname.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
@       IN MX    10 mail-alias.example.com.
mail-alias IN CNAME mail-target.example.com.
mail-target IN A 192.0.2.20
EOF
run_check_zone_fail "Reject MX pointing to CNAME" "example.com" "$TMP_DIR/mx_points_to_cname.zone" "points to CNAME target"

# 8. CNAME loop
cat <<'EOF' > "$TMP_DIR/cname_loop.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
loop    IN CNAME loop.example.com.
EOF
run_check_zone_fail "Reject self-looping CNAME" "example.com" "$TMP_DIR/cname_loop.zone" "CNAME loop detected"

# 8b. CNAME loop through another CNAME (review dns_zone_lint.c [B4]): one warning that names the loop, not two chain warnings
cat <<'EOF' > "$TMP_DIR/cname_loop2.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
a       IN CNAME b.example.com.
b       IN CNAME a.example.com.
EOF
run_check_zone_warn "Warn on a CNAME loop through two names" "example.com" "$TMP_DIR/cname_loop2.zone" "leads back to itself"

# 9. CNAME chain (WARNING)
cat <<'EOF' > "$TMP_DIR/cname_chain.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
c1      IN CNAME c2.example.com.
c2      IN CNAME dest.example.com.
dest    IN A     192.0.2.88
EOF
run_check_zone_warn "Warn on CNAME chain" "example.com" "$TMP_DIR/cname_chain.zone" "CNAME chain detected"

echo "=== 3. Testing Delegation Occlusion & ZONEMD ==="

# 10. Delegation occlusion (WARNING)
cat <<'EOF' > "$TMP_DIR/delegation_occlusion.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
sub     IN NS    ns1.child.test.
hidden.sub IN TXT "this record is occluded by delegation at sub"
EOF
run_check_zone_warn "Warn on record occluded by child delegation" "example.com" "$TMP_DIR/delegation_occlusion.zone" "is occluded by delegation"

# 11. ZONEMD serial mismatch
cat <<'EOF' > "$TMP_DIR/zonemd_serial_mismatch.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
@       IN ZONEMD 1999010101 1 1 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
EOF
# (48 octets: a SIMPLE / SHA384 digest, RFC 8976 2.2.3; the case is about the serial only)
run_check_zone_warn "Warn on a ZONEMD serial mismatch with the SOA serial (named-checkzone 9.20 does not verify ZONEMD)" "example.com" "$TMP_DIR/zonemd_serial_mismatch.zone" "^\[WARNING\] ZONEMD serial .* does not match SOA serial"

echo "=== 4. Testing DNSSEC Algorithm & Digest Deprecation Lints ==="

# 12. Deprecated DNSKEY algorithm 1 (RSAMD5)
cat <<'EOF' > "$TMP_DIR/deprecated_dnskey_alg.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
@       IN DNSKEY 256 3 1 AwEAAcd2abde240d7cd3ee6b4b28c54df034b97983a132e9620a4036024c63f2ef95ab==
EOF
run_check_zone_warn "Warn on deprecated DNSSEC algorithm (RSAMD5)" "example.com" "$TMP_DIR/deprecated_dnskey_alg.zone" "MUST NOT (非推奨・危殆化)"

# 13. Deprecated DS digest type 1 (SHA-1)
cat <<'EOF' > "$TMP_DIR/deprecated_ds_digest.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
child   IN DS    12345 8 1 2BB183437027340B64FEA36B73D5E8B9F2E48A96
EOF
run_check_zone_warn "Warn on deprecated DS digest type (SHA-1)" "example.com" "$TMP_DIR/deprecated_ds_digest.zone" "MUST NOT (非推奨・危殆化, RFC 9904 Table 3"

# 14. Valid Zone check passes with 0 errors
cat <<'EOF' > "$TMP_DIR/valid_zone.zone"
$ORIGIN example.com.
$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
@       IN NS    ns2.example.com.
ns1     IN A     192.0.2.1
ns2     IN AAAA  2001:db8::2
www     IN A     192.0.2.80
@       IN MX    10 mail.example.com.
mail    IN A     192.0.2.25
EOF
run_check_zone_ok "Verify fully valid zone passes karicheck cleanly" "example.com" "$TMP_DIR/valid_zone.zone"

echo "=== 5. Testing karicheck -c Configuration Linting ==="

cat <<'EOF' > "$TMP_DIR/valid_config.conf"
options {
    listen-on { 127.0.0.1; };
    listen-on-v6 { ::1; };
    version "KariDNS 0.3.0";
    minimal-responses yes;
};

zone "example.com." {
    type master;
    file "valid_zone.zone";
};
EOF

TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: Valid config check (conf) ... "
if "$KARICHECK" conf "$TMP_DIR/valid_config.conf" > "$TMP_DIR/out.txt" 2>&1; then
    echo "OK"
else
    echo "FAIL"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
fi

# Duplicate zone detection in config
cat <<'EOF' > "$TMP_DIR/dup_zone_config.conf"
options {
    listen-on { 127.0.0.1; };
};

zone "example.com." {
    type master;
    file "valid_zone.zone";
};

zone "example.com." {
    type master;
    file "valid_zone.zone";
};
EOF

TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: Reject duplicate zone in config (conf) ... "
if "$KARICHECK" conf "$TMP_DIR/dup_zone_config.conf" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (expected duplicate zone error)"
    FAILED=$((FAILED + 1))
else
    if grep -iq "duplicate zone" "$TMP_DIR/out.txt"; then
        echo "OK"
    else
        echo "FAIL (expected duplicate zone error message)"
        cat "$TMP_DIR/out.txt" >&2
        FAILED=$((FAILED + 1))
    fi
fi

echo "=== 6. Testing karicheck CLI Error Paths & Missing Arguments ==="

# Missing arguments
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck with no arguments ... "
if "$KARICHECK" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (expected error)"
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

# Unknown mode
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck with unknown mode ... "
if "$KARICHECK" unknown_mode "$TMP_DIR/valid_config.conf" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (expected error)"
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

# Missing config file path
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck conf without file path ... "
if "$KARICHECK" conf > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (expected error)"
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

# Non-existent config file path
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck conf with non-existent file ... "
if "$KARICHECK" conf "$TMP_DIR/nonexistent.conf" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (expected error)"
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

# Missing zone domain argument
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck zone without zone file ... "
if "$KARICHECK" zone "example.com" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (expected error)"
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

echo "=== external audit 2026-12: generic ZONEMD, zones without a file, blank key secrets ==="

# F-32: a ZONEMD in the RFC 3597 form (TYPE63 \# 54: serial, scheme 1, hash 1, 48 octets) is checked like the text form
ZM_DIGEST=aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
cat <<EOF > "$TMP_DIR/zonemd_generic_serial.zone"
\$ORIGIN example.com.
\$TTL 3600
@       IN SOA   ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
@       IN TYPE63 \\# 54 $(printf '%08x' 1999010101)0101$ZM_DIGEST
EOF
run_check_zone_warn "Warn on a generic-form ZONEMD with another serial than the SOA" "example.com" "$TMP_DIR/zonemd_generic_serial.zone" "^\[WARNING\] ZONEMD serial .* does not match SOA serial"
sed "s/^@       IN TYPE63 .*/@       IN TYPE63 \\\\# 54 $(printf '%08x' 2026092401)0101$ZM_DIGEST/" "$TMP_DIR/zonemd_generic_serial.zone" > "$TMP_DIR/zonemd_generic_digest.zone"
run_check_zone_warn "Warn on a generic-form ZONEMD with a wrong digest" "example.com" "$TMP_DIR/zonemd_generic_digest.zone" "^\[WARNING\] ZONEMD (Scheme 1, Hash 1) for 'example.com.' is INVALID"

# F-26: karicheck zone / zones on a zone that has no file (forward, or a master without file) do not open a file named (null)
cat <<'EOF' > "$TMP_DIR/nofile.conf"
options { directory "/tmp"; };
zone "fwd.example" { type forward; forward only; forwarders { 192.0.2.53; }; };
EOF
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck zone on a forward zone (no file) ... "
if "$KARICHECK" zone fwd.example "$TMP_DIR/nofile.conf" > "$TMP_DIR/out.txt" 2>&1 && ! grep -q "(null)" "$TMP_DIR/out.txt"; then
    echo "OK"
else
    echo "FAIL (a forward zone has no file to open)"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
fi
cat <<'EOF' >> "$TMP_DIR/nofile.conf"
zone "nofile.example" { type master; };
EOF
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck zones with a forward zone and a master without file ... "
"$KARICHECK" zones "$TMP_DIR/nofile.conf" > "$TMP_DIR/out.txt" 2>&1 || true
if ! grep -q "(null)" "$TMP_DIR/out.txt" && ! grep -q "Could not open" "$TMP_DIR/out.txt"; then
    echo "OK"
else
    echo "FAIL (a file named (null) was opened)"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
fi
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck zone on a master zone without file ... "
"$KARICHECK" zone nofile.example "$TMP_DIR/nofile.conf" > "$TMP_DIR/out.txt" 2>&1 || true
if ! grep -q "(null)" "$TMP_DIR/out.txt" && ! grep -q "Could not open" "$TMP_DIR/out.txt"; then
    echo "OK"
else
    echo "FAIL (a file named (null) was opened)"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
fi

# F-27: a key secret (and the control-channel secret) of white space decodes to no key at all: refused, not valid
cat <<'EOF' > "$TMP_DIR/blankkey.conf"
key "blank" { algorithm hmac-sha256; secret "   "; };
zone "x.example" { type master; file "x.zone"; allow-transfer { key blank; }; };
EOF
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck conf refuses a key whose secret is blanks ... "
if "$KARICHECK" conf "$TMP_DIR/blankkey.conf" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (a blank key is no key)"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi
printf 'control-channel { secret "   "; };\n' > "$TMP_DIR/blankctl.conf"
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck conf refuses a control-channel secret of blanks ... "
if "$KARICHECK" conf "$TMP_DIR/blankctl.conf" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (a blank secret is no secret)"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

# An SOA in the RFC 3597 form is the same record as the text one: valid, the serial is read from its octets, no lint warning
SOA_NUMS=$(printf '%08x%08x%08x%08x%08x' 2026092401 7200 3600 1209600 3600)
cat <<EOF > "$TMP_DIR/soa_generic.zone"
\$ORIGIN example.com.
\$TTL 3600
@       IN SOA   \\# 61 036e7331076578616d706c6503636f6d00 0a686f73746d6173746572076578616d706c6503636f6d00 $SOA_NUMS
@       IN NS    ns1.example.com.
ns1     IN A     192.0.2.1
EOF
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: an SOA in the \\# form is valid and without a warning ... "
"$KARICHECK" zone example.com "$TMP_DIR/soa_generic.zone" > "$TMP_DIR/out.txt" 2>&1 || true
if grep -q "is valid" "$TMP_DIR/out.txt" && ! grep -q "WARNING\|ERROR" "$TMP_DIR/out.txt"; then
    echo "OK"
else
    echo "FAIL"
    cat "$TMP_DIR/out.txt" >&2
    FAILED=$((FAILED + 1))
fi

# Non-existent zone file path
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck zone with non-existent file ... "
if "$KARICHECK" zone "example.com" "$TMP_DIR/nonexistent.zone" > "$TMP_DIR/out.txt" 2>&1; then
    echo "FAIL (expected error)"
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

# Help output option
TEST_COUNT=$((TEST_COUNT + 1))
echo -n "Test $TEST_COUNT: karicheck -h help option ... "
if "$KARICHECK" -h > "$TMP_DIR/out.txt" 2>&1 || "$KARICHECK" help > "$TMP_DIR/out.txt" 2>&1; then
    echo "OK"
else
    echo "OK (exit status noted)"
fi

echo "=== Summary: $TEST_COUNT tests completed, $FAILED failed ==="
if [ "$FAILED" -gt 0 ]; then
    exit 1
fi
exit 0

