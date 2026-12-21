#!/bin/sh
# ==============================================================================
# run_zone_private_alg_test.sh
#
# KEY / DNSKEY / CDNSKEY / RKEY / RRSIG / SIG records as BIND 9.20 loads them (key_25.c, rrsig_46.c, sig_24.c,
# rdata.c check_private()): the key or signature of algorithm 253 starts with an uncompressed domain name, of 254
# with a length octet and a BER encoded OID of that length (RFC 4034 appendix A.1.1); an empty key or signature,
# a KEY of no key with a key, an RKEY with flags are refused.  tests/zone_private_alg_cases.pl writes the zones and
# the verdicts measured with named-checkzone 9.20; karicheck zone (the shared zone parser) must give each one.
# When named-checkzone 9.20 is installed every zone is also checked with it (KARIDNS_REQUIRE_BIND_ORACLE=1: it
# must be installed).  karidns-signzone sign, which loads its input with the same parser, is checked on a few.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
KARICHECK="${KARICHECK:-$BASE_DIR/karicheck}"
SIGNZONE="${SIGNZONE:-$BASE_DIR/karidns-signzone}"
[ -x "$KARICHECK" ] || kari_make -C "$BASE_DIR" karicheck >/dev/null 2>&1
[ -x "$SIGNZONE" ] || kari_make -C "$BASE_DIR" karidns-signzone >/dev/null 2>&1
if ! command -v perl >/dev/null 2>&1; then echo "SKIP: perl is not installed"; exit 0; fi
if [ ! -x "$KARICHECK" ]; then echo "FAIL: $KARICHECK was not built"; exit 1; fi

TMP_DIR="$(mktemp -d /tmp/zone_private_alg.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
perl "$SCRIPT_DIR/zone_private_alg_cases.pl" "$TMP_DIR/z" || { echo "FAIL: the cases could not be written"; exit 1; }

ORACLE=""
if command -v named-checkzone >/dev/null 2>&1 && named-checkzone -v 2>&1 | grep -q '^9\.20\.'; then
    ORACLE="named-checkzone $(named-checkzone -v 2>&1)"
elif [ "${KARIDNS_REQUIRE_BIND_ORACLE:-0}" = 1 ]; then
    echo "FAIL: KARIDNS_REQUIRE_BIND_ORACLE=1 and named-checkzone 9.20 is not installed"; exit 1
fi

PASSED=0
FAILED=0
while read -r name want; do
    f="$TMP_DIR/z/$name.zone"
    "$KARICHECK" zone example "$f" > "$TMP_DIR/out" 2>&1
    rc=$?
    got=ERR; [ $rc -eq 0 ] && got=OK
    if [ "$got" != "$want" ]; then
        echo "FAIL [$name]: karicheck $got (exit $rc), BIND 9.20 $want"; tail -1 "$f" | sed 's/^/    zone: /'; head -3 "$TMP_DIR/out" | sed 's/^/    | /'
        FAILED=$((FAILED + 1)); continue
    fi
    if [ -n "$ORACLE" ]; then
        named-checkzone -i none example "$f" > "$TMP_DIR/bind" 2>&1
        brc=$?
        bgot=ERR; [ $brc -eq 0 ] && bgot=OK
        if [ "$bgot" != "$want" ]; then
            echo "FAIL [$name]: $ORACLE says $bgot, the case list $want"; sed 's/^/    | /' "$TMP_DIR/bind" | head -3
            FAILED=$((FAILED + 1)); continue
        fi
    fi
    PASSED=$((PASSED + 1))
done < "$TMP_DIR/z/MANIFEST"
[ -n "$ORACLE" ] && echo "compared with $ORACLE" || echo "SKIP: named-checkzone 9.20 not installed; only the measured verdicts are checked"

# the reasons name the rule (karicheck zone.syntax, the line of the record)
for spec in "dnskey_d_ptr_t:starts with a compressed name (RFC 4034 appendix A.1.1" "rrsig_o_msb_g:(PRIVATEOID) does not start with a length octet and a BER encoded OID" \
            "key_nokey_253_data_g:has a key field (BIND: extra input data)" "rrsig_empty_g:RRSIG has no signature" "rkey_flags_t:RKEY flags field is not 0" \
            "dnskey_empty_g:public key field is empty"; do
    name=${spec%%:*}; want=${spec#*:}
    "$KARICHECK" --json zone example "$TMP_DIR/z/$name.zone" > "$TMP_DIR/out" 2>&1
    if grep -qF -- "$want" "$TMP_DIR/out" && grep -q '"code": "zone.syntax"' "$TMP_DIR/out" && grep -q '"line": [56]' "$TMP_DIR/out"; then
        PASSED=$((PASSED + 1))
    else
        echo "FAIL [$name reason]: expected '$want' (zone.syntax, its line)"; sed 's/^/    | /' "$TMP_DIR/out" | head -12; FAILED=$((FAILED + 1))
    fi
done

# karidns-signzone reads its input with the same parser: a malformed private key stops it before any key is looked at
if [ -x "$SIGNZONE" ]; then
    for name in dnskey_d_badlbl_t dnskey_o_lead80_g rrsig_d_ptr_t; do
        "$SIGNZONE" sign -o example -f "$TMP_DIR/out.signed" "$TMP_DIR/z/$name.zone" > "$TMP_DIR/out" 2>&1
        rc=$?
        if [ $rc -eq 1 ] && grep -q "fatal: failed loading zone from '$TMP_DIR/z/$name.zone': $TMP_DIR/z/$name.zone:[56]: key or signature of algorithm 25[34]" "$TMP_DIR/out" && [ ! -e "$TMP_DIR/out.signed" ]; then
            PASSED=$((PASSED + 1))
        else
            echo "FAIL [signzone $name]: exit $rc"; sed 's/^/    | /' "$TMP_DIR/out" | head -5; FAILED=$((FAILED + 1))
        fi
    done
fi

echo "passed=$PASSED failed=$FAILED"
[ "$FAILED" -eq 0 ] || exit 1
echo "PASS: the key and signature records are loaded as BIND 9.20 loads them"
