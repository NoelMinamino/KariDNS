#!/bin/sh
# karicheck zone: two checks of dns_zone_lint.c that read the RR types of a zone wrongly (R3 PR3, review of 0.7):
#  1. a catalog zone whose version.<catalog> TXT is written in the RFC 3597 form (`\# 2 0132` is the TXT "2") has its version; `\# 2 0133` ("3") has not
#     (zone-parse-io#2: the check compared the first token of the text fields, `\#`, with "2")
#  2. the NSEC type bitmap check holds as many types as the owner has: an owner with 300 types, the last of them listed in its NSEC, is not reported as
#     "listed but not there" (H5-2: the types of an owner were cut at 256)
# No real names (.test).
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR/.." || exit 1
KC=${KC:-./karicheck}
[ -x "$KC" ] || { echo "SKIP: no $KC"; exit 0; }
W=$(mktemp -d "${TMPDIR:-/tmp}/kc_r3pr3.XXXXXX") || exit 1
trap 'rm -rf "$W"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
trap 'exit 129' HUP
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
pass() { echo "PASS: $*"; }

# 1. the catalog version
catzone() {   # catzone FILE 'version TXT RDATA'
    cat > "$1" <<EOT
\$ORIGIN cat.test.
\$TTL 300
@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
version IN TXT $2
EOT
}
printf 'zone "cat.test" { type master; file "%s/c.zone"; catalog-zone yes; };\n' "$W" > "$W/c.conf"
for tc in 'text|"2"|0' 'generic 2|\# 2 0132|0' 'generic 3|\# 2 0133|1' 'text 3|"3"|1'; do
    label=${tc%%|*}; rest=${tc#*|}; rdata=${rest%%|*}; want=${rest##*|}
    catzone "$W/c.zone" "$rdata"
    "$KC" zone cat.test "$W/c.conf" > "$W/c.out" 2>&1
    if grep -q "missing 'version.cat.test. TXT" "$W/c.out"; then got=1; else got=0; fi
    if [ "$got" = "$want" ]; then pass "catalog version ($label): missing=$got"; else fail "catalog version ($label): want missing=$want, got $got: $(cat "$W/c.out")"; fi
done

# 2. an owner with 300 types
{
    printf '$ORIGIN nt.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\n@ IN NSEC x.nt.test. NS SOA NSEC\nns1 IN A 192.0.2.1\n'
    printf 'ns1 IN NSEC x.nt.test. A NSEC\n'
    i=1000
    while [ "$i" -lt 1300 ]; do printf 'x IN TYPE%s \\# 0\n' "$i"; i=$((i + 1)); done
    printf 'x IN NSEC nt.test. TYPE1299 TYPE1000 NSEC\n'
} > "$W/nt.zone"
"$KC" zone nt.test "$W/nt.zone" > "$W/nt.out" 2>&1
grep -q "bitmap of the NSEC record at 'x.nt.test.'" "$W/nt.out" && pass "the 300 types of x are not all in its NSEC: a finding" || fail "no bitmap finding for x: $(cat "$W/nt.out")"
if grep -q "listed but not there" "$W/nt.out"; then fail "a type that x has is reported as listed but not there (types beyond the 256th are lost): $(grep 'listed but not' "$W/nt.out")"
else pass "TYPE1299, the 300th type of x, is known to the check"; fi

[ "$FAILED" = 0 ] && echo "run_karicheck_generic_catalog_nsec_test: all passed" || { echo "run_karicheck_generic_catalog_nsec_test: FAILED"; exit 1; }
