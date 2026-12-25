#!/bin/sh
# karidns-signzone verify against BIND 9.20 dnssec-verify on mutants of a signed zone (the default of the verifier is BIND's; --strict adds the checks of the RFCs).
#
# A zone is signed by dnssec-signzone three ways (NSEC, NSEC3, NSEC3 with opt-out) with Ed25519 keys.  tests/signzone_verify_mutants.pl changes records of it (a wrong
# bitmap, an RRSIG over glue, a revoked key that signs, a ZONEMD with a wrong digest, flags of the NSEC3 records, TTLs, wildcard expansions ...) and signs what it changed
# again with openssl (no BIND, no KariDNS), so the signatures are good.  Every mutant is given to `dnssec-verify` and to `karidns-signzone verify`: the verdicts must be the same.
# The mutants that BIND accepts and the RFCs do not must be refused by `verify --strict`.
# SKIP (exit 0) when BIND's tools or an openssl that signs Ed25519 (pkeyutl -rawin) are not installed; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the SKIP a failure.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen dnssec-verify openssl perl; do
    command -v $t >/dev/null 2>&1 || skip "$t not installed"
done
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d /tmp/kz_verify_bind.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
cd "$TMP" || exit 1
openssl pkeyutl -help 2>&1 | grep -q rawin || skip "openssl pkeyutl has no -rawin"
ZONE=example.com
NOW=$(perl -e 'print time')
INC=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400))')
EXP=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 30*86400))')
K1=$(dnssec-keygen -q -a ED25519 -f KSK -K . $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
K2=$(dnssec-keygen -q -a ED25519 -K . $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
{ cat "$HERE/signzone/signzone_rich.zone"; for k in $K1 $K2; do sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' $k.key | grep -v '^;'; done; } > in.zone
for v in "nsec:" "nsec3:-3 -" "optout:-3 - -A"; do
    name=${v%%:*}; args=${v#*:}
    dnssec-signzone -q -o $ZONE -N keep -O full -f base.$name.out -s $INC -e $EXP -j 0 $args in.zone $K1 $K2 >/dev/null 2>&1 || { echo "[-] FAIL: dnssec-signzone ($name)"; exit 1; }
done
perl "$HERE/signzone_verify_mutants.pl" "$TMP" "$SZ" $INC $EXP $NOW
rc=$?
[ $rc -eq 0 ] && echo "[+] PASS: karidns-signzone verify decides as BIND dnssec-verify does on the mutants" || echo "[-] FAIL: karidns-signzone verify differs from BIND on a mutant"
exit $rc
