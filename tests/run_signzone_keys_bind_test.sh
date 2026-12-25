#!/bin/sh
# karidns-signzone against BIND 9.20 dnssec-signzone: revoked keys, and the order of the keys (the command line, the key directory).
#
# Ed25519 keys (the signatures are the same octets in both zones).  The zone text, with the header lines taken away, must be BIND's byte for byte:
#   - revoked keys (RFC 5011 section 2.1): the key file that dnssec-revoke wrote (flags 385, its own key tag), the key file of the key before it was revoked with and without
#     a Revoke time (-S makes the revoked DNSKEY), the zone that has the revoked DNSKEY and the zone that has the unrevoked one, with the file of the other.  BIND 9.20.30
#     signs the DNSKEY RRset with the key tag of the key file it was given, and so do we (a signature whose tag is that of no DNSKEY of the RRset is what BIND writes
#     when the zone and the key file disagree; the verifier of BIND and ours both say so: "revoked KSK is not self signed")
#   - the order of the RRSIG RRs of an RRset is the order of their RDATA (BIND keeps the RDATAs sorted), whatever the order of the keys on the command line is; the
#     key directory of -S is read in any order and gives the same zone and the same dsset- file
# SKIP (exit 0) without dnssec-signzone / dnssec-keygen / dnssec-revoke; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the SKIP a failure.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen dnssec-revoke dnssec-settime dnssec-verify; do command -v $t >/dev/null 2>&1 || skip "$t not installed"; done
TMP=$(mktemp -d /tmp/kz_keys_bind.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
cd "$TMP" || exit 1
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
ZONE=example.com
INC=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400))')
EXP=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 30*86400))')
mkdir kd
KSK=$(dnssec-keygen -q -a ED25519 -f KSK -K kd $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
ZSK=$(dnssec-keygen -q -a ED25519 -K kd $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
KSK2=$(dnssec-keygen -q -a ED25519 -f KSK -K kd $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
REV=$(dnssec-revoke -K kd $KSK 2>/dev/null | tail -1 | sed 's|.*/||') || skip "dnssec-revoke failed"
[ -f kd/$REV.key ] || skip "dnssec-revoke wrote no key file"
mkdir kd2; cp kd/$KSK.* kd/$KSK2.* kd/$ZSK.* kd2/
dnssec-settime -K kd2 -R now-1h $KSK >/dev/null 2>&1 || skip "dnssec-settime failed"
mkdir kd3; cp kd/$REV.* kd/$KSK2.* kd/$ZSK.* kd3/
mkdir kd4; cp kd/$KSK.* kd/$REV.* kd/$KSK2.* kd/$ZSK.* kd4/
NOW=$(($(perl -e 'print time') + 2))          # (the keys are published and active from the second they were made)
HEAD='$ORIGIN example.com.
$TTL 300
@ IN SOA ns1 hm 1 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1'
zone() { printf '%s\n' "$HEAD"; for k in "$@"; do sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' kd/$k.key | grep -v '^;'; done; }
zone $REV $KSK2 $ZSK > z.revoked          # the DNSKEY RRset has the revoked key
zone $KSK $KSK2 $ZSK > z.plain            # ... the unrevoked one
printf '%s\n' "$HEAD" > z.nokeys
n=0
same() {        # NAME ZONE OPTIONS KEYS...   (OPTIONS: one word list, may be empty)
    name=$1; z=$2; opts=$3; shift 3
    n=$((n + 1))
    dnssec-signzone -q -O full -o $ZONE -N keep -f $name.b -s $INC -e $EXP -j 0 $opts $z "$@" >$name.blog 2>&1; brc=$?
    "$SZ" sign -q -O full -o $ZONE -N keep -f $name.o -s $INC -e $EXP --now $NOW $opts $z "$@" >$name.olog 2>&1; orc=$?
    if [ $brc -ne $orc ]; then fail "$name: BIND exits $brc, we exit $orc ($(head -1 $name.blog) / $(head -1 $name.olog))"; return; fi
    if [ $brc -ne 0 ]; then
        [ "$(head -1 $name.blog | sed 's/^dnssec-signzone: //')" = "$(head -1 $name.olog | sed 's/^karidns-signzone: //')" ] && pass "$name: refused as BIND refuses it ($(head -1 $name.blog))" || fail "$name: the message differs: $(head -1 $name.blog) / $(head -1 $name.olog)"
        return
    fi
    grep -v '^;' $name.b > $name.b.t; grep -v '^;' $name.o > $name.o.t
    if cmp -s $name.b.t $name.o.t; then pass "$name: the zone is BIND's, byte for byte"; else fail "$name: the zone differs from BIND"; diff $name.b.t $name.o.t | head -6 | cut -c1-200; fi
}
same r1_revoked_file z.revoked "" kd/$REV kd/$KSK2 kd/$ZSK
same r1_revoked_file_order z.revoked "" kd/$ZSK kd/$REV kd/$KSK2
same r2_revoke_time_S z.nokeys "-S -K kd2"
same r3_revoked_file_S z.nokeys "-S -K kd3"
same r4_old_file_revoked_zone z.revoked "" kd/$KSK kd/$KSK2 kd/$ZSK
same r5_revoked_file_plain_zone z.plain "" kd/$REV kd/$KSK2 kd/$ZSK
same r6_both_files_S z.nokeys "-S -K kd4"
# the output of r2 signed again (its DNSKEY RRset has the revoked key)
cp r2_revoke_time_S.b b.r2.zone
same r7_resign_S b.r2.zone "-S -K kd2"
same r8_resign_S_revoked_files b.r2.zone "-S -K kd3"
# our zones are accepted by BIND's verifier (the revoked key signs the DNSKEY RRset only)
for f in r1_revoked_file.o r2_revoke_time_S.o r3_revoked_file_S.o; do
    if dnssec-verify -o $ZONE $f >v.log 2>&1; then pass "dnssec-verify accepts $f"; else fail "dnssec-verify rejects $f: $(grep -i 'revoked\|fail' v.log | head -2)"; fi
done
# the order of the keys: every permutation of three keys on the command line gives the zone BIND writes, and the key directory of -S in another order gives the same zone and dsset-
for perm in "$KSK $KSK2 $ZSK" "$ZSK $KSK2 $KSK" "$KSK2 $ZSK $KSK" "$ZSK $KSK $KSK2"; do
    set -- $perm
    same "order_$(echo $1 $2 $3 | sed 's/Kexample.com.+015+//g; s/ /_/g')" z.plain "" kd/$1 kd/$2 kd/$3
done
mkdir kda kdb
for i in 1 2 3 4 5; do dnssec-keygen -q -a ED25519 -f KSK -K kda -P now -A now $ZONE >/dev/null; done
for i in 1 2 3; do dnssec-keygen -q -a ED25519 -K kda -P now -A now $ZONE >/dev/null; done
dnssec-keygen -q -a ED448 -f KSK -K kda -P now -A now $ZONE >/dev/null
dnssec-keygen -q -a ED448 -K kda -P now -A now $ZONE >/dev/null
for f in kda/*; do cp "$f" kdb/; done                  # the same files, in another order in the directory (copied in reverse name order)
rm -rf kdb && mkdir kdb && ls -r kda | while read f; do cp kda/$f kdb/$f; done
printf '%s\n$TTL 300\nsub IN NS ns.sub\nns.sub IN A 192.0.2.5\n' "$HEAD" | grep -v '^\$ORIGIN example.com.$' | { printf '$ORIGIN example.com.\n'; cat; } > z.big
NOW=$(($(perl -e 'print time') + 2))
mkdir dsb dso dsb2 dso2
dnssec-signzone -q -S -K kda -d dsb -O full -o $ZONE -N keep -f big.b -s $INC -e $EXP -j 0 z.big >/dev/null 2>&1 || fail "BIND did not sign the key directory"
"$SZ" sign -q -S -K kda -d dso -O full -o $ZONE -N keep -f big.o -s $INC -e $EXP --now $NOW z.big >/dev/null 2>big.err || fail "we did not sign the key directory: $(head -1 big.err)"
"$SZ" sign -q -S -K kdb -d dso2 -O full -o $ZONE -N keep -f big.o2 -s $INC -e $EXP --now $NOW z.big >/dev/null 2>&1
grep -v '^;' big.b > big.b.t; grep -v '^;' big.o > big.o.t; grep -v '^;' big.o2 > big.o2.t
cmp -s big.b.t big.o.t && pass "-S -K (8 keys of 2 algorithms): the zone is BIND's, byte for byte" || { fail "-S -K: the zone differs from BIND"; diff big.b.t big.o.t | head -4 | cut -c1-160; }
cmp -s big.o.t big.o2.t && pass "-S -K: another order of the files in the key directory, the same zone" || fail "-S -K: the zone depends on the order of the key directory"
cmp -s dsb/dsset-$ZONE. dso/dsset-$ZONE. && pass "-S -K: the dsset- file is BIND's" || { fail "-S -K: the dsset- file differs from BIND"; diff dsb/dsset-$ZONE. dso/dsset-$ZONE. | head -4 | cut -c1-120; }
cmp -s dso/dsset-$ZONE. dso2/dsset-$ZONE. && pass "-S -K: the dsset- file does not depend on the order of the key directory" || fail "-S -K: the dsset- file depends on the order of the key directory"
# Where BIND main() reads the keys (loadzone(), then loadzonekeys() when no key is an argument or with -S, then loadexplicitkeys() of the
# arguments and of -k): a key named that cannot be read is fatal after the zone is read and after the keys of the zone have been read, so a
# zone that does not load or a DNSKEY BIND cannot read is what is said first, and with -S the warnings of the zone keys come before it.
# Every line of the messages is compared (the names of the programs taken away).
msgs() {        # NAME ZONE OPTIONS KEYS...
    name=$1; z=$2; opts=$3; shift 3
    dnssec-signzone -q -o $ZONE -N keep -f $name.b -s $INC -e $EXP -j 0 $opts $z "$@" >$name.blog 2>&1; brc=$?
    "$SZ" sign -q -o $ZONE -N keep -f $name.o -s $INC -e $EXP --now $NOW $opts $z "$@" >$name.olog 2>&1; orc=$?
    sed 's/^dnssec-signzone: //' $name.blog > $name.bm; sed 's/^karidns-signzone: //' $name.olog > $name.om
    if [ $brc -eq $orc ] && cmp -s $name.bm $name.om; then pass "$name: exit $brc, the messages of BIND in its order ($(tail -1 $name.bm))"
    else fail "$name: BIND exits $brc, we exit $orc"; diff $name.bm $name.om | head -6 | cut -c1-200; fi
}
{ zone $KSK $KSK2 $ZSK; printf '@ 3600 IN DNSKEY 256 3 15 AQID\n'; } > z.badkey    # an Ed25519 key of 3 octets: "public key is invalid"
mkdir kd5; cp kd/$KSK.* kd/$KSK2.* kd5/; cp kd/$ZSK.key kd5/                           # the ZSK of the zone without its private key
msgs o1_S_zonekey_then_missing z.badkey "-S -K kd" Kmissing
msgs o2_missing_before_zonekeys z.badkey "-K kd" Kmissing
msgs o3_k_only_zonekey_then_missing z.badkey "-K kd -k Kmissing"
msgs o4_S_k_zonekey_then_missing z.badkey "-S -K kd -k Kmissing"
msgs o5_S_warnings_then_missing z.plain "-S -K kd5" Kmissing $KSK
msgs o6_missing_second z.plain "-K kd" $KSK Kmissing
msgs o7_missing_ksk_second z.plain "-K kd -k $KSK -k Kmissing"
{ zone $KSK $KSK2 $ZSK; printf 'bad IN A 192.0.2\n'; } > z.badzone
for o in "-S -K kd" "-K kd"; do
    t=o8_zone_then_missing_$(echo $o | tr -d ' -')
    dnssec-signzone -q -o $ZONE -f $t.b $o z.badzone Kmissing >$t.blog 2>&1; brc=$?
    "$SZ" sign -q -o $ZONE -f $t.o $o z.badzone Kmissing >$t.olog 2>&1; orc=$?
    if [ $brc -eq $orc ] && grep -q "fatal: failed loading zone from 'z.badzone'" $t.blog && grep -q "fatal: failed loading zone from 'z.badzone': z.badzone:9: " $t.olog && ! grep -q Kmissing $t.olog
    then pass "$t: the zone that does not load is said first, as BIND says it"; else fail "$t: BIND exits $brc ($(tail -1 $t.blog)), we exit $orc ($(tail -1 $t.olog))"; fi
done
# -k keys only (no key argument): BIND reads the keys of the DNSKEY RRset that have a private key first, and they sign with the key named
same k1_ksk_only_zone_keys_sign z.plain "-K kd -k $KSK"
same k2_ksk_only_named_is_zone_key z.plain "-K kd -k $KSK2"
same k3_ksk_only_not_in_zone z.revoked "-K kd -k $KSK"
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone keys: revoked keys and the order of the keys are BIND's" || echo "[-] FAIL: karidns-signzone keys differ from BIND"
exit $FAILED
