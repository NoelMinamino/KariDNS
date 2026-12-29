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
#   - the names of the key files (lower case, %XX) when -o has capital letters or special characters, and what a .key file may hold
#   - dsfromkey -f: a zone file is read as BIND reads it (quotes, parentheses, $INCLUDE, the order of the RRset)
# SKIP (exit 0) without dnssec-signzone / dnssec-keygen / dnssec-revoke; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the SKIP a failure.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen dnssec-revoke dnssec-settime dnssec-verify dnssec-dsfromkey; do command -v $t >/dev/null 2>&1 || skip "$t not installed"; done
TMP=$(mktemp -d /tmp/kz_keys_bind.XXXXXX) || exit 1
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
    dnssec-signzone -q -O full -o "$ZONE" -N keep -f $name.b -s $INC -e $EXP -j 0 $opts $z "$@" >$name.blog 2>&1; brc=$?
    "$SZ" sign -q -O full -o "$ZONE" -N keep -f $name.o -s $INC -e $EXP --now $NOW $opts $z "$@" >$name.olog 2>&1; orc=$?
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
# The names of the key files (BIND dns_name_tofilenametext()): a zone whose signatures are due is signed again with the files of its keys, without -S, with it, and with the keys named
IOLD=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 20*86400))'); EDUE=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 86400))')
keep_zone=$ZONE; i=0
for ZONE in EXAMPLE.com 'x+y.example' 'a\.b.example' '1a_-.Example' 'a\\b.example' '0/25.2.0.192.in-addr.arpa' 'a\032b.example' 'a b.example' 'a\(b\).example' 'a\@b\$.example' 'a\;b\"c.example'; do
    i=$((i + 1)); mkdir nb$i no$i
    nk=$(dnssec-keygen -q -a ED25519 -f KSK -K nb$i "$ZONE" 2>/dev/null); nz=$(dnssec-keygen -q -a ED25519 -K nb$i "$ZONE" 2>/dev/null)
    ok=$("$SZ" keygen -a ED25519 -f KSK -K no$i "$ZONE" 2>/dev/null); "$SZ" keygen -a ED25519 -K no$i "$ZONE" >/dev/null 2>&1
    [ "${nk%+*}" = "${ok%+*}" ] && pass "keygen $ZONE: the file name is BIND's (${ok%+*})" || fail "keygen $ZONE: the file name is $ok, BIND's $nk"
    for d in nb$i no$i; do
        { printf '%s\n' "$HEAD" | sed '/^\$ORIGIN/d; s/ns1 hm/ns1.test. hm.test./; s/NS ns1$/NS ns1.test./'; sed '/^;/d; s/^.* IN DNSKEY/@ 300 IN DNSKEY/' $d/*.key; } > $d.in
        dnssec-signzone -q -O full -o "$ZONE" -K $d -f $d.due -s $IOLD -e $EDUE -P $d.in >/dev/null 2>&1 || fail "$ZONE: BIND did not sign with the files of $d"
    done
    NOW=$(($(perl -e 'print time') + 2))
    for t in "none " "S -S" "S_x -S -x" "R -R"; do same n${i}_${t%% *} nb$i.due "-K nb$i ${t#* }"; same n${i}_ours_${t%% *} no$i.due "-K no$i ${t#* }"; done
    [ -f n${i}_S.o ] && [ "$(grep -c "RRSIG.* $EXP " n${i}_S.o)" = "$(grep -c " IN RRSIG" nb$i.due)" ] && pass "$ZONE: every signature is new" || fail "$ZONE: signatures of the input are left, or no output"
    same n${i}_named nb$i.due "-K nb$i" "$nk" "$nz"
done
# ... and those of the DS files: dsset-<zone>. and keyset-<zone>. (RFC 2317: 0/25.2.0.192.in-addr.arpa), written, read with -g for the delegations of the zone above, and with dsfromkey -s
words() { for wf in "$@"; do echo "$wf"; tr '\t' ' ' < "$wf" | tr -s ' ' | tr 'A-Z' 'a-z'; done; }
mkdir gb go gk; dnssec-keygen -q -a ED25519 -f KSK -K gk example.com >/dev/null 2>&1; dnssec-keygen -q -a ED25519 -K gk example.com >/dev/null 2>&1
printf '%s\n' "$HEAD" > g.zone; i=0
for ZONE in '0/25.example.com' 'x+y.example.com' 'A\.b.example.com' 'a\032b.example.com' 'a\(b.example.com' 'a\@b.example.com'; do
    i=$((i + 1)); mkdir gk$i; dnssec-keygen -q -a ED25519 -f KSK -K gk$i "$ZONE" >/dev/null 2>&1; dnssec-keygen -q -a ED25519 -K gk$i "$ZONE" >/dev/null 2>&1
    printf '$TTL 300\n@ IN SOA ns1.test. hm.test. 1 7200 3600 1209600 300\n@ IN NS ns1.test.\n' > g$i.zone; echo "${ZONE%.example.com} IN NS ns1.test." >> g.zone
    NOW=$(($(perl -e 'print time') + 2))
    dnssec-signzone -q -S -C -O full -K gk$i -d gb -o "$ZONE" -f g$i.b g$i.zone >/dev/null 2>&1 || fail "$ZONE: BIND did not sign"
    "$SZ" sign -q -S -C -O full -K gk$i -d go -o "$ZONE" --now $NOW -f g$i.o g$i.zone >g$i.log 2>&1 || fail "$ZONE cannot be signed: $(head -1 g$i.log)"
done
(cd gb && words *) > gb.words; (cd go && words *) > go.words
[ "$(ls gb | wc -l)" -eq 12 ] && cmp -s gb.words go.words && pass "the names and the text of the dsset- and keyset- files of $i zones are BIND's ($(ls gb | head -1) ...)" || { fail "the dsset- or keyset- files differ from BIND"; diff gb.words go.words | head -6; }
i=0
for ZONE in '0/25.example.com' 'x+y.example.com' 'A\.b.example.com' 'a\032b.example.com' 'a\(b.example.com' 'a\@b.example.com'; do
    i=$((i + 1)); [ "$(dnssec-dsfromkey -s -K gb "$ZONE" 2>&1)" = "$("$SZ" dsfromkey -s -K gb "$ZONE" 2>&1)" ] && pass "dsfromkey -s $ZONE: as BIND" || fail "dsfromkey -s $ZONE differs from BIND: $("$SZ" dsfromkey -s -K gb "$ZONE" 2>&1 | head -1)"
    dnssec-verify -o "$ZONE" g$i.b >/dev/null 2>&1; brc=$?; "$SZ" verify -q -o "$ZONE" g$i.b >/dev/null 2>&1; orc=$?
    [ $brc -eq 0 ] && [ $orc -eq 0 ] && pass "verify -o $ZONE" || fail "verify -o $ZONE: BIND exits $brc, we exit $orc"
done
ZONE=example.com; NOW=$(($(perl -e 'print time') + 2))
for f in dsset keyset; do
    [ $f = dsset ] || rm gb/dsset-*                     # (without a dsset- file the keyset- file is read)
    same g_$f g.zone "-S -g -K gk -d gb"
    [ "$(grep -c ' IN DS[[:space:]]' g_$f.o)" = 6 ] && pass "-g with $f- files: every delegation has its DS record" || fail "-g with $f- files: $(grep -c ' IN DS[[:space:]]' g_$f.o) DS records, 6 expected"
done
ZONE=$keep_zone
# The owner in a .key file is compared as a name, not as text; a .key file with words of one character is read whole
keyb=$(grep -v '^;' kd/$ZSK.key | sed 's/.*DNSKEY 256 3 15 //')
for f in upper escaped nodot words comment; do
    rm -rf kdf; cp -R kd2 kdf
    case $f in
        upper) echo "EXAMPLE.COM. IN DNSKEY 256 3 15 $keyb" ;;
        escaped) echo "\\101xample.com. IN DNSKEY 256 3 15 $keyb" ;;
        nodot) echo "example.com IN DNSKEY 256 3 15 $keyb" ;;
        words) echo "example.com. IN DNSKEY 256 3 15 $(echo "$keyb" | sed 's/./& /g')" ;;
        comment) echo "example.com. IN DNSKEY 256 3 15 $keyb ; \"x (" ;;
    esac > kdf/$ZSK.key
    same f_${f}_S z.plain "-S -K kdf"
    same f_${f} z.plain "-K kdf"
done

# One reader for every .key file: what BIND refuses is refused for a key of the directory (-S), a key of the zone, a key named and in dsfromkey; the exit status and the zone are compared
rm -rf kdg; mkdir kdg; cp kd/$KSK.* kd/$ZSK.* kdg/; dnssec-settime -K kdg -P now-1h -A now-1h $KSK >/dev/null 2>&1; dnssec-settime -K kdg -P now-1h -A now-1h $ZSK >/dev/null 2>&1
kskb=$(grep -v '^;' kd/$KSK.key | sed 's/.*DNSKEY 257 3 15 //'); zone $KSK $ZSK > z.two; NOW=$(($(perl -e 'print time') + 2)); nbad=0
for f in good other_zone blank_name lead_blank at quoted_name txt_first garbage_first ttl_2h ttl_1h30m ttl_2x ttl_big class1 pad_more pad_none pad_middle bits_left cut nul; do
    rm -rf kdf; cp -R kdg kdf
    case $f in
        good) echo "example.com. IN DNSKEY 257 3 15 $kskb" ;;
        other_zone) echo "other.test. IN DNSKEY 257 3 15 $kskb" ;;
        blank_name) echo " IN DNSKEY 257 3 15 $kskb" ;;
        lead_blank) echo "  example.com. IN DNSKEY 257 3 15 $kskb" ;;
        at) echo "@ IN DNSKEY 257 3 15 $kskb" ;;
        quoted_name) echo "\"example.com.\" IN DNSKEY 257 3 15 $kskb" ;;
        txt_first) printf 'example.com. IN TXT "x"\nexample.com. IN DNSKEY 257 3 15 %s\n' "$kskb" ;;
        garbage_first) printf 'hello world\nexample.com. IN DNSKEY 257 3 15 %s\n' "$kskb" ;;
        ttl_2h) echo "example.com. 2h IN DNSKEY 257 3 15 $kskb" ;;
        ttl_1h30m) echo "example.com. 1h30m IN DNSKEY 257 3 15 $kskb" ;;
        ttl_2x) echo "example.com. 2x IN DNSKEY 257 3 15 $kskb" ;;
        ttl_big) echo "example.com. 4294967296 IN DNSKEY 257 3 15 $kskb" ;;
        class1) echo "example.com. CLASS1 DNSKEY 257 3 15 $kskb" ;;
        pad_more) echo "example.com. IN DNSKEY 257 3 15 $kskb=" ;;
        pad_none) echo "example.com. IN DNSKEY 257 3 15 ${kskb%=}" ;;
        pad_middle) echo "example.com. IN DNSKEY 257 3 15 AAA= $kskb" ;;
        bits_left) echo "example.com. IN DNSKEY 257 3 15 $(echo "$kskb" | perl -pe 's/(.)=$/($1 =~ tr[A-Za-z0-9+\/][B-Za-z0-9+\/A]r) . "="/e')" ;;
        cut) echo "example.com. IN DNSKEY 257 3 15 $(echo "$kskb" | cut -c1-41)" ;;
        nul) printf 'example.com. IN DNSKEY 257 3 15 %s\000\n' "$kskb" ;;
    esac > kdf/$KSK.key
    for how in "S z.nokeys -S" "zonekey z.two " "named z.two  kdf/$KSK kdf/$ZSK"; do
        set -- $how; w=$1; z=$2; o=""; [ $w = S ] && { o=-S; shift; }; shift 2; rm -f kf.b kf.o
        dnssec-signzone -q -O full -o $ZONE -N keep -f kf.b -s $INC -e $EXP -j 0 $o -K $([ $w = named ] && echo . || echo kdf) $z "$@" >kf.blog 2>&1; brc=$?
        "$SZ" sign -q -O full -o $ZONE -N keep -f kf.o -s $INC -e $EXP --now $NOW $o -K $([ $w = named ] && echo . || echo kdf) $z "$@" >kf.olog 2>&1; orc=$?
        [ -f kf.b ] && grep -v '^;' kf.b > kf.bt || : > kf.bt; [ -f kf.o ] && grep -v '^;' kf.o > kf.ot || : > kf.ot
        { [ $brc -eq $orc ] && cmp -s kf.bt kf.ot; } || { nbad=$((nbad + 1)); fail ".key file $f, $w: BIND exits $brc, we exit $orc ($(grep -v '^Verif' kf.olog | head -1 | cut -c1-160))"; diff kf.bt kf.ot | head -4 | cut -c1-140; }
        [ $f = ttl_2h ] && [ $w = S ] && { [ "$(grep -c "^example.com.*[[:space:]]7200 IN DNSKEY" kf.o)" = 2 ] || fail ".key file with the TTL 2h: the DNSKEY RRset has not 7200"; }
    done
    dnssec-dsfromkey kdf/$KSK > ds.b 2>/dev/null; brc=$?; "$SZ" dsfromkey kdf/$KSK > ds.o 2>ds.oe; orc=$?
    { [ $brc -eq $orc ] && cmp -s ds.b ds.o; } || { nbad=$((nbad + 1)); fail "dsfromkey of a .key file $f: BIND exits $brc, we exit $orc ($(cat ds.o ds.oe | head -1 | cut -c1-120))"; }
done
[ $nbad -eq 0 ] && pass "19 forms of a .key file, as a key of the directory, of the zone, named and in dsfromkey: status and output are BIND's"

# dsfromkey -f reads the file as a zone (BIND loadset()): each zone file gives the DS records of dnssec-dsfromkey, in its order, or fails where it fails
B1=$(grep -v '^;' kd/$KSK.key | sed 's/.*DNSKEY //'); B2=$(grep -v '^;' kd/$KSK2.key | sed 's/.*DNSKEY //'); BZ="256 3 15 $keyb"
printf '@ IN TXT "in (cluded"\n@ IN DNSKEY %s\n' "$B1" > inc.keys
for c in pad_more pad_none key_cut txt_paren txt_first txt_semi txt_escape txt_many keyparens comment order twice blank origin generic include words other_zone quoted_key garbage unbalanced; do
    { printf '%s\n' "$HEAD"
      case $c in
          pad_more) printf '@ IN DNSKEY %s=\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
          pad_none) printf '@ IN DNSKEY %s\n@ IN DNSKEY %s\n' "${B1%=}" "$B2" ;;
          key_cut) printf '@ IN DNSKEY %s\n@ IN DNSKEY %s\n' "$(echo "$B1" | sed 's/.....$//')" "$B2" ;;
          txt_paren) printf '@ IN DNSKEY %s\n@ IN TXT "hello :("\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
          txt_first) printf '@ IN TXT "hello :("\n@ IN DNSKEY %s\n@ IN DNSKEY %s\n@ IN DNSKEY %s\n' "$B1" "$B2" "$BZ" ;;
          txt_semi) printf '@ IN DNSKEY %s\n@ IN TXT "v=DKIM1; (k=rsa; p="\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
          txt_escape) printf '@ IN DNSKEY %s\n@ IN TXT "a \\" ( b" c\\(d\\;e\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
          txt_many) printf '@ IN DNSKEY %s\n@ IN TXT (\n' "$B1"; perl -e 'print qq{ "(;"\n} x 400'; printf ')\n@ IN DNSKEY %s\n' "$B2" ;;
          keyparens) printf '@ IN DNSKEY ( %s ; (\n ) ; )\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
          comment) printf '@ IN DNSKEY %s ; KSK; alg = ED25519 ; "(\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
          order) printf '@ IN DNSKEY %s\n@ IN DNSKEY %s\n@ IN DNSKEY %s\n' "$BZ" "$B2" "$B1" ;;
          twice) printf '@ IN DNSKEY %s\n@ IN DNSKEY %s\n' "$B1" "$B1" ;;
          blank) printf '@ IN TXT "("\n\tIN DNSKEY %s\nwww IN A 192.0.2.1\n\tIN DNSKEY %s\n' "$B1" "$B2" ;;
          origin) printf '$ORIGIN com.\nexample IN DNSKEY %s\n$ORIGIN sub.example.com.\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
          generic) printf '@ IN TYPE48 \\# 4 0101030f\n@ IN DNSKEY %s\n' "$B1" ;;
          include) printf '$INCLUDE inc.keys\n@ IN DNSKEY %s\n' "$B2" ;;
          words) printf '@ IN DNSKEY %s\n@ IN DNSKEY 257 3 15 %s\n' "$B1" "$(echo "${B2#257 3 15 }" | sed 's/./& /g')" ;;
          other_zone) printf 'other.test. IN DNSKEY %s\n' "$B1" ;;
          quoted_key) printf '@ IN DNSKEY %s\n@ IN DNSKEY 257 3 15 "%s"\n' "$B1" "${B2#257 3 15 }" ;;
          garbage) printf '@ IN DNSKEY %s\nhello world\n' "$B1" ;;
          unbalanced) printf '@ IN DNSKEY %s\n@ IN TXT ( a\n@ IN DNSKEY %s\n' "$B1" "$B2" ;;
      esac; } > ds_$c.zone
    for o in "" "-A" "-a SHA-384 -a SHA-256" "-C -T 60"; do
        dnssec-dsfromkey $o -f ds_$c.zone $ZONE > ds.b 2>ds.be; brc=$?; "$SZ" dsfromkey $o -f ds_$c.zone $ZONE > ds.o 2>ds.oe; orc=$?
        if [ $brc -eq $orc ] && cmp -s ds.b ds.o; then pass "dsfromkey $o -f, $c: exit $brc, $(grep -c . ds.b) records, as BIND"
        else fail "dsfromkey $o -f, $c: BIND exits $brc, we exit $orc"; diff ds.b ds.o | head -4 | cut -c1-160; head -2 ds.oe; fi
    done
done
[ "$(dnssec-dsfromkey -f ds_txt_first.zone $ZONE | grep -c ' DS ')" = 2 ] || fail "dsfromkey: the test zones have no two DS records"
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone keys: revoked keys and the order of the keys are BIND's" || echo "[-] FAIL: karidns-signzone keys differ from BIND"
exit $FAILED
