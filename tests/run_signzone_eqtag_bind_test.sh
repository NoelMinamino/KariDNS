#!/bin/sh
# karidns-signzone against BIND 9.20: two keys of a zone with the same algorithm and key tag.
#
# RFC 4034 appendix B: the key tag is a 16-bit checksum that helps to select a key, it does not name one; two keys of a zone have the same one by chance once in 65536 pairs.
# The keys are committed (tests/signzone/eqtag/README): pairs that collide as they are, and pairs where a key gets the key tag of the other one when it is revoked.
#
#   1. a zone signed for the first time: BIND's exit status, messages, zone (Ed25519: byte for byte) and dsset- file, with the keys named (BIND has one key of an algorithm and key
#      tag in its list: the last one named, with the role of the first), found in the key directory, -S, -x, -z, -P, -k, published only, revoked by a Revoke time
#   2. a signed zone signed again.  When every signature is due the zone is BIND's again.  When none is due every good signature is kept, each is found to be its key's: BIND 9.20
#      asks the first key of its list only, drops a good signature of the other key as one that "failed to verify" and signs once more with the first (one RRSIG more in every
#      run), and with one of the two keys named the zone is no longer complete.  This is an intended difference: ours is checked with dnssec-verify
#      With both keys named as key files, or one of them: a signature of the other one that is expired or due goes, as BIND's (it is no offline key's); an offline key with a key tag of its own
#      keeps its signatures; an RRset that has changed; with NSEC3 and with a ZONEMD.  One of the two withdrawn: no second signature of the key that stays (BIND: two); an old second one goes when
#      it is due; a KSK with the key tag of a withdrawn ZSK signs in its place, as BIND's.  Keys with key tags of their own and two signatures of an RRset: BIND's byte for byte
#   3. verify: the exit status and the text of dnssec-verify for every zone of 1 and 2 (dns_dnssec_selfsigns(): the KSK itself signs the DNSKEY RRset, not a key with its key tag)
#   4. --keys-fd (no BIND counterpart: a key is its text): both keys sign, in every mode; dnssec-verify accepts the zones
#   5. dsfromkey; keygen makes no key whose key tag a key of the directory has, as dnssec-keygen
# SKIP (exit 0) without the BIND tools; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the SKIP a failure.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen dnssec-settime dnssec-verify dnssec-dsfromkey; do command -v $t >/dev/null 2>&1 || skip "$t not installed"; done
T=$(pwd)/tests
TMP=$(mktemp -d "${TMPDIR:-/tmp}/kz_eqtag.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
cd "$TMP" || exit 1
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
ZONE=example.com
at() { perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + $ARGV[0]))' -- "$1"; }
INC=$(at -86400); EXP=$(at 2592000); INC2=$(at -43200); EXP2=$(at 3000000); INC0=$(at -864000); EXP0=$(at -3600)
cp -R "$T/signzone/eqtag/ed25519" k; cp -R "$T/signzone/eqtag/ecdsa" k13
chmod -R u+w k k13
mkdir x db do
CK=$(dnssec-keygen -q -a ED25519 -f KSK -K x $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
CZ=$(dnssec-keygen -q -a ED25519 -K x $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
# (the companions must not have a key tag of the vectors: 24635, 24636, 3008, 3136, 3007, 3135, 5471, 5599, nor get one; a clash is one in some thousand: twenty in a row are no chance)
tries=0
while ls x | grep -qE '\+(24635|24636|24763|24764|03008|03136|03007|03135|05471|05599|0326[345]|05727)\.' || [ "${CK##*+}" = "${CZ##*+}" ]; do
    tries=$((tries + 1)); [ $tries -le 20 ] || { echo "[-] FAIL: dnssec-keygen makes no keys with key tags of their own ($tries tries): '$CK' '$CZ'"; exit 1; }
    rm -f x/*; CK=$(dnssec-keygen -q -a ED25519 -f KSK -K x $ZONE); CZ=$(dnssec-keygen -q -a ED25519 -K x $ZONE)
done
NOW=$(($(perl -e 'print time') + 2))
HEAD='$ORIGIN example.com.
$TTL 300
@ IN SOA ns1 hm 1 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
www IN A 192.0.2.2'
stem() { ls $1/*.key | sed 's/\.key$//'; }
zone() { printf '%s\n' "$HEAD"; for f in "$@"; do sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' $f.key | grep -v '^;'; done; }
KA=$(stem k/kz/a) KB=$(stem k/kz/b) ZA=$(stem k/zz/a) ZB=$(stem k/zz/b) SA=$(stem k/kk/a) SB=$(stem k/kk/b) EA=$(stem k13/kz/a) EB=$(stem k13/kz/b)
zone > z.none; zone $KA $KB > z.kz; zone $ZA $ZB x/$CK > z.zz; zone $SA $SB x/$CZ > z.kk; zone $EA $EB > z.ec
body() { grep -v '^;' "$1"; }
# the lines that say why: without the names of the programs, and without the warnings that only one of the two has (ours: the file of a key tag is not the key of this DNSKEY, the advice of
# RFC 9276, the chain that is made again; BIND's: its loader names each expired signature)
said() { grep -v 'it is not the key of the DNSKEY of the zone\|^warning: .*RFC 9276\|^karidns-signzone: warning: .*RFC 9276\|of the input are made again\|signature has expired' $1 | sed 's/^dnssec-signzone: //; s/^karidns-signzone: //; s/^dnssec-verify: //'; }
run() {         # NAME ZONE INC EXP OPTIONS KEYS...   -> brc, orc
    name=$1; z=$2; i=$3; e=$4; opts=$5; shift 5
    rm -f db/* do/*
    dnssec-signzone -d db -O full -o $ZONE -N keep -f $name.b -s $i -e $e -j 0 $opts $z "$@" >$name.blog 2>&1; brc=$?
    "$SZ" sign -d do -O full -o $ZONE -N keep -f $name.o -s $i -e $e --now $NOW $opts $z "$@" >$name.olog 2>&1; orc=$?
}
WHY='^(fatal: No non-KSK DNSKEY found; supply a ZSK|No self-signed KSK DNSKEY found|Missing (ZSK|self-signed KSK) for algorithm |.*is not signed \(keys offline or inactive\?\))'
same() {        # the same arguments: all of it is BIND's (EC=1: the signatures of ECDSA are not deterministic, their octets are not compared; EC=2: and where BIND has two
                # signatures of one key over an RRset, one for each that it dropped, one is wanted of us)
    run "$@"
    if [ $brc -ne $orc ]; then fail "$name: BIND exits $brc, we exit $orc ($(said $name.blog | tail -2 | head -1) / $(said $name.olog | tail -2 | head -1))"; return; fi
    if [ $brc -ne 0 ]; then
        # (a failure counts as equal only when it is one that these zones and keys can have: exit 1 and one of BIND's reasons, not a full disk or a wrong call)
        [ $brc -eq 1 ] && said $name.blog | grep -qE "$WHY" || { fail "$name: exit $brc for a reason that is not expected: $(said $name.blog | tail -2 | tr '\n' ' ' | cut -c1-200)"; return; }
        said $name.blog | grep -v '^Fetching\|^dnssec-\|^karidns-' > 1; said $name.olog | grep -v '^Fetching' > 2
        cmp -s 1 2 && pass "$name: exit $brc as BIND, with its messages ($(head -1 1))" || { fail "$name: exit $brc, the messages differ"; diff 1 2 | head -6 | cut -c1-160; }
        return
    fi
    body $name.b > 1; body $name.o > 2
    if [ "${EC:-}" = 2 ]; then
        for f in b o; do perl "$T/signzone_flat.pl" $name.$f | perl -pe 's/^((?:\S+ ){3}RRSIG (?:\S+ ){7}\S+) .*/$1/' | sort > c_$f; done
        sort -u c_b > 1; cp c_o 2; cmp -s 1 2
    elif [ -n "${EC:-}" ]; then perl "$T/signzone_compare.pl" $name.b $name.o > cmp.log 2>&1; else cmp -s 1 2; fi && ok=1 || ok=0
    if [ $ok = 1 ]; then pass "$name: the zone is BIND's"; else fail "$name: the zone differs from BIND"; diff 1 2 | head -6 | cut -c1-160; fi
    cmp -s db/dsset-$ZONE. do/dsset-$ZONE. || { fail "$name: the dsset- file differs from BIND"; diff db/dsset-$ZONE. do/dsset-$ZONE. | cut -c1-120; }
}

echo "[1] a zone signed for the first time"
for o in "" -x -z -P; do
    s=${o#-}
    same kz_ab$s z.kz $INC $EXP "$o" $KA $KB
    same kz_ba$s z.kz $INC $EXP "$o" $KB $KA
    same zz_ab$s z.zz $INC $EXP "$o" $ZA $ZB x/$CK
    same zz_ba$s z.zz $INC $EXP "$o" $ZB $ZA x/$CK
    same kk_ab$s z.kk $INC $EXP "$o" $SA $SB x/$CZ
    same kk_ba$s z.kk $INC $EXP "$o" $SB x/$CZ $SA
    EC=1; same ec_ab$s z.ec $INC $EXP "$o" $EA $EB; same ec_ba$s z.ec $INC $EXP "$o" $EB $EA; EC=
done
same kk_k z.kk $INC $EXP "-k $SA -k $SB" x/$CZ
same kz_other_x z.kz $INC $EXP "-x -P" x/$CZ                    # keys of the zone that are only in the DNSKEY RRset: one of them is in BIND's list
same kz_other z.kz $INC $EXP "-P" x/$CZ x/$CK
for d in a b; do
    same kz_dir_$d z.kz $INC $EXP "-K k/kz/$d"
    same kz_S_$d z.kz $INC $EXP "-S -K k/kz/$d"
    same kz_S_P_$d z.kz $INC $EXP "-S -P -K k/kz/$d"
done
for o in "" "-x" "-z"; do
    s=$(echo $o | tr -d ' -')
    same S_kz_ab$s z.none $INC $EXP "-S $o -K k/kz/a" ../b/${KB##*/}
    same S_kz_ba$s z.none $INC $EXP "-S $o -K k/kz/b" ../a/${KA##*/}
done
same S_kz_both z.none $INC $EXP "-S -K k/kz/a" ../b/${KB##*/} ../a/${KA##*/}
for t in key private; do cp x/$CK.$t k/zz/a/; cp x/$CZ.$t k/kk/a/; cp x/$CK.$t k/rk/a/; cp x/$CZ.$t k/rk/a/; cp x/$CK.$t k/rz/a/; cp x/$CK.$t k/zrz/a/; done
same S_zz z.none $INC $EXP "-S -K k/zz/a" ../b/${ZB##*/}
same S_kk z.none $INC $EXP "-S -K k/kk/a" ../b/${SB##*/}
# published, not active
cp -R k/kz k/kzp; cp -R k/zz k/zzp
dnssec-settime -K k/kzp/a -A none ${KA##*/} >/dev/null 2>&1 || fail "dnssec-settime failed"
dnssec-settime -K k/zzp/a -A none ${ZA##*/} >/dev/null 2>&1 || fail "dnssec-settime failed"
same S_kz_published z.none $INC $EXP "-S -P -K k/kzp/a" ../b/${KB##*/}
same S_zz_published z.none $INC $EXP "-S -K k/zzp/a" ../b/${ZB##*/}
# a key that gets the key tag of the other one because it is revoked (RFC 5011 section 2.1)
for c in rk rz zrz; do
    R=$(ls k/$c/a/*.key | grep -v "$CK\|$CZ" | sed 's/\.key$//; s|.*/||')
    dnssec-settime -K k/$c/a -R now-1h $R >/dev/null 2>&1 || fail "dnssec-settime failed"
    cp k/$c/b/* k/$c/a/
    same S_$c z.none $INC $EXP "-S -K k/$c/a"
    same S_${c}_G z.none $INC $EXP "-S -G cdnskey,cds:sha-256,cds:sha-384 -K k/$c/a"
done

# the role of the key of the zone (or of the key directory) stays, whatever role a key named before had; also with another ZSK in the zone, and with NSEC3 and a ZONEMD
zone $KA $KB x/$CZ > z.kzz
{ cat z.kz; echo '@ IN ZONEMD 1 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; } > z.kzm
# the KSK named after the ZSK has its place, a zone-signing one, also when the DNSKEY RRset has the DNSKEY of the KSK only: with -x it signs the DNSKEY RRset
zone $KA x/$CZ > z.ka; mkdir k/cz; cp x/$CZ.* k/cz/
for m in "" -x -z; do
    same place${m#-}_ba z.ka $INC $EXP "$m" $KB $KA x/$CZ; same place${m#-}_ab z.ka $INC $EXP "$m -P" $KA $KB x/$CZ
    same placeS${m#-}_ba z.none $INC $EXP "-S $m -K k/cz" ../kz/b/${KB##*/} ../kz/a/${KA##*/}; same placeS${m#-}_ab z.none $INC $EXP "-S $m -P -K k/cz" ../kz/a/${KA##*/} ../kz/b/${KB##*/}
done
mkdir k/kzz; for d in a b; do cp -R k/kz/$d k/kzz/$d; cp x/$CZ.* k/kzz/$d/; done
for o in "" "-P"; do
    for m in "" -x -z; do
        s=$(echo "$m$o" | tr -d ' -')
        same role_b$s z.kz $INC $EXP "-S $m $o -K k/kz/b" ../a/${KA##*/} ../b/${KB##*/}
        same role_a$s z.kz $INC $EXP "-S $m $o -K k/kz/a" ../b/${KB##*/} ../a/${KA##*/}
        same role_zsk_b$s z.kzz $INC $EXP "-S $m $o -K k/kzz/b" ../a/${KA##*/} ../b/${KB##*/}
        same role_zsk_a$s z.kzz $INC $EXP "-S $m $o -K k/kzz/a" ../b/${KB##*/} ../a/${KA##*/}
        same role_k$s z.kzz $INC $EXP "-S $m $o -K k/kzz/b -k ../b/${KB##*/}" ../a/${KA##*/}
        same role_dirk$s z.kzz $INC $EXP "$m $o -K k/kzz/b -k ../a/${KA##*/} -k ../b/${KB##*/}"
    done
    s=$(echo "$o" | tr -d ' -')
    same role_n3$s z.kzz $INC $EXP "-S $o -3 abcd -K k/kzz/b" ../a/${KA##*/} ../b/${KB##*/}
    for n in "-3 -" "-3 abcd -H 2 -A"; do
        q=$(echo "$n" | tr -d ' -')
        same n3_kz$q$s z.kz $INC $EXP "$o $n" $KA $KB; same n3_kz_ba$q$s z.kz $INC $EXP "$o $n" $KB $KA
        same n3_zz$q$s z.zz $INC $EXP "$o $n" $ZA $ZB x/$CK; same n3_kk$q$s z.kk $INC $EXP "$o $n" $SA $SB x/$CZ
        same n3_S_kz$q$s z.none $INC $EXP "-S $o $n -K k/kz/a" ../b/${KB##*/}
    done
    same zonemd_kz$s z.kzm $INC $EXP "$o" $KA $KB; same zonemd_n3$s z.kzm $INC $EXP "$o -3 -" $KB $KA
    same zonemd_S$s z.kzm $INC $EXP "-S $o -K k/kz/b" ../a/${KA##*/} ../b/${KB##*/}
done

echo "[2] signed again"
tags() { perl "$T/signzone_flat.pl" $1 | grep -c "^$ZONE. .* RRSIG DNSKEY "; }
again() {       # NAME OF THE SIGNED ZONE, OPTIONS KEYS...
    from=$1; o=$2; shift 2
    [ -f $from.o ] || { fail "$from: no signed zone"; return; }
    cp $from.o $from.in
    run ${from}_due $from.in $INC2 $EXP2 "-i 9000000 $o" "$@"
    if [ $brc -eq 0 ]; then same ${from}_due $from.in $INC2 $EXP2 "-i 9000000 $o" "$@"
    elif [ $orc -eq 0 ] && dnssec-verify -o $ZONE ${from}_due.o >1 2>&1; then pass "${from}_due: BIND cannot sign its own zone again ($(grep fatal ${from}_due.blog | head -1 | cut -d: -f3-)), we can"
    else fail "${from}_due: we exit $orc: $(tail -1 ${from}_due.olog)"; fi
    run ${from}_again $from.in $INC2 $EXP2 "$o" "$@"
    body $from.o > 1; body ${from}_again.o > 2
    if [ $orc -eq 0 ] && cmp -s 1 2; then pass "${from}_again: every good signature is kept (DNSKEY RRset: we have $(tags ${from}_again.o), BIND $([ $brc -eq 0 ] && tags ${from}_again.b || echo none))"
    else fail "${from}_again: exit $orc, the zone has changed"; diff 1 2 | head -4 | cut -c1-160; fi
}
again S_kz_ab "-S -K k/kz/a" ../b/${KB##*/}
again S_zz "-S -K k/zz/a" ../b/${ZB##*/}
again S_kk "-S -K k/kk/a" ../b/${SB##*/}
for c in rk rz zrz; do again S_$c "-S -K k/$c/a"; done
# signed by both, and one of the two is named: its own signatures are kept, and so are those of the other key of the zone, whose private key is not there
one() {         # NAME OPTIONS KEYS...
    n1=$1; o=$2; shift 2
    run $n1 S_kz_ab.in $INC2 $EXP2 "$o" "$@"
    dnssec-verify -o $ZONE $n1.b >1 2>&1; vb=$?
    if [ $orc -eq 0 ] && dnssec-verify -o $ZONE $n1.o >2 2>&1; then pass "$n1: dnssec-verify accepts our zone (BIND's: exit $vb)"; else fail "$n1: exit $orc, dnssec-verify: $(head -1 2)"; fi
}
one one_a "-P" $KA
one one_b "-P" $KB
one one_dir_a "-P -K k/kz/a"
one one_dir_b "-P -K k/kz/b"
one one_dir_R "-P -R -K k/kz/a"

# Both keys sign first (-S: the one of the key directory and the one named); then the zone is signed again with key files.  BIND has one key of the two in its list, and the signature of the
# other one that is expired or due goes for a new one of that key: so must ours
both() {        # NAME ZONE INC EXP OPTIONS DIRECTORY KEY: the zone signed by both keys (its check may fail, as when no key has the role to sign an RRset: -P)
    "$SZ" sign -q -d do -O full -o $ZONE -N keep -P -S -f $1.in -s $3 -e $4 --now $(($NOW - 3 * 86400)) $5 -K $6 $2 "$7" >both.log 2>&1 || fail "$1: the first signing: $(tail -1 both.log)"
}
mkdir x2 x13
CE=$(dnssec-keygen -q -a ECDSAP256SHA256 -K x13 $ZONE); tries=0
while [ -z "$CE" ] || ls x13 | grep -qE '\+(13836|13964|13708)\.'; do
    tries=$((tries + 1)); [ $tries -le 20 ] || { fail "dnssec-keygen makes no ECDSA key with a key tag of its own ($tries tries)"; exit 1; }
    rm -f x13/*; CE=$(dnssec-keygen -q -a ECDSAP256SHA256 -K x13 $ZONE)
done
cp k13/kz/a/* x13/$CE.* x2/ && zone $EA $EB x13/$CE > z.ecz
for c in kz zz kk ec; do
    case $c in
        kz) A=$KA; B=$KB; C=x/$CZ; D=k/kzz/a; R=../../kz/b; zf=z.kzz ;;
        zz) A=$ZA; B=$ZB; C=x/$CK; D=k/zz/a; R=../b; zf=z.zz ;;
        kk) A=$SA; B=$SB; C=x/$CZ; D=k/kk/a; R=../b; zf=z.kk ;;
        ec) A=$EA; B=$EB; C=x13/$CE; D=x2; R=../k13/kz/b; zf=z.ecz; EC=2 ;;
    esac
    for n in "" n3 zmd; do
        [ "$n" = zmd ] && { [ $c = ec ] && continue; { cat $zf; tail -1 z.kzm; } > z.m; zf=z.m; }
        both ${c}_old$n $zf $INC0 $EXP0 "$([ "$n" = n3 ] && echo "-3 abcd")" $D $R/${B##*/}
        both ${c}_due$n $zf $INC $EXP "$([ "$n" = n3 ] && echo "-3 abcd")" $D $R/${B##*/}
        for w in old due; do
            iv="-i 1"; [ $w = due ] && iv="-i 9000000"
            for m in "" -x -z; do
                [ -n "$n" ] && [ -n "$m" ] && continue
                s=${c}_$w$n${m#-}
                same ${s}_ab ${c}_$w$n.in $INC2 $EXP2 "$iv $m" $A $B $C
                same ${s}_ba ${c}_$w$n.in $INC2 $EXP2 "$iv $m" $B $A $C
                same ${s}_a ${c}_$w$n.in $INC2 $EXP2 "$iv $m -P" $A $C
                same ${s}_b ${c}_$w$n.in $INC2 $EXP2 "$iv $m -P" $B $C
                same ${s}_k ${c}_$w$n.in $INC2 $EXP2 "$iv $m -P -k $A" $B $C
                same ${s}_dir ${c}_$w$n.in $INC2 $EXP2 "$iv $m -P -K $D"
                same ${s}_Q ${c}_$w$n.in $INC2 $EXP2 "$iv $m -P -Q -R" $B $C
                [ $c = zz ] && same ${s}_S ${c}_$w$n.in $INC2 $EXP2 "$iv $m -S -K $D" $R/${B##*/}
                # the offline key has a key tag of its own: its signatures stay whatever they are
                same ${s}_offline ${c}_$w$n.in $INC2 $EXP2 "$iv $m -P" $A $B
            done
        done
        # one RRset has changed: its signatures are BIND's; of the rest, those that are good are kept (the intended difference)
        sed 's/192\.0\.2\.2$/192.0.2.77/' ${c}_due$n.in > ${c}_chg$n.in
        grep -q '192\.0\.2\.77$' ${c}_chg$n.in || fail "${c}_chg$n: the zone was not changed"
        for q in "$A $B $C" "$B $A $C" "$A $C" "$B $C"; do
            run ${c}_chg$n ${c}_chg$n.in $INC2 $EXP2 "-i 1 -P" $q
            for f in b o; do perl "$T/signzone_flat.pl" ${c}_chg$n.$f | grep "^www.$ZONE. .* RRSIG A " | if [ -n "${EC:-}" ]; then cut -d' ' -f1-12 | { [ $f = b ] && sort -u || sort; }; else sort; fi > c_$f; done
            [ $brc -eq 0 ] && [ $orc -eq 0 ] && [ -s c_b ] && cmp -s c_b c_o && pass "${c}_chg$n: the signatures of the RRset that has changed are BIND's ($(wc -l < c_b | tr -d ' '))" || { fail "${c}_chg$n: exit $brc and $orc, the signatures of the changed RRset differ"; diff c_b c_o | cut -c1-160; }
        done
    done
    EC=
done
# one of the two is withdrawn, its DNSKEY and its key: the other one has one signature per RRset, now and after each signing with all due
twice() { perl "$T/signzone_flat.pl" $1 | awk '$4 == "RRSIG" { n[$1 " " $5 " " $6 " " $11]++ } END { m = 0; for (i in n) if (n[i] > m) m = n[i]; print m }'; }
recs() { for f in "$@"; do fl=$(awk '/DNSKEY/ && !/^;/ { print $4 }' $f.key); printf '%s 1 1 %s\n' $fl "$(wc -c < $f.private | tr -d ' ')"; cat $f.private; echo; done; }
b64() { awk '/DNSKEY/ && !/^;/ { print substr($7, 1, 40) }' $1.key; }
for c in kz zz ec; do
    case $c in kz) A=$KA; B=$KB; C=x/$CZ; zf=z.kzz; o=-z;; zz) A=$ZA; B=$ZB; C=x/$CK; zf=z.zz; o=;; ec) A=$EA; B=$EB; C=x13/$CE; zf=z.ecz; o=-z;; esac
    recs $A $B $C > recs
    "$SZ" sign -q -d do -O full -o $ZONE -N keep -f wd.0 -s $INC -e $EXP --now $NOW $o --keys-fd 3 $zf 3<recs >wd.log 2>&1 || fail "withdrawn $c: the first signing: $(tail -1 wd.log)"
    for stays in $A $B; do
        [ $stays = $A ] && gone=$B || gone=$A
        for how in --keys-fd files; do
            grep -vF "$(b64 $gone)" wd.0 > wd.in
            [ $(($(wc -l < wd.0) - $(wc -l < wd.in))) = 1 ] || fail "withdrawn $c: the DNSKEY was not taken out"
            res=
            for iv in 1 9000000 9000000 1; do
                if [ $how = files ]; then "$SZ" sign -q -d do -O full -o $ZONE -N keep -f wd.o -s $INC2 -e $EXP2 --now $NOW $o -i $iv wd.in $stays $C >wd.log 2>&1; rc=$?
                else recs $stays $C > recs; "$SZ" sign -q -d do -O full -o $ZONE -N keep -f wd.o -s $INC2 -e $EXP2 --now $NOW $o -i $iv --keys-fd 3 wd.in 3<recs >wd.log 2>&1; rc=$?; fi
                [ $rc -eq 0 ] || fail "withdrawn $c $how: exit $rc: $(tail -1 wd.log)"
                dnssec-verify $o -o $ZONE wd.o >1 2>&1 || fail "withdrawn $c $how: dnssec-verify: $(head -1 1)"
                res="$res$(twice wd.o)"; cp wd.o wd.in
            done
            [ $how = files ] && { grep -vF "$(b64 $gone)" wd.0 > wd.b0; dnssec-signzone -O full -o $ZONE -N keep -P -f wd.b -s $INC2 -e $EXP2 -j 0 $o -i 1 wd.b0 $stays $C >/dev/null 2>&1; }
            [ "$res" = 1111 ] && pass "withdrawn $c $how: the key that stays has one signature per RRset$([ $how = files ] && echo " (BIND: up to $(twice wd.b))")" || fail "withdrawn $c $how: up to $res signatures of a key over an RRset in the four runs"
        done
    done
    # a zone in which the key has two signatures (what BIND, or a version before, made of the withdrawn key): both stay while they are good; one that is due goes with --keys-fd, when both are due one
    # new one takes their place
    "$SZ" sign -q -d do -O full -o $ZONE -N keep -f - -s $INC -e $EXP --now $NOW $o --no-reuse wd.o $stays $C 2>/dev/null | grep ' RRSIG' > wd.sig
    cat wd.o wd.sig > wd.in; d=$(twice wd.in); recs $stays $C > recs; res=
    for how in "1 files" "1 --keys-fd" "2650000 --keys-fd" "9000000 files" "9000000 --keys-fd"; do
        iv=${how% *}
        if [ ${how#* } = files ]; then "$SZ" sign -q -d do -O full -o $ZONE -N keep -f wd.o2 -s $INC2 -e $EXP2 --now $NOW $o -i $iv wd.in $stays $C >wd.log 2>&1 || fail "two signatures $c $how: $(tail -1 wd.log)"
        else "$SZ" sign -q -d do -O full -o $ZONE -N keep -f wd.o2 -s $INC2 -e $EXP2 --now $NOW $o -i $iv --keys-fd 3 wd.in 3<recs >wd.log 2>&1 || fail "two signatures $c $how: $(tail -1 wd.log)"; fi
        res="$res$(twice wd.o2)"; dnssec-verify $o -o $ZONE wd.o2 >1 2>&1 || fail "two signatures $c $how: dnssec-verify: $(head -1 1)"
    done
    [ "$d$res" = 222111 ] && pass "withdrawn $c: two good signatures of a key stay, and one goes when it is due" || fail "withdrawn $c: $d signatures of a key in, $res out (good: files, --keys-fd; one due; both due: files, --keys-fd), not 22 1 11"
done
# a ZSK is withdrawn, or published only, that has the key tag of the KSK; there is another ZSK, -x: the KSK makes the ZSK's signatures again, with key files as BIND, with --keys-fd as with key files
recs $KA $KB x/$CZ > recs
"$SZ" sign -q -x -d do -O full -o $ZONE -N keep -f wx.0 -s $INC -e $EXP --now $NOW --keys-fd 3 z.kzz 3<recs >wd.log 2>&1 || fail "KSK and withdrawn ZSK: the first signing: $(tail -1 wd.log)"
recs $KA x/$CZ > recs
for how in withdrawn published; do
    if [ $how = withdrawn ]; then grep -vF "$(b64 $KB)" wx.0 > wx.in; l="1 9000000"; else cp wx.0 wx.in; l=9000000; fi
    for iv in $l; do
        same wx_${how}_$iv wx.in $INC2 $EXP2 "-x -R -i $iv" $KA x/$CZ
        "$SZ" sign -q -x -R -d do -O full -o $ZONE -N keep -f wx.fd -s $INC2 -e $EXP2 --now $NOW -i $iv --keys-fd 3 wx.in 3<recs >wd.log 2>&1
        body wx_${how}_$iv.o > 1; body wx.fd > 2; cmp -s 1 2 && dnssec-verify -x -o $ZONE wx.fd >3 2>&1 && pass "ZSK $how -i $iv: --keys-fd makes the zone of the key files" || fail "ZSK $how -i $iv, --keys-fd: $(tail -1 wd.log) $(diff 1 2 | head -2 | cut -c1-120)"
    done
done

# keys with key tags of their own that have two signatures of an RRset: the zone is BIND's byte for byte, whether none, one or both are due
zone x/$CK x/$CZ > z.own
dnssec-signzone -P -O full -d db -o $ZONE -f own.1 -s $INC -e $(at 2592000) z.own x/$CK x/$CZ >/dev/null 2>&1; dnssec-signzone -P -O full -d db -o $ZONE -f own.2 -s $INC -e $(at 2700000) z.own x/$CK x/$CZ >/dev/null 2>&1
{ cat own.1; grep 'RRSIG' own.2 | grep -v '^;'; } > own.in; [ "$(twice own.in)" = 2 ] || fail "own key tags: the zone has not two signatures of a key"
for iv in 1 2650000 9000000; do
    for m in "" -x -z "-Q -R"; do
        s=$iv$(echo $m | tr -d ' -')
        same own_$s own.in $INC2 $EXP2 "-i $iv $m" x/$CK x/$CZ; same own_ksk_$s own.in $INC2 $EXP2 "-i $iv $m -P" x/$CK; same own_zsk_$s own.in $INC2 $EXP2 "-i $iv $m -P" x/$CZ
        same own_S_$s own.in $INC2 $EXP2 "-i $iv $m -S -K x"
    done
    sed 's/192\.0\.2\.2$/192.0.2.77/' own.in > own.chg; same own_chg_$iv own.chg $INC2 $EXP2 "-i $iv" x/$CK x/$CZ
done
# --zonemd with two such keys: the digest is made over the signatures of both, and is still right when the zone is signed again
for c in kz ec; do
    case $c in kz) recs $KA $KB x/$CZ > recs; zf=z.kzz;; ec) recs $EA $EB > recs; zf=z.ec;; esac
    cp $zf zmd.in; ok=1
    for iv in 1 1 9000000; do
        for n in "" "-3 -"; do
            [ $iv = 1 ] && [ -n "$n" ] && continue
            u=; [ -n "$n" ] && u=-u
            "$SZ" sign -q -d do -O full -o $ZONE -N keep -f zmd.o -s $INC -e $EXP --now $NOW -i $iv $u $n --zonemd sha384 --keys-fd 3 zmd.in 3<recs >zmd.log 2>&1 && dnssec-verify -o $ZONE zmd.o >1 2>&1 && "$SZ" verify --strict -o $ZONE zmd.o >>1 2>&1 && grep -q 'ZONEMD' zmd.o || { ok=0; fail "--zonemd $c -i $iv $n: $(tail -1 zmd.log) / $(head -1 1)"; }
        done
        cp zmd.o zmd.in
    done
    [ $ok = 1 ] && pass "--zonemd $c: signed and signed again (NSEC, NSEC3), dnssec-verify and verify --strict accept the zone and its digest"
done

echo "[3] verify"

# Every zone of 1 and 2 is verified once: many are written more than once (ours is BIND's, byte for byte, in most of 1 and 2), and a verifier reads no comment, so two files
# that differ in comment lines only (or not at all) are one zone.  (973 files and 300 zones; verifying each file took 3 of the 4 minutes of this test)
perl -MDigest::MD5 -e 'for my $f (@ARGV) { open(my $h, "<", $f) or die "$f: $!\n"; my $d = Digest::MD5->new; while (<$h>) { $d->add($_) unless /^;/ } print "$f\n" unless $seen{$d->hexdigest}++ }' *.b *.o > zones || fail "verify: the list of the zones"
[ -s zones ] || fail "verify: no zone"
n=0; bad=0
for f in $(cat zones); do
    for o in "" -x -z; do
        dnssec-verify $o -o $ZONE $f >v1 2>&1; b=$?
        "$SZ" verify $o -o $ZONE $f >v2 2>&1; r=$?
        n=$((n + 1))
        said v1 | sort > 1; said v2 | grep -v ' RRSIG [A-Z0-9]*: ' | sort > 2      # (sorted: BIND writes its log lines before the rest; ours says why a signature is not good)
        [ $b -eq $r ] && cmp -s 1 2 || { bad=$((bad + 1)); fail "verify $o $f: BIND exits $b, we exit $r"; diff 1 2 | head -4 | cut -c1-160; }
    done
done
[ $bad -eq 0 ] && pass "$n checks: exit status and text of dnssec-verify ($(wc -l < zones | tr -d ' ') different zones in $(ls *.b *.o | wc -l | tr -d ' ') files)"

echo "[4] --keys-fd"
rec() { fl=$1; shift; for f in "$@"; do printf '%s 1 1 %s\n' $fl "$(wc -c < $f.private | tr -d ' ')"; cat $f.private; echo; done; }
for o in "" -x -z; do
    s=${o#-}
    for c in kz ec zz kk; do
        case $c in kz) { rec 257 $KA; rec 256 $KB; } > recs;; ec) { rec 257 $EA; rec 256 $EB; } > recs;; zz) { rec 256 $ZA $ZB; rec 257 x/$CK; } > recs;; kk) { rec 257 $SA $SB; rec 256 x/$CZ; } > recs;; esac
        "$SZ" sign -q -d do -O full -o $ZONE -N keep -f fd_$c$s.o -s $INC -e $EXP --now $NOW --keys-fd 3 $o z.$c 3<recs >fd.log 2>&1; rc=$?
        if [ $rc -ne 0 ]; then fail "--keys-fd $c $o: exit $rc: $(tail -1 fd.log)"; continue; fi
        if dnssec-verify $o -o $ZONE fd_$c$s.o >1 2>&1; then pass "--keys-fd $c $o: signed by both keys, dnssec-verify accepts it"; else fail "--keys-fd $c $o: dnssec-verify: $(head -1 1)"; fi
        grep -q 'stand-by' 1 && grep -qE '[1-9][0-9]* stand-by' 1 && [ "$o" != -x ] && fail "--keys-fd $c $o: a key does not sign: $(grep stand-by 1 | tr '\n' ' ')"
    done
done
[ "$(wc -l < do/dsset-$ZONE. | tr -d ' ')" = 2 ] && pass "--keys-fd kk: both KSKs are in dsset-" || fail "--keys-fd kk: dsset- has $(wc -l < do/dsset-$ZONE.) records"
{ rec 257 $SB; rec 256 x/$CZ; } > recs
"$SZ" sign -q -d do -o $ZONE -f fd_one.o -s $INC -e $EXP --now $NOW --keys-fd 3 z.kk 3<recs >fd.log 2>&1 && [ "$(wc -l < do/dsset-$ZONE. | tr -d ' ')" = 2 ] && pass "--keys-fd kk, one of the KSKs at hand: both KSKs of the zone are in dsset-" || fail "--keys-fd kk, one KSK: $(tail -1 fd.log), dsset- has $(wc -l < do/dsset-$ZONE.) records"
{ rec 257 $KA $KA; rec 256 $KB; } > recs
"$SZ" sign -q -d do -o $ZONE -f fd_twice.o --keys-fd 3 z.kz 3<recs >fd.log 2>&1 && fail "--keys-fd: the same key twice is taken" || { grep -q 'is given twice' fd.log && pass "--keys-fd: the same key twice is refused" || fail "--keys-fd: $(tail -1 fd.log)"; }

echo "[5] dsfromkey, keygen"
for f in $KA $KB $SA $SB; do dnssec-dsfromkey $f; done >1 2>&1; for f in $KA $KB $SA $SB; do "$SZ" dsfromkey $f; done >2 2>&1
dnssec-dsfromkey -f z.kk $ZONE >>1 2>&1; "$SZ" dsfromkey -f z.kk $ZONE >>2 2>&1
cmp -s 1 2 && pass "dsfromkey of the keys and of the zone is BIND's" || fail "dsfromkey differs from BIND"
# -M 1000:1255 (256 key tags, the least the next BIND 9.20 takes) leaves a ZSK 128 of them (its tag and the tag it gets when it is revoked, 128
# more, are in the range): 40 keys would share one almost surely without the check, whoever makes them
for who in "dnssec-keygen" "$SZ keygen"; do
    rm -rf kg; mkdir kg
    i=0
    while [ $i -lt 40 ]; do i=$((i + 1)); $who -q -a ED25519 -K kg -M 1000:1255 $ZONE >/dev/null 2>&1 || fail "$who: key $i of 40 was not made"; done
    c=$(ls kg/*.private | wc -l | tr -d ' ')
    [ "$c" = 40 ] && pass "${who##*/}: no key with the key tag of a key of the directory (40 keys)" || fail "${who##*/}: $c keys of 40"
done
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone: keys with the same algorithm and key tag" || echo "[-] FAIL: karidns-signzone: keys with the same algorithm and key tag"
exit $FAILED
