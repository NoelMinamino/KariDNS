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
TMP=$(mktemp -d /tmp/kz_eqtag.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP" || exit 1
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
ZONE=example.com
at() { perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + $ARGV[0]))' -- "$1"; }
INC=$(at -86400); EXP=$(at 2592000); INC2=$(at -43200); EXP2=$(at 3000000)
cp -R "$T/signzone/eqtag/ed25519" k; cp -R "$T/signzone/eqtag/ecdsa" k13
chmod -R u+w k k13
mkdir x db do
CK=$(dnssec-keygen -q -a ED25519 -f KSK -K x $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
CZ=$(dnssec-keygen -q -a ED25519 -K x $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
# (the companions must not have a key tag of the vectors: 24635, 24636, 3008, 3136, 3007, 3135, 5471, 5599, nor get one)
while ls x | grep -qE '\+(24635|24636|24763|24764|03008|03136|03007|03135|05471|05599|0326[345]|05727)\.' || [ "${CK##*+}" = "${CZ##*+}" ]; do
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
# the lines that say why: without the names of the programs, and without a warning of ours that BIND does not have (the file of a key tag is not the key of this DNSKEY)
said() { grep -v 'it is not the key of the DNSKEY of the zone' $1 | sed 's/^dnssec-signzone: //; s/^karidns-signzone: //; s/^dnssec-verify: //'; }
run() {         # NAME ZONE INC EXP OPTIONS KEYS...   -> brc, orc
    name=$1; z=$2; i=$3; e=$4; opts=$5; shift 5
    rm -f db/* do/*
    dnssec-signzone -d db -O full -o $ZONE -N keep -f $name.b -s $i -e $e -j 0 $opts $z "$@" >$name.blog 2>&1; brc=$?
    "$SZ" sign -d do -O full -o $ZONE -N keep -f $name.o -s $i -e $e --now $NOW $opts $z "$@" >$name.olog 2>&1; orc=$?
}
same() {        # the same arguments: all of it is BIND's (EC=1: the signatures of ECDSA are not deterministic, their octets are not compared)
    run "$@"
    if [ $brc -ne $orc ]; then fail "$name: BIND exits $brc, we exit $orc ($(said $name.blog | tail -2 | head -1) / $(said $name.olog | tail -2 | head -1))"; return; fi
    if [ $brc -ne 0 ]; then
        said $name.blog | grep -v '^Fetching\|^dnssec-\|^karidns-' > 1; said $name.olog | grep -v '^Fetching' > 2
        cmp -s 1 2 && pass "$name: exit $brc as BIND, with its messages ($(head -1 1))" || { fail "$name: exit $brc, the messages differ"; diff 1 2 | head -6 | cut -c1-160; }
        return
    fi
    body $name.b > 1; body $name.o > 2
    if [ -n "${EC:-}" ]; then perl "$T/signzone_compare.pl" $name.b $name.o > cmp.log 2>&1; else cmp -s 1 2; fi && ok=1 || ok=0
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

echo "[3] verify"
n=0; bad=0
for f in *.b *.o; do
    for o in "" -x -z; do
        dnssec-verify $o -o $ZONE $f >v1 2>&1; b=$?
        "$SZ" verify $o -o $ZONE $f >v2 2>&1; r=$?
        n=$((n + 1))
        said v1 | sort > 1; said v2 | grep -v ' RRSIG [A-Z0-9]*: ' | sort > 2      # (sorted: BIND writes its log lines before the rest; ours says why a signature is not good)
        [ $b -eq $r ] && cmp -s 1 2 || { bad=$((bad + 1)); fail "verify $o $f: BIND exits $b, we exit $r"; diff 1 2 | head -4 | cut -c1-160; }
    done
done
[ $bad -eq 0 ] && pass "$n checks: exit status and text of dnssec-verify"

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
# -M 1000:1130 leaves a ZSK three key tags (its tag and the tag it gets when it is revoked, 128 more, are in the range): three keys take all of them, whoever makes them
for who in "dnssec-keygen" "$SZ keygen"; do
    rm -rf kg; mkdir kg
    for i in 1 2 3; do $who -q -a ED25519 -K kg -M 1000:1130 $ZONE >/dev/null 2>&1 || fail "$who: key $i of 3 was not made"; done
    c=$(ls kg/*.private | wc -l | tr -d ' ')
    [ "$c" = 3 ] && pass "${who##*/}: no key with the key tag of a key of the directory ($(ls kg/*.key | sed 's/.*+//; s/\.key//' | tr '\n' ' '))" || fail "${who##*/}: $c keys of 3"
done
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone: keys with the same algorithm and key tag" || echo "[-] FAIL: karidns-signzone: keys with the same algorithm and key tag"
exit $FAILED
