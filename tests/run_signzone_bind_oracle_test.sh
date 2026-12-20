#!/bin/sh
# karidns-signzone against BIND 9.20 (dnssec-signzone, dnssec-verify) and ldns-verify-zone, the external oracles of docs/karidns-signzone.md.
#
# The same zone is signed by dnssec-signzone and by karidns-signzone with the same keys (K*.key / K*.private files made by dnssec-keygen), the same
# absolute inception and expiration, no jitter, serial kept.  Compared with tests/signzone_compare.pl: the records that are no RRSIG (the NSEC /
# NSEC3 chain, NSEC3PARAM, DNSKEY, SOA, the TTL given to the RRsets), and the RRSIGs (which RRsets are signed, algorithm, labels, original TTL,
# times, key tag, signer; the signature octets too for the algorithms whose signatures are deterministic: RSA, Ed25519, Ed448).  Then the
# output of karidns-signzone is checked by dnssec-verify and ldns-verify-zone, and its own verifier checks the BIND output.
#
# Cases: algorithms 8 10 13 14 15 16; NSEC, NSEC3 (no salt, 0 iterations), NSEC3 with salt, iterations and opt-out; CSK and KSK/ZSK split.
# SKIP (exit 0) when dnssec-signzone / dnssec-keygen are not installed, or when dnssec-keygen cannot make a key; KARIDNS_REQUIRE_BIND_ORACLE=1 makes every
# SKIP a failure (CI on FreeBSD, where bind-tools is installed: an oracle that did not run must not read as a pass).  With KARIDNS_SIGNZONE_MATRIX=full every
# algorithm runs every chain.  Variant "cds": the zone has a CDS and a CDNSKEY RRset at the apex; with BIND -x they are signed by the key-signing key only
# (measured, BIND 9.20.30), as RFC 7344 section 4.1 asks, and so are ours.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen; do
    command -v $t >/dev/null 2>&1 || skip "$t not installed"
done
HERE=$(cd "$(dirname "$0")" && pwd)
ZONE_SRC="$HERE/signzone/signzone_rich.zone"
TMP=$(mktemp -d /tmp/kz_oracle.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
cd "$TMP" || exit 1

NOW=$(perl -e 'print time')
INC=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400))')
EXP=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 30*86400))')
ZONE=example.com
NCOMPARED=0

# one run: ALG MODE(csk|split) CHAIN(nsec|nsec3|nsec3salt|optout)
run_case() {
    alg=$1; mode=$2; chain=$3; variant=${4:-}
    name="alg$alg-$mode-$chain${variant:+-$variant}"
    d="$TMP/$name"
    mkdir "$d"
    ( cd "$d" || exit 1
      bits=""
      case $alg in RSASHA256|RSASHA512) bits="-b 2048";; esac
      if [ $mode = split ]; then
          ksk=$(dnssec-keygen -q -a $alg $bits -f KSK -K . $ZONE 2>/dev/null) || exit 3
          zsk=$(dnssec-keygen -q -a $alg $bits -K . $ZONE 2>/dev/null) || exit 3
          keys="$ksk $zsk"; bflag="-x"; kflags=""
          kargs="--key $ksk.private --key $zsk.private"
      else
          csk=$(dnssec-keygen -q -a $alg $bits -f KSK -K . $ZONE 2>/dev/null) || exit 3
          keys="$csk"; bflag="-z"
          kargs="--key $csk.private"
      fi
      # BIND input: the zone and its DNSKEY records (explicit TTL)
      zsrc="$ZONE_SRC"
      if [ "$variant" = soattl ]; then    # the SOA TTL is less than the SOA MINIMUM: the TTL of NSEC and NSEC3 is the smaller (RFC 9077)
          sed 's/^@ *IN SOA .*/@ 100 IN SOA ns1 hostmaster 2024010101 7200 3600 1209600 900/' "$ZONE_SRC" > soattl.zone; zsrc=soattl.zone
      fi
      if [ "$variant" = cds ]; then        # a CDS and a CDNSKEY at the apex, made from the key-signing key
          cp "$zsrc" cds.zone
          dnssec-dsfromkey -a SHA-256 $ksk.key | sed 's/ IN DS / IN CDS /' >> cds.zone
          grep -v '^;' $ksk.key | sed 's/ IN DNSKEY/ IN CDNSKEY/' >> cds.zone
          zsrc=cds.zone
      fi
      cp "$zsrc" bind.in
      dkttl=3600; [ "$variant" = soattl ] && dkttl=100        # (the TTL our tool gives the DNSKEY RRset when the input has none: the SOA TTL)
      for k in $keys; do sed "s/ IN DNSKEY/ $dkttl IN DNSKEY/" $k.key | grep -v '^;' >> bind.in; done
      case $chain in
          nsec)      b3=""; o3="--nsec";;
          nsec3)     b3="-3 -"; o3="--nsec3";;
          nsec3salt) b3="-3 AABBCCDD -H 2"; o3="--nsec3 --salt AABBCCDD --iterations 2";;
          optout)    b3="-3 - -A"; o3="--nsec3 --opt-out";;
      esac
      dnssec-signzone -q -o $ZONE -N keep -O full -f bind.out -s $INC -e $EXP -j 0 $bflag $b3 bind.in $keys >bind.log 2>&1 || { echo "bind signing failed"; cat bind.log; exit 4; }
      "$SZ" sign --quiet $kargs --mode $mode --inception $INC --expiration $EXP --now $NOW --serial keep $o3 $ZONE bind.in ours.out 2>ours.log || { echo "ours failed"; cat ours.log; exit 5; }
      exit 0
    ); rc=$?
    case $rc in 3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && { fail "$name: dnssec-keygen cannot make a $alg key (KARIDNS_REQUIRE_BIND_ORACLE is set)"; return; }; echo "  SKIP: $name (dnssec-keygen cannot make a $alg key)"; return;; 4|5) fail "$name: signing failed"; return;; esac
    sig=""
    case $alg in RSASHA256|RSASHA512|ED25519|ED448) sig="--sigbytes";; esac
    if out=$(perl "$HERE/signzone_compare.pl" $sig "$d/bind.out" "$d/ours.out" 2>&1); then pass "$name: records and signatures equal to BIND ($out)"; NCOMPARED=$((NCOMPARED + 1))
    else fail "$name: differs from BIND"; echo "$out" | head -20; fi
    if command -v dnssec-verify >/dev/null 2>&1; then
        vz=""; [ $mode = csk ] && vz="-z"
        if dnssec-verify $vz -o $ZONE "$d/ours.out" >"$d/v.log" 2>&1; then pass "$name: dnssec-verify accepts our zone"; else fail "$name: dnssec-verify rejects our zone"; head -5 "$d/v.log"; fi
    fi
    if command -v ldns-verify-zone >/dev/null 2>&1; then
        if ldns-verify-zone "$d/ours.out" >"$d/l.log" 2>&1; then pass "$name: ldns-verify-zone accepts our zone"; else fail "$name: ldns-verify-zone rejects our zone"; head -5 "$d/l.log"; fi
    fi
    if "$SZ" verify $(if [ $mode = csk ]; then echo -z; fi) --now $NOW $ZONE "$d/bind.out" >"$d/kv.log" 2>&1; then pass "$name: our verifier accepts the BIND zone"; else fail "$name: our verifier rejects the BIND zone"; head -5 "$d/kv.log"; fi
}

for alg in ECDSAP256SHA256 ED25519 RSASHA256; do
    for chain in nsec nsec3 nsec3salt optout; do run_case $alg split $chain; done
done
run_case ECDSAP256SHA256 split nsec cds
run_case ED25519 split nsec3 cds
run_case ECDSAP256SHA256 split optout cds
run_case ECDSAP256SHA256 split nsec soattl
run_case ECDSAP256SHA256 split nsec3 soattl
for alg in RSASHA512 ECDSAP384SHA384 ED448; do
    run_case $alg csk nsec
    run_case $alg split nsec3
done
if [ "${KARIDNS_SIGNZONE_MATRIX:-}" = full ]; then
    for alg in RSASHA256 RSASHA512 ECDSAP256SHA256 ECDSAP384SHA384 ED25519 ED448; do
        for mode in csk split; do for chain in nsec nsec3 nsec3salt optout; do run_case $alg $mode $chain; done; done
    done
fi
# key files written by BIND: `key import` drops and lists the timing lines, takes a 1024-bit RSA key with a warning (RFC 3110 allows it, the registry asks for
# more), and the key it writes is the key: `key export` makes files that dnssec-verify's zone check accepts as the signing keys of a zone signed with them
(
    d="$TMP/import"; mkdir "$d"; cd "$d" || exit 1
    k=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    r=$(dnssec-keygen -q -a RSASHA256 -b 1024 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    "$SZ" key import $k.private $k.key > ksk.content 2> imp.err || exit 4
    grep -q 'Created:' imp.err && grep -q 'Activate:' imp.err || exit 5          # BIND wrote them, the import says it drops them
    ! grep -q 'Created:\|Publish:\|Activate:' ksk.content || exit 6
    "$SZ" key import $r.private $r.key > rsa.content 2> rsa.err || exit 7
    grep -q 'fewer than 2048 bits' rsa.err || exit 8
    mkdir back; "$SZ" key export --flags 257 --dir back $ZONE ksk.content > back.stem || exit 9
    { cat "$ZONE_SRC"; grep -v '^;' back/$(cat back.stem).key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > in.back
    { cat "$ZONE_SRC"; grep -v '^;' $r.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > in.rsa
    "$SZ" sign -z --quiet --key back/$(cat back.stem).private --now $NOW $ZONE in.back signed.out 2>sign.err || exit 10
    "$SZ" sign -z --quiet --key $r.private --now $NOW $ZONE in.rsa rsa.out 2>rsa.err2 || exit 11
    "$SZ" verify -z --now $NOW $ZONE rsa.out > /dev/null 2>&1 || exit 12
    exit 0
); rc=$?
case $rc in
    0) pass "key import of BIND key files (timing lines dropped, 1024-bit RSA warned), export and signing with the result" ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the keys" ;;
    *) fail "key import / export of BIND key files (step $rc)" ;;
esac

# ---- the signing roles (BIND 9.20 dnssec-signzone signset(): the default mode, -x, -z, -k; who signs the DNSKEY RRset and who the rest) ----
# keys of two algorithms, each a key-signing key and a zone-signing key; the same input and keys go to BIND and to us; the matrix of which key tags signed which RRsets
# (tests/signzone_matrix.pl) and the exit status must be equal, and where both refuse, the message is the same
(
    d="$TMP/roles"; mkdir "$d"; cd "$d" || exit 1
    k1=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    z1=$(dnssec-keygen -q -a ECDSAP256SHA256 -K . $ZONE 2>/dev/null) || exit 3
    k2=$(dnssec-keygen -q -a ECDSAP384SHA384 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    z2=$(dnssec-keygen -q -a ECDSAP384SHA384 -K . $ZONE 2>/dev/null) || exit 3
    nrole=0; frole=0
    # role NAME "FLAGS" "KEYS" ["KSKKEYS"]: KEYS are given to both; KSKKEYS are given with -k
    role() {
        name=$1; flags=$2; keys=$3; kskkeys=${4:-}; inzone=${5-$keys $kskkeys}
        cp "$ZONE_SRC" in.$name
        for k in $inzone; do sed "s/ IN DNSKEY/ 3600 IN DNSKEY/" $k.key | grep -v '^;' >> in.$name; done
        bk=""; ok=""
        for k in $keys; do bk="$bk $k"; ok="$ok --key $k.private"; done
        bargs="$flags"; oargs="$flags"
        for k in $kskkeys; do bargs="$bargs -k $k"; oargs="$oargs -k $k.private"; done
        dnssec-signzone -q -o $ZONE -N keep -O full -f bind.$name -s $INC -e $EXP -j 0 -n 1 $bargs in.$name $bk >bind.$name.log 2>&1; brc=$?
        "$SZ" sign --quiet $oargs $ok --inception $INC --expiration $EXP --now $NOW --serial keep $ZONE in.$name ours.$name 2>ours.$name.log; orc=$?
        nrole=$((nrole + 1))
        if [ $brc -ne $orc ]; then echo "  FAIL: roles $name ($flags $keys $kskkeys): BIND exit $brc, ours $orc"; head -3 bind.$name.log ours.$name.log; frole=$((frole + 1)); return; fi
        if [ $brc -eq 0 ]; then
            perl "$HERE/signzone_matrix.pl" bind.$name > bind.$name.m; perl "$HERE/signzone_matrix.pl" ours.$name > ours.$name.m
            if ! cmp -s bind.$name.m ours.$name.m; then echo "  FAIL: roles $name ($flags): the signing keys differ from BIND"; diff bind.$name.m ours.$name.m | head -8; frole=$((frole + 1)); fi
        else
            want=$(grep -h -o "No non-KSK DNSKEY found; supply a ZSK or use '-z'\.\|SOA is not signed\|No self-signed KSK DNSKEY found\|No self-signed DNSKEY found\|Missing [a-zA-Z-]* for algorithm" bind.$name.log | head -1)
            if [ -n "$want" ] && ! grep -q -F "$want" ours.$name.log; then echo "  FAIL: roles $name ($flags): BIND says \"$want\", ours does not"; head -3 ours.$name.log; frole=$((frole + 1)); fi
        fi
    }
    role r1 "" "$k1 $z1"
    role r1x "-x" "$k1 $z1"
    role r1z "-z" "$k1 $z1"
    role r2 "" "$k1"                      # a key-signing key only: both stop before signing
    role r2x "-x" "$k1"
    role r2z "-z" "$k1"                   # ... unless -z
    role r3z "-z" "$z1"                   # a zone-signing key alone is a zone with -z (and without it BIND says the DNSKEY RRset has no self-signed KSK)
    role r3 "" "$z1"
    role r4 "" "$k1 $z1 $k2 $z2"
    role r4x "-x" "$k1 $z1 $k2 $z2"
    role r4z "-z" "$k1 $z1 $k2 $z2"
    role r5 "" "$k1 $z1 $z2"             # algorithm 14 without a key-signing key: both modes check
    role r5x "-x" "$k1 $z1 $z2"        # ... with -x the zone-signing key of algorithm 14 signs the DNSKEY RRset
    role r6 "" "$k1" "$z1"               # -k: a zone-signing key named as a key-signing key; nothing signs the SOA
    role r7 "" "" "" "$k1 $z1"            # no key named: the keys of the DNSKEY RRset, found in the key directory
    role r7x "-x" "" "" "$k1 $z1 $k2 $z2"
    role r8 "" "$z1" "" "$k1 $z1"         # a key named, the other key of the zone is a public key only: -x ... default: the key-signing key is not there to sign (BIND: the DNSKEY RRset has no self-signed KSK)
    role r9 "" "$k1 $z1" "" "$k1"         # the zone's DNSKEY RRset lacks a key that signs: BIND signs anyway and then finds the DNSKEY RRset not signed by a key of it
    echo "$nrole $frole" > roles.count
    exit 0
); rc=$?
case $rc in
    0) read nrole frole < "$TMP/roles/roles.count"
       if [ "$frole" -eq 0 ]; then pass "roles: who signs what equals BIND ($nrole cases: default, -x, -z, one and two algorithms, a lone key)"; else fail "roles: $frole of $nrole cases differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the role keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the role keys" ;;
    *) fail "roles (step $rc)" ;;
esac

# ---- the verifier modes (BIND 9.20 dnssec-verify: the default, -x, -z): zones signed by BIND (-P: written even when BIND's own check refuses them) and checked by
# dnssec-verify and by `karidns-signzone verify`; the exit status of every zone and mode must be equal ----
(
    d="$TMP/vmodes"; mkdir "$d"; cd "$d" || exit 1
    command -v dnssec-verify >/dev/null 2>&1 || exit 2
    k1=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    z1=$(dnssec-keygen -q -a ECDSAP256SHA256 -K . $ZONE 2>/dev/null) || exit 3
    r1=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    dnssec-revoke -K . $r1 >/dev/null 2>&1 || exit 3
    rv=$(ls Kexample.com.+013+*.key | sed 's/\.key$//' | while read f; do grep -q ' 385 3 13 ' $f.key && echo $f; done | head -1)
    [ -n "$rv" ] || exit 3
    nv=0; fv=0
    mkin() { name=$1; shift; cp "$ZONE_SRC" in.$name; for k in "$@"; do sed "s/ IN DNSKEY/ 3600 IN DNSKEY/" $k.key | grep -v '^;' >> in.$name; done; }
    # zone NAME "signflags" "keys given to BIND" "keys whose DNSKEY is in the input"
    vzone() {
        name=$1; sflags=$2; given=$3; inzone=$4
        mkin $name $inzone
        dnssec-signzone -q -P -o $ZONE -N keep -O full -f z.$name -s $INC -e $EXP -j 0 -n 1 $sflags in.$name $given >z.$name.log 2>&1 || { echo "  FAIL: vmodes $name: BIND did not sign"; head -3 z.$name.log; fv=$((fv + 1)); return; }
        for m in "" "-x" "-z"; do
            dnssec-verify -q $m -o $ZONE z.$name >bv.log 2>&1; brc=$?
            "$SZ" verify -q $m --now $NOW $ZONE z.$name >ov.log 2>&1; orc=$?
            nv=$((nv + 1))
            if [ $brc -ne $orc ]; then echo "  FAIL: vmodes $name verify ${m:-(default)}: BIND exit $brc, ours $orc"; head -3 bv.log; head -3 ov.log; fv=$((fv + 1)); fi
        done
    }
    vzone ksk_zsk "" "$k1 $z1" "$k1 $z1"
    vzone ksk_zsk_x "-x" "$k1 $z1" "$k1 $z1"
    vzone ksk_zsk_z "-z" "$k1 $z1" "$k1 $z1"
    vzone ksk_only_z "-z" "$k1" "$k1"
    vzone zsk_only_z "-z" "$z1" "$z1"
    vzone zsk_only "" "$z1" "$z1"
    vzone unsigned_revoked "" "$k1 $z1" "$k1 $z1 $rv"
    vzone signed_revoked "" "$k1 $z1 $rv" "$k1 $z1 $rv"
    echo "$nv $fv" > vmodes.count
    exit 0
); rc=$?
case $rc in
    0) read nv fv < "$TMP/vmodes/vmodes.count"
       if [ "$fv" -eq 0 ]; then pass "vmodes: the exit status of verify (default, -x, -z) equals dnssec-verify ($nv checks: both keys, one key, a revoked key that is and is not self-signed)"; else fail "vmodes: $fv of $nv checks differ from BIND"; fi ;;
    2) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-verify is not installed (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-verify is not installed" ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen / dnssec-revoke cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen / dnssec-revoke cannot make the keys" ;;
    *) fail "vmodes (step $rc)" ;;
esac

# ---- the signatures of the input (BIND 9.20 signset(): kept, dropped or made again by the key that made them; -R, -Q, -i; future signatures; keys of the key directory) ----
# Ed25519, so that the signature octets can be compared too: a zone signed by BIND with three keys is signed again, by BIND and by us, with some of them
(
    d="$TMP/retain"; mkdir "$d"; cd "$d" || exit 1
    k=$(dnssec-keygen -q -a ED25519 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    z=$(dnssec-keygen -q -a ED25519 -K . $ZONE 2>/dev/null) || exit 3
    z2=$(dnssec-keygen -q -a ED25519 -K . $ZONE 2>/dev/null) || exit 3
    nr=0; fr=0
    withkeys() { out=$1; shift; cp "$ZONE_SRC" $out; for kk in "$@"; do sed "s/ IN DNSKEY/ 3600 IN DNSKEY/" $kk.key | grep -v '^;' >> $out; done; }
    withkeys in0 $k $z $z2
    dnssec-signzone -q -O full -N keep -j 0 -n 1 -o $ZONE -f s0 -s $INC -e $EXP in0 $k $z $z2 >s0.log 2>&1 || { echo "  FAIL: retain: BIND did not sign: $(head -2 s0.log)"; exit 4; }
    # resign NAME INPUT "BIND flags" "our flags" KEYS...: both tools sign INPUT again (-P: the file is written when BIND's check refuses it), the outputs must be equal
    resign() {
        name=$1; infile=$2; bf=$3; of=$4; shift 4
        bk="$*"; ok=""; for kk in "$@"; do ok="$ok --key $kk.private"; done
        dnssec-signzone -q -P -O full -N keep -j 0 -n 1 -o $ZONE -f b.$name -s $INC -e $EXP $bf $infile $bk >b.$name.log 2>&1; brc=$?
        "$SZ" sign --quiet -P $of $ok --inception $INC --expiration $EXP --now $NOW --serial keep $ZONE $infile o.$name 2>o.$name.log; orc=$?
        nr=$((nr + 1))
        if [ $brc -ne $orc ]; then echo "  FAIL: retain $name: BIND exit $brc, ours $orc"; head -3 b.$name.log o.$name.log; fr=$((fr + 1)); return; fi
        if [ $brc -eq 0 ]; then
            out=$(perl "$HERE/signzone_compare.pl" --sigbytes b.$name o.$name 2>&1) || { echo "  FAIL: retain $name: differs from BIND"; echo "$out" | head -6; fr=$((fr + 1)); }
        fi
    }
    resign keep s0 "" "" $k $z                                  # z2 is in the DNSKEY RRset: its signatures stay
    resign keep_all s0 "" "" $k $z $z2                          # everything is kept: nothing is signed again
    resign refresh s0 "-i 3000000" "--refresh 3000000" $k $z   # every signature is due (the interval is longer than what is left): all are made again
    grep -v ' DNSKEY .* 256 3 15 ' s0 > /dev/null
    # a zone without the DNSKEY of z2, the key files of z2 are in the directory: its signatures are those of a key that is known (BIND keythatsigned()), not published
    awk -v t="$(sed -n 's/.*DNSKEY \(256 3 15 [^ ]*\).*/\1/p' $z2.key | head -1)" '!(index($0, " DNSKEY ") && index($0, t))' s0 > s0.noz2
    resign nodk s0.noz2 "" "" $k $z                             # kept: the key file is there and the signatures are good
    resign nodk_R s0.noz2 "-R" "-R" $k $z                       # -R: removed (the key is not published)
    mkdir hidden; mv $z2.key $z2.private hidden/
    resign nofile s0.noz2 "" "" $k $z                           # no key file: "private dnskey not found", dropped
    mv hidden/$z2.key hidden/$z2.private . 
    # -Q: a key that is no longer active (Inactive in its key file in the past) loses its signatures
    dnssec-settime -K . -I now-1h -D now+1d $z2 >/dev/null 2>&1 && resign inactive_Q s0 "-Q" "-Q" $k $z
    # future signatures are kept (and the zone does not verify now)
    FUT=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 40*86400))'); FEND=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 70*86400))')
    dnssec-signzone -q -P -O full -N keep -j 0 -n 1 -o $ZONE -f sfut -s $FUT -e $FEND in0 $k $z $z2 >sfut.log 2>&1 || exit 4
    resign future sfut "" "" $k $z $z2
    # a change of the RRset after it was signed: made again by a key of ours, kept for a key without a private key (the file is gone: "offline")
    sed 's/^ns1\.example\.com\. 3600 IN A .*/ns1.example.com. 3600 IN A 192.0.2.99/; s/^ns1\.example\.com\.[[:space:]]*3600[[:space:]]*IN[[:space:]]*A[[:space:]].*/ns1.example.com. 3600 IN A 192.0.2.99/' s0 > s0.chg
    resign changed s0.chg "" "" $k $z
    # a validity shorter than the TTLs: the TTL of the RRSIG RRs is the validity
    SHORT=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400 + 100))')
    dnssec-signzone -q -P -O full -N keep -j 0 -n 1 -o $ZONE -f b.short -s $INC -e $SHORT in0 $k $z >b.short.log 2>&1; brc=$?
    "$SZ" sign --quiet -P --key $k.private --key $z.private --inception $INC --expiration $SHORT --now $NOW --serial keep $ZONE in0 o.short 2>o.short.log; orc=$?
    nr=$((nr + 1))
    if [ $brc -ne 0 ] || [ $orc -ne 0 ]; then echo "  FAIL: retain short validity: BIND exit $brc, ours $orc"; fr=$((fr + 1));
    elif ! perl "$HERE/signzone_compare.pl" --sigbytes b.short o.short >short.cmp 2>&1; then echo "  FAIL: retain short validity: differs from BIND"; head -5 short.cmp; fr=$((fr + 1)); fi
    echo "$nr $fr" > retain.count
    exit 0
); rc=$?
case $rc in
    0) read nr fr < "$TMP/retain/retain.count"
       if [ "$fr" -eq 0 ]; then pass "retain: the signatures of the input are kept, dropped or made again as BIND does ($nr cases: -R, -Q, -i, future, key files of the key directory)"; else fail "retain: $fr of $nr cases differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the Ed25519 keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the Ed25519 keys" ;;
    *) fail "retain (step $rc)" ;;
esac

# ---- the chain of the input (BIND 9.20: an NSEC / NSEC3 chain is kept unless -u; -3 -H -A against the chain that is there; -A -A) ----
(
    d="$TMP/chain"; mkdir "$d"; cd "$d" || exit 1
    k=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    z=$(dnssec-keygen -q -a ECDSAP256SHA256 -K . $ZONE 2>/dev/null) || exit 3
    cp "$ZONE_SRC" in0; for kk in $k $z; do sed "s/ IN DNSKEY/ 3600 IN DNSKEY/" $kk.key | grep -v '^;' >> in0; done
    bs() { out=$1; shift; dnssec-signzone -q -O full -N keep -j 0 -n 1 -o $ZONE -f $out -s $INC -e $EXP "$@" >$out.log 2>&1 || { echo "BIND did not sign $out: $(head -2 $out.log)"; exit 4; }; }
    bs s_nsec in0 $k $z
    bs s_n3 -3 AABB -H 2 in0 $k $z
    bs s_oo -3 AABB -H 2 -A in0 $k $z
    nc=0; fc=0
    # chaincase NAME INPUT FLAGS...: BIND and we sign INPUT again with the same letters; the status, the message or the zone must be equal
    chaincase() {
        name=$1; infile=$2; shift 2
        dnssec-signzone -q -O full -N keep -j 0 -n 1 -o $ZONE -f b.$name -s $INC -e $EXP "$@" $infile $k $z >b.$name.log 2>&1; brc=$?
        "$SZ" sign --quiet "$@" --key $k.private --key $z.private --inception $INC --expiration $EXP --now $NOW --serial keep $ZONE $infile o.$name 2>o.$name.log; orc=$?
        nc=$((nc + 1))
        if [ $brc -ne $orc ]; then echo "  FAIL: chain $name ($*): BIND exit $brc, ours $orc"; head -3 b.$name.log o.$name.log; fc=$((fc + 1)); return; fi
        if [ $brc -ne 0 ]; then
            want=$(grep -h -o -E "Zone contains NSEC3? (records|chains)\.  Use -u to update to NSEC3?\.|An NSEC3 chain exists with[^.]*\. Use -u [^.]*\." b.$name.log | head -1)
            if [ -z "$want" ] || ! grep -q -F "$want" o.$name.log; then echo "  FAIL: chain $name ($*): BIND says \"$want\""; head -3 b.$name.log o.$name.log; fc=$((fc + 1)); fi
        else
            out=$(perl "$HERE/signzone_compare.pl" b.$name o.$name 2>&1) || { echo "  FAIL: chain $name ($*): differs from BIND"; echo "$out" | head -5; fc=$((fc + 1)); }
        fi
    }
    chaincase c1 s_nsec
    chaincase c2 s_nsec -3 AABB -H 2
    chaincase c3 s_nsec -u -3 -
    chaincase c4 s_n3
    chaincase c5 s_n3 -3 CCDD
    chaincase c6 s_n3 -3 AABB -H 3
    chaincase c7 s_n3 -A
    chaincase c8 s_n3 -u -A
    chaincase c9 s_oo -A -A
    chaincase c10 s_oo -u -A -A
    chaincase c11 s_n3 -u
    chaincase c12 s_n3 -u -H 5
    chaincase c13 s_oo
    chaincase c14 s_n3 -3 -
    chaincase c15 s_oo -u -3 -
    echo "$nc $fc" > chain.count
    exit 0
); rc=$?
case $rc in
    0) read nc fc < "$TMP/chain/chain.count"
       if [ "$fc" -eq 0 ]; then pass "chain: an NSEC / NSEC3 chain is kept or refused as BIND does ($nc cases: -u, -3, -H, -A, -A -A)"; else fail "chain: $fc of $nc cases differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the keys" ;;
    *) fail "chain (step $rc)" ;;
esac

[ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && [ $NCOMPARED -lt 20 ] && fail "only $NCOMPARED cases were compared with BIND (KARIDNS_REQUIRE_BIND_ORACLE is set)"
[ $FAILED -eq 0 ] && echo "[+] PASS: signzone BIND oracle ($NCOMPARED cases compared)" || echo "[-] FAIL: signzone BIND oracle"
exit $FAILED
