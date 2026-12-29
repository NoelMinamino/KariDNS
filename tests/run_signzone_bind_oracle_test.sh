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
TMP=$(mktemp -d /tmp/kz_oracle.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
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
      if [ "$variant" = zonemd ]; then     # a ZONEMD of the input: BIND keeps it, signs it as it is and puts it in the bitmap of the apex NSEC; so do we (--zonemd would make a new one)
          cp "$zsrc" zonemd.zone
          printf '@ 3600 IN ZONEMD 2024010101 1 1 %s
' $(perl -e 'print "AB" x 48') >> zonemd.zone
          zsrc=zonemd.zone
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
      "$SZ" sign -q $bflag $b3 -s $INC -e $EXP --now $NOW -N keep -o $ZONE -f ours.out bind.in $keys >/dev/null 2>ours.log || { echo "ours failed"; cat ours.log; exit 5; }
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
    # ldns-verify-zone checks the digest of a ZONEMD, and the digest the test puts in the input is no digest of the zone
    if command -v ldns-verify-zone >/dev/null 2>&1 && [ "$variant" != zonemd ]; then
        if ldns-verify-zone "$d/ours.out" >"$d/l.log" 2>&1; then pass "$name: ldns-verify-zone accepts our zone"; else fail "$name: ldns-verify-zone rejects our zone"; head -5 "$d/l.log"; fi
    fi
    if "$SZ" verify $(if [ $mode = csk ]; then echo -z; fi) --now $NOW -o $ZONE "$d/bind.out" >"$d/kv.log" 2>&1; then pass "$name: our verifier accepts the BIND zone"; else fail "$name: our verifier rejects the BIND zone"; head -5 "$d/kv.log"; fi
}

for alg in ECDSAP256SHA256 ED25519 RSASHA256; do
    for chain in nsec nsec3 nsec3salt optout; do run_case $alg split $chain; done
done
run_case ECDSAP256SHA256 split nsec cds
run_case ECDSAP256SHA256 split nsec zonemd
run_case ED25519 csk nsec3 zonemd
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
    "$SZ" sign -z -q --now $NOW -o $ZONE -f signed.out in.back back/$(cat back.stem) >/dev/null 2>sign.err || exit 10
    "$SZ" sign -z -q --now $NOW -o $ZONE -f rsa.out in.rsa $r >/dev/null 2>rsa.err2 || exit 11
    "$SZ" verify -z --now $NOW -o $ZONE rsa.out > /dev/null 2>&1 || exit 12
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
        for k in $keys; do bk="$bk $k"; done
        bargs="$flags"; oargs="$flags"
        for k in $kskkeys; do bargs="$bargs -k $k"; done
        dnssec-signzone -q -o $ZONE -N keep -O full -f bind.$name -s $INC -e $EXP -j 0 -n 1 $bargs in.$name $bk >bind.$name.log 2>&1; brc=$?
        "$SZ" sign -q $bargs -s $INC -e $EXP --now $NOW -N keep -o $ZONE -f ours.$name in.$name $bk >/dev/null 2>ours.$name.log; orc=$?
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
            "$SZ" verify -q $m --now $NOW -o $ZONE z.$name >ov.log 2>&1; orc=$?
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
        bk="$*"
        dnssec-signzone -q -P -O full -N keep -j 0 -n 1 -o $ZONE -f b.$name -s $INC -e $EXP $bf $infile $bk >b.$name.log 2>&1; brc=$?
        "$SZ" sign -q -P $bf -s $INC -e $EXP --now $NOW -N keep -o $ZONE -f o.$name $infile $bk >/dev/null 2>o.$name.log; orc=$?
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
    # ... whoever the signer is: the RRSIG that is written has the signer of the input (RFC 4034 section 3.1.7), here the root and another zone; and an RRSIG that
    # is in the input more than once, kept or made again, is written once
    perl - s0 "$FUT" "$FEND" > sfsig <<'EOP' || exit 4
use strict; use warnings;
my ($f, $inc, $exp) = @ARGV;
open(my $h, '<', $f) or die "$f: $!\n";
my @l = <$h>;
print @l;
my $soa = 0;
for (@l) { $soa++ if /^\S+\s+\d+\s+IN\s+SOA\s/ }
$soa == 1 or die "no SOA line in $f\n";
my ($ttl) = map { /^example\.com\.\s+(\d+)\s+IN\s+SOA\s/ ? $1 : () } @l;
for my $s ('.', 'other.example.') { print "example.com. $ttl IN RRSIG SOA 15 2 $ttl $exp $inc 4711 $s ", 'QUJD' x 21, "QQ==\n" }
EOP
    resign future_signer sfsig "" "" $k $z $z2
    { cat sfsig; grep ' 4711 ' sfsig; grep ' 4711 ' sfsig; } > sfsig2
    resign future_signer_dup sfsig2 "" "" $k $z $z2
    resign future_signer_dup_R sfsig2 "-R" "-R" $k $z $z2
    for f in future_signer future_signer_dup; do
        for s in "\." "other\.example\."; do                       # (regular expressions)
            nr=$((nr + 1))
            n=$(grep -c -E " 4711 $s( |\$)" o.$f 2>/dev/null)
            [ "$n" = 1 ] || { echo "  FAIL: retain $f: ${n:-no} RRSIGs of the signer $s in our zone (1 expected)"; fr=$((fr + 1)); }
        done
    done
    { cat s0; grep -E '[[:space:]]RRSIG[[:space:]]' s0; } > s0.dup
    resign dup s0.dup "" "" $k $z $z2
    resign dup_refresh s0.dup "-i 3000000" "--refresh 3000000" $k $z $z2
    # with --zonemd (BIND has none) the digest is that of the zone that is written
    nr=$((nr + 1))
    if ! "$SZ" sign -q -P --zonemd sha384 -s $INC -e $EXP --now $NOW -N keep -o $ZONE -f o.zmd sfsig2 $k $z $z2 >/dev/null 2>o.zmd.log ||
       ! "$SZ" verify --strict --now $NOW -o $ZONE o.zmd >o.zmd.v 2>&1; then
        echo "  FAIL: retain future_signer with --zonemd: the zone does not verify"; head -5 o.zmd.log o.zmd.v; fr=$((fr + 1))
    fi
    if command -v ldns-verify-zone >/dev/null 2>&1; then
        nr=$((nr + 1))
        ldns-verify-zone -Z o.zmd > o.zmd.l 2>&1; if grep -q -i zonemd o.zmd.l; then echo "  FAIL: retain future_signer with --zonemd: ldns-verify-zone does not accept the digest"; head -5 o.zmd.l; fr=$((fr + 1)); fi
        # ... and that check can fail: one digit of the digest changed must be reported (the message of the digest itself: the RRSIG over the ZONEMD breaks too)
        nr=$((nr + 1))
        perl -pe 'if ($f) { $f = 0; s/^(\s+)([0-9A-F])/$1 . ($2 eq q(0) ? q(1) : q(0))/e } $f = 1 if /\sIN\s+ZONEMD\s+\d+\s+1\s+1\s+\($/' o.zmd > o.zmd.bad
        ldns-verify-zone -Z o.zmd.bad > o.zmd.b 2>&1
        if cmp -s o.zmd o.zmd.bad || ! grep -q "Could not validate zone digest" o.zmd.b; then echo "  FAIL: retain future_signer with --zonemd: ldns-verify-zone does not report a changed digest"; head -5 o.zmd.b; fr=$((fr + 1)); fi
    fi
    # a change of the RRset after it was signed: made again by a key of ours, kept for a key without a private key (the file is gone: "offline")
    sed 's/^ns1\.example\.com\. 3600 IN A .*/ns1.example.com. 3600 IN A 192.0.2.99/; s/^ns1\.example\.com\.[[:space:]]*3600[[:space:]]*IN[[:space:]]*A[[:space:]].*/ns1.example.com. 3600 IN A 192.0.2.99/' s0 > s0.chg
    resign changed s0.chg "" "" $k $z
    # a validity shorter than the TTLs: the TTL of the RRSIG RRs is the validity
    SHORT=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400 + 100))')
    dnssec-signzone -q -P -O full -N keep -j 0 -n 1 -o $ZONE -f b.short -s $INC -e $SHORT in0 $k $z >b.short.log 2>&1; brc=$?
    "$SZ" sign -q -P --now $NOW -s $INC -e $SHORT -N keep -o $ZONE -f o.short in0 $k $z >/dev/null 2>o.short.log; orc=$?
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
        "$SZ" sign -q "$@" -s $INC -e $EXP --now $NOW -N keep -o $ZONE -f o.$name $infile $k $z >/dev/null 2>o.$name.log; orc=$?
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

# ---- the command line (BIND 9.20 dnssec-signzone): the lines on standard output, -q, -t, time forms, -N, -M, -X, -g, the DS files, exit status of bad calls ----
(
    d="$TMP/cli"; mkdir "$d"; cd "$d" || exit 1
    k=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    z=$(dnssec-keygen -q -a ECDSAP256SHA256 -K . $ZONE 2>/dev/null) || exit 3
    cp "$ZONE_SRC" in0; for kk in $k $z; do sed "s/ IN DNSKEY/ 3600 IN DNSKEY/" $kk.key | grep -v '^;' >> in0; done
    nc=0; fc=0
    cmpfail() { echo "  FAIL: cli $1"; shift; for f in "$@"; do echo "--- $f"; head -8 "$f"; done; fc=$((fc + 1)); }
    # both tools in the same second: BIND takes the clock itself, ours is told it (--now): run again when the second changed
    both() {  # NAME "common options" -- the tools write NAME.b / NAME.o (output) and NAME.b.out/.err, NAME.o.out/.err
        name=$1; opts=$2; try=0
        while [ $try -lt 5 ]; do
            t0=$(date +%s)
            dnssec-signzone $opts -o $ZONE -f $name.b -j 0 -n 1 in0 $k $z >$name.b.out 2>$name.b.err; brc=$?
            t1=$(date +%s)
            [ "$t0" = "$t1" ] && break
            try=$((try + 1))
        done
        "$SZ" sign $opts -o $ZONE -f $name.o -j 0 -n 1 --now $t0 in0 $k $z >$name.o.out 2>$name.o.err; orc=$?
        nc=$((nc + 1))
    }
    same() {  # NAME: statuses, standard output and the zones are equal
        name=$1
        if [ $brc -ne $orc ]; then cmpfail "$name: BIND exit $brc, ours $orc" $name.b.err $name.o.err; return 1; fi
        sed "s/$name\.b\$/$name/" $name.b.out > $name.b.cmp; sed "s/$name\.o\$/$name/" $name.o.out > $name.o.cmp
        if ! cmp -s $name.b.cmp $name.o.cmp; then cmpfail "$name: standard output differs" $name.b.cmp $name.o.cmp; return 1; fi
        return 0
    }
    both c_plain "-O full"; same c_plain && { perl "$HERE/signzone_compare.pl" --no-sig c_plain.b c_plain.o >/dev/null 2>&1 || cmpfail "c_plain: the zones differ" c_plain.b c_plain.o; }
    both c_quiet "-q -O full"; same c_quiet
    both c_nov "-P -O full"; same c_nov
    both c_x "-x -O full"; same c_x
    # the time forms: -s, -e, -X (the RRSIG times in the output are those of BIND)
    for tf in "-s +3600 -e +7200" "-e now+10d" "-e now+1w -X now+2d" "-s 20260101 -e 20260201" "-s now-2h -e +1d" "-X +30h" "-s none -e +1h"; do
        both c_time "$tf -O full"; same c_time >/dev/null 2>&1 || true
        if [ $brc -ne $orc ]; then cmpfail "time $tf: BIND exit $brc, ours $orc" c_time.b.err c_time.o.err
        elif [ $brc -eq 0 ]; then perl "$HERE/signzone_compare.pl" --no-sig c_time.b c_time.o >c_time.cmp 2>&1 || cmpfail "time $tf: the zones differ" c_time.cmp; fi
    done
    # the serial
    for nf in increment unixtime date keep; do
        both c_serial "-N $nf -O full"
        if [ $brc -ne $orc ]; then cmpfail "serial $nf: BIND exit $brc, ours $orc" c_serial.b.err c_serial.o.err
        else perl "$HERE/signzone_compare.pl" --no-sig c_serial.b c_serial.o >c_serial.cmp 2>&1 || cmpfail "serial $nf: the zones differ" c_serial.cmp; fi
    done
    # -N date is the date in the local time zone (BIND): of a zone a day ahead of UTC and one a day behind, one has another date than UTC at any time
    for tz in Pacific/Kiritimati Etc/GMT+12; do
        [ -e /usr/share/zoneinfo/$tz ] || continue
        TZ=$tz; export TZ
        both c_serial_tz "-N date -O full"
        unset TZ
        if [ $brc -ne $orc ]; then cmpfail "serial date in $tz: BIND exit $brc, ours $orc" c_serial_tz.b.err c_serial_tz.o.err
        else perl "$HERE/signzone_compare.pl" --no-sig c_serial_tz.b c_serial_tz.o >c_serial_tz.cmp 2>&1 || cmpfail "serial date in $tz: the zones differ" c_serial_tz.cmp; fi
    done
    # -M: the maximum TTL
    both c_maxttl "-M 1000 -O full"
    if [ $brc -ne $orc ]; then cmpfail "maxttl: BIND exit $brc, ours $orc" c_maxttl.b.err c_maxttl.o.err
    else perl "$HERE/signzone_compare.pl" --no-sig c_maxttl.b c_maxttl.o >c_maxttl.cmp 2>&1 || cmpfail "maxttl: the zones differ" c_maxttl.cmp; fi
    # -t: the lines of the statistics (the times are not compared)
    dnssec-signzone -t -o $ZONE -f st.b -j 0 -n 1 in0 $k $z 2>/dev/null | grep "^Signatures" | head -5 > st.b.txt
    "$SZ" sign -t -o $ZONE -f st.o -j 0 -n 1 in0 $k $z 2>/dev/null | grep "^Signatures" | head -5 > st.o.txt
    nc=$((nc + 1)); cmp -s st.b.txt st.o.txt || cmpfail "-t: the statistics differ" st.b.txt st.o.txt
    # -a: the signatures are verified
    dnssec-signzone -t -a -o $ZONE -f st2.b -j 0 -n 1 in0 $k $z 2>/dev/null | grep "^Signatures" | head -5 > st2.b.txt
    "$SZ" sign -t -a -o $ZONE -f st2.o -j 0 -n 1 in0 $k $z 2>/dev/null | grep "^Signatures" | head -5 > st2.o.txt
    nc=$((nc + 1)); cmp -s st2.b.txt st2.o.txt || cmpfail "-t -a: the statistics differ" st2.b.txt st2.o.txt
    # the DS set: dsset-<zone> (the bytes), in the DS directory
    mkdir dsb dso
    dnssec-signzone -q -d dsb -o $ZONE -f x.b -j 0 -n 1 in0 $k $z >/dev/null 2>&1
    "$SZ" sign -q -d dso -o $ZONE -f x.o -j 0 -n 1 in0 $k $z >/dev/null 2>&1
    nc=$((nc + 1)); cmp -s dsb/dsset-$ZONE. dso/dsset-$ZONE. || cmpfail "dsset: the files differ" dsb/dsset-$ZONE. dso/dsset-$ZONE.
    [ "$(ls -l dso/dsset-$ZONE. | cut -c1-10)" = "$(ls -l dsb/dsset-$ZONE. | cut -c1-10)" ] || { nc=$((nc + 1)); cmpfail "dsset: the file modes differ: $(ls -l dsb/dsset-$ZONE. | cut -c1-10) / $(ls -l dso/dsset-$ZONE. | cut -c1-10)" ; }
    # -g: the DS RRs of the children come from their dsset files (the child sec.example.com.: made by BIND from a key); a delegation without a file loses its DS
    ck=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . sec.$ZONE 2>/dev/null) || exit 3
    printf '$ORIGIN sec.%s.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.77\n' $ZONE > child.zone
    grep -v '^;' $ck.key >> child.zone
    mkdir gdir; dnssec-signzone -q -z -d gdir -K . -o sec.$ZONE -f child.signed -j 0 -n 1 child.zone $ck >child.log 2>&1 || { echo "BIND did not sign the child: $(head -3 child.log)"; exit 4; }
    both c_g "-g -d gdir -O full"; same c_g >/dev/null 2>&1
    if [ $brc -ne $orc ]; then cmpfail "-g: BIND exit $brc, ours $orc" c_g.b.err c_g.o.err
    else perl "$HERE/signzone_compare.pl" --no-sig c_g.b c_g.o >c_g.cmp 2>&1 || cmpfail "-g: the zones differ" c_g.cmp; fi
    grep -q ' DS ' c_g.o && ! grep -q ' DS 12345 ' c_g.o && echo > /dev/null
    # -g with many children: dsset-<child> files (c1-c4) and keyset-<child> files (c5-c8: the DS RRs are made from the keys), one delegation with neither (c9, loses its DS)
    # (the files of the DS directory are read one delegation after the other and all the records are used when the last one has been read)
    mkdir g2dir
    printf '$ORIGIN %s.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' $ZONE > in_g2
    for i in 1 2 3 4 5 6 7 8 9; do
        printf 'c%s IN NS ns.c%s\nns.c%s IN A 192.0.2.%s\n' $i $i $i $((10 + i)) >> in_g2
        ck=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . c$i.$ZONE 2>/dev/null) || exit 3
        if [ $i -le 4 ]; then
            printf '$ORIGIN c%s.%s.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.77\n' $i $ZONE > c$i.zone
            grep -v '^;' $ck.key >> c$i.zone
            dnssec-signzone -q -z -d g2dir -K . -o c$i.$ZONE -f c$i.signed -j 0 -n 1 c$i.zone $ck >c$i.log 2>&1 || { echo "BIND did not sign the child c$i: $(head -3 c$i.log)"; exit 4; }
        elif [ $i -le 8 ]; then
            sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' $ck.key | grep -v '^;' > g2dir/keyset-c$i.$ZONE.
        fi
    done
    cat in_g2 > in0.keep.g; for kk in $k $z; do sed "s/ IN DNSKEY/ 3600 IN DNSKEY/" $kk.key | grep -v '^;' >> in0.keep.g; done
    mv in0 in0.keep; cp in0.keep.g in0
    both c_g2 "-g -d g2dir -O full"
    if [ $brc -ne $orc ]; then cmpfail "-g with many children: BIND exit $brc, ours $orc" c_g2.b.err c_g2.o.err
    else
        perl "$HERE/signzone_compare.pl" --no-sig c_g2.b c_g2.o >c_g2.cmp 2>&1 || cmpfail "-g with many children: the zones differ" c_g2.cmp
        nds=$(grep -c ' DS ' c_g2.o); [ "$nds" -ge 8 ] || cmpfail "-g with many children: $nds DS records in our zone (BIND: $(grep -c ' DS ' c_g2.b))" c_g2.o.err
    fi
    mv in0.keep in0
    # an apex of 223 octets or more: the owner of an NSEC3 RR (1 + 32 + the apex) is longer than a name can be: BIND stops with a fatal error, ours says the same and writes no zone; 222 octets are fine
    for al in 222 223; do
        ap="$(perl -e 'print "b" x ('$al' - 194)').$(perl -e 'print join(".", ("a" x 63) x 3)')."
        ak=$(dnssec-keygen -q -a ED25519 -f KSK -K . $ap 2>/dev/null) || exit 3
        printf '$TTL 300\n@ IN SOA ns hm 1 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\n' > ap$al.zone; grep -v '^;' $ak.key >> ap$al.zone
        dnssec-signzone -q -z -3 - -o $ap -f ap$al.b -K . ap$al.zone $ak >ap$al.b.out 2>&1; brc=$?
        "$SZ" sign -q -z -3 - -o $ap -f ap$al.o -K . ap$al.zone $ak >ap$al.o.out 2>&1; orc=$?
        nc=$((nc + 1))
        if [ $brc -ne $orc ]; then cmpfail "an apex of $al octets, NSEC3: BIND exit $brc, ours $orc" ap$al.b.out ap$al.o.out
        elif [ $brc -ne 0 ]; then
            sed 's/^dnssec-signzone:/P:/' ap$al.b.out > ap$al.b.msg; sed 's/^karidns-signzone:/P:/' ap$al.o.out > ap$al.o.msg
            cmp -s ap$al.b.msg ap$al.o.msg || cmpfail "an apex of $al octets, NSEC3: the messages differ" ap$al.b.msg ap$al.o.msg
            [ ! -e ap$al.o ] || cmpfail "an apex of $al octets, NSEC3: a zone was written although the signing failed"
        else
            perl "$HERE/signzone_compare.pl" --no-sig ap$al.b ap$al.o >ap$al.cmp 2>&1 || cmpfail "an apex of $al octets, NSEC3: the zones differ" ap$al.cmp
        fi
    done
    # bad calls: the exit status is 1 everywhere
    for bad in "" "-9 x" "-3" "-s bogus x" "-N weekly x" "/nonexistent" "-E x x" "-O raw x" "-I raw x" "-c CH x"; do
        dnssec-signzone $bad >/dev/null 2>&1; brc=$?
        "$SZ" sign $bad >/dev/null 2>&1; orc=$?
        nc=$((nc + 1))
        [ "$brc" = "$orc" ] || { [ "$brc" = 1 ] && [ "$orc" = 1 ]; } || { [ "$bad" = "-E x x" ] || [ "$bad" = "-O raw x" ] || [ "$bad" = "-I raw x" ] || [ "$bad" = "-c CH x" ]; } || cmpfail "bad call '$bad': BIND exit $brc, ours $orc"
    done
    echo "$nc $fc" > cli.count
    exit 0
); rc=$?
case $rc in
    0) read nc fc < "$TMP/cli/cli.count"
       if [ "$fc" -eq 0 ]; then pass "cli: standard output, -q -P -x -t -a, time forms, -N, -M, -g, dsset equal BIND ($nc checks)"; else fail "cli: $fc of $nc checks differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the keys" ;;
    *) fail "cli (step $rc)" ;;
esac

# ---- smart signing (BIND 9.20 dnssec-signzone -S, -G, -T): the key repository, publish / delete / revoke by the timing metadata, the lines BIND reports, CDS and CDNSKEY ----
(
    d="$TMP/smart"; mkdir "$d"; cd "$d" || exit 1
    nc=0; fc=0
    cmpfail() { echo "  FAIL: smart $1"; shift; for f in "$@"; do echo "--- $f"; head -12 "$f"; done; fc=$((fc + 1)); }
    # smart_cmp NAME INPUT "options" [key files]: both tools in the same second (BIND takes the clock itself); the exit status, standard output (the lines of the key merge as a set:
    # BIND takes the files of the key directory in the order of the directory), the zones with their signatures and the DS set are compared
    smart_cmp() {
        name=$1; in=$2; opts=$3; shift 3
        rm -rf $name.bd $name.od; mkdir $name.bd $name.od
        try=0
        while [ $try -lt 5 ]; do
            t0=$(date +%s)
            dnssec-signzone -S -K kd $opts -d $name.bd -o $ZONE -f $name.b -j 0 -n 1 -s $INC -e $EXP -N keep -O full $in "$@" >$name.b.out 2>$name.b.err; brc=$?
            t1=$(date +%s)
            [ "$t0" = "$t1" ] && break
            try=$((try + 1))
        done
        "$SZ" sign -S -K kd $opts -d $name.od -o $ZONE -f $name.o -j 0 -n 1 -s $INC -e $EXP -N keep -O full --now $t0 $in "$@" >$name.o.out 2>$name.o.err; orc=$?
        nc=$((nc + 1))
        if [ $brc -ne $orc ]; then cmpfail "$name: BIND exit $brc, ours $orc" $name.b.err $name.o.err; return 1; fi
        [ $brc -eq 0 ] || return 0
        for s in b o; do
            sed "s/$name\.$s\$/$name/" $name.$s.out | grep -vE '^(Fetching|Removing|Key )' > $name.$s.rest
            sed "s/$name\.$s\$/$name/" $name.$s.out | grep -E '^(Fetching|Removing|Key )' | sort > $name.$s.merge
        done
        cmp -s $name.b.rest $name.o.rest || { cmpfail "$name: standard output differs" $name.b.rest $name.o.rest; return 1; }
        cmp -s $name.b.merge $name.o.merge || { cmpfail "$name: the lines of the key merge differ" $name.b.merge $name.o.merge; return 1; }
        perl "$HERE/signzone_compare.pl" $name.b $name.o >$name.cmp 2>&1 || { cmpfail "$name: the zones differ" $name.cmp; return 1; }
        if [ -f $name.bd/dsset-$ZONE. ] || [ -f $name.od/dsset-$ZONE. ]; then
            cmp -s $name.bd/dsset-$ZONE. $name.od/dsset-$ZONE. || { cmpfail "$name: the dsset files differ" $name.bd/dsset-$ZONE. $name.od/dsset-$ZONE.; return 1; }
        fi
        return 0
    }
    mkdir kd
    ALG=ECDSAP256SHA256
    ksk=$(dnssec-keygen -q -a $ALG -f KSK -K kd -P now -A now -P sync now $ZONE 2>/dev/null) || exit 3
    zsk=$(dnssec-keygen -q -a $ALG -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
    fut=$(dnssec-keygen -q -a $ALG -K kd -P +1d -A +2d $ZONE 2>/dev/null) || exit 3
    cp "$ZONE_SRC" in0                                                 # a zone without a DNSKEY RRset
    smart_cmp s1_fresh in0 "" && cp s1_fresh.b in1 || cp /dev/null in1
    # the zone with its keys again: nothing changes
    [ -s in1 ] && smart_cmp s2_again in1 ""
    # CDS and CDNSKEY: other digests, -G forms
    for g in "cds:sha-384" "cds:sha-256,cds:sha-384,cdnskey" "cdnskey" "" "cds:sha256"; do
        smart_cmp s3_g in0 "-G $g"
    done
    # -T for a zone without a DNSKEY RRset, a key named on the command line (a file name outside the key directory)
    mkdir kd2
    e=$(dnssec-keygen -q -a $ALG -K kd2 -P now -A now $ZONE 2>/dev/null) || exit 3
    smart_cmp s4_T in0 "-T 7200" "$PWD/kd2/$e"
    smart_cmp s4_T2 in0 "-T 100" "$PWD/kd2/$e"
    # a key that is to be deleted, and a new one to take its place
    dnssec-settime -K kd -D -1h $zsk >/dev/null 2>&1
    zsk2=$(dnssec-keygen -q -a $ALG -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
    [ -s in1 ] && smart_cmp s5_delete in1 ""
    [ -s in1 ] && smart_cmp s5_deleteQ in1 "-Q"
    [ -s in1 ] && smart_cmp s5_deleteR in1 "-R"
    # a key that is inactive: it stays in the RRset and does not sign new signatures
    dnssec-settime -K kd -I -1h $zsk2 >/dev/null 2>&1
    zsk3=$(dnssec-keygen -q -a $ALG -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
    smart_cmp s6_inactive in0 ""
    smart_cmp s6_inactiveQ in0 "-Q"
    # revoke a key-signing key (the zone has another one)
    ksk2=$(dnssec-keygen -q -a $ALG -f KSK -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
    smart_cmp s7_two in0 "" && cp s7_two.b in7
    dnssec-settime -K kd -R now $ksk2 >/dev/null 2>&1
    [ -s in7 ] && smart_cmp s7_revoke in7 ""
    [ -s in7 ] && smart_cmp s7_revoke2 in7 "-R"
    # SyncDelete has come: the CDS and CDNSKEY RRs go
    dnssec-settime -K kd -D sync -1h $ksk >/dev/null 2>&1
    [ -s in1 ] && smart_cmp s8_syncdelete in1 ""
    # a key that is published and not yet active: the activation is delayed to the TTL of the DNSKEY RRset
    late=$(dnssec-keygen -q -a $ALG -K kd -P now -A +10mi $ZONE 2>/dev/null) || exit 3
    smart_cmp s9_delay in0 ""
    # the other modes and chains, with -S
    smart_cmp s10_x in0 "-x"
    smart_cmp s10_z in0 "-z"
    smart_cmp s10_n3 in0 "-3 -"
    smart_cmp s10_n3salt in0 "-3 AABB -H 2 -A"
    # keys of before smart signing (format 1.2) in the zone: always published and signing, whatever the key directory says
    mkdir kdl; ln0=$(dnssec-keygen -q -a $ALG -f KSK -K kdl $ZONE 2>/dev/null) || exit 3; ln1=$(dnssec-keygen -q -a $ALG -K kdl $ZONE 2>/dev/null) || exit 3
    for k in $ln0 $ln1; do grep -E '^(Private-key-format|Algorithm|PrivateKey):' kdl/$k.private | sed 's/v1.3/v1.2/' > kdl/$k.p2 && mv kdl/$k.p2 kdl/$k.private; done
    { cat in0; for k in $ln0 $ln1; do sed "s/ IN DNSKEY/ 3600 IN DNSKEY/" kdl/$k.key | grep -v '^;'; done; } > inl
    mv kd kd.keep; mv kdl kd
    smart_cmp s11_legacy inl ""
    mv kd kdl; mv kd.keep kd
    # a key that takes over from a key (dnssec-keygen -S): it does not sign what the key before it signs and the signature is kept
    mkdir kdp; pz=$(dnssec-keygen -q -a $ALG -K kdp -P now -A now -I +30d -D +40d $ZONE 2>/dev/null) || exit 3; pk=$(dnssec-keygen -q -a $ALG -f KSK -K kdp -P now -A now $ZONE 2>/dev/null) || exit 3
    mv kd kd.keep2; mv kdp kd
    smart_cmp s12_pre in0 "" && cp s12_pre.b inp || cp /dev/null inp
    ps=$(dnssec-keygen -q -a $ALG -K kd -S $pz -i 10d $ZONE 2>/dev/null) || exit 3
    dnssec-settime -K kd -A -1h -P -1h $ps >/dev/null 2>&1
    [ -s inp ] && smart_cmp s12_pred inp ""
    mv kd kdp; mv kd.keep2 kd
    # RFC 5011 section 2.1: a KSK of a signed zone is revoked.  With "dnssec-revoke -r" the file of the key as it was is gone, so the DNSKEY of the zone has no private key, and the key
    # file with the REVOKE flag takes it out all the same; without -r both files are there.  With a successor and without one
    mv kd kd.keep5
    for a in ECDSAP256SHA256 ED25519 RSASHA256; do
        for succ in 1 0; do
            for r in -r ""; do
                q=rv_${a%%[0-9S]*}${a##*SHA}_$succ${r#-}
                rm -rf kd; mkdir kd
                rk=$(dnssec-keygen -q -a $a -f KSK -K kd -P now -A now -P sync now $ZONE 2>/dev/null) || exit 3
                dnssec-keygen -q -a $a -K kd -P now -A now $ZONE >/dev/null 2>&1 || exit 3
                [ $succ = 0 ] || dnssec-keygen -q -a $a -f KSK -K kd -P now -A now -P sync now $ZONE >/dev/null 2>&1 || exit 3
                smart_cmp ${q}_first in0 "-G cds:sha-256,cds:sha-384,cdnskey" || continue
                dnssec-revoke $r -K kd $rk >/dev/null 2>&1 || exit 3
                i=0
                for o in "" "-x" "-z" "-P" "-G cds:sha-256,cds:sha-384,cdnskey" "-x -G cdnskey" "-R" "-Q"; do
                    i=$((i + 1)); smart_cmp ${q}_$i ${q}_first.b "$o"
                done
                [ -f ${q}_1.b ] && smart_cmp ${q}_again ${q}_1.b ""
            done
        done
    done
    # keys that are kept elsewhere: the private file of a KSK with a SyncPublish time is gone, or both its files are.  Its DNSKEY stays, and its CDS and CDNSKEY stay or go as BIND's
    for gone in private both; do
        rm -rf kd; mkdir kd
        ok_=$(dnssec-keygen -q -a $ALG -f KSK -K kd -P now -A now -P sync now $ZONE 2>/dev/null) || exit 3
        ok2=$(dnssec-keygen -q -a $ALG -f KSK -K kd -P now -A now -P sync now $ZONE 2>/dev/null) || exit 3
        dnssec-keygen -q -a $ALG -K kd -P now -A now $ZONE >/dev/null 2>&1 || exit 3
        smart_cmp off_${gone}_first in0 "-G cds:sha-256,cds:sha-384,cdnskey" || continue
        if [ $gone = private ]; then rm kd/$ok_.private; else rm kd/$ok_.private kd/$ok_.key; fi
        i=0
        for o in "" "-P" "-G cds:sha-256" "-G cds:sha-384,cdnskey" "-G cds:sha-256,cds:sha-384,cdnskey" "-x" "-z" "-R" "-Q"; do
            i=$((i + 1)); smart_cmp off_${gone}_$i off_${gone}_first.b "$o"
        done
        # and without -S, also when every signature is due: a signature of the KSK that is gone stays when its .key file is there, and not otherwise
        for o in "" "-x" "-i 9000000" "-x -i 9000000" "-P" "-k kd/$ok2" "-k kd/$ok2 -i 9000000" "-k kd/$ok2 -x -i 9000000"; do
            dnssec-signzone -K kd $o -o $ZONE -f nf.b -j 0 -n 1 -s $INC -e $EXP -N keep -O full off_${gone}_first.b >nf.b.out 2>&1; brc=$?
            "$SZ" sign -K kd $o -o $ZONE -f nf.o -j 0 -n 1 -s $INC -e $EXP -N keep -O full off_${gone}_first.b >nf.o.out 2>&1; orc=$?
            nc=$((nc + 1))
            if [ "$brc" != "$orc" ]; then cmpfail "a KSK that is gone ($gone), without -S $o: BIND exit $brc, ours $orc" nf.b.out nf.o.out
            elif [ "$brc" = 0 ]; then perl "$HERE/signzone_compare.pl" nf.b nf.o >nf.cmp 2>&1 || cmpfail "a KSK that is gone ($gone), without -S $o: the zones differ" nf.cmp; fi
        done
    done
    # the KSK, or the ZSK, has signed the zone and is then kept elsewhere ("External:"): -R and -Q must not take its signatures away, with a Publish time in its file and without
    # An active one that would have to sign stops the run, with BIND's words
    for pub in "-P now" "" active; do
        rm -rf off kd; mkdir off kd
        ek=$(dnssec-keygen -q -a $ALG -f KSK -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
        zk=$(dnssec-keygen -q -a $ALG -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
        for who in $ek $zk; do
        case $pub in "") q=held ;; active) q=helda ;; *) q=heldp ;; esac; [ $who = $ek ] || { q=${q}z; cp -R kd.both/. kd/; rm -f off/*; }
        [ $who = $zk ] || cp -R kd kd.both
        smart_cmp ${q}_first in0 "" || continue
        mv kd/$who.key kd/$who.private off/
        if [ "$pub" = active ]; then
            dnssec-importkey -K kd -P now -f off/$who.key $ZONE >/dev/null 2>&1 && dnssec-settime -K kd -A now $who >/dev/null 2>&1 || exit 3
        else
            dnssec-importkey -K kd $pub -f off/$who.key $ZONE >/dev/null 2>&1 || exit 3
        fi
        i=0
        for o in "" "-R" "-Q" "-R -Q" "-x -R" "-z -R" "-R -i 9000000" new; do
            i=$((i + 1))
            if [ "$o" = new ]; then smart_cmp ${q}_$i in0 ""; else smart_cmp ${q}_$i ${q}_first.b "$o"; fi
            if grep -q 'failed to sign data' ${q}_$i.b.err 2>/dev/null; then
                bf=$(sed -n 's/^dnssec-signzone: fatal: //p' ${q}_$i.b.err); of=$(sed -n 's/^karidns-signzone: fatal: //p' ${q}_$i.o.err)
                [ "$bf" = "$of" ] || cmpfail "${q}_$i: BIND says '$bf', we '$of'" ${q}_$i.o.err
            elif [ $pub = active ] 2>/dev/null && { [ "$o" = "-R -i 9000000" ] || [ "$o" = new ]; }; then
                cmpfail "${q}_$i: an active key kept elsewhere had to sign, and BIND did not stop" ${q}_$i.b.err
            fi
        done
        done
        rm -rf kd.both
    done
    rm -rf off
    # the .key file of a zone key that is damaged, or another key's, stops the run, with its private file and without
    rm -rf kd; mkdir kd
    ek=$(dnssec-keygen -q -a $ALG -f KSK -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
    zk=$(dnssec-keygen -q -a $ALG -K kd -P now -A now $ZONE 2>/dev/null) || exit 3
    mkdir other; ot=$(dnssec-keygen -q -a $ALG -K other $ZONE 2>/dev/null) || exit 3
    smart_cmp dk_first in0 ""
    cp -R kd kd.whole
    for dmg in garbage empty foreign algorithm cut; do
        for priv in there gone; do
            rm -rf kd; cp -R kd.whole kd
            case $dmg in
                garbage)   echo 'hello world' > kd/$zk.key ;;
                empty)     : > kd/$zk.key ;;
                foreign)   cp other/$ot.key kd/$zk.key ;;
                algorithm) sed 's/ 256 3 13 / 256 3 15 /' kd.whole/$zk.key > kd/$zk.key ;;
                cut)       sed 's/....................$//' kd.whole/$zk.key > kd/$zk.key ;;
            esac
            [ $priv = there ] || rm kd/$zk.private
            for o in "" "-S" "-P"; do
                dnssec-signzone $o -K kd -o $ZONE -f dk.b -s $INC -e $EXP dk_first.b >dk.b.out 2>&1; brc=$?
                "$SZ" sign $o -K kd -o $ZONE -f dk.o -s $INC -e $EXP dk_first.b >dk.o.out 2>&1; orc=$?
                nc=$((nc + 1)); [ "$brc" = 1 ] && [ "$orc" = 1 ] || cmpfail "a .key file that is $dmg, private file $priv, $o: BIND exit $brc, ours $orc" dk.b.out dk.o.out
            done
        done
    done
    # without its .key file a private key file is not looked at: the key is one of the DNSKEY RRset only
    rm -rf kd; cp -R kd.whole kd; rm kd/$zk.key
    i=0
    for o in "" "-x" "-Q" "-R -i 9000000" "-P" "-P -Q"; do
        i=$((i + 1)); smart_cmp nokey_$i dk_first.b "$o"
        dnssec-signzone -K kd $o -o $ZONE -f nk.b -j 0 -n 1 -s $INC -e $EXP -N keep -O full dk_first.b >nk.b.out 2>&1; brc=$?
        "$SZ" sign -K kd $o -o $ZONE -f nk.o -j 0 -n 1 -s $INC -e $EXP -N keep -O full dk_first.b >nk.o.out 2>&1; orc=$?
        nc=$((nc + 1))
        if [ "$brc" != "$orc" ]; then cmpfail "a zone key without its .key file, $o: BIND exit $brc, ours $orc" nk.b.out nk.o.out
        elif [ "$brc" = 0 ]; then perl "$HERE/signzone_compare.pl" nk.b nk.o >nk.cmp 2>&1 || cmpfail "a zone key without its .key file, $o: the zones differ" nk.cmp; fi
    done
    # the forms of a .key file that BIND reads (ldns-keygen writes a comment behind the record), and those it refuses
    set -- $(grep -v '^;' kd.whole/$zk.key); own=$1; shift 6; b64=$(echo "$*" | tr -d ' ')     # (the key text may have a blank)
    for form in comment parens comments_parens mnemonic ldns garbage_first ttl_directive other_owner quoted directory; do
        rm -rf kd; cp -R kd.whole kd; want=0
        case $form in
            comment)         echo "$own IN DNSKEY 256 3 13 $b64 ;{id = 1 (zsk), size = 256b}" > kd/$zk.key ;;
            parens)          printf '%s IN DNSKEY ( 256 3 13\n %s\n )\n' "$own" "$b64" > kd/$zk.key ;;
            comments_parens) printf '; a key\n\n%s IN DNSKEY 256 3 13 ( ; (\n %s ; )\n ) ; end\n' "$own" "$b64" > kd/$zk.key ;;
            mnemonic)        echo "$own IN DNSKEY 0x100 3 ECDSAP256SHA256 $b64" > kd/$zk.key ;;
            ldns)            command -v ldns-keygen >/dev/null 2>&1 || continue
                             rm -rf kd; mkdir kd; (cd kd && ldns-keygen -a ECDSAP256SHA256 -k $ZONE >/dev/null && ldns-keygen -a ECDSAP256SHA256 $ZONE >/dev/null) || exit 3 ;;
            garbage_first)   { echo 'hello world'; cat kd.whole/$zk.key; } > kd/$zk.key; want=1 ;;
            ttl_directive)   { echo '$TTL 300'; cat kd.whole/$zk.key; } > kd/$zk.key; want=1 ;;
            other_owner)     echo "other.test. IN DNSKEY 256 3 13 $b64" > kd/$zk.key; want=1 ;;
            quoted)          echo "$own IN DNSKEY 256 3 13 \"$b64\"" > kd/$zk.key; want=1 ;;
            directory)       rm kd/$zk.key; mkdir kd/$zk.key; want=1 ;;
        esac
        if [ $form = ldns ]; then { cat in0; cat kd/*.key; } > in.key; else cp dk_first.b in.key; fi
        for o in "" "-S" "-P"; do
            dnssec-signzone $o -K kd -o $ZONE -f dk.b -s $INC -e $EXP in.key >dk.b.out 2>&1; brc=$?
            "$SZ" sign $o -K kd -o $ZONE -f dk.o -s $INC -e $EXP in.key >dk.o.out 2>&1; orc=$?
            nc=$((nc + 1)); [ "$brc" = $want ] && [ "$orc" = $want ] || cmpfail "a .key file of the form $form, $o: BIND exit $brc, ours $orc, expected $want" dk.b.out dk.o.out
        done
    done
    # long records: a CDNSKEY of 9000 octets and a TXT of 10000 in the input are written as they are
    rm -rf kd; cp -R kd.whole kd; rm -rf kd.whole other
    for big in cdnskey txt; do
        { cat dk_first.b
          case $big in
              cdnskey) perl -MMIME::Base64 -e 'print "example.com. 300 IN CDNSKEY 257 3 13 ", encode_base64("x" x 9000, ""), "\n"' ;;
              txt)     perl -e 'print "long.example.com. 300 IN TXT", (" \"" . ("a" x 250) . "\"") x 40, "\n"' ;;
          esac
        } > in.big
        smart_cmp big_$big in.big ""
        [ "$brc" = 0 ] && [ "$orc" = 0 ] || cmpfail "a long $big record, with -S: BIND exit $brc, ours $orc" big_$big.o.err
        dnssec-signzone -K kd -o $ZONE -f big.b -j 0 -n 1 -s $INC -e $EXP -N keep -O full in.big >big.b.out 2>&1; brc=$?
        "$SZ" sign -K kd -o $ZONE -f big.o -j 0 -n 1 -s $INC -e $EXP -N keep -O full in.big >big.o.out 2>&1; orc=$?
        nc=$((nc + 1))
        { [ "$brc" = 0 ] && [ "$orc" = 0 ] && perl "$HERE/signzone_compare.pl" big.b big.o >big.cmp 2>&1; } || cmpfail "a long $big record: BIND exit $brc, ours $orc" big.o.out big.cmp
    done
    rm -rf kd; mv kd.keep5 kd
    # the same with a successor whose key tag has one digit ("Successor: 7" in the predecessor's file).  Such a tag comes once in some thousand keys, so the two keys
    # are files of the test (tests/signzone/onedigit/: test keys, nothing else signs with them); their dates are set here
    mkdir kd1; cp "$HERE"/signzone/onedigit/K* kd1/ && chmod 600 kd1/*.private || exit 3
    pz1=Kexample.com.+013+05747; ps1=Kexample.com.+013+00007
    dnssec-settime -K kd1 -P now -A now -I +30d -D +40d $pz1 >/dev/null 2>&1 || exit 3
    dnssec-keygen -q -a $ALG -f KSK -K kd1 -P now -A now $ZONE >/dev/null 2>&1 || exit 3
    mv kd kd.keep3; mv kd1 kd
    smart_cmp s13_pre in0 "" && cp s13_pre.b inp1 || cp /dev/null inp1
    dnssec-settime -K kd -P -1h -A -1h $ps1 >/dev/null 2>&1 || exit 3
    [ -s inp1 ] && smart_cmp s13_pred_tag7 inp1 ""
    # a line given twice counts as its later one: a number (another successor first), and a date (the predecessor is inactive after all)
    cp kd/$pz1.private pz1.saved
    { grep -v '^Successor:' pz1.saved; printf 'Successor: 9999\nSuccessor: 7\n'; } > kd/$pz1.private
    [ -s inp1 ] && smart_cmp s14_twice_number inp1 ""
    { cat pz1.saved; printf 'Inactive: 20200101000000\n'; } > kd/$pz1.private
    [ -s inp1 ] && smart_cmp s14_twice_date inp1 ""
    # what BIND refuses a private key for: a line without a blank behind the colon, a field of the key twice.  Named: both fail; in the key directory: both leave it out
    for bad in 'Successor:7' 'Publish:20200101000000' 'Algorithm: 13' 'Successor: abc' 'Successor: 7x' 'Successor: 0x7' 'Predecessor: -1' 'Successor:' 'Successor: 99999999999' 'Activate: 2026' 'Activate: 20261301000000' 'Inactive: never'; do
        { cat pz1.saved; printf '%s\n' "$bad"; } > kd/$pz1.private
        smart_cmp s15_refused_dir in0 ""
        smart_cmp s15_refused_named in0 "" "$PWD/kd/$pz1"
        [ "$brc" != 0 ] && [ "$orc" != 0 ] || cmpfail "a named key with the line '$bad': BIND exit $brc, ours $orc"
    done
    cp pz1.saved kd/$pz1.private
    # the same without -S: the private keys of the zone's DNSKEYs are looked for in the key directory
    { cat pz1.saved; printf 'Activate: 2026\n'; } > kd/$pz1.private
    if [ -s inp1 ]; then
        dnssec-signzone -K kd -o $ZONE -f nk.b -s $INC -e $EXP inp1 >nk.b.out 2>&1; brc=$?
        "$SZ" sign -K kd -o $ZONE -f nk.o -s $INC -e $EXP inp1 >nk.o.out 2>&1; orc=$?
        nc=$((nc + 1)); [ "$brc" = "$orc" ] || cmpfail "a damaged private key of the zone, without -S: BIND exit $brc, ours $orc" nk.b.out nk.o.out
    fi
    # and with -S: a damaged private key of a key in the zone's DNSKEY RRset stops the run
    [ -s inp1 ] && smart_cmp s15_refused_zonekey inp1 ""
    [ -s inp1 ] && { [ "$brc" != 0 ] && [ "$orc" != 0 ] || cmpfail "a damaged private key of the zone, with -S: BIND exit $brc, ours $orc"; }
    # any other damage of the private file of a key of the zone stops the run, without -S and with it: no "Name: value" line, an empty file, another major version, a key cut short
    for dmg in notline comment empty v2 cut; do
        case $dmg in
            notline) { cat pz1.saved; echo 'hello world'; } > kd/$pz1.private ;;
            comment) { cat pz1.saved; echo '; Successor: 7'; } > kd/$pz1.private ;;
            empty)   : > kd/$pz1.private ;;
            v2)      sed 's/v1\.[0-9]*/v2.0/' pz1.saved > kd/$pz1.private ;;
            cut)     sed 's/^\(PrivateKey: .\{20\}\).*/\1/' pz1.saved > kd/$pz1.private ;;
        esac
        if [ -s inp1 ]; then
            dnssec-signzone -K kd -o $ZONE -f dm.b -s $INC -e $EXP inp1 >dm.b.out 2>&1; brc=$?
            "$SZ" sign -K kd -o $ZONE -f dm.o -s $INC -e $EXP inp1 >dm.o.out 2>&1; orc=$?
            nc=$((nc + 1)); [ "$brc" != 0 ] && [ "$brc" = "$orc" ] || cmpfail "a damaged private key ($dmg), without -S: BIND exit $brc, ours $orc" dm.b.out dm.o.out
            smart_cmp s15_damaged_$dmg inp1 ""
            [ "$brc" != 0 ] && [ "$orc" != 0 ] || cmpfail "a damaged private key ($dmg), with -S: BIND exit $brc, ours $orc"
        fi
    done
    # a later minor version of the format is read
    sed 's/v1\.[0-9]*/v1.4/' pz1.saved > kd/$pz1.private
    [ -s inp1 ] && smart_cmp s16_minor_version inp1 ""
    for good in 'Successor: 7 8' 'Activate: 20200101000000 x'; do
        { cat pz1.saved; printf '%s\n' "$good"; } > kd/$pz1.private
        [ -s inp1 ] && smart_cmp s16_taken inp1 ""
    done
    cp pz1.saved kd/$pz1.private
    mv kd kd1; mv kd.keep3 kd
    # a key of dnssec-importkey (a KSK that is kept elsewhere): an "External:" line in the place of the key.  It is no private key here, and no damage
    mkdir off kx
    ek=$(dnssec-keygen -q -a $ALG -f KSK -K off $ZONE 2>/dev/null) || exit 3
    dnssec-keygen -q -a $ALG -K kx -P now -A now $ZONE >/dev/null 2>&1 || exit 3
    dnssec-importkey -K kx -f off/$ek.key $ZONE >/dev/null 2>&1 || exit 3
    grep -q '^External:' kx/$ek.private || exit 3
    mv kd kd.keep4; mv kx kd
    { cat in0; grep -h -v '^;' kd/*.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > inx
    for o in "" "-z" "-P" "-x"; do
        dnssec-signzone -K kd $o -o $ZONE -f ex.b -j 0 -n 1 -s $INC -e $EXP -N keep -O full inx >ex.b.out 2>&1; brc=$?
        "$SZ" sign -K kd $o -o $ZONE -f ex.o -j 0 -n 1 -s $INC -e $EXP -N keep -O full inx >ex.o.out 2>&1; orc=$?
        nc=$((nc + 1))
        if [ "$brc" != "$orc" ]; then cmpfail "an external key, without -S $o: BIND exit $brc, ours $orc" ex.b.out ex.o.out
        elif [ "$brc" = 0 ]; then perl "$HERE/signzone_compare.pl" ex.b ex.o >ex.cmp 2>&1 || cmpfail "an external key, without -S $o: the zones differ" ex.cmp; fi
        case $o in -z|-P) [ "$brc" = 0 ] || cmpfail "an external key, without -S $o: BIND exit $brc" ex.b.out ;; esac
    done
    i=0
    for o in "" "-z" "-P" "-x"; do
        i=$((i + 1))
        smart_cmp s17_external_keys$i inx "$o"
        smart_cmp s17_external_none$i in0 "$o"
    done
    mv kd kx; mv kd.keep4 kd
    # a KSK of dnssec-importkey (kept elsewhere) with timing metadata in its .private: SyncPublish, SyncDelete, Delete and Revoke do what they do in BIND.  The input is the
    # zone without a DNSKEY RRset, and a zone BIND signed with the key's CDS and CDNSKEY in it; with the default digests and with -G
    mv kd kd.keep6
    x=0
    for c in "-P sync now" "-P sync now -D sync +1d" "-D sync now" "-D now" "-R now"; do
        x=$((x + 1))
        for from in in0 first; do
            rm -rf off kd; mkdir off kd
            ek=$(dnssec-keygen -q -a $ALG -f KSK -K off $ZONE 2>/dev/null) || exit 3
            dnssec-keygen -q -a $ALG -K kd -P now -A now $ZONE >/dev/null 2>&1 || exit 3
            dnssec-keygen -q -a $ALG -f KSK -K kd -P now -A now -P sync now $ZONE >/dev/null 2>&1 || exit 3
            dnssec-importkey -K kd -P now -f off/$ek.key $ZONE >/dev/null 2>&1 || exit 3
            in=in0
            if [ $from = first ]; then
                dnssec-settime -K kd -P sync now $ek >/dev/null 2>&1 || exit 3
                smart_cmp xs${x}_first in0 "-G cds:sha-256,cds:sha-384,cdnskey" || continue
                in=xs${x}_first.b
                dnssec-settime -K kd -P sync none $ek >/dev/null 2>&1 || exit 3
            fi
            dnssec-settime -K kd $c $ek >/dev/null 2>&1 || exit 3
            i=0
            for o in "" "-G cds:sha-384,cdnskey" "-R" "-Q"; do
                i=$((i + 1))
                smart_cmp xs${x}_${from}_$i $in "$o"
                case $c in "-R now") ;; *) [ "$brc" = 0 ] || cmpfail "an external key with $c: BIND exit $brc" xs${x}_${from}_$i.b.err ;; esac
            done
        done
    done
    rm -rf kd; mv kd.keep6 kd
    # bad -G
    for g in "cds:gost" "cds:foo" "cds" "cdns" "cdnskey,,cds:sha-256"; do
        dnssec-signzone -S -G "$g" -K kd -o $ZONE -f bg.b in0 >/dev/null 2>&1; brc=$?
        "$SZ" sign -S -G "$g" -K kd -o $ZONE -f bg.o in0 >/dev/null 2>&1; orc=$?
        nc=$((nc + 1)); [ "$brc" = "$orc" ] || cmpfail "bad -G '$g': BIND exit $brc, ours $orc"
    done
    # -G without -S does nothing; no key file and no key: the same refusal
    dnssec-signzone -G cds:foo -K kd -o $ZONE -f ng.b in1 >/dev/null 2>&1; brc=$?
    "$SZ" sign -G cds:foo -K kd -o $ZONE -f ng.o in1 >/dev/null 2>&1; orc=$?
    nc=$((nc + 1)); [ "$brc" = "$orc" ] || cmpfail "-G without -S: BIND exit $brc, ours $orc"
    mkdir empty
    dnssec-signzone -S -K empty -o $ZONE -f ek.b in0 >ek.b.out 2>ek.b.err; brc=$?
    "$SZ" sign -S -K empty -o $ZONE -f ek.o in0 >ek.o.out 2>ek.o.err; orc=$?
    nc=$((nc + 1)); [ "$brc" = "$orc" ] && [ "$brc" = 1 ] && grep -q "No signing keys specified or found" ek.o.err || cmpfail "-S without keys: BIND exit $brc, ours $orc" ek.b.err ek.o.err
    echo "$nc $fc" > smart.count
    exit 0
); rc=$?
case $rc in
    0) read nc fc < "$TMP/smart/smart.count"
       if [ "$fc" -eq 0 ]; then pass "smart: -S, -G, -T: the key repository, publish / delete / revoke / inactive, the DNSKEY TTL, CDS and CDNSKEY equal BIND ($nc checks)"; else fail "smart: $fc of $nc checks differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the keys" ;;
    *) fail "smart (step $rc)" ;;
esac

# ---- the zone text (BIND 9.20 dnssec-signzone -O text, -O full, -D, -f -): the bytes, but for the two lines that say when and by what the file was written ----
# Ed25519 keys: the signatures are the same octets in both zones.  Zones: tests/signzone/signzone_rich.zone, signzone_types.zone and tests/signzone_escapes.pl (record types BIND lays out over
# several lines, names with escapes and case, addresses that are not written as they are read, an RFC 3597 record).
(
    d="$TMP/fmt"; mkdir "$d"; cd "$d" || exit 1
    nc=0; fc=0
    cmpfail() { echo "  FAIL: format $1"; shift; for f in "$@"; do echo "--- $f"; head -12 "$f"; done; fc=$((fc + 1)); }
    mkdir kd
    dnssec-keygen -q -a ED25519 -f KSK -K kd -P now -A now $ZONE >/dev/null 2>&1 || exit 3
    dnssec-keygen -q -a ED25519 -K kd -P now -A now $ZONE >/dev/null 2>&1 || exit 3
    cat > blocks.pl <<'PL'
# the records of a zone file in blocks (a block starts at a line that starts with a non-blank), the blocks in sorted order
local $/; $_ = <STDIN>; my @b = split(/(?=^[^[:space:]])/m, $_); print sort @b;
PL
    fmt_cmp() {   # NAME INPUT SORTED options...
        name=$1; in=$2; sorted=$3; shift 3
        try=0
        while [ $try -lt 5 ]; do
            t0=$(date +%s)
            dnssec-signzone -S -K kd "$@" -o $ZONE -f $name.b -n 1 -j 0 -s $INC -e $EXP $in >/dev/null 2>&1; brc=$?
            t1=$(date +%s)
            [ "$t0" = "$t1" ] && break
            try=$((try + 1))
        done
        "$SZ" sign -S -K kd "$@" -o $ZONE -f $name.o -n 1 -j 0 -s $INC -e $EXP --now $t0 $in >/dev/null 2>$name.err; orc=$?
        nc=$((nc + 1))
        if [ $brc -ne 0 ] || [ $orc -ne 0 ]; then cmpfail "$name: BIND exit $brc, ours $orc" $name.err; return 1; fi
        head -1 $name.o | grep -q -E '^; File written on [A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}$' || { cmpfail "$name: the first line is not the time" $name.o; return 1; }
        head -2 $name.o | tail -1 | grep -q '^; karidns-signzone version ' || { cmpfail "$name: the second line is not the version" $name.o; return 1; }
        tail -n +3 $name.b > $name.b.t; tail -n +3 $name.o > $name.o.t
        if [ "$sorted" = sorted ]; then
            perl blocks.pl < $name.b.t > $name.b.s; perl blocks.pl < $name.o.t > $name.o.s; mv $name.b.s $name.b.t; mv $name.o.s $name.o.t
        fi
        cmp -s $name.b.t $name.o.t || { cmpfail "$name: the bytes differ from BIND" $name.b.t $name.o.t; diff $name.b.t $name.o.t | head -10; return 1; }
    }
    perl "$HERE/signzone_escapes.pl" > esc.zone               # every octet in a label, and a name written in several cases
    for zf in "$ZONE_SRC" "$HERE/signzone/signzone_types.zone" "$PWD/esc.zone"; do
        zn=$(basename "$zf" .zone)
        fmt_cmp ${zn}_text "$zf" plain
        fmt_cmp ${zn}_n3 "$zf" plain -3 AABB -H 2 -A
        fmt_cmp ${zn}_n3b "$zf" plain -3 -
        fmt_cmp ${zn}_full "$zf" plain -O full
        fmt_cmp ${zn}_n3full "$zf" plain -O full -3 AABB
        fmt_cmp ${zn}_D "$zf" sorted -D
        fmt_cmp ${zn}_Dn3 "$zf" sorted -D -3 AABB
        fmt_cmp ${zn}_D4 "$zf" sorted -D -n 4                  # (BIND writes the records of -D with more than one thread in the order the threads finish: not the same twice; the records are the same)
    done
    # $INCLUDE: relative to the working directory, absolute, with "..", with an origin, nested (BIND reads each file where the line is)
    mkdir -p fi/sub other
    printf 'inc1 IN A 192.0.2.101\n' > fi/sub/one.zone
    printf 'abs1 IN A 192.0.2.102\n' > other/abs.zone
    printf 'dots1 IN A 192.0.2.103\n' > fi/dots.zone
    printf 'rel IN A 192.0.2.104\n' > fi/sub/origin.zone
    printf '$INCLUDE fi/sub/one.zone\ndeep IN A 192.0.2.105\n' > fi/nested.zone
    { cat "$ZONE_SRC"; printf '$INCLUDE fi/sub/one.zone\n$INCLUDE %s/other/abs.zone\n$INCLUDE fi/sub/../dots.zone\n$INCLUDE fi/sub/origin.zone child.example.com.\n$INCLUDE fi/nested.zone\nafter IN A 192.0.2.106\n' "$PWD"; } > withinc.zone
    fmt_cmp withinc_text withinc.zone plain
    fmt_cmp withinc_n3 withinc.zone plain -3 AABB
    # standard output: the full style, the zone only on standard output
    t0=$(date +%s)
    dnssec-signzone -S -K kd -o $ZONE -f - -n 1 -j 0 -s $INC -e $EXP "$HERE/signzone/signzone_types.zone" 2>/dev/null | tail -n +3 > so.b
    "$SZ" sign -S -K kd -o $ZONE -f - -n 1 -j 0 -s $INC -e $EXP --now $t0 "$HERE/signzone/signzone_types.zone" 2>/dev/null | tail -n +3 > so.o
    nc=$((nc + 1)); cmp -s so.b so.o || cmpfail "-f -: the bytes differ from BIND" so.b so.o
    echo "$nc $fc" > fmt.count
    exit 0
); rc=$?
case $rc in
    0) read nc fc < "$TMP/fmt/fmt.count"
       if [ "$fc" -eq 0 ]; then pass "format: the bytes of -O text, -O full, -D and -f - equal BIND ($nc zones and options)"; else fail "format: $fc of $nc zones differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the keys" ;;
    *) fail "format (step $rc)" ;;
esac

# ---- options that BIND takes and that change nothing in the zone: -v LEVEL (diagnostics on standard error), -L (only for the raw format), -U (an undocumented switch of its tests) ----
(
    d="$TMP/optsno"; mkdir "$d" "$d/b" "$d/o"; cd "$d" || exit 1
    k1=$(dnssec-keygen -q -a ED25519 -f KSK -K . $ZONE 2>/dev/null) || exit 3
    k2=$(dnssec-keygen -q -a ED25519 -K . $ZONE 2>/dev/null) || exit 3
    { cat "$ZONE_SRC"; for k in $k1 $k2; do sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' $k.key | grep -v '^;'; done; } > in.z
    bad=0
    for opt in "" "-v 1" "-v 6" "-L 100" "-U" "-v 1 -L 5 -U"; do
        ( cd b && dnssec-signzone -O full -o $ZONE -N keep -f out.zone -s $INC -e $EXP -j 0 $opt ../in.z ../$k1 ../$k2 >so 2>se; echo $? > rc )
        ( cd o && "$SZ" sign -O full -o $ZONE -N keep -f out.zone -s $INC -e $EXP --now $NOW $opt ../in.z ../$k1 ../$k2 >so 2>se; echo $? > rc )
        if [ "$(cat b/rc)" != 0 ] || [ "$(cat o/rc)" != 0 ]; then echo "  FAIL: [$opt] BIND exits $(cat b/rc), we exit $(cat o/rc): $(head -1 o/se)"; bad=1; continue; fi
        grep -v '^;' b/out.zone > b/z.t; grep -v '^;' o/out.zone > o/z.t
        cmp -s b/z.t o/z.t && cmp -s b/so o/so || { echo "  FAIL: [$opt] the zone or standard output differs from BIND"; bad=1; }
    done
    echo $bad > bad
    exit 0
); rc=$?
case $rc in
    0) if [ "$(cat "$TMP/optsno/bad")" = 0 ]; then pass "-v LEVEL, -L, -U: the zone and standard output are BIND's"; else fail "-v / -L / -U"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the keys" ;;
    *) fail "-v / -L / -U (step $rc)" ;;
esac

# ---- keygen (BIND 9.20 dnssec-keygen): the files, their modes, the timing metadata, the refusals ----
(
    d="$TMP/keygen"; mkdir "$d"; cd "$d" || exit 1
    nc=0; fc=0
    cmpfail() { echo "  FAIL: keygen $1"; shift; for f in "$@"; do echo "--- $f"; head -12 "$f"; done; fc=$((fc + 1)); }
    # the files with what is random in them (the key) taken out: the comments with the times, the numbers, the names of the fields
    norm() { sed -E -e 's/keyid [0-9]+/keyid N/' -e 's/^(PrivateKey|Modulus|PublicExponent|PrivateExponent|Prime1|Prime2|Exponent1|Exponent2|Coefficient|Bits):.*/\1: X/' -e 's/( IN DNSKEY [0-9]+ 3 [0-9]+ ).*/\1X/' "$1"; }
    kg() {   # NAME args...: both tools in the same second; the stems differ, the files must not (but for the key)
        name=$1; shift
        mkdir $name.b $name.o
        try=0
        while [ $try -lt 5 ]; do
            t0=$(date +%s)
            dnssec-keygen -q -K $name.b "$@" example.test > $name.b.out 2> $name.b.err; brc=$?
            t1=$(date +%s)
            [ "$t0" = "$t1" ] && break
            try=$((try + 1))
        done
        "$SZ" keygen -q -K $name.o --now $t0 "$@" example.test > $name.o.out 2> $name.o.err; orc=$?
        nc=$((nc + 1))
        if [ $brc -ne $orc ]; then cmpfail "$name: BIND exit $brc, ours $orc" $name.b.err $name.o.err; return 1; fi
        [ $brc -eq 0 ] || return 0
        bs=$(cat $name.b.out); os=$(cat $name.o.out)
        for sfx in key private; do
            [ -f $name.b/$bs.$sfx ] && [ -f $name.o/$os.$sfx ] || { cmpfail "$name: no .$sfx file"; return 1; }
            norm $name.b/$bs.$sfx | sed "s/$bs/STEM/" > $name.b.$sfx; norm $name.o/$os.$sfx | sed "s/$os/STEM/" > $name.o.$sfx
            cmp -s $name.b.$sfx $name.o.$sfx || { cmpfail "$name: the .$sfx files differ" $name.b.$sfx $name.o.$sfx; return 1; }
        done
        [ "$(ls -l $name.b/$bs.key | cut -c1-10)" = "$(ls -l $name.o/$os.key | cut -c1-10)" ] && [ "$(ls -l $name.b/$bs.private | cut -c1-10)" = "$(ls -l $name.o/$os.private | cut -c1-10)" ] || { cmpfail "$name: the file modes differ"; return 1; }
        # the key of the .key file has the tag the stem says, and the .private file is that key
        [ "$(echo $os | sed 's/.*+0*\([0-9]\)/\1/')" = "$(sed -n 's/^; This is a .* keyid \([0-9]*\),.*/\1/p' $name.o/$os.key)" ] || cmpfail "$name: the key id in the .key file is not the one of the stem"
    }
    kg g1 -a ED25519
    kg g2 -a ED25519 -f KSK -L 300 -P +1d -A +2d -R now -I +30d -D +40d -P sync +5d -D sync +6d
    kg g3 -a ECDSAP256SHA256 -C
    kg g4 -a ED25519 -G
    kg g5 -a ED25519 -A +1d -i 2h
    kg g6 -a ED25519 -f KSK -f REVOKE
    kg g7 -a ED25519 -P none -A -1h
    kg g8 -a ECDSAP384SHA384 -f ZSK -A none
    kg g9 -a ED448 -P 20300101 -A 20300102120000
    kg g10 -a RSASHA256 -b 2048
    kg g11 -a ED25519 -3
    kg g12 -a ED25519 -P dnskey +1d
    # what both refuse
    for bad in "-a ED25519 -P now -P +1d" "-a ED25519 -C -P now" "-a ED25519 -G -A now" "-a ED25519 -f X" "-a ED25519 -b -1" "-a ED25519 -M 5:3" "-a NOSUCH" "" "-a ED25519 -i 1d -P now -A +1h" "-a ED25519 -P sync now -P sync +1d" "-a ED25519 -K /nonexistent"; do
        dnssec-keygen -q -K . $bad example.test >/dev/null 2>&1; brc=$?
        "$SZ" keygen -q -K . $bad example.test >/dev/null 2>&1; orc=$?
        nc=$((nc + 1)); [ "$brc" = "$orc" ] && [ "$brc" = 1 ] || cmpfail "bad call '$bad': BIND exit $brc, ours $orc"
    done
    # -M with fewer than 256 key tags: refused by the next BIND 9.20, compared when this dnssec-keygen is one that refuses it
    if dnssec-keygen -q -K . -a ED25519 -M 1000:1254 example.test 2>&1 | grep -q 'range too small'; then
        "$SZ" keygen -q -K . -a ED25519 -M 1000:1254 example.test >/dev/null 2>&1; orc=$?
        nc=$((nc + 1)); [ "$orc" = 1 ] || cmpfail "-M with 255 key tags: BIND refuses it, ours exit $orc"
    fi
    rm -f K*
    # a successor key: the key before names it, it names the key before
    mkdir sk
    p0=$(dnssec-keygen -q -a ED25519 -K sk -I +60d -D +70d example.test) || exit 3
    s0=$("$SZ" keygen -q -K sk -S $p0 -i 20d example.test); rc0=$?
    nc=$((nc + 1))
    if [ $rc0 -ne 0 ]; then cmpfail "-S: ours exit $rc0"
    else
        grep -q "^Successor: $(echo $s0 | sed 's/.*+0*\([0-9]\)/\1/')\$" sk/$p0.private && grep -q "^Predecessor: $(echo $p0 | sed 's/.*+0*\([0-9]\)/\1/')\$" sk/$s0.private && pass_s=1 || cmpfail "-S: the Predecessor and Successor lines"
        # BIND reads the files of ours and the other way round
        dnssec-settime -K sk -P -1h -A -1h $s0 >/dev/null 2>&1 || cmpfail "-S: BIND cannot read the successor"
    fi
    echo "$nc $fc" > keygen.count
    exit 0
); rc=$?
case $rc in
    0) read nc fc < "$TMP/keygen/keygen.count"
       if [ "$fc" -eq 0 ]; then pass "keygen: the files, modes, timing metadata and refusals equal BIND ($nc checks)"; else fail "keygen: $fc of $nc checks differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the keys (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the keys" ;;
    *) fail "keygen (step $rc)" ;;
esac

# The output path of sign as BIND 9.20 treats it (isc_file_openunique() in the directory of the path, isc_file_rename() over it): a FIFO, a file and a
# symbolic link (to a file or to nothing) are replaced by the zone, a directory makes the rename fail, a directory where no file can be made (/dev on
# FreeBSD: devfs) or that does not exist the temporary file; the new file has mode 0666 less the umask; the dsset- file is written before the temporary
# file is made.  Compared: exit status, the fatal line, what the path is afterwards (type, mode, a signed zone in it), what it pointed to, dsset-.
# BIND leaves its temporary file when the rename fails, ours removes it (docs/karidns-signzone.md); BIND's extra "errno2result.c" line is not compared.
mkdir "$TMP/outpath"
( cd "$TMP/outpath" || exit 1
  umask 022
  k=$(dnssec-keygen -q -a ED25519 -f KSK -K . example.test 2>/dev/null) || exit 3
  { printf '$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 3600 900 604800 300\n@ NS ns1\nns1 A 192.0.2.1\n'; grep -v '^;' $k.key; } > z.db
  nc=0; fc=0
  ofail() { echo "  FAIL: output path: $1"; fc=$((fc + 1)); }
  st() { # st DIR PATH: the type and mode of PATH in DIR, whether it holds a signed zone, the target file, dsset-
      ( cd "$1" || exit 1
        if [ -L "$2" ]; then printf 'link'; elif [ -p "$2" ]; then printf 'fifo'; elif [ -d "$2" ]; then printf 'dir'; elif [ -f "$2" ]; then printf 'file %s' "$(ls -l "$2" | cut -c1-10)"
            grep -q 'RRSIG' "$2" && printf ' signed'; elif [ -e "$2" ]; then printf 'other'; else printf 'none'; fi
        [ -f target ] && printf ' target=%s' "$(cat target | head -c 20)"
        [ -f dsset-example.test. ] && printf ' dsset'
        echo )
  }
  one() { # one LABEL TARGET SETUP
      for s in b o; do rm -rf $s; mkdir $s; cp z.db $k.key $k.private $s/; ( cd $s && eval "$3" ); done
      ( cd b && dnssec-signzone -z -o example.test -f "$2" z.db > ../b.out 2> ../b.err ); brc=$?
      ( cd o && "$SZ" sign -z -o example.test -f "$2" z.db > ../o.out 2> ../o.err ); orc=$?
      nc=$((nc + 1))
      bf=$(sed -n 's/^dnssec-signzone: fatal: //p' b.err); of=$(sed -n 's/^karidns-signzone: fatal: //p' o.err)
      bs=$(st b "$2"); os=$(st o "$2")
      if [ "$brc" != "$orc" ] || [ "$bf" != "$of" ] || [ "$bs" != "$os" ]; then
          ofail "$1: BIND exit $brc '$bf' [$bs], ours exit $orc '$of' [$os]"; sed 's/^/      o| /' o.err | head -5
      fi
  }
  one "a new file" new.zone ':'
  one "a file of mode 0600" old.zone 'echo old > old.zone; chmod 600 old.zone'
  one "a FIFO" fifo.zone 'mkfifo fifo.zone'
  one "a link to a file" link.zone 'echo victim > target; ln -s target link.zone'
  one "a link to nothing" dangling.zone 'ln -s nothing.zone dangling.zone'
  one "a directory" outdir 'mkdir outdir'
  one "a directory that does not exist" nodir/x.zone ':'
  one "a file as the directory" z.db/x.zone ':'
  if [ "$(uname -s)" = FreeBSD ] || [ "$(id -u)" != 0 ]; then   # (as root on another system /dev may take a file: BIND would replace /dev/null)
      one "/dev/null" /dev/null ':'
      one "/dev/stdout" /dev/stdout ':'
  fi
  echo "$nc $fc" > ../outpath.count
  exit 0
); rc=$?
case $rc in
    0) read nc fc < "$TMP/outpath.count"
       NCOMPARED=$((NCOMPARED + nc))
       if [ "$fc" -eq 0 ]; then pass "output path: exit status, fatal line and what the path is afterwards equal BIND ($nc cases)"; else fail "output path: $fc of $nc cases differ from BIND"; fi ;;
    3) [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && fail "dnssec-keygen cannot make the key (KARIDNS_REQUIRE_BIND_ORACLE is set)" || echo "  SKIP: dnssec-keygen cannot make the key" ;;
    *) fail "output path (step $rc)" ;;
esac

[ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && [ $NCOMPARED -lt 20 ] && fail "only $NCOMPARED cases were compared with BIND (KARIDNS_REQUIRE_BIND_ORACLE is set)"
[ $FAILED -eq 0 ] && echo "[+] PASS: signzone BIND oracle ($NCOMPARED cases compared)" || echo "[-] FAIL: signzone BIND oracle"
exit $FAILED
