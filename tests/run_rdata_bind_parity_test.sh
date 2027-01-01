#!/bin/sh
# run_rdata_bind_parity_test.sh - RDATA is taken and refused as BIND 9.20 decodes it, on every path that reads it (karidns(8) "The structure
# of the RDATA"; the fromtext_*() / fromwire_*() functions of BIND 9.20.30 lib/dns/rdata, checkowner_nsec3()).
#
#   1. karicheck zone: text forms and the "\#" forms of the RDATA cases (tests/mock_xfr_notify.pl rdata-cases) get the exit status of
#      named-checkzone 9.20.31 (measured, and compared with named-checkzone when it is installed); the rules BIND does not apply are warnings
#   2. karidns: a primary zone file of each case BIND loads is served, one of a case BIND refuses is not loaded
#   3. UPDATE (RFC 2136): each case added to a primary gets the RCODE named 9.20.31 gives (FORMERR, SERVFAIL for "not implemented", "bad bitmap"
#      and "bad owner name", REFUSED for "disallowed"; BIND refuses NXT and NSEC3 updates by policy, REFUSED, which is not compared); with named installed, the same
#      UPDATE to a BIND primary gets the same RCODE
#   4. AXFR: a karidns secondary of the mock primary (mock_xfr_notify.pl xfr-rdata) transfers each case BIND takes and refuses the others; with
#      named installed, a BIND secondary of the same mock gives the same verdicts
#   5. database: karidns-zone import into SQLite3 takes the zone BIND loads and refuses the other, and karidns-dbloader --dump refuses the rows
#      written without the checks (tests/db/zone2sql), with SQLite3 and, when PostgreSQL is reachable (tests/db/pg_lib.sh), with PostgreSQL
# The zone rules BIND 9.20 applies beside the RDATA (named-checkzone / named 9.20.31 measured) are cases of part 1 and of the wire cases: NSEC3 /
# NSEC3PARAM iterations of any count load (above 150 the server does not use the NSEC3PARAM), NSEC3PARAM Flags other than 0 and the hash
# algorithm of an NSEC3 load, apex NSEC3PARAM RRs none of which has hash algorithm 1 are refused ("no supported nsec3 hash algorithm"; a
# transfer: "bad zone"), a failed ZONEMD verification loads (named-checkzone does not verify ZONEMD), an apex NS target in the zone without
# an address is refused ("has no address records") and a delegation without glue loads ("has no REQUIRED GLUE address records").
# KARIDNS_REQUIRE_BIND_ORACLE=1: named-checkzone and named 9.20 must be installed (FAIL otherwise).  Parts 2-5 SKIP without their binaries.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
. "$ROOT/tests/lib_proc.sh"
KARIDNS=${KARIDNS:-./karidns}
KARICHECK=${KARICHECK:-./karicheck}
M="perl $ROOT/tests/mock_xfr_notify.pl"
[ -x "$KARICHECK" ] || { echo "SKIP: $KARICHECK is not built"; exit 0; }
command -v perl > /dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
T=$(mktemp -d "${TMPDIR:-/tmp}/rdata_bind.XXXXXX") || exit 1
chmod 755 "$T"
PIDS=""
cleanup() {
    for p in $PIDS; do kill -TERM "$p" 2>/dev/null; done
    for p in $PIDS; do
        i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$p" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        kill -KILL "$p" 2>/dev/null
    done
    if command -v pg_cleanup > /dev/null 2>&1; then pg_cleanup; fi
    [ -n "${KEEP:-}" ] && echo "(kept $T)" || rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
USER_OPT=""   # (karidns run by root drops to a user: the zone files are readable by all)
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
pass() { PASS=$((PASS + 1)); }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && sed 's/^/    | /' "$2" | head -12; }

NCZ=""; NAMED=""
if command -v named-checkzone > /dev/null 2>&1 && named-checkzone -v 2>/dev/null | grep -q '^9\.20\.'; then NCZ=named-checkzone; fi
for n in named /usr/local/sbin/named /usr/sbin/named; do
    if command -v "$n" > /dev/null 2>&1 && "$n" -v 2>/dev/null | grep -q '^BIND 9\.20\.'; then NAMED=$(command -v "$n"); break; fi
done
if [ "${KARIDNS_REQUIRE_BIND_ORACLE:-0}" = 1 ] && { [ -z "$NCZ" ] || [ -z "$NAMED" ]; }; then
    echo "FAIL: KARIDNS_REQUIRE_BIND_ORACLE=1 and named-checkzone / named 9.20 are not installed"; exit 1
fi
[ -n "$NCZ" ] || echo "  (named-checkzone 9.20 is not installed: part 1 checks the measured exit statuses only)"
[ -n "$NAMED" ] || echo "  (named 9.20 is not installed: parts 3 and 4 check the measured results only)"

$M rdata-cases > "$T/cases" || { echo "FAIL: mock_xfr_notify.pl rdata-cases"; exit 1; }
HEAD='$ORIGIN z.example.
$TTL 300
@ SOA ns.z.example. h.z.example. 1 7200 3600 1209600 300
@ NS ns.z.example.
ns A 192.0.2.1
d NS ns.z.example.'

echo "=== 1. karicheck zone (named-checkzone 9.20.31) ==="
# zcase LABEL WANT OWNER RR [WARNING]: the zone HEAD + "OWNER RR"; WANT is the exit status of named-checkzone 9.20.31; WARNING a text karicheck
# prints (a rule of the RFCs that BIND does not apply: the zone loads)
zcase() {
    _f="$T/z_$1.zone"
    printf '%s\n%s %s\n' "$HEAD" "$3" "$4" > "$_f"
    "$KARICHECK" zone z.example. "$_f" > "$T/out" 2>&1; _rc=$?
    [ "$_rc" -ne 0 ] && _rc=1
    if [ "$_rc" != "$2" ]; then fail "$1: karicheck exits $_rc, BIND $2 ($4)" "$T/out"
    elif [ -n "${5:-}" ] && ! grep -qF -- "$5" "$T/out"; then fail "$1: no warning \"$5\"" "$T/out"
    else pass; fi
    if [ -n "$NCZ" ]; then
        "$NCZ" z.example. "$_f" > "$T/ncz" 2>&1; _b=$?
        [ "$_b" -ne 0 ] && _b=1
        [ "$_b" = "$2" ] && pass || fail "$1: named-checkzone exits $_b, the case says $2" "$T/ncz"
    fi
}
H20=0000000000000000000000000000000000000000
H31=00000000000000000000000000000000000000000000000000000000000000
zcase tlsa-mt1-1      0 t 'TLSA 3 1 1 00' 'the data of matching type 1 is 1 octets, not 32'
zcase smimea-mt2-1    0 t 'SMIMEA 3 1 2 0011' 'the data of matching type 2 is 2 octets, not 64'
zcase tlsa-nodata     1 t 'TLSA 3 1 1'
zcase cert-ok         0 t 'CERT PKIX 1 RSASHA256 AQ=='
zcase cert-nocert     1 t 'CERT 1 1 8'
zcase uri-ok          0 t 'URI 1 1 "ftp://ftp1.example.com/public"'
zcase uri-empty       1 t 'URI 1 1 ""'
zcase uri-bare        1 t 'URI 1 1 x'
zcase ipsk-gw0        0 t 'IPSECKEY 10 0 2 . AQ=='
zcase ipsk-gw0-nokey  1 t 'IPSECKEY 10 0 2 .'
zcase ipsk-alg0-nokey 1 t 'IPSECKEY 10 1 0 192.0.2.38'
zcase ipsk-gw3-nokey  1 t 'IPSECKEY 10 3 2 gw.z.example.'
zcase ipsk-gw4        1 t 'IPSECKEY 10 4 2 . AQ=='
zcase x25-3           1 t 'X25 "123"'
zcase gpos-text       0 t 'GPOS x 116.8652 10.0' 'is not a decimal number'
zcase nxt-128         1 t 'NXT a.z.example. TYPE128'
zcase nxt-num         0 t 'NXT a.z.example. 1 2'
zcase zonemd-s2-20    1 @ "ZONEMD 1 2 1 $H20"
zcase zonemd-h3-12    0 @ 'ZONEMD 1 1 3 444444444444444444444444'
zcase naptr-badre     1 t 'NAPTR 100 10 "u" "E2U+sip" "!^(.*$!sip:x!" .'
zcase naptr-noref     1 t 'NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:\\1!" .'
zcase naptr-ref       0 t 'NAPTR 100 10 "u" "E2U+sip" "!^(.*)$!sip:\\1!" .'
zcase naptr-flag      1 t 'NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:x!x" .'
zcase naptr-flags     0 t 'NAPTR 100 10 "!" "x" "" .' 'must contain only [A-Za-z0-9]'
zcase naptr-both      0 t 'NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:x!" a.z.example.' 'sets both a regexp'
zcase nsec3-owner     0 2t7b4g4vsa5smi47k61mv5bv1a22bojr 'NSEC3 1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A'
zcase nsec3-badowner  1 zzzz 'NSEC3 1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A'
zcase nsec3-padbits   1 01 'NSEC3 1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A'
zcase svcb-ohttp      1 t 'SVCB 1 . ohttp'
zcase svcb-tsg        1 t 'SVCB 1 . tls-supported-groups=29,23'
zcase svcb-key8       0 t 'SVCB 1 . key8=x' 'ohttp value is not empty'
zcase svcb-key9       0 t 'SVCB 1 . key9=x' 'tls-supported-groups value is not a non-empty list'
zcase svcb-key65535   0 t 'SVCB 1 . key65535=x'
zcase dsync-num       0 t 'DSYNC 59 1 5359 a.z.example.'
zcase dsync-type0     0 t 'DSYNC TYPE0 1 5359 a.z.example.'
zcase b64-after-pad   1 t 'DNSKEY 256 3 8 AQ== AQ=='
zcase eui48-colon     1 t 'EUI48 00:00:5e:00:53:2a'
zcase eui64-ok        0 t 'EUI64 00-00-5e-ef-10-00-00-2a'
zcase salt-odd        1 @ 'NSEC3PARAM 1 0 0 ABC'
zcase hit-odd         1 t 'HIP 2 200100107B1A74DF365639CC39F1D57 AwEAAQ=='
zcase caa-critical    0 t 'CAA 128 tbs "x"' 'with the critical flag set'
zcase caa-tag16       0 t 'CAA 0 aaaaaaaaaaaaaaaa "x"' 'is longer than 15 characters'
zcase ds-gost-31      0 d "DS 1 8 3 $H31" 'GOST R 34.11-94'
# NSEC3 parameters: iterations (BIND: "excessive NSEC3PARAM iterations N > 50", loaded), Flags, hash algorithms
zcase n3p-it151       0 @ 'NSEC3PARAM 1 0 151 -' 'the server does not use this NSEC3PARAM for denial of existence'
zcase n3p-it65535     0 @ 'NSEC3PARAM 1 0 65535 -' 'iterations value is excessively high (65535)'
zcase n3-it200        0 2t7b4g4vsa5smi47k61mv5bv1a22bojr 'NSEC3 1 0 200 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A' 'the server does not use this chain'
zcase n3p-flags1      0 @ 'NSEC3PARAM 1 1 0 -' 'has Flags 1; the Flags field must be 0'
zcase n3p-flags255    0 @ 'NSEC3PARAM 1 255 0 -' 'has Flags 255'
zcase n3p-alg0        1 @ 'NSEC3PARAM 0 0 0 -' 'has a supported hash algorithm'
zcase n3p-alg2        1 @ 'NSEC3PARAM 2 0 0 -' 'has a supported hash algorithm'
zcase n3p-alg255      1 @ 'NSEC3PARAM 255 0 0 -' 'has a supported hash algorithm'
zcase n3p-alg2-and-1  0 @ 'NSEC3PARAM 2 0 0 -
@ NSEC3PARAM 1 0 0 -' 'uses hash algorithm 2'
zcase n3p-alg2-sub    0 sub 'NSEC3PARAM 2 0 0 -' 'is not at the zone apex'
zcase n3-alg2         0 2t7b4g4vsa5smi47k61mv5bv1a22bojr 'NSEC3 2 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A' 'only hash algorithm 1 (SHA-1) is defined'
# ZONEMD verification: named-checkzone 9.20 does not verify ZONEMD (exit 0); karicheck warns
H48=000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
zcase zmd-mismatch    0 @ "ZONEMD 1 1 1 $H48" 'is INVALID'
zcase zmd-dup         0 @ "ZONEMD 1 1 1 $H48
@ ZONEMD 1 1 1 1$(printf '%s' "$H48" | cut -c2-)" 'more than one ZONEMD with Scheme 1 and Hash 1'
zcase zmd-serial      0 @ "ZONEMD 2 1 1 $H48" 'does not match SOA serial 1'
# NS targets without an address: the apex NS RRset is an error ("has no address records"), a delegation a warning
zcase ns-apex-noaddr  1 @ 'NS nx.z.example.' 'has no A/AAAA record'
zcase ns-deleg-noglue 0 e 'NS ns.e.z.example.' 'lacks A/AAAA glue record'
zcase ns-deleg-inzone 0 e 'NS nx.z.example.' 'lacks A/AAAA glue record'
# the "\#" forms of the RDATA cases
while read -r c ty v hx own; do
    [ "$hx" = - ] && hx=""
    w=0; [ "$v" = err ] && w=1
    n=$(( ${#hx} / 2 ))
    zcase "w-$c" "$w" "${own:-t}" "TYPE$ty \\# $n $hx"
done < "$T/cases"
echo "  part 1: $PASS checks passed"

echo "=== 2. karidns: zone files ==="
PORT=$(kari_port 0 $((22000 + $$ % 20000)))
MPORT=$(kari_port 1 $((PORT + 1)))
SPORT=$(kari_port 2 $((PORT + 2)))
BPORT=$(kari_port 3 $((PORT + 3)))
BSPORT=$(kari_port 4 $((PORT + 4)))
NMPORT=$(kari_port 5 $((PORT + 5)))     # the mock primary of named alone: its connections are not the ones of karidns in TIME_WAIT, and its log says what named was sent
if [ ! -x "$KARIDNS" ] || [ ! -x ./dag ]; then
    echo "SKIP (parts 2-4): karidns or dag is not built"
else
    : > "$T/zones.conf"
    while read -r c ty v hx own; do
        [ "$hx" = - ] && hx=""
        printf '$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.53\n%s TYPE%s \\# %s %s\n' "${own:-t}" "$ty" $(( ${#hx} / 2 )) "$hx" > "$T/f_$c.zone"
        printf 'zone "%s.zf.test" { type primary; file "%s/f_%s.zone"; };\n' "$c" "$T" "$c" >> "$T/zones.conf"
        printf 'zone "%s.xr.test" { type secondary; masters { 127.0.0.1 port %s; }; };\n' "$c" "$MPORT" >> "$T/zones.conf"
    done < "$T/cases"
    printf '$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.53\n' > "$T/up.zone"
    cp "$T/up.zone" "$T/bup.zone"
    cat > "$T/k.conf" <<EOF
options { listen-on { 127.0.0.1; }; port $PORT; pid-file "none"; $USER_OPT };
zone "up.test" { type primary; file "$T/up.zone"; allow-update { 127.0.0.1; }; };
include "$T/zones.conf";
EOF
    $M xfr-rdata --port "$MPORT" --log "$T/mock.log" & PIDS="$PIDS $!"
    kari_wait_log "$T/mock.log" "READY port=" 15 || fail "the mock primary did not start" "$T/mock.log"
    "$KARIDNS" -c "$T/k.conf" -f > "$T/k.log" 2>&1 & KPID=$!; PIDS="$PIDS $KPID"
    kari_wait_port "$PORT" 15 || true
    soa() { ./dag @127.0.0.1 -p "$1" "$2" SOA +short +time=${3:-10} +tries=1 2>/dev/null | awk '!/^;/ {print $3}'; }   # (a zone not served yet: no answer, dag says ";; ...")
    i=0; while kari_poll i 300 && [ "$(soa "$PORT" up.test 2)" != 1 ]; do sleep 0.1; i=$((i + 1)); done
    while read -r c ty v hx own; do
        if [ "$v" = ok ]; then
            [ "$(soa "$PORT" "$c.zf.test")" = 1 ] && pass || fail "zone file $c.zf.test: not served (BIND loads it)" "$T/k.log"
        elif grep -q "Parse error .*zone '$c\.zf\.test\.'\|zone '$c\.zf\.test\.' not loaded\|zone image .* for '$c\.zf\.test\.'" "$T/k.log" && [ -z "$(soa "$PORT" "$c.zf.test" 2)" ]; then pass
        else fail "zone file $c.zf.test: loaded, BIND refuses it"; grep "$c\.zf" "$T/k.log" | head -3; fi
    done < "$T/cases"
    echo "  parts 1-2: $PASS checks passed"

    echo "=== 3. UPDATE (named 9.20.31: FORMERR, SERVFAIL for not implemented / bad bitmap / bad owner name) ==="
    if [ -n "$NAMED" ]; then
        { echo "options { directory \"$T\"; listen-on port $BPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; recursion no; notify no;"
          echo "  dnssec-validation no; transfers-in 100; transfers-per-ns 100; serial-query-rate 1000; };"
          echo "controls { };"
          echo "zone \"up.test\" { type primary; file \"bup.zone\"; allow-update { any; }; };"
          while read -r c ty v hx own; do echo "zone \"$c.xr.test\" { type secondary; primaries { 127.0.0.1 port $NMPORT; }; };"; done < "$T/cases"
        } > "$T/named.conf"
        $M xfr-rdata --port "$NMPORT" --log "$T/mock-named.log" & PIDS="$PIDS $!"
        kari_wait_log "$T/mock-named.log" "READY port=" 15 || fail "the mock primary of named did not start" "$T/mock-named.log"
        # -d 1: "no matching view", one way to REFUSED, is logged at debug 1 only (and -g ignores a logging statement)
        "$NAMED" -g -d 1 -c "$T/named.conf" > "$T/named.log" 2>&1 & NPID=$!; PIDS="$PIDS $NPID"
        # not "running": that matches the first line, "running on <system>", and named answers REFUSED until it has its views
        kari_wait_log "$T/named.log" "all zones loaded" 15 || fail "named did not start" "$T/named.log"
    fi
    # the RCODE named 9.20.31 gives (measured): 0 for a case it takes, 2 for these faults, 1 for the others; NXT and NSEC3 updates BIND
    # refuses by policy (lib/ns/update.c: REFUSED), which is not RDATA and not compared
    want_rcode() {
        case $1 in
        nxt-ok|nsec3-owner|n3-*) echo skip ;;
        n3p-*) echo skip ;;                     # (named turns an NSEC3PARAM UPDATE into a signing request, TYPE65534: online signing, not zone data)
        ipsk-gw4|nxt-bit0|nxt-trail0|nsec3-badowner) echo 2 ;;
        dnskey-253-ptr) echo 5 ;;              # (check_private(): "disallowed", REFUSED)
        *) [ "$2" = ok ] && echo 0 || echo 1 ;;
        esac
    }
    while read -r c ty v hx own; do
        w=$(want_rcode "$c" "$v")
        [ "$w" = skip ] && continue
        got=$($M update --port "$PORT" --zone up.test --name "$c" --timeout 10)
        [ "$got" = "UPDATE rcode=$w" ] && pass || fail "UPDATE $c: karidns $got, BIND rcode=$w"
        if [ -n "$NAMED" ]; then
            seen=$(wc -l < "$T/named.log")
            got=$($M update --port "$BPORT" --zone up.test --name "$c" --timeout 10)
            [ "$got" = "UPDATE rcode=$w" ] && pass || { fail "UPDATE $c: named $got, the case says rcode=$w"
                tail -n +$((seen + 1)) "$T/named.log" | grep -E 'client @|updat' | head -20 | sed 's/^/    | /'; }    # (what named says of it)
        fi
    done < "$T/cases"
    echo "  parts 1-3: $PASS checks passed"

    echo "=== 4. AXFR from the mock primary ==="
    # a case BIND takes is transferred (serial 10 served); one it refuses is not: the log names the zone, nothing is served
    while read -r c ty v hx own; do
        if [ "$v" = ok ]; then
            i=0; while kari_poll i 300 && [ "$(soa "$PORT" "$c.xr.test" 2)" != 10 ]; do sleep 0.1; i=$((i + 1)); done
            [ "$(soa "$PORT" "$c.xr.test")" = 10 ] && pass || { fail "AXFR $c.xr.test: not transferred (BIND takes it)"; grep "$c\.xr" "$T/k.log" | tail -3; }
        else
            kari_wait_log "$T/mock.log" "SENT zone=$c\.xr\.test " 15 > /dev/null || true
            i=0; while kari_poll i 300 && [ -z "$(grep "$c\.xr\.test" "$T/k.log" | grep -i 'fail\|refus\|malformed\|reject')" ]; do sleep 0.1; i=$((i + 1)); done
            [ -z "$(soa "$PORT" "$c.xr.test" 2)" ] && pass || fail "AXFR $c.xr.test: transferred, BIND refuses it"
        fi
    done < "$T/cases"
    if [ -n "$NAMED" ]; then
        nstat() { grep "transfer of '$1\.xr\.test/IN'.*Transfer status: " "$T/named.log"; }
        while read -r c ty v hx own; do
            # a transfer of named can fail before the primary has answered it ("address in use": no free source port on a host with a narrow ephemeral range and
            # many connections in TIME_WAIT).  That says nothing of the RDATA: named is told to ask again (a NOTIFY), 5 times at most, one connection per zone each
            # Only a status line that came after the last request counts: an older one is not the answer to it.
            i=0; base=0; asked=0; late=0; st=""; last=""
            while [ $i -lt 600 ]; do
                n=$(nstat "$c" | grep -c .)
                st=""; again=""
                [ "$n" -gt "$base" ] && st=$(nstat "$c" | sed -n '$s/.*Transfer status: //p')
                [ -n "$st" ] && last=$st
                case $st in
                "") ;;
                "address in use" | "address not available") again=1 ;;
                *)  grep -q "^SENT zone=$c\.xr\.test " "$T/mock-named.log" && break
                    late=$((late + 1)); [ "$late" -lt 30 ] || again=1 ;;    # (the mock writes SENT after it has sent: a moment for that line)
                esac
                if [ -n "$again" ]; then
                    [ "$asked" -lt 5 ] || break
                    asked=$((asked + 1)); late=0; sleep 1
                    base=$(nstat "$c" | grep -c .)
                    $M notify --port "$BPORT" --name "$c.xr.test" > /dev/null
                fi
                kari_alive "$NPID" || break                                 # (a named that is gone gives no more lines)
                sleep 0.1; i=$((i + 1))
            done
            case $st in "address in use" | "address not available") st="" ;; esac
            if ! grep -q "^SENT zone=$c\.xr\.test " "$T/mock-named.log"; then fail "AXFR $c.xr.test: named never got an answer from the primary (last: \"$last\")"
            elif { [ "$v" = ok ] && [ "$st" = success ]; } || { [ "$v" = err ] && [ -n "$st" ] && [ "$st" != success ]; }; then pass
            else fail "AXFR $c.xr.test: named says \"$st\", the case says $v"; fi
        done < "$T/cases"
    fi
    # a zone that is refused for its data is not reported as a lack of memory, from a file or from a transfer
    grep -q 'zone\.load\.memory' "$T/k.log" && { fail "a refused zone is logged as zone.load.memory"; grep 'zone\.load\.memory' "$T/k.log" | head -4; } || pass
    grep -q "(zone\.load\.parse) zone 'n3p-alg2\.zf\.test\.' not loaded from .*supported hash algorithm" "$T/k.log" && pass || fail "zone file n3p-alg2: no zone.load.parse line with the reason"
    grep -q "(zone\.load\.parse) zone 'n3p-alg2\.xr\.test\.' not installed after .*supported hash algorithm" "$T/k.log" && pass || fail "AXFR n3p-alg2: no zone.load.parse line with the reason"
    echo "  parts 1-4: $PASS checks passed"
fi

echo "=== 5. database: karidns-zone import, karidns-dbloader --dump ==="
LOADER=$ROOT/karidns-dbloader
if [ ! -x ./karidns-zone ] || [ ! -x "$LOADER" ] || [ ! -x ./tests/db/zone2sql ] || ! command -v sqlite3 > /dev/null 2>&1 ||
   ! "$LOADER" --drivers | grep -qx sqlite3; then
    echo "SKIP (part 5): karidns-zone, karidns-dbloader with SQLite3, tests/db/zone2sql or the sqlite3 tool is missing"
else
    mkzone() { # mkzone NAME LINE...
        _n=$1; shift
        { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h 1 3600 900 604800 300\n@ NS ns1\nns1 A 192.0.2.1\n' "$_n"; for _l in "$@"; do printf '%s\n' "$_l"; done; } > "$T/$_n.zone"
    }
    mkzone good.test 't TLSA 3 1 1 00' 's SVCB 1 . key65535=x' 'c CERT 1 1 8 AQ==' 'h0 NSEC3 1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A'
    mkzone cert.test 'c TYPE37 \# 5 0001000108'
    mkzone owner.test 'zzzz NSEC3 1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A'
    mkzone naptr.test 'n NAPTR 100 10 "u" "E2U+sip" "!^(.*$!x!" .'
    mkzone n3alg.test '@ NSEC3PARAM 2 0 0 -'
    mkzone n3it.test '@ NSEC3PARAM 1 0 151 -' 'x NSEC3PARAM 2 0 0 -'
    sqlite3 "$T/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null && sqlite3 "$T/z.db" < db/karidns_ext.sqlite3.sql
    ./karidns-zone import --no-config --sqlite3 "$T/z.db" good.test "$T/good.test.zone" > "$T/kz" 2>&1 && pass ||
        fail "karidns-zone import good.test (BIND loads it)" "$T/kz"
    ./karidns-zone import --no-config --sqlite3 "$T/z.db" n3it.test "$T/n3it.test.zone" > "$T/kz" 2>&1 && pass ||
        fail "karidns-zone import n3it.test (BIND loads it: NSEC3PARAM iterations 151)" "$T/kz"
    for z in cert owner naptr n3alg; do
        if ./karidns-zone import --no-config --sqlite3 "$T/z.db" $z.test "$T/$z.test.zone" > "$T/kz" 2>&1; then fail "karidns-zone imported $z.test (BIND refuses it)"
        else pass; fi
    done
    # the rows written without the checks (as an editor of the database may): the zone without the record (tests/db/zone2sql refuses the record
    # itself), then the record in the PowerDNS content form; the loader's reader refuses the zones
    printf '%s\n' "cert|c.cert.test|CERT|1 1 8" "owner|zzzz.owner.test|NSEC3|1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A" \
        'naptr|n.naptr.test|NAPTR|100 10 "u" "E2U+sip" "!^(.*$!x!" .' "n3alg|n3alg.test|NSEC3PARAM|2 0 0 -" > "$T/bad.rows"
    bad_sql() { # bad_sql DIALECT ZONE: the SQL of the zone without its bad record, and the bad record
        sed '$d' "$T/$2.test.zone" > "$T/$2.head.zone"
        ./tests/db/zone2sql --dialect "$1" "$T/$2.head.zone"
        grep "^$2|" "$T/bad.rows" | while IFS='|' read -r _z _n _t _c; do
            _c=$(printf '%s' "$_c" | sed "s/'/''/g")
            printf "INSERT INTO records (domain_id, name, type, content, ttl, prio) SELECT id, '%s', '%s', '%s', 300, 0 FROM domains WHERE name = '%s.test';\n" "$_n" "$_t" "$_c" "$_z"
        done
    }
    for z in cert owner naptr n3alg; do bad_sql sqlite3 $z | sqlite3 "$T/z.db"; done
    dump_check() { # dump_check WHAT LOG
        for z in cert owner naptr n3alg; do
            _why=""; [ $z = n3alg ] && _why=".*supported hash algorithm"   # (the reason too: no other fault of its rows counts)
            grep -q "zone '$z\.test' (domains\.id$_why" "$2" && pass || { fail "$1: $z.test not refused by the reader"; tail -20 "$2"; }
        done
        for z in good n3it; do
            grep -q "zone '$z\.test'" "$2" && { fail "$1: $z.test refused"; grep "$z\.test" "$2" | head -3; } || pass
        done
    }
    "$LOADER" --dump "$T/sq.kdb" --driver sqlite3 --database-file "$T/z.db" 2> "$T/sq.err"
    dump_check "SQLite3" "$T/sq.err"
    if "$LOADER" --drivers | grep -qx postgresql; then
        . "$ROOT/tests/db/pg_lib.sh"
        if pg_setup rdatabind; then
            pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null
            ./tests/db/zone2sql --dialect pgsql "$T/good.test.zone" > "$T/good.sql" && pf "$T/good.sql" > /dev/null
            ./tests/db/zone2sql --dialect pgsql "$T/n3it.test.zone" > "$T/n3it.sql" && pf "$T/n3it.sql" > /dev/null
            for z in cert owner naptr n3alg; do bad_sql pgsql $z > "$T/$z.sql" && pf "$T/$z.sql" > /dev/null; done
            pg_conninfo_file "$T/ci"
            mkdir -p "$T/pgout" && chmod 777 "$T/pgout"   # (as_pg runs the loader as the user of the cluster: it writes its image there)
            as_pg "$PGLOADER" --dump "$T/pgout/pg.kdb" --driver postgresql --conninfo-file "$T/ci" 2> "$T/pg.err"
            dump_check "PostgreSQL" "$T/pg.err"
        fi
    else
        echo "SKIP (PostgreSQL): karidns-dbloader has no PostgreSQL driver"
    fi
fi

echo "passed=$PASS failed=$FAILS"
[ "$FAILS" -eq 0 ] || exit 1
echo "PASS: RDATA as BIND 9.20 decodes it"
