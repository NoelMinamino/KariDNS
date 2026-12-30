#!/bin/sh
# ==============================================================================
# run_karicheck_matrix_test.sh
#
# Fixture matrix for karicheck: every diagnostic below is provoked by a minimal input and the exit status
# plus the message are asserted. Covers
#   * RDATA field validation (SRV, NAPTR, CAA, SSHFP, HIP, WKS, EUI48/64, DSYNC, CSYNC, ZONEMD)
#   * DNSSEC parameter lint (NSEC3PARAM flags / iterations / salt / algorithm, NSEC3 chains, RFC 5155, RFC 9276)
#   * glue: NS targets without addresses are errors, MX/SRV targets only warnings (K-02)
#   * zone structure (missing/duplicate SOA, missing NS, empty zone, unreadable file, CNAME coexistence)
#   * tinydns-data zones (generic/SRV/NAPTR/IPv6 record checks, duplicate location codes)
#   * catalog zones (RFC 9432 version property, orphaned group properties)
#   * config lint (program/forward zones, allow-program-zones, ecs/location CIDRs, syntax errors)
#   * command-line handling (usage, --version, unknown zone)
# Exit status contract: 1 when at least one [ERROR] is reported, 0 for clean zones and for warnings only.
# For every single-zone check the [RESULT] counts must equal the [ERROR]/[WARNING] lines printed (K-04).
# The binary can be overridden with KARICHECK=/path/to/karicheck (used for instrumented builds).
# ==============================================================================
set -u

. "$(cd "$(dirname "$0")" && pwd)/lib_proc.sh"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

KC="${KARICHECK:-./karicheck}"
if [ ! -x "$KC" ]; then
    echo "[+] Building karicheck..."
    kari_make karicheck >/dev/null 2>&1 || { echo "FAIL: cannot build karicheck"; exit 1; }
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/karicheck_matrix.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0
FAIL=0

# check <label> <expected-exit> <fixed-string-pattern> <output> <actual-exit>
check() {
    label="$1"; want_exit="$2"; pat="$3"; out="$4"; got_exit="$5"
    if [ "$got_exit" -ne "$want_exit" ]; then
        echo "  FAIL [$label]: exit $got_exit, expected $want_exit"; echo "$out" | head -8 | sed 's/^/      /'
        FAIL=$((FAIL + 1)); return
    fi
    if [ -n "$pat" ] && ! printf '%s\n' "$out" | grep -qF -- "$pat"; then
        echo "  FAIL [$label]: message not found: $pat"; echo "$out" | head -8 | sed 's/^/      /'
        FAIL=$((FAIL + 1)); return
    fi
    PASS=$((PASS + 1))
}

# K-04: with exactly one [RESULT] line, its counts must equal the [ERROR] / [WARNING] lines printed
# check_counts <label> <output>
check_counts() {
    [ "$(printf '%s\n' "$2" | grep -c '^\[RESULT\]')" -eq 1 ] || return 0
    e=$(printf '%s\n' "$2" | grep -c '^\[ERROR\]')
    w=$(printf '%s\n' "$2" | grep -c '^\[WARNING\]')
    if printf '%s\n' "$2" | grep -q "^\[RESULT\] Zone '.*': $e error(s), $w warning(s)\$"; then
        PASS=$((PASS + 1))
    else
        echo "  FAIL [$1:counts]: $e [ERROR] and $w [WARNING] lines printed, but:"
        printf '%s\n' "$2" | grep '^\[RESULT\]' | sed 's/^/      /'
        FAIL=$((FAIL + 1))
    fi
}

ZHEAD='$ORIGIN z.example.
$TTL 300
@ SOA ns.z.example. h.z.example. 1 7200 3600 1209600 300
@ NS ns.z.example.
ns A 192.0.2.1'

# zone_case <label> <expected-exit> <pattern> <extra zone lines>
zone_case() {
    f="$TMP/$1.zone"
    printf '%s\n%s\n' "$ZHEAD" "$4" > "$f"
    out=$("$KC" zone z.example. "$f" 2>&1); rc=$?
    check "zone:$1" "$2" "$3" "$out" "$rc"
    check_counts "zone:$1" "$out"
}
# raw_zone <label> <expected-exit> <pattern> <complete zone text>
raw_zone() {
    f="$TMP/$1.zone"
    printf '%s\n' "$4" > "$f"
    out=$("$KC" zone z.example. "$f" 2>&1); rc=$?
    check "raw:$1" "$2" "$3" "$out" "$rc"
    check_counts "raw:$1" "$out"
}
# conf_case <label> <subcommand> <expected-exit> <pattern> <config text>
conf_case() {
    f="$TMP/$1.conf"
    printf '%s\n' "$5" > "$f"
    out=$("$KC" "$2" "$f" 2>&1); rc=$?
    check "conf:$1" "$3" "$4" "$out" "$rc"
}
# td_case <label> <expected-exit> <pattern> <tinydns lines after the SOA/NS line>
td_case() {
    d="$TMP/td_$1.data"
    printf '.example.com:192.0.2.1:a.ns.example.com:300\n%s\n' "$4" > "$d"
    printf 'zone "example.com" { type master; file "%s"; file-format tinydns; };\n' "$d" > "$TMP/td_$1.conf"
    out=$("$KC" zones "$TMP/td_$1.conf" 2>&1); rc=$?
    check "tinydns:$1" "$2" "$3" "$out" "$rc"
    check_counts "tinydns:$1" "$out"
}

echo "=== Running karicheck Diagnostic Matrix ==="

# ---- clean zone: no false positives -----------------------------------------------------------------
zone_case clean 0 "0 error(s)" '_sip._tcp SRV 10 60 5060 ns.z.example.
n NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .
c CAA 0 issue "ca.example.test"
s SSHFP 1 1 AABBCCDDEEFF00112233445566778899AABBCCDD
@ NSEC3PARAM 1 0 0 -
w WKS 192.0.2.1 6 25
e EUI48 00-00-5e-00-53-2a'

# ---- RDATA field validation (ERROR) -------------------------------------------------------------------
zone_case srv_short   1 "SRV record requires 4 fields" '_s._tcp SRV 1 2 3'
zone_case srv_prio    1 "SRV priority '70000' out of range (0-65535)" '_s._tcp SRV 70000 2 3 ns.z.example.'
zone_case srv_weight  1 "SRV weight '70000' out of range (0-65535)" '_s._tcp SRV 1 70000 3 ns.z.example.'
zone_case srv_port    1 "SRV port '70000' out of range (0-65535)" '_s._tcp SRV 1 2 70000 ns.z.example.'
zone_case naptr_short 1 "NAPTR record requires 6 fields" 'n NAPTR 1 2 "u" "E2U+sip"'
zone_case naptr_order 1 "NAPTR order '70000' out of range (0-65535)" 'n NAPTR 70000 1 "u" "E2U+sip" "!^.*$!sip:a@b!" .'
zone_case naptr_pref  1 "NAPTR preference '70000' out of range (0-65535)" 'n NAPTR 1 70000 "u" "E2U+sip" "!^.*$!sip:a@b!" .'
zone_case naptr_flags 0 "must contain only [A-Za-z0-9] characters" 'n NAPTR 1 1 "X!" "E2U+sip" "!^.*$!sip:a@b!" .'
zone_case naptr_both  0 "sets both a regexp and a non-root replacement" 'n NAPTR 1 1 "u" "E2U+sip" "!^.*$!sip:a@b!" x.z.example.'
zone_case caa_short   1 "CAA record requires 3 fields" 'c CAA 0 issue'
zone_case caa_flags   1 "CAA flags '300' out of range (0-255)" 'c CAA 300 issue "x"'
zone_case caa_tag     1 "CAA tag has a character other than a letter or a digit" 'c CAA 0 bad-tag! "x"'   # (the tag is a plain token: a quoted one is refused before, as in BIND)
zone_case caa_crit    0 "unknown tag 'foo' with the critical flag set" 'c CAA 128 foo "x"'
zone_case sshfp_short 1 "SSHFP fingerprint does not have the size of its type" 's SSHFP 1 1'   # (no fingerprint: BIND takes that only for fp_type 0 and unknown types)
zone_case sshfp_empty 0 "uses fp_type '0'" 's SSHFP 1 0'
zone_case sshfp_one   1 "" 's SSHFP 1'
zone_case sshfp_alg   1 "SSHFP algorithm '300' out of range (0-255)" 's SSHFP 300 1 AABB'
zone_case sshfp_fp    1 "SSHFP fp_type '300' out of range (0-255)" 's SSHFP 1 300 AABB'
zone_case sshfp_hex   1 "SSHFP invalid fingerprint hex string 'XYZ'" 's SSHFP 1 1 XYZ'
zone_case hip_b64     1 "is not valid base64" 'h HIP 2 200100107B1A74DF365639CC39F1D578 AwE rvs.z.example.'
zone_case wks_proto   1 "WKS record protocol '999' is neither a number (0-255) nor TCP/UDP" 'w WKS 192.0.2.1 999 25'
zone_case eui48       1 "EUI48 requires 6 octets" 'e EUI48 00-00-5e-00-53'
zone_case eui64       1 "EUI64 requires 8 octets" 'e EUI64 00-00-5e-ef-10-00-00'
zone_case dsync       1 "DSYNC record has unknown RRtype mnemonic 'FOO'" 'd DSYNC FOO NOTIFY 5300 s.z.example.'
zone_case a_bad       1 "Syntax error in" 'x A 300.1.1.1'
zone_case aaaa_bad    1 "Syntax error in" 'x AAAA gggg::1'
zone_case gpos_bad    1 "Syntax error in" 'g GPOS 1 2'
zone_case cname_soa   1 "coexists with other record type 'SOA'" '@ CNAME x.z.example.'
# only RRSIG and NSEC may share the owner of a CNAME (RFC 4035 2.5; BIND 9.20.32): not SIG or KEY. NSEC3 is kept
# apart from the names of the zone (its owner is a hash)
zone_case cname_key   1 "coexists with other record type 'KEY'" 'c CNAME x.z.example.
c KEY 256 3 8 AwEAAcbJ'
zone_case cname_sig   1 "coexists with other record type 'SIG'" 'c CNAME x.z.example.
c SIG A 8 3 300 20380101000000 20200101000000 1 z.example. AAAA'
zone_case cname_nsec  0 "0 error(s)" 'c CNAME x.z.example.
c NSEC d.z.example. CNAME'
zone_case cname_nsec3 0 "0 error(s)" '0123456789abcdefghijklmnopqrstuv CNAME x.z.example.
0123456789abcdefghijklmnopqrstuv NSEC3 1 0 0 - 0123456789abcdefghijklmnopqrstuv A'
# an RDATA problem that is also unserializable must say so (the server would drop the record)
zone_case unserial    1 "SRV port '70000' out of range (0-65535)" '_s._tcp SRV 1 2 70000 ns.z.example.'

# ---- lint warnings: reported, exit status stays 0 ----------------------------------------------------
zone_case caa_bits    0 "sets undefined flag bits (0x01)" 'c CAA 1 issue "x"'
zone_case caa_unknown 0 "has unrecognized tag 'foo'" 'c CAA 0 foo "x"'
zone_case n3p_iter    0 "iterations 10; the iteration count MUST be 0 (RFC 9276 section 3.1)" '@ NSEC3PARAM 1 0 10 -'
zone_case n3p_alg     1 "no NSEC3PARAM at 'z.example.' has a supported hash algorithm" '@ NSEC3PARAM 2 0 0 -'   # (BIND 9.20: not loaded)
zone_case n3p_alg_and1 0 "only 1 (SHA-1) is defined (RFC 5155 section 4.1.1)" '@ NSEC3PARAM 2 0 0 -
@ NSEC3PARAM 1 0 0 -'
zone_case n3p_salt    0 "uses salt AABB; operators SHOULD NOT use a salt (RFC 9276 section 3.1)" '@ NSEC3PARAM 1 0 0 AABB'
zone_case n3p_nochain 0 "has no NSEC3 RRs with the parameters of the NSEC3PARAM the server uses" '@ NSEC3PARAM 1 0 0 -'
zone_case zonemd_apex 0 "is not at the zone apex" 'zm ZONEMD 1 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899'
zone_case csync_type  1 "CSYNC type bit map names a type" '@ CSYNC 66 3 A BOGUS'   # (a warning, and the record served without the type, before the parser refused it)
# RFC 6742 2.4.1.2: the FQDN of an LP MUST NOT be its owner name (text form, relative and absolute, and the "\#" form)
zone_case lp_owner    0 "LP record 'l.z.example.': the FQDN is the owner name itself" 'l LP 10 l'
zone_case lp_owner_abs 0 "LP record 'l.z.example.': the FQDN is the owner name itself" 'l LP 10 L.Z.EXAMPLE.'
zone_case lp_owner_gen 0 "LP record 'l.z.example.': the FQDN is the owner name itself" 'l LP \# 15 000a 016c 017a 076578616d706c65 00'
zone_case lp_other    0 "0 error(s), 0 warning(s)" 'l LP 10 l64.z.example.'
# 0.7: the structure of the RDATA (the server does not load such a zone)
zone_case tlsa_len    0 "the data of matching type 1 is 2 octets, not 32" 't TLSA 3 1 1 AABB'
zone_case hinfo_three 1 "HINFO requires exactly 2 parameters" 'h HINFO "a" "b" "c"'
zone_case svcb_nda    1 "no-default-alpn without alpn (RFC 9460 7.1.1)" 's SVCB 1 . no-default-alpn'
# BIND's check-svcb (RFC 9460 2.4.2, RFC 9461 4.1 / 5) and dohpath (RFC 9461 5): errors of the line, with a message that says the rule
zone_case svcb_alias  1 "SVCB in AliasMode (SvcPriority 0) with SvcParams" 's SVCB 0 t.example. alpn=h2'
zone_case svcb_dns    1 "SVCB of a DNS server (_dns) whose alpn names HTTP (h2, h3, ...) without dohpath" '_dns SVCB 1 t.example. alpn=h2'
zone_case svcb_dnsalpn 1 "SVCB of a DNS server (_dns) without alpn" '_dns SVCB 1 t.example. port=53'
zone_case svcb_dohpath 1 "dohpath has no variable \"dns\" (RFC 9461 5)" 's SVCB 1 . dohpath=/dns-query'
zone_case https_alias 0 "0 error(s)" 's HTTPS 0 t.example. alpn=h2'
zone_case csync_empty 0 "0 error(s)" '@ CSYNC 66 3'
# RFC 3123 5: a malformed text APL is an error of its line (it was dropped at publish); no items is valid
zone_case apl_prefix  1 "APL item is not [!]family:address/prefix" 'a APL 1:192.0.2.0/33'
zone_case apl_family  1 "(RFC 3123 section 5)" 'a APL 3:192.0.2.0/8'
zone_case apl_garbage 1 "APL item is not [!]family:address/prefix" 'a APL 1:192.0.2.0/24 garbage'
zone_case apl_good    0 "0 error(s), 0 warning(s)" 'a APL 1:192.0.2.0/24 !2:2001:db8::/32'
zone_case apl_empty   0 "0 error(s), 0 warning(s)" 'a APL'
# invalid data that the text form used to take (RFC 1183 3.1, RFC 1712 3, RFC 4034 3.2 / 4.2, RFC 7477 2.1.1, RFC 2874 3.1.1)
zone_case x25_alpha   1 "X25 needs one address of at least 4 decimal digits" 'a X25 "31106abc"'
zone_case gpos_text   0 "is not a decimal number" 'a GPOS x y z'
zone_case gpos_range  0 "0 error(s)" 'a GPOS -32.6882 116.8652 10.0'   # (the example of RFC 1712 has no range to refuse)
zone_case nsec_type   1 "NSEC type bit map names a type" 'a NSEC next.z.example. A BOGUSTYPE'
zone_case rrsig_type  1 "RRSIG / SIG type covered is not a type mnemonic" 'a RRSIG BOGUSTYPE 13 2 3600 20300101000000 20200101000000 12345 z.example. AAAA'
zone_case sig_type    1 "RRSIG / SIG type covered is not a type mnemonic" 'a SIG BOGUSTYPE 13 2 3600 20300101000000 20200101000000 12345 z.example. AAAA'
zone_case a6_noname   1 "A6 needs the prefix length" 'a A6 64 ::1:2:3:4'
zone_case a6_good     0 "0 error(s)" 'a A6 128 prefix.z.example.'

# ---- DNSSEC parameter errors -------------------------------------------------------------------------
zone_case n3p_optout  0 "MUST be ignored (RFC 5155 section 4.1.2), so the server ignores it" '@ NSEC3PARAM 1 1 0 -'
zone_case n3p_flags   0 "has Flags 2; the Flags field must be 0" '@ NSEC3PARAM 1 2 0 -'
zone_case n3p_unusable 0 "None of the 1 NSEC3PARAM RRs of zone 'z.example.' is usable" '@ NSEC3PARAM 1 1 0 -'
zone_case n3p_high    0 "iterations value is excessively high" '@ NSEC3PARAM 1 0 150 -'   # (a warning, as BIND 9.20; above 150: run_karicheck_low_l4_test.sh)

# ---- NSEC3 chains (K-05): checked once per chain, against the NSEC3PARAM the server uses ------------------
N3A='0p9mhaveqvm6t7vbl5lop2u3t2rp3tom'
N3B='2vptu5timamqttgl4luu9kg21e0aor3s'
zone_case n3_match    0 "0 error(s), 0 warning(s)" "@ NSEC3PARAM 1 0 0 -
$N3A NSEC3 1 0 0 - $N3B A RRSIG
$N3B NSEC3 1 0 0 - $N3A NS SOA RRSIG DNSKEY NSEC3PARAM"
zone_case n3p_nonapex 0 "NSEC3PARAM 'x.z.example.' is not at the zone apex 'z.example.'" 'x NSEC3PARAM 1 0 0 -'
zone_case n3_noparam  0 "matches no NSEC3PARAM with Flags 0 at the apex; the server does not use it" "$N3A NSEC3 1 0 0 - $N3B A
$N3B NSEC3 1 0 0 - $N3A NS SOA"
zone_case n3_otherparam 0 "NSEC3 chain (hash algorithm 1, iterations 0, salt -; 2 RRs) in zone 'z.example.' matches no NSEC3PARAM" "@ NSEC3PARAM 1 0 0 AABB
$N3A NSEC3 1 0 0 - $N3B A
$N3B NSEC3 1 0 0 - $N3A NS SOA"
# a chain with iterations 5 and a salt: one warning each for the whole chain, not one per NSEC3 RR
printf '%s\n@ NSEC3PARAM 1 0 5 CCDD\n%s NSEC3 1 1 5 CCDD %s A\n%s NSEC3 1 1 5 CCDD %s NS SOA\n' \
    "$ZHEAD" "$N3A" "$N3B" "$N3B" "$N3A" > "$TMP/n3_once.zone"
out=$("$KC" zone z.example. "$TMP/n3_once.zone" 2>&1); rc=$?
check "zone:n3_once" 0 "NSEC3 chain (iterations 5, salt CCDD; 2 RRs) in zone 'z.example.': the iteration count MUST be 0" "$out" "$rc"
check_counts "zone:n3_once" "$out"
for pat in "the iteration count MUST be 0" "uses a salt; operators SHOULD NOT use a salt" "NSEC3 opt-out is set on 2 RR(s)"; do
    n=$(printf '%s\n' "$out" | grep "^\[WARNING\] NSEC3 " | grep -cF "$pat")
    if [ "$n" -eq 1 ]; then PASS=$((PASS + 1)); else echo "  FAIL [zone:n3_once]: '$pat' printed $n times for the chain"; FAIL=$((FAIL + 1)); fi
done

# ---- glue (K-02): apex NS targets need an address (an error, as BIND 9.20), a delegation's glue and MX/SRV targets only get a warning ----
zone_case ns_noaddr   1 "NS target 'ns2.z.example.' of the apex of zone 'z.example.' has no A/AAAA record" '@ NS ns2.z.example.'
zone_case mx_noaddr   0 "In-bailiwick MX target 'mail.z.example.' has no A/AAAA record in zone 'z.example.'" '@ MX 10 mail.z.example.'
zone_case srv_noaddr  0 "In-bailiwick SRV target 'sip.z.example.' has no A/AAAA record" '_sip._tcp SRV 10 60 5060 sip.z.example.'
# the same name as MX target first and NS target later: the NS finding is still reported (a delegation: a warning)
zone_case mx_then_ns  0 "In-bailiwick NS target 'x.z.example.' of delegation 'sub.z.example.' lacks A/AAAA glue record" '@ MX 10 x.z.example.
sub NS x.z.example.'
zone_case ns_then_deleg 1 "In-bailiwick NS target 'x.z.example.' of delegation 'sub.z.example.' lacks A/AAAA glue record" '@ NS x.z.example.
sub NS x.z.example.'
zone_case ns_once     1 "0 warning(s)" '@ NS ns2.z.example.'

# ---- WKS (K-03): protocol names like the server; port names from the server's table (X-38) ----------------
zone_case wks_names   0 "0 error(s), 0 warning(s)" 'w WKS 192.0.2.1 TCP 25 80
u WKS 192.0.2.1 udp 53
s WKS 192.0.2.1 TCP smtp HTTP 443
d WKS 192.0.2.1 UDP domain biff'
# a port the server cannot encode: warning for the port and error for the record (the server leaves it out)
zone_case wks_port    1 "WKS record port '70000' for name 'w.z.example.' is neither a number" 'w WKS 192.0.2.1 TCP smtp 70000'
zone_case wks_badname 1 "WKS record port 'exec' for name 'w.z.example.' is neither a number" 'w WKS 192.0.2.1 UDP exec'

# ---- counting (K-04): warnings that were printed but not counted before ----------------------------------
zone_case count_ds    0 "0 error(s), 1 warning(s)" 'k DS 1 8 1 0123456789abcdef0123456789abcdef01234567'
zone_case count_mixed 1 "1 error(s), 1 warning(s)" 'k DS 1 8 1 0123456789abcdef0123456789abcdef01234567
@ NS ns2.z.example.'

# ---- zone structure ----------------------------------------------------------------------------------
raw_zone nosoa   1 "No SOA record found in zone 'z.example.'" '$ORIGIN z.example.
$TTL 300
@ NS ns.z.example.
ns A 192.0.2.1'
raw_zone twosoa  1 "has 2 SOA records at the apex" '$ORIGIN z.example.
$TTL 300
@ SOA ns h 1 2 3 4 5
@ SOA ns h 2 2 3 4 5
@ NS ns.z.example.
ns A 192.0.2.1'
# the same SOA twice is one record (RFC 2181 section 5; named-checkzone takes the zone), whatever the letter case of its names
raw_zone samesoa 0 "0 error(s), 0 warning(s)" '$ORIGIN z.example.
$TTL 300
@ SOA ns h 1 7200 3600 1209600 300
@ SOA NS h 1 7200 3600 1209600 300
@ NS ns.z.example.
ns A 192.0.2.1'
raw_zone nons    1 "No NS record found at zone apex" '$ORIGIN z.example.
$TTL 300
@ SOA ns h 1 2 3 4 5
ns A 192.0.2.1'
# An empty file is an error; the wording depends on how the path was given (relative: "Syntax error",
# absolute: "No records found"), so only the [ERROR] class is asserted.
raw_zone empty   1 "[ERROR]" ''
# 0 bytes: no records, with that reason (0.7.x: "Reason: (null)"); an empty $INCLUDE file is taken, as BIND takes it
: > "$TMP/zero.zone"
out=$("$KC" zone z.example. "$TMP/zero.zone" 2>&1); rc=$?
check "raw:zero-bytes" 1 "No records found in zone 'z.example.'" "$out" "$rc"
: > "$TMP/nothing.inc"
printf '$ORIGIN z.example.\n$TTL 300\n@ SOA ns h 1 7200 3600 1209600 300\n@ NS ns\nns A 192.0.2.1\n$INCLUDE nothing.inc\n' > "$TMP/emptyinc.zone"
chmod 755 "$TMP"; chmod 644 "$TMP/nothing.inc"     # (as root, karicheck opens an $INCLUDE as nobody)
out=$("$KC" zone z.example. "$TMP/emptyinc.zone" 2>&1); rc=$?
check "raw:empty-include" 0 "0 error(s), 0 warning(s)" "$out" "$rc"
out=$("$KC" zone z.example. /nonexistent/x.zone 2>&1); rc=$?
check "missing-file" 1 "Could not open file" "$out" "$rc"
# D-24: the server opens absolute and "../" zone paths, so karicheck no longer warns about them
case "$out" in
    *"absolute or contains '../'"*) echo "  FAIL [no-absolute-path-warning]: warning still printed"; FAIL=$((FAIL + 1)) ;;
    *) PASS=$((PASS + 1)) ;;
esac

# ---- tinydns-data zones ------------------------------------------------------------------------------
# (review Z-6: a malformed IPv6 field is a syntax error of the parser now, before the line checks see it)
td_case hex3       1 "Invalid IPv6 address in tinydns record" '3www.example.com:20010db8:300'
td_case hex6_info  0 "type '6' generates deprecated PTR" '6www.example.com:20010db8000000000000000000000001:300'
td_case srv_range  1 "Invalid SRV port in tinydns record (expected 0-65535)" 'Sexample.com:5.srv.example.com:5060:70000:20:300'
td_case naptr_pref 1 "Invalid NAPTR preference in tinydns record (expected 0-65535)" 'Nexample.com:1:70000:u:E2U+sip:!^.*$!sip\072a@b!:.:300'
td_case sshfp_gen  1 "SSHFP fingerprint does not have the size of its type" ':sshfp.example.com:44:\001\001\252\273:300'
td_case lp_owner   0 "LP record 'l.example.com.': the FQDN is the owner name itself" ':l.example.com:107:\000\012\001l\007example\003com\000:300'
td_case loc_dup    0 "Duplicate location code 'lo'" '%lo:10.0
%lo:10.1'
td_case soa_serial 1 "different serials" '%in:10.0
Zexample.com:a.ns.example.com.:h.example.com.:5:3600:900:604800:300:300::in'
td_case soa_nobody 1 "restricted to location 'zz', which the zone does not define" '%in:10.0
Zexample.com:a.ns.example.com.:h.example.com.:5:3600:900:604800:300:300::zz'
td_case clean      0 "0 error(s), 0 warning(s)" '=www.example.com:192.0.2.10:300
+alias.example.com:192.0.2.11:300'

# ---- catalog zones (RFC 9432) --------------------------------------------------------------------------
printf '$ORIGIN cat.example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns.cat.example.\nns A 192.0.2.1\nx.zones PTR m.example.\n' > "$TMP/catbad.zone"
printf 'zone "cat.example" { type master; file "%s/catbad.zone"; catalog-zone yes; };\n' "$TMP" > "$TMP/catbad.conf"
out=$("$KC" zones "$TMP/catbad.conf" 2>&1); rc=$?
check "catalog:missing-version" 1 "is missing 'version.cat.example." "$out" "$rc"
printf '$ORIGIN cat.example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns.cat.example.\nns A 192.0.2.1\nversion TXT "2"\nx.zones PTR m.example.\ngrp.x.zones TXT "g"\norph.zones TXT "g"\n' > "$TMP/catok.zone"
printf 'zone "cat.example" { type master; file "%s/catok.zone"; catalog-zone yes; };\n' "$TMP" > "$TMP/catok.conf"
out=$("$KC" zones "$TMP/catok.conf" 2>&1); rc=$?
check "catalog:valid-version" 0 "" "$out" "$rc"
# two version records: the server does not process the zone, also when one of them says "2" (RFC 9432 5.1)
cp "$TMP/catok.zone" "$TMP/cattwo.zone"; echo 'version TXT "1"' >> "$TMP/cattwo.zone"
printf 'zone "cat.example" { type master; file "%s/cattwo.zone"; catalog-zone yes; };\n' "$TMP" > "$TMP/cattwo.conf"
out=$("$KC" zones "$TMP/cattwo.conf" 2>&1); rc=$?
check "catalog:two-versions" 1 "has 2 TXT records" "$out" "$rc"

# ---- config lint ---------------------------------------------------------------------------------------
conf_case prog_nopath   conf 1 "has type 'program' but no 'program' path specified" 'options { allow-program-zones yes; program-zone-mode free; };
zone "p.example" { type program; };'
conf_case fwd_nofwd     conf 1 "has type 'forward' but no 'forwarders' specified" 'zone "f.example" { type forward; };'
conf_case prog_denied   conf 1 "'allow-program-zones' is not enabled" 'zone "p.example" { type program; program "/bin/true"; };'
conf_case prog_notexec  conf 0 "is not executable (access X_OK failed" 'options { allow-program-zones yes; program-zone-mode free; };
zone "p.example" { type program; program "/nonexistent/prog"; };'
conf_case prog_skipped  zones 0 "Checked 0 zones (1 skipped)" 'options { allow-program-zones yes; program-zone-mode free; };
zone "p.example" { type program; program "/bin/true"; };'
conf_case ecs_badcidr   conf 1 "Invalid CIDR '999.0.0.0/8' in options.ecs-tags" 'options { ecs-enable yes; ecs-tags { tag "a" { 999.0.0.0/8; }; }; };'
conf_case loc_badcidr   conf 1 "Invalid CIDR '10.0.0.0/99' in options.location-tags" 'options { location-tags { tag "a" { 10.0.0.0/99; }; }; };'
conf_case zone_ecs_bad  conf 1 "Invalid CIDR '10.0.0.0/99' in ecs-tags tag 'a'" 'options { ecs-enable yes; };
zone "z.example" { type master; file "x"; ecs-tags { tag "a" { 10.0.0.0/99; }; }; };'
conf_case zone_loc_bad  conf 1 "Invalid CIDR '10.0.0.0/99' in location-tags tag 'a'" 'zone "z.example" { type master; file "x"; location-tags { tag "a" { 10.0.0.0/99; }; }; };'
conf_case ecs_disabled  conf 0 "ecs-tags defined, but ecs-enable is not set" 'options { ecs-tags { tag "a" { 10.0.0.0/8; }; }; };'
conf_case syntax        conf 1 "Syntax error in config file" 'options { port ; ; zone'
conf_case ok            conf 0 "" 'options { };'
conf_case zones_nofile  zones 1 "Could not open file" 'zone "m.example" { type master; file "/nonexistent/m.zone"; };
zone "s.example" { type slave; file "s"; masters { 192.0.2.1; }; };'
out=$("$KC" conf /nonexistent/x.conf 2>&1); rc=$?
check "conf:missing" 1 "Could not open file" "$out" "$rc"
# the shipped sample loads as it is, without a warning (0.7.1: the blocks with a placeholder secret are comments)
out=$("$KC" conf karidns.conf.sample 2>&1); rc=$?
check "conf:sample" 0 "is valid" "$out" "$rc"
[ -z "$("$KC" conf karidns.conf.sample 2>&1 >/dev/null)" ] && rc=0 || rc=1
check "conf:sample-silent" 0 "" "" "$rc"
# the control-channel block and its key without their comment signs: the placeholder is an error; the key block: a key nobody uses only warns
perl -ne '$in = 1 if $n < 2 && m{^// (key "karictl"|control-channel) \{}; s{^// ?}{} if $in; print; if ($in && /^\};/) { $in = 0; $n++ }' karidns.conf.sample > "$TMP/sample_ctl.conf"
out=$("$KC" conf "$TMP/sample_ctl.conf" 2>&1); rc=$?
check "conf:sample-placeholder" 1 "key 'karictl': the secret is still the sample placeholder" "$out" "$rc"
perl -pe 's/UkVQTEFDRS1NRTpvcGVuc3NsLXJhbmQtYmFzZTY0LTMy/c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0/' "$TMP/sample_ctl.conf" > "$TMP/sample_real.conf"
out=$("$KC" conf "$TMP/sample_real.conf" 2>&1); rc=$?
check "conf:sample-control-channel" 0 "is valid" "$out" "$rc"
printf 'control-channel { algorithm hmac-sha256; secret "UkVQTEFDRS1NRTpvcGVuc3NsLXJhbmQtYmFzZTY0LTMy"; };\n' > "$TMP/ctl_secret.conf"
out=$("$KC" conf "$TMP/ctl_secret.conf" 2>&1); rc=$?
check "conf:control-channel-placeholder" 1 "control-channel: secret is still the sample placeholder" "$out" "$rc"
perl -ne '$in = 1 if m{^// key "tsig-key-example" \{}; s{^// ?}{} if $in; print; $in = 0 if /^\};/' karidns.conf.sample > "$TMP/sample_key.conf"
out=$("$KC" conf "$TMP/sample_key.conf" 2>&1); rc=$?
check "conf:sample-unused-key-warning" 0 "key 'tsig-key-example': secret is still the sample placeholder" "$out" "$rc"
# a key that an ACL uses with the placeholder is an error
printf 'key "k" { algorithm hmac-sha256; secret "UkVQTEFDRS1NRTpvcGVuc3NsLXJhbmQtYmFzZTY0LTMy"; };\nzone "z.example" { type master; file "z"; allow-transfer { key k; }; };\n' > "$TMP/used_key.conf"
out=$("$KC" conf "$TMP/used_key.conf" 2>&1); rc=$?
check "conf:placeholder-key-used" 1 "key 'k' is used here but its secret is still the sample placeholder" "$out" "$rc"
# S6 / F4 / D1 / S10 of the review fixes
printf 'options { port 5300; };\n/* never closed\n' > "$TMP/open_comment.conf"
out=$("$KC" conf "$TMP/open_comment.conf" 2>&1); rc=$?
check "conf:unterminated-comment" 1 "unterminated /* comment" "$out" "$rc"
printf 'options { port 5300; };\nzonee "a.example" { type master; file "x"; };\n' > "$TMP/typo.conf"
out=$("$KC" conf "$TMP/typo.conf" 2>&1); rc=$?
check "conf:unknown-statement" 0 "unknown statement 'zonee' is skipped" "$out" "$rc"
printf 'options { allow-query { 10.0.0.1/8; }; };\n' > "$TMP/hostbits.conf"
out=$("$KC" conf "$TMP/hostbits.conf" 2>&1); rc=$?
check "conf:host-bits" 0 "'10.0.0.1/8' has host bits set" "$out" "$rc"
conf_case tcp_opts      conf 0 "is valid" 'options { tcp-mss 1220; tcp-window 256K; udp-bufsize 1232; };
zone "t.example" { type master; file "t.zone"; zone-tcp-mss 1200; zone-tcp-window 128K; zone-tcp-sndbuf 2M; zone-udp-bufsize 1400; };'
conf_case tcp_opts_bad  conf 1 "invalid zone-tcp-sndbuf value" 'zone "t.example" { type master; file "t.zone"; zone-tcp-sndbuf 2MB; };'
conf_case ixfr_hist     conf 0 "is valid" 'options { ixfr-history 2; };
zone "h.example" { type master; file "h.zone"; ixfr-history 0; };'
conf_case ixfr_hist_bad conf 1 "Invalid ixfr-history value '33'" 'options { ixfr-history 33; };'
conf_case ixfr_hist_zbad conf 1 "invalid ixfr-history value '-1'" 'zone "h.example" { type master; file "h.zone"; ixfr-history -1; };'
conf_case bad_b64       conf 1 "secret is not valid base64" 'key "k" { algorithm "hmac-sha256"; secret "NOT_BASE64="; };'
conf_case bad_b64_ctl   conf 1 "control-channel: secret is not valid base64" 'control-channel { algorithm "hmac-sha256"; secret "NOT_BASE64="; };'
conf_case ctl_in_options conf 1 "control-channel is written inside options" 'options { port 5300; control-channel { algorithm "hmac-sha256"; secret "dGVzdC1zZWNyZXQ="; }; };'
conf_case ctl_unknown_key conf 1 "control-channel: unknown option 'port' (supported: socket, secret, algorithm, allow-group, keys)" 'control-channel { port 953; bind-address 127.0.0.1; algorithm "hmac-sha256"; secret "dGVzdC1zZWNyZXQ="; };'
conf_case ctl_misspelt  conf 1 "control-channel: unknown option 'secrt'" 'control-channel { socket "/tmp/x.sock"; secrt "dGVzdC1zZWNyZXQ="; };'
conf_case ctl_top_level conf 0 "is valid" 'options { port 5300; };
control-channel { algorithm "hmac-sha256"; secret "dGVzdC1zZWNyZXQ="; };'
printf '$ORIGIN m.example.\n$TTL 60\n@ SOA ns h 1 7200 1800 1209600 300\n@ NS ns\nns A 192.0.2.1\n' > "$TMP/m.zone"
printf 'zone "m.example" { type master; file "%s/m.zone"; };\nzone "p.example" { type program; program "/bin/true"; };\noptions { allow-program-zones yes; program-zone-mode free; };\n' "$TMP" > "$TMP/zm.conf"
out=$("$KC" zone m.example. "$TMP/zm.conf" 2>&1); rc=$?
check "zone-from-conf" 0 "0 error(s), 0 warning(s)" "$out" "$rc"
out=$("$KC" zone p.example. "$TMP/zm.conf" 2>&1); rc=$?
check "zone-from-conf:program" 0 "is type 'program'; skipping file validation" "$out" "$rc"
out=$("$KC" zone nozone.example. "$TMP/zm.conf" 2>&1); rc=$?
check "zone-from-conf:unknown" 1 "not found in config" "$out" "$rc"

# ---- command line --------------------------------------------------------------------------------------
out=$("$KC" 2>&1); rc=$?;            check "cli:no-args" 2 "Usage:" "$out" "$rc"
out=$("$KC" zone 2>&1); rc=$?;       check "cli:zone-without-domain" 2 "Usage:" "$out" "$rc"
out=$("$KC" bogus 2>&1); rc=$?;      check "cli:unknown-command" 2 "Usage:" "$out" "$rc"
out=$("$KC" db a b c 2>&1); rc=$?;     check "cli:db-too-many-args" 2 "Usage:" "$out" "$rc"
out=$("$KC" --version 2>&1); rc=$?;  check "cli:version" 0 "karicheck " "$out" "$rc"
out=$("$KC" -v 2>&1); rc=$?;         check "cli:version-short" 0 "karicheck " "$out" "$rc"
out=$("$KC" --help 2>/dev/null); rc=$?;   check "cli:help" 0 "Usage:" "$out" "$rc"
out=$("$KC" -h 2>/dev/null); rc=$?;       check "cli:help-short" 0 "Usage:" "$out" "$rc"
out=$("$KC" --help 2>&1 >/dev/null); rc=$?; check "cli:help-stderr-empty" 0 "" "$out" "$rc"
[ -z "$out" ] || { echo "  FAIL [cli:help-stderr]: usage text on stderr"; FAIL=$((FAIL + 1)); }

echo "=== karicheck matrix: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
