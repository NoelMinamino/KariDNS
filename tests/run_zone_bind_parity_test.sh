#!/bin/sh
# ==============================================================================
# run_zone_bind_parity_test.sh
#
# The zone-file parser against BIND (named-checkzone 9.20):
#   1. outside quotes a '\' before a line break (LF or CR LF) escapes nothing: the line is an error (RFC 1035 5.1: an entry continues on the
#      next line only inside "( )"); it used to join the next line into the field and lose its record.  Inside quotes "\" + LF stays the
#      octet LF.
#   2. the SIG / RRSIG signer, the NSEC next name and the DSYNC target are domain names (RFC 4034 3.2, 4.2; RFC 9859 2.2): their escapes
#      are kept and a relative name gets the $ORIGIN.  KariDNS's reading is compared with BIND's: the zone as KariDNS read it is written
#      back by the zone-file writer (test_zone_text --dump), and named-checkzone's canonical form (-D) of that text must be the one of
#      the original file.
#   3. a type with a fixed number of fields takes no more ("extra input text"); a directive neither ($TTL, $ORIGIN, $INCLUDE).
#   4. a quoted string where the type takes a name, a number or an address ("unexpected token"); an AMTRELAY of relay type 0 has the
#      relay "." (RFC 8777 4.3.1); an RRSIG signer has no more labels than the Labels field (BIND: out of range).
#   5. SVCB / HTTPS SvcParams (RFC 9460 2.1, Appendix A): quoted values, escapes, alpn value-lists, keyNNNNN, empty values, read by KariDNS,
#      written back and read by BIND as the original; the cases BIND refuses.
#   6. KEY without a key (flags 0xC000, RFC 2535 3.1.2), DOA data "-" (draft-durand-doa-over-dns-03 3.3), the 32-bit decimal numbers.
#   7. key="value" outside a SvcParam: KariDNS refuses it on purpose (BIND splits the field): karicheck only.
#   8. dohpath (RFC 9461 5), the mnemonics and hexadecimal numbers of the DNSSEC and CERT fields, CSYNC without types, BIND's check-svcb
#      (AliasMode SVCB with SvcParams, _dns SVCB without alpn / dohpath), blanks inside ech.
# karicheck zone gives the verdict of every case (exit 1 with the message, or 0); with named-checkzone installed its verdict must be the
# same.  SKIPs only the BIND comparison when named-checkzone is not installed.  KARICHECK=/path, ZONE_TEXT=/path override the binaries.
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
ZT="${ZONE_TEXT:-./test_zone_text}"
if [ ! -x "$ZT" ]; then
    echo "[+] Building test_zone_text..."
    kari_make test_zone_text >/dev/null 2>&1 || { echo "FAIL: cannot build test_zone_text"; exit 1; }
fi
NCZ=$(command -v named-checkzone 2>/dev/null || true)
[ -n "$NCZ" ] || echo "  (named-checkzone is not installed: the BIND comparison is skipped)"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/zone_bind_parity.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
chmod 755 "$TMP"      # (run by root, karicheck parses a zone file as nobody)
PASS=0
FAIL=0

HEAD='$ORIGIN z.example.
$TTL 300
@ SOA ns.z.example. h.z.example. 1 7200 3600 1209600 300
@ NS ns.z.example.
ns A 192.0.2.1
'
printf 'inc A 192.0.2.9\n' > "$TMP/inc.zone"

fail() { echo "  FAIL [$1]: $2"; [ -n "${3:-}" ] && printf '%s\n' "$3" | head -8 | sed 's/^/      /'; FAIL=$((FAIL + 1)); }

# verdict <label> <expected karicheck exit> <pattern or ""> <zone file>: karicheck, then BIND when it is there
verdict() {
    out=$("$KC" zone z.example. "$4" 2>&1); rc=$?
    if [ "$rc" -ne "$2" ]; then fail "$1" "karicheck exit $rc, expected $2" "$out"; return; fi
    if [ -n "$3" ] && ! printf '%s\n' "$out" | grep -qF -- "$3"; then fail "$1" "karicheck message not found: $3" "$out"; return; fi
    if [ -n "$NCZ" ]; then
        "$NCZ" -q z.example. "$4" > /dev/null 2>&1; brc=$?
        [ "$brc" -ne 0 ] && brc=1
        if [ "$brc" -ne "$2" ]; then
            out=$("$NCZ" z.example. "$4" 2>&1)
            fail "$1" "named-checkzone exit $brc, karicheck $2" "$out"; return
        fi
    fi
    PASS=$((PASS + 1))
}

# zone_fmt <label> <expected exit> <pattern> <printf format of the lines after HEAD>: the format is printf's (\\ is one '\', \r a CR)
zone_fmt() {
    f="$TMP/$1.zone"
    { printf '%s' "$HEAD"; printf "$4"; } > "$f"
    verdict "$1" "$2" "$3" "$f"
}
# zone_line <label> <expected exit> <pattern> <one line after HEAD, as it is>
zone_line() {
    f="$TMP/$1.zone"
    { printf '%s' "$HEAD"; printf '%s\n' "$4"; } > "$f"
    verdict "$1" "$2" "$3" "$f"
}

# canon <zone file>: BIND's canonical form of the records, sorted (no comments)
canon() { "$NCZ" -q -D -o - z.example. "$1" 2>&1 | grep -v '^;' | sort; }

# reading <label> <line after HEAD> <the text BIND's canonical form must hold>: KariDNS reads the zone, its writer gives the text back, and
# BIND must read that text as it reads the original (and find the expected name in it)
reading() {
    f="$TMP/$1.zone"
    { printf '%s' "$HEAD"; printf '%s\n' "$2"; } > "$f"
    if ! "$ZT" --dump z.example. "$f" bind > "$f.kari" 2> "$TMP/err"; then fail "$1" "KariDNS does not read or write the zone" "$(cat "$TMP/err")"; return; fi
    out=$("$KC" zone z.example. "$f" 2>&1)
    if printf '%s\n' "$out" | grep -q '\[ERROR\]' && printf '%s\n' "$out" | grep -Eqi 'syntax|escape|label|range'; then
        fail "$1" "karicheck refuses the line" "$out"; return
    fi
    if [ -n "$NCZ" ]; then
        if "$NCZ" -D -o - z.example. "$f" 2>&1 | grep -q 'not loaded due to errors'; then fail "$1" "named-checkzone refuses the zone" "$("$NCZ" z.example. "$f" 2>&1)"; return; fi
        canon "$f" > "$TMP/b"
        canon "$f.kari" > "$TMP/k"
        if ! cmp -s "$TMP/b" "$TMP/k"; then fail "$1" "KariDNS reads another zone than BIND" "$(diff "$TMP/b" "$TMP/k")"; return; fi
        if ! grep -qF -- "$3" "$TMP/b"; then fail "$1" "BIND's canonical form lacks $3" "$(cat "$TMP/b")"; return; fi
    fi
    PASS=$((PASS + 1))
}

echo "=== zone parser: BIND parity ==="

# ---- 1. '\' before a line break ------------------------------------------------------------------------------
zone_fmt bs_lf_rdata   1 "end of a line" 'x CNAME a\\\nb A 192.0.2.2\n'
zone_fmt bs_lf_owner   1 "end of a line" 'a\\\nb A 192.0.2.2\n'
zone_fmt bs_crlf_owner 1 "end of a line" 'a\\\r\nb A 192.0.2.2\n'
zone_fmt bs_lf_mx      1 "end of a line" 'x MX 10 a\\\nb A 192.0.2.2\n'
zone_fmt bs_lf_paren   1 "end of a line" 'x MX ( 10 a\\\n b )\n'
zone_fmt bs_bs_lf      0 ""              'x CNAME a\\\\\nb A 192.0.2.2\n'
zone_fmt bs_lf_quoted  0 ""              't TXT "a\\\nb"\n'
f="$TMP/bs_root.zone"
printf '$ORIGIN .\n$TTL 300\nz.example. SOA ns.z.example. h.z.example. 1 7200 3600 1209600 300\nz.example. NS ns.z.example.\nns.z.example. A 192.0.2.1\nx.z.example. CNAME a\\\nb.z.example. A 192.0.2.2\n' > "$f"
verdict bs_lf_root_origin 1 "end of a line" "$f"

# ---- 2. the names of SIG / RRSIG, NSEC, DSYNC: KariDNS's reading against BIND's ----------------------------------
reading nsec_escaped_dot  'n1 NSEC a\.b. A'                                                    'a\.b. A'
reading nsec_relative     'n2 NSEC a A'                                                        'a.z.example. A'
reading nsec_escaped_end  'n3 NSEC a\. A'                                                      'a\..z.example. A'
reading nsec_apex         'n4 NSEC @ A'                                                        'NSEC	z.example. A'
reading rrsig_ddd_dot     's1 RRSIG A 8 2 300 20300101000000 20200101000000 1 a\046b. AAAA'    ' a\.b. AAAA'
reading rrsig_escaped_bs  's2 RRSIG A 8 2 300 20300101000000 20200101000000 1 a\\. AAAA'       ' a\\. AAAA'
reading rrsig_relative    's3 RRSIG A 8 3 300 20300101000000 20200101000000 1 sub AAAA'        ' sub.z.example. AAAA'
reading sig_relative      's4 SIG A 8 1 300 20300101000000 20200101000000 1 sub AAAA'          ' sub.z.example. AAAA'
reading dsync_escaped     'd1 DSYNC CDS NOTIFY 5359 a\.b'                                      '5359 a\.b.z.example.'

# ---- 3. extra fields and directives ---------------------------------------------------------------------------
zone_fmt extra_cname 1 "extra input text" 'x CNAME a b c\n'
zone_fmt extra_mx    1 "extra input text" 'x MX 10 a b\n'
zone_fmt extra_srv   1 "extra input text" '_s._tcp SRV 0 0 53 a b\n'
zone_fmt extra_ns    1 "extra input text" 'x NS a b\n'
zone_fmt extra_caa   1 "extra input text" 'x CAA 0 issue "ca.example" x\n'
zone_fmt extra_naptr 1 "extra input text" 'x NAPTR 1 1 "s" "E2U+sip" "" a b\n'
zone_fmt extra_soa   1 "extra input text" 'x SOA a b 1 2 3 4 5 6\n'
zone_fmt extra_dsync 1 "extra input text" 'x DSYNC CDS NOTIFY 5359 a b\n'
zone_fmt list_txt    0 ""                 'x TXT a b c\n'
zone_fmt one_mx      0 ""                 'x MX 10 a\n'
zone_line ttl_extra      1 "extra input text" '$TTL 60 x'
zone_line ttl_two        1 "extra input text" '$TTL 60 60'
zone_line ttl_comment    0 ""                 '$TTL 60 ; a comment'
zone_line origin_extra   1 "extra input text" '$ORIGIN sub.z.example. x'
zone_line origin_comment 0 ""                 '$ORIGIN sub.z.example. ; a comment'
zone_line include_extra  1 "extra input text" "\$INCLUDE $TMP/inc.zone sub.z.example. x"
zone_line include_ok     0 ""                 "\$INCLUDE $TMP/inc.zone sub.z.example. ; a comment"
zone_line generate_extra 1 ""                 '$GENERATE 1-2 g$ A 192.0.2.$ x'
zone_line generate_ok    0 ""                 '$GENERATE 1-2 g$ A 192.0.2.$ ; a comment'

# ---- 4. quoted strings, AMTRELAY type 0, the RRSIG Labels field ------------------------------------------------
zone_line q_cname   1 "a quoted string" 'x CNAME "a"'
zone_line q_mx_name 1 "a quoted string" 'x MX 10 "a"'
zone_line q_mx_num  1 "a quoted string" 'x MX "10" a'
zone_line q_a       1 "a quoted string" 'x A "192.0.2.1"'
zone_line q_srv     1 "a quoted string" 'x SRV 0 0 1 "a"'
zone_line q_nsec    1 "a quoted string" 'x NSEC "a" A'
zone_line q_rrsig   1 "a quoted string" 'x RRSIG A 8 3 300 20300101000000 20200101000000 1 "sub" AAAA'
zone_line q_soa     1 "a quoted string" 'x SOA "a" b 1 2 3 4 5'
zone_line q_naptr_r 1 "a quoted string" 'x NAPTR 1 1 "s" "E2U+sip" "" "a"'
zone_line q_txt     0 ""                'x TXT "a" "b c"'
zone_line q_caa     0 ""                'x CAA 0 issue "ca.example"'
zone_line q_naptr   0 ""                'x NAPTR 1 1 "s" "E2U+sip" "" a'
zone_line q_https   0 ""                'x HTTPS 1 "a"'
zone_line q_hinfo   0 ""                'x HINFO "cpu" "os"'
zone_line q_gpos    0 ""                'x GPOS "-32.6882" "116.8652" "10.0"'
zone_line q_uri     0 ""                'x URI 1 1 "https://a.example/"'
zone_line q_caa_tag 1 "a quoted string" 'x CAA 0 "issue" "ca.example"'
zone_line q_afsdb   1 "a quoted string" 'x AFSDB 1 "a"'
zone_line q_loc     1 "a quoted string" 'w LOC "52" 22 23.000 N 4 53 32.000 E -2.00m'
zone_line sig_type  1 "type covered"    'x SIG BOGUS 8 1 300 20300101000000 20200101000000 1 a.b. AAAA'
zone_line sshfp_t0  0 ""                'x SSHFP 1 0'
zone_line sshfp_t9  0 ""                'x SSHFP 1 9'
zone_line sshfp_t1  1 ""                'x SSHFP 1 1'
zone_line amt0_none 1 "AMTRELAY"        'x AMTRELAY 10 0 0'
zone_line amt0_name 1 "AMTRELAY"        'x AMTRELAY 10 0 0 a'
zone_line amt0_dot  0 ""                'x AMTRELAY 10 0 0 .'
zone_line amt1      0 ""                'x AMTRELAY 10 0 1 192.0.2.1'
zone_line amt3      0 ""                'x AMTRELAY 10 1 3 relay'
zone_line sig_lbl_rel   1 "more labels" 'x RRSIG A 8 2 300 20300101000000 20200101000000 1 sub AAAA'
zone_line sig_lbl_abs   1 "more labels" 'x RRSIG A 8 1 300 20300101000000 20200101000000 1 a.b. AAAA'
zone_line sig_lbl_root  1 "more labels" 'x RRSIG A 8 0 300 20300101000000 20200101000000 1 a. AAAA'
zone_line sig_lbl_eq    0 ""            'x RRSIG A 8 2 300 20300101000000 20200101000000 1 a.b. AAAA'
zone_line sig_lbl_zero  0 ""            'x RRSIG A 8 0 300 20300101000000 20200101000000 1 . AAAA'
zone_line sig_lbl_esc   0 ""            'x RRSIG A 8 2 300 20300101000000 20200101000000 1 a\.b.c. AAAA'
zone_line sig_lbl_wild  0 ""            '*.x RRSIG A 8 2 300 20300101000000 20200101000000 1 z.example. AAAA'
zone_line sig_lbl_sig   0 ""            'x SIG A 8 1 300 20300101000000 20200101000000 1 a.b. AAAA'

# ---- 5. SVCB / HTTPS SvcParams (RFC 9460 2.1, Appendix A): KariDNS's reading and its writer against BIND's ---------------------------
# A SvcParam is kept in a canonical text form and written as BIND's qvpair (key="value" with \" \\ \DDD inside); the writer used to give
# alpn=\"h2,h3\", which BIND reads as the alpn-id "h2,h3" with the quotes in it.
reading svcb_alpn_quoted   'x SVCB 1 . alpn="h2,h3" mandatory=alpn'               'alpn="h2,h3"'
reading svcb_alpn_bare     'x SVCB 1 . alpn=h2,h3'                                'alpn="h2,h3"'
reading svcb_alpn_fig10q   'x SVCB 16 foo.example.org. alpn="f\\\\oo\\,bar,h2"'   'alpn="f\\\\oo\\,bar,h2"'
reading svcb_alpn_fig10b   'x SVCB 16 foo.example.org. alpn=f\\\092oo\092,bar,h2' 'alpn="f\\\\oo\\,bar,h2"'
reading svcb_alpn_esc_bare 'x SVCB 1 . alpn=h2\,h3'                               'alpn="h2,h3"'
reading svcb_alpn_esc_q    'x SVCB 1 . alpn="h2\,h3"'                             'alpn="h2,h3"'
reading svcb_alpn_vl_comma 'x SVCB 1 . alpn=a\\,b'                                'alpn="a\\,b"'
reading svcb_alpn_vl_bs    'x SVCB 1 . alpn=h2\\\\,h3'                            'alpn="h2\\\\,h3"'
reading svcb_alpn_ddd      'x HTTPS 1 . alpn="\104\050"'                          'alpn="h2"'
reading svcb_alpn_utf8     'x SVCB 1 . alpn="\195\169"'                           'alpn="\195\169"'
reading svcb_key_space     'x SVCB 1 . key65000="a b"'                            'key65000="a b"'
reading svcb_key_quote     'x SVCB 1 . key65000="a\"b\\"'                         'key65000="a\"b\\"'
reading svcb_key_bare_q    'x SVCB 1 . key65000=\"ab\"'                           'key65000="\"ab\""'
reading svcb_key_nul       'x SVCB 1 . key65000="\000x"'                          'key65000="\000x"'
reading svcb_key_special   'x SVCB 1 . key65000="a;b(c)" key65001="{x}@$"'        'key65000="a;b(c)" key65001="{x}@$"'
reading svcb_key_tab       'x SVCB 1 . key65000="a	b\010c\255"'                   'key65000="a\009b\010c\255"'
reading svcb_key_eq        'x SVCB 1 . key65000="a=b" key65001=='                 'key65000="a=b" key65001="="'
reading svcb_key_empty     'x SVCB 1 . key65000="" key65001= key65002'            'key65000 key65001 key65002'
reading svcb_ech           'x HTTPS 1 . ech="AAAA"'                               'ech=AAAA'
reading svcb_ech_blank     'x HTTPS 1 . ech="AA AA"'                              'ech=AAAA'
reading svcb_ech_empty     'x HTTPS 1 . alpn=h2 ech=""'                           'alpn="h2" ech'
reading svcb_hints         'x SVCB 1 . ipv4hint="192.0.2.1,192.0.2.2" ipv6hint="2001:db8::1,2001:db8::53:1"' 'ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1,2001:db8::53:1'
reading svcb_port          'x SVCB 1 . port="053"'                                'port=53'
reading svcb_mandatory     'x SVCB 1 . mandatory="alpn,port" alpn=h2 port=1'     'mandatory=alpn,port'
reading svcb_mand_upper    'x SVCB 1 . mandatory=ALPN alpn=h2'                    'mandatory=alpn'
reading svcb_nda           'x HTTPS 1 . alpn=h2 no-default-alpn=""'              'no-default-alpn'
reading svcb_raw_port      'x SVCB 1 . key3=ab'                                   'port=24930'
reading svcb_raw_mand      'x SVCB 1 . key0="\000\001" alpn=h2'                   'mandatory=alpn'
reading svcb_raw_nda       'x SVCB 1 . alpn=h2 key2=""'                           'no-default-alpn'
zone_line svcb_q_param     1 "a quoted string"  'x SVCB 1 . "alpn=h2"'
zone_line svcb_q_prio      1 "a quoted string"  'x SVCB "1" . alpn=h2'
zone_line svcb_alpn_empty  1 ""                 'x SVCB 1 . alpn=""'
zone_line svcb_alpn_none   1 ""                 'x SVCB 1 . alpn'
zone_line svcb_alpn_trail  1 ""                 'x SVCB 1 . alpn=h2,'
zone_line svcb_alpn_lead   1 ""                 'x SVCB 1 . alpn=,h2'
zone_line svcb_alpn_double 1 ""                 'x SVCB 1 . alpn=h2,,h3'
zone_line svcb_alpn_bs_end 1 ""                 'x SVCB 1 . alpn="a\\"'
zone_line svcb_key_upper   1 "lower case"       'x SVCB 1 . ALPN=h2'
zone_line svcb_key_upper2  1 "lower case"       'x SVCB 1 . KEY65000=x'
zone_line svcb_key_lead0   1 ""                 'x SVCB 1 . key00001=h2'
zone_line svcb_mand_lead0  1 ""                 'x SVCB 1 . mandatory=key065000 key65000=x'
zone_line svcb_key1_raw    1 ""                 'x SVCB 1 . key1=h2'
zone_line svcb_key3_short  1 ""                 'x SVCB 1 . key3=a'
zone_line svcb_val_quote   1 "inside a SvcParamValue" 'x SVCB 1 . key65000=a="b"'
zone_line svcb_val_quote2  1 ""                 'x SVCB 1 . key65000=a"b'
zone_line svcb_bad_ddd     1 "bad escape"       'x SVCB 1 . key65000=\1a'
zone_line svcb_bad_ddd256  1 "bad escape"       'x SVCB 1 . key65000=\256'
zone_line svcb_hint_esc    1 "an escape"        'x SVCB 1 . ipv4hint=192.0.2.1\,192.0.2.2'
zone_line svcb_mand_esc    1 "an escape"        'x SVCB 1 . mandatory=alpn\,port alpn=h2 port=1'
zone_line svcb_port_esc    1 "an escape"        'x SVCB 1 . port=\053'
zone_line svcb_ech_esc     1 "an escape"        'x SVCB 1 . ech="AA\065A"'
zone_line svcb_hint_trail  1 ""                 'x SVCB 1 . ipv4hint=192.0.2.1,'
zone_line svcb_hint_blank  1 ""                 'x SVCB 1 . ipv4hint="192.0.2.1, 192.0.2.2"'
zone_line svcb_port_empty  1 ""                 'x SVCB 1 . port='
zone_line svcb_nda_value   1 ""                 'x SVCB 1 . alpn=h2 no-default-alpn=x'
zone_line svcb_dup         1 ""                 'x SVCB 1 . alpn=h2 alpn=h3'

# ---- 6. KEY without a key, DOA with empty data, 32-bit numbers ------------------------------------------------
# KEY: flags with both bits 0 and 1 set are "no key": the RDATA stops after the algorithm (RFC 2535 3.1.2, 7.1).  DOA: the data is base64
# or "-" when it is empty (draft-durand-doa-over-dns-03 3.3).  The 32-bit numbers of DOA, CSYNC, ZONEMD and the RRSIG Original TTL are
# decimal numbers (strtoul read "abc" as 0 and "1h" as 1).
reading key_nokey          'x KEY 49152 3 0'                                      '49152 3 0'
reading key_nokey_alg      'x KEY 65535 3 253'                                    '65535 3 253'
zone_line key_nokey_data   1 ""                 'x KEY 49152 3 0 AAAA'
zone_line key_nokey_dash   1 ""                 'x KEY 49152 3 0 -'
zone_line key_needs_data   1 ""                 'x KEY 256 3 8'
zone_line key_half_nokey   1 ""                 'x KEY 33024 3 0'
zone_line dnskey_nokey     1 ""                 'x DNSKEY 49152 3 8'
reading doa_dash           'x DOA 0 1 2 "" -'                                     '0 1 2 "" -'
reading doa_media_dash     'x DOA 4294967295 255 255 "text/plain" -'             '4294967295 255 255 "text/plain" -'
reading doa_unquoted       'x DOA 0 1 2 x -'                                      '0 1 2 "x" -'
reading doa_paren          'x DOA 0 1 2 "" ( - )'                                 '0 1 2 "" -'
reading doa_b64            'x DOA 0 1 2 "" AAAA BBBB'                             '0 1 2 "" AAAABBBB'
zone_line doa_nodata       1 ""                 'x DOA 0 1 2 ""'
zone_line doa_dash_extra   1 ""                 'x DOA 0 1 2 "" - AAAA'
zone_line doa_dash_b64     1 ""                 'x DOA 0 1 2 "" -AAAA'
zone_line doa_quoted_dash  1 ""                 'x DOA 0 1 2 "" "-"'
zone_line doa_ent_text     1 ""                 'x DOA abc 1 2 "" -'
zone_line doa_ent_big      1 ""                 'x DOA 4294967296 1 2 "" -'
zone_line doa_type_neg     1 ""                 'x DOA 0 -1 2 "" -'
zone_line doa_ent_hex      1 ""                 'x DOA 0x1 1 2 "" -'
zone_line rrsig_ttl_unit   1 ""                 'x RRSIG A 8 2 1h 20300101000000 20200101000000 1 z.example. AAAA'
zone_line rrsig_ttl_text   1 ""                 'x RRSIG A 8 2 abc 20300101000000 20200101000000 1 z.example. AAAA'
zone_line rrsig_ttl_big    1 ""                 'x RRSIG A 8 2 4294967296 20300101000000 20200101000000 1 z.example. AAAA'
zone_line rrsig_ttl_max    0 ""                 'x RRSIG A 8 2 4294967295 20300101000000 20200101000000 1 z.example. AAAA'
zone_line csync_serial     1 ""                 'x CSYNC abc 0 A'
zone_line csync_big        1 ""                 'x CSYNC 4294967296 0 A'
zone_line zonemd_serial    1 ""                 'x ZONEMD abc 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'

# ---- 8. dohpath, DNSSEC / CERT mnemonics, CSYNC without types, BIND's check-svcb, ech blanks ----------------------------
# dohpath (RFC 9461 5): a relative URI template (RFC 6570) in UTF-8 with the variable "dns", checked as BIND checks it (key7 too, and "\#");
# BIND writes it as key7.  The KEY / DNSKEY / CDNSKEY flags, protocol and algorithm, the DS / CDS / TA / DLV algorithm and digest type, the
# RRSIG / SIG algorithm and the CERT type and algorithm are numbers or mnemonics (RFC 2535 7.1, RFC 4034 2.2, 3.2, 5.3, RFC 4398 2.2), the
# KEY flags also hexadecimal (BIND); KariDNS keeps the numbers, its writer writes CERT by name as BIND does.  CSYNC may have no type (RFC
# 7477 2.1.1).  check-svcb (named-checkzone's default): an SVCB (not HTTPS) in AliasMode has no SvcParams (RFC 9460 2.4.2), a _dns SVCB has
# alpn, and dohpath when the alpn names HTTP (RFC 9461 4.1, 5).  ech: BIND skips blanks inside the base64 (a tab too).
H64=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
reading dohpath_name       'x SVCB 1 . alpn=h2 dohpath=/dns-query{?dns}'         'key7="/dns-query{?dns}"'
reading dohpath_key7       'x SVCB 1 . key7=/q{?dns}'                             'key7="/q{?dns}"'
reading dohpath_mand       'x SVCB 1 . mandatory=dohpath dohpath=/{?dns}'         'mandatory=key7'
reading dohpath_ops        'x SVCB 1 . dohpath=/q{+dns}{#x}{.y}{/z}{&w}?a={dns}'   'key7="/q{+dns}{#x}{.y}{/z}{&w}?a={dns}"'
reading dohpath_varspec    'x SVCB 1 . dohpath=/q{?x_y*,dns:9999,%41}'            'key7="/q{?x_y*,dns:9999,%41}"'
reading dohpath_literals   'x SVCB 1 . dohpath="/q \001\"\\<>|}%aF{?dns}#f"'      'key7="/q \001\"\\<>|}%aF{?dns}#f"'
reading dohpath_utf8       'x SVCB 1 . dohpath="/q\195\169\240\159\152\128\237\160\128{?dns}"' 'key7="/q\195\169\240\159\152\128\237\160\128{?dns}"'
reading dohpath_wire       'x SVCB \# 15 0001 00 0007 0008 2f717b3f646e737d'      'key7="/q{?dns}"'
zone_line dohpath_nodns    1 "no variable"      'x SVCB 1 . dohpath=/dns-query'
zone_line dohpath_abs      1 "begins with"      'x SVCB 1 . dohpath=https://h.example/q{?dns}'
zone_line dohpath_noslash  1 "begins with"      'x SVCB 1 . dohpath=q{?dns}'
zone_line dohpath_empty    1 ""                 'x SVCB 1 . dohpath='
zone_line dohpath_none     1 ""                 'x SVCB 1 . dohpath'
zone_line dohpath_semi     1 "expression"       'x SVCB 1 . dohpath=/q{;dns}'
zone_line dohpath_upper    1 "no variable"      'x SVCB 1 . dohpath=/q{?DNS}'
zone_line dohpath_dot      1 ""                 'x SVCB 1 . dohpath=/q{?x.y,dns}'
zone_line dohpath_pre0     1 "prefix"           'x SVCB 1 . dohpath=/q{?dns:0}'
zone_line dohpath_pre5     1 ""                 'x SVCB 1 . dohpath=/q{?dns:10000}'
zone_line dohpath_open     1 ""                 'x SVCB 1 . dohpath=/q{?dns'
zone_line dohpath_noname   1 "variable name"    'x SVCB 1 . dohpath=/q{}{?dns}'
zone_line dohpath_pct      1 "hex"              'x SVCB 1 . dohpath=/q%2{?dns}'
zone_line dohpath_pctdns   1 "no variable"      'x SVCB 1 . dohpath=/q{?%64ns}'
zone_line dohpath_utf8cut  1 "UTF-8"            'x SVCB 1 . dohpath="/q\195{?dns}"'
zone_line dohpath_overlong 1 "UTF-8"            'x SVCB 1 . dohpath="/q\192\128{?dns}"'
zone_line dohpath_above    1 "UTF-8"            'x SVCB 1 . dohpath="/q\244\144\128\128{?dns}"'
zone_line dohpath_key7bad  1 "no variable"      'x SVCB 1 . key7=/q'
zone_line dohpath_wirebad  1 ""                 'x SVCB \# 9 0001 00 0007 0002 2f71'
zone_line dohpath_twice    1 ""                 'x SVCB 1 . dohpath=/q{?dns} key7=/x{?dns}'
reading key_hex            'x KEY 0xC000 3 0'                                     '49152 3 0'
reading key_hex_bare       'x KEY 1f 3 5 AQAB'                                    '31 3 5 AQAB'
reading key_flags_mn       'x KEY NOAUTH|NOCONF|EXTEND 3 0'                       '53248 3 0'
reading key_flags_abbr     'x KEY Z|FLAG1|SIG15 3 5 AQAB'                         '303 3 5 AQAB'
reading key_proto_alg      'x KEY 256 DNSSEC RSASHA256 AQAB'                      '256 3 8 AQAB'
reading key_proto_all      'x KEY 256 ALL 5 AQAB'                                 '256 255 5 AQAB'
reading dnskey_mn          'x DNSKEY ZONE|KSK 3 RSASHA256 AQAB'                   '257 3 8 AQAB'
reading cdnskey_mn         'x CDNSKEY 0x101 3 ECDSAP256SHA256 AQAB'               '257 3 13 AQAB'
reading ds_mn              "$(printf 'x NS ns.z.example.\nx %s' "DS 1 ECDSA256 SHA-256 $H64")"                         '1 13 2 '
reading cds_mn             "x CDS 1 rsasha256 sha256 $H64"                        '1 8 2 '
reading ds_lead0           "$(printf 'x NS ns.z.example.\nx %s' "DS 1 008 002 $H64")"                                  '1 8 2 '
reading rrsig_mn           'x RRSIG A RSASHA256 2 300 20300101000000 20200101000000 1 z.example. AAAA' 'A 8 2 300'
reading sig_mn             'x SIG A dsa 2 300 20300101000000 20200101000000 1 z.example. AAAA' 'A 3 2 300'
reading cert_mn            'x CERT pkix 0 rsasha1 AQAB'                           'PKIX 0 RSASHA1 AQAB'
reading cert_num           'x CERT 1 0 8 AQAB'                                    'PKIX 0 RSASHA256 AQAB'
reading cert_alg4          'x CERT 1 0 4 AQAB'                                    'PKIX 0 4 AQAB'
reading cert_oid           'x CERT 254 0 PRIVATEOID AQAB'                         'OID 0 PRIVATEOID AQAB'
zone_line key_flags_big    1 ""                 'x KEY 65536 3 5 AQAB'
zone_line key_flags_long   1 ""                 'x KEY 0000000000256 3 5 AQAB'
zone_line key_flags_sep    1 ""                 'x KEY SEP 3 5 AQAB'
zone_line key_flags_mixed  1 ""                 'x KEY 256|ZONE 3 5 AQAB'
zone_line key_proto_hex    1 ""                 'x KEY 256 0x03 5 AQAB'
zone_line ds_alg_hex       1 ""                 "$(printf 'x NS ns.z.example.\nx %s' "DS 1 0x08 2 $H64")"
zone_line ds_alg_ecc       1 ""                 "$(printf 'x NS ns.z.example.\nx %s' "DS 1 ECC 2 $H64")"
zone_line ds_alg_iana      1 ""                 "$(printf 'x NS ns.z.example.\nx %s' "DS 1 RSASHA1-NSEC3-SHA1 2 $H64")"
zone_line ds_dig_gost94    1 ""                 "$(printf 'x NS ns.z.example.\nx %s' "DS 1 8 GOST94 $H64")"
zone_line cert_hex         1 ""                 'x CERT 0x01 0 0 AQAB'
zone_line cert_alg_ecc     1 ""                 'x CERT PKIX 0 ECC AQAB'
zone_line rrsig_alg_hex    1 ""                 'x RRSIG A 0x08 2 300 20300101000000 20200101000000 1 z.example. AAAA'
reading csync_empty        'x CSYNC 1 0'                                          '1 0'
reading csync_max          'x CSYNC 4294967295 65535'                             '4294967295 65535'
reading csync_generic      'x CSYNC \# 6 00000001 0003'                           '1 3'
zone_line csync_noflags    1 ""                 'x CSYNC 1'
zone_line svcb_alias       1 "AliasMode"        'x SVCB 0 h.example. alpn=h2'
zone_line svcb_alias_key   1 "AliasMode"        'x SVCB 0 . key65000'
zone_line svcb_alias_wire  1 "AliasMode"        'x SVCB \# 9 0000 00 0003 0002 0035'
reading https_alias        'x HTTPS 0 h.example. alpn=h2'                         '0 h.example. alpn="h2"'
reading svcb_alias_plain   'x SVCB 0 h.example.'                                  '0 h.example.'
zone_line dns_alias        1 "without alpn"     '_dns.ns SVCB 0 h.example.'
zone_line dns_noalpn       1 "without alpn"     '_dns.ns SVCB 1 h.example. port=53'
zone_line dns_noalpn_wire  1 "without alpn"     '_dns.ns SVCB \# 3 0001 00'
zone_line dns_nodohpath    1 "dohpath"          '_dns.ns SVCB 1 h.example. alpn=h2'
zone_line dns_port_h3      1 "dohpath"          '_853._dns.ns SVCB 1 h.example. alpn=dot,h3'
zone_line dns_h2c          1 "dohpath"          '_0._dns.ns SVCB 1 . alpn=h2c'
zone_line dns_http11       1 "dohpath"          '_DNS.ns SVCB 1 . alpn=http/1.1'
reading dns_dot            '_dns.ns SVCB 1 h.example. alpn=dot'                   'alpn="dot"'
reading dns_doh            '_dns.ns SVCB 1 h.example. alpn=h2 dohpath=/q{?dns}'   'key7="/q{?dns}"'
reading dns_not_first      'x._dns.ns SVCB 1 . alpn=h2'                           'alpn="h2"'
reading dns_port_lead0     '_08._dns.ns SVCB 1 . alpn=h2'                         'alpn="h2"'
reading dns_https          '_dns.ns HTTPS 1 . alpn=h2'                            'alpn="h2"'
reading dns_other_ids      '_dns.ns SVCB 1 . alpn=h3c,H2'                         'alpn="h3c,H2"'
reading ech_tab            "$(printf 'x SVCB 1 . ech="AE\tAB"')"                  '. ech=AEAB'
reading ech_space          'x SVCB 1 . ech="AE AB "'                              '. ech=AEAB'
reading ech_blank          "$(printf 'x SVCB 1 . ech="\t "')"                     '1 . ech'
zone_line ech_vt           1 "an escape"        "$(printf 'x SVCB 1 . ech="AE\vAB"')"

# ---- 7. where KariDNS refuses on purpose what BIND reads another way (karicheck only) ----------------------------------
# A '"' after a '=' outside a SvcParam: BIND ends the token at the quote (TXT a="b" is the strings a= and b); KariDNS refuses the line, as
# it refuses ab"c" (review Z-6), instead of keeping one field with the quotes in it.
kari_line() {
    f="$TMP/$1.zone"
    { printf '%s' "$HEAD"; printf '%s\n' "$4"; } > "$f"
    out=$("$KC" zone z.example. "$f" 2>&1); rc=$?
    if [ "$rc" -ne "$2" ]; then fail "$1" "karicheck exit $rc, expected $2" "$out"; return; fi
    if [ -n "$3" ] && ! printf '%s\n' "$out" | grep -qF -- "$3"; then fail "$1" "karicheck message not found: $3" "$out"; return; fi
    PASS=$((PASS + 1))
}
kari_line txt_eq_quote   1 "inside a field" 'x TXT a="b"'
kari_line caa_eq_quote   1 "inside a field" 'x CAA 0 issue a="b"'
kari_line owner_eq_quote 1 "inside a field" 'a="b" A 192.0.2.1'
# An empty KEY flag mnemonic: BIND reads "|ZONE" as NOCONF|ZONE (the empty text matches the first name of its table); KariDNS refuses it.
kari_line key_flags_empty  1 ""             'x KEY |ZONE 3 5 AQAB'
kari_line key_flags_empty2 1 ""             'x KEY ZONE||HOST 3 5 AQAB'
# dohpath: BIND does not take the variable after a varspec with a prefix (it refuses {?x:3,dns} and takes {?x:3,}); RFC 6570 2.2-2.4
# takes the first and refuses the second, and so does KariDNS.
kari_line dohpath_prefix_next  0 ""         'x SVCB 1 . dohpath=/q{?x:3,dns}'
kari_line dohpath_prefix_empty 1 ""         'x SVCB 1 . dohpath=/q{?x:3,}{?dns}'

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
