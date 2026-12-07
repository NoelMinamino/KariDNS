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

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
