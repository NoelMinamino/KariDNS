#!/bin/sh
# ==============================================================================
# run_zone_bind_parity_test.sh
#
# The zone-file parser against BIND (named-checkzone 9.20) on the defects of the PR "zone parser: BIND parity":
#   1. outside quotes a '\' before a line break (LF or CR LF) escapes nothing: the line is an error (RFC 1035 5.1: an entry continues on the
#      next line only inside "( )"); it used to join the next line into the field and lose its record.  Inside quotes "\" + LF stays the
#      octet LF.
#   2. the SIG / RRSIG signer, the NSEC next name and the DSYNC target are domain names (RFC 4034 3.2, 4.2; RFC 9859 2.2): their escapes
#      are kept and a relative name gets the $ORIGIN.
#   3. a type with a fixed number of fields takes no more ("extra input text" in BIND).
# karicheck zone gives the verdict of every case (exit 1 with the message, or 0); with named-checkzone installed its verdict must be the same,
# and for the names of case 2 its canonical dump (-D) must hold the name the unit test test_zone_text expects of KariDNS.
# SKIPs only the BIND comparison when named-checkzone is not installed.  KARICHECK=/path overrides the binary.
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

fail() { echo "  FAIL [$1]: $2"; [ -n "${3:-}" ] && printf '%s\n' "$3" | head -8 | sed 's/^/      /'; FAIL=$((FAIL + 1)); }

# verdict <label> <expected karicheck exit> <pattern or ""> <zone file>: karicheck, then BIND when it is there
verdict() {
    out=$("$KC" zone z.example. "$4" 2>&1); rc=$?
    if [ "$rc" -ne "$2" ]; then fail "$1" "karicheck exit $rc, expected $2" "$out"; return; fi
    if [ -n "$3" ] && ! printf '%s\n' "$out" | grep -qF -- "$3"; then fail "$1" "karicheck message not found: $3" "$out"; return; fi
    if [ -n "$NCZ" ]; then
        bout=$("$NCZ" -q z.example. "$4" 2>&1); brc=$?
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

# bind_name <label> <line after HEAD> <the text BIND's canonical dump must hold>: the same name in KariDNS is checked by test_zone_text
bind_name() {
    f="$TMP/$1.zone"
    { printf '%s' "$HEAD"; printf '%s\n' "$2"; } > "$f"
    out=$("$KC" zone z.example. "$f" 2>&1)
    if printf '%s\n' "$out" | grep -q '\[ERROR\]' && printf '%s\n' "$out" | grep -Eqi 'syntax|escape|label'; then
        fail "$1" "karicheck refuses the line" "$out"; return
    fi
    if [ -n "$NCZ" ]; then
        dump=$("$NCZ" -D -o - z.example. "$f" 2>&1)
        if printf '%s\n' "$dump" | grep -q 'not loaded due to errors'; then fail "$1" "named-checkzone refuses the zone" "$dump"; return; fi
        if ! printf '%s\n' "$dump" | grep -qF -- "$3"; then fail "$1" "BIND's dump lacks $3" "$dump"; return; fi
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

# ---- 2. the names of SIG / RRSIG, NSEC, DSYNC ----------------------------------------------------------------
S='A 8 2 300 20300101000000 20200101000000 1'
bind_name nsec_escaped_dot  'n1 NSEC a\.b. A'                        'a\.b. A'
bind_name nsec_relative     'n2 NSEC a A'                            'a.z.example. A'
bind_name nsec_escaped_end  'n3 NSEC a\. A'                          'a\..z.example. A'
bind_name rrsig_ddd_dot     "s1 RRSIG $S a\\046b. AAAA"              ' a\.b. AAAA'
bind_name rrsig_escaped_bs  "s2 RRSIG $S a\\\\. AAAA"                ' a\\. AAAA'
bind_name rrsig_relative    's3 RRSIG A 8 3 300 20300101000000 20200101000000 1 sub AAAA' ' sub.z.example. AAAA'   # (BIND refuses a signer with more labels than the Labels field)
bind_name dsync_escaped     'd1 DSYNC CDS NOTIFY 5359 a\.b'          '5359 a\.b.z.example.'

# ---- 3. extra fields ------------------------------------------------------------------------------------------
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

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
