#!/bin/sh
# ==============================================================================
# run_escaped_owner_signed_test.sh
#
# A zone whose owner names have escapes (an escaped dot "a\.b", a last label ending in an escaped dot "z\.", an escaped backslash "c\\",
# "\032", "\(", "\;") is signed by BIND's
# dnssec-signzone twice, with NSEC and with NSEC3 (-3 - -H 0), and served by karidns.  The NSEC next names and the RRSIG signer are
# domain names (RFC 4034 3.2, 4.2): before the zone parser kept their escapes, the NSEC zone served next names that were other names
# ("a\.b" read as two labels), and its AXFR is refused by dnssec-verify (with other names such a zone did not load at all).
#   - karicheck zone accepts both signed files;
#   - karidns serves both; the AXFR of each is the same set of RRs as the signed file (BIND's canonical form of both, named-checkzone -D)
#     and dnssec-verify accepts it;
#   - an escaped owner name answers its A record with the RRSIG, and a name next to it NXDOMAIN with the NSEC / NSEC3 proof.
# SKIP (exit 0) without dnssec-keygen, dnssec-signzone, dnssec-verify or named-checkzone.
# ==============================================================================
set -u

. "$(cd "$(dirname "$0")" && pwd)/lib_proc.sh"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

for t in dnssec-keygen dnssec-signzone dnssec-verify named-checkzone; do
    command -v "$t" > /dev/null 2>&1 || { echo "SKIP: $t is not installed"; exit 0; }
done
[ -x ./karidns ] && [ -x ./dag ] && [ -x ./karicheck ] || kari_make karidns dag karicheck > /dev/null 2>&1 || { echo "FAIL: cannot build"; exit 1; }

T="$(mktemp -d "${TMPDIR:-/tmp}/escaped_signed.XXXXXX")"
chmod 755 "$T"
SPID=""
cleanup() { set +e; kari_kill_tree "$SPID"; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -8 | sed 's/^/      /'; FAIL=$((FAIL + 1)); }

ZONES="esc-nsec.test esc-nsec3.test"
for z in $ZONES; do
    # (the owners are written with printf %s: the backslashes stay as they are)
    {
        printf '%s\n' "\$ORIGIN $z." '$TTL 300' "@ SOA ns1 hostmaster 1 7200 3600 1209600 300" '@ NS ns1' 'ns1 A 192.0.2.1'
        printf '%s\n' 'a\.b A 192.0.2.10' 'c\\ A 192.0.2.11' 'd\032e A 192.0.2.12' 'x\(y TXT "paren"' 'semi\; A 192.0.2.13' 'www A 192.0.2.14' 'z\. A 192.0.2.16'
        printf '%s\n' 'sub\.dot NS ns.sub\.dot' 'ns.sub\.dot A 192.0.2.15'
    } > "$T/$z.zone"
    case "$z" in *nsec3*) opt="-3 - -H 0" ;; *) opt="" ;; esac
    if ! ( cd "$T" && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$z" > /dev/null 2>&1 && dnssec-keygen -q -a ECDSAP256SHA256 "$z" > /dev/null 2>&1 &&
           dnssec-signzone -q -S -K . $opt -o "$z" -f "$z.signed" "$z.zone" > "$z.sign.log" 2>&1 ); then
        echo "SKIP: dnssec-signzone could not sign $z: $(head -2 "$T/$z.sign.log" 2>/dev/null | tr '\n' ' ')"; exit 0
    fi
    if out=$(./karicheck zone "$z" "$T/$z.signed" 2>&1); then pass "$z: karicheck zone accepts the signed file"
    else fail "$z: karicheck zone refuses the signed file" "$(printf '%s\n' "$out" | grep ERROR)"; fi
done

{
    USER_STMT=""
    [ "$(id -u)" = 0 ] && USER_STMT='user "nobody";'      # (a non-root karidns cannot switch users)
    printf 'options {\n    %s pid-file "none"; listen-on { 127.0.0.1; }; port %s; minimal-any no;\n};\n' "$USER_STMT" "$PORT"
    for z in $ZONES; do printf 'zone "%s" { type primary; file "%s/%s.signed"; allow-transfer { 127.0.0.1; }; };\n' "$z" "$T" "$z"; done
} > "$T/k.conf"
chmod 644 "$T"/*.signed
./karidns -c "$T/k.conf" -f > "$T/k.log" 2>&1 &
SPID=$!
for z in $ZONES; do
    if kari_wait_answer ./dag "$PORT" "$z" 15 && ./dag @127.0.0.1 -p "$PORT" "$z" SOA +short +nohexdump 2>/dev/null | grep -Eq '( [0-9]+){5}$'; then
        pass "$z: served"
    else
        fail "$z: not served" "$(tail -5 "$T/k.log")"; continue
    fi
    # AXFR: the same RRs as the signed file, and a zone dnssec-verify accepts
    ./dag @127.0.0.1 -p "$PORT" "$z" AXFR +nohexdump +noall +answer > "$T/$z.axfr" 2> /dev/null
    sed '$d' "$T/$z.axfr" > "$T/$z.axfr.zone"     # (the SOA closes the transfer a second time)
    named-checkzone -q -D -o - "$z" "$T/$z.signed" 2>&1 | grep -v '^;' | sort > "$T/a"
    named-checkzone -q -D -o - "$z" "$T/$z.axfr.zone" 2>&1 | grep -v '^;' | sort > "$T/b"
    if [ "$(wc -l < "$T/a" | tr -d ' ')" -gt 20 ] && cmp -s "$T/a" "$T/b"; then pass "$z: the AXFR is the signed file ($(wc -l < "$T/a" | tr -d ' ') RRs)"
    else fail "$z: the AXFR differs from the signed file" "$(diff "$T/a" "$T/b" | head -8)"; fi
    if dnssec-verify -q -o "$z" "$T/$z.axfr.zone" > "$T/verify.out" 2>&1; then pass "$z: dnssec-verify accepts the AXFR"
    else fail "$z: dnssec-verify refuses the AXFR" "$(head -4 "$T/verify.out")"; fi
    # an escaped owner: its A record and the RRSIG; a name beside it: NXDOMAIN with the denial
    out=$(./dag @127.0.0.1 -p "$PORT" "a\\.b.$z" A +dnssec +nohexdump +norec 2>&1)
    if printf '%s\n' "$out" | grep -q 'status: NOERROR' && printf '%s\n' "$out" | grep -q '192.0.2.10' && printf '%s\n' "$out" | grep -q 'RRSIG'; then
        pass "$z: a\\.b answers A with its RRSIG"
    else fail "$z: a\\.b A" "$out"; fi
    # a last label that ends in an escaped dot: z\. is the label "z." under the apex (with it, main's NSEC zone did not load)
    out=$(./dag @127.0.0.1 -p "$PORT" "z\\..$z" A +dnssec +nohexdump +norec 2>&1)
    if printf '%s\n' "$out" | grep -q 'status: NOERROR' && printf '%s\n' "$out" | grep -q '192.0.2.16' && printf '%s\n' "$out" | grep -q 'RRSIG'; then
        pass "$z: z\\. answers A with its RRSIG"
    else fail "$z: z\\. A" "$out"; fi
    out=$(./dag @127.0.0.1 -p "$PORT" "a\\.c.$z" A +dnssec +nohexdump +norec 2>&1)
    case "$z" in *nsec3*) want=NSEC3 ;; *) want=NSEC ;; esac
    if printf '%s\n' "$out" | grep -q 'status: NXDOMAIN' && printf '%s\n' "$out" | grep -Eq "IN[[:space:]]+$want[[:space:]]"; then pass "$z: a\\.c is NXDOMAIN with $want"
    else fail "$z: a\\.c NXDOMAIN" "$out"; fi
done

if grep -q "AddressSanitizer\|runtime error:" "$T/k.log" 2>/dev/null; then fail "sanitizer report in the server log"; fi
echo "=== run_escaped_owner_signed_test: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
