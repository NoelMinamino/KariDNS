#!/bin/sh
# run_dag_update_generic_rdata_test.sh - D16-2: dag accepts the RFC 3597 5 generic form ("\# <length> <hex>") in the
# RDATA of --update-add, --update-del-exact and the yxrrset prerequisite, for unknown and for known types.
# It used to fail with "Failed to serialize update-add record".  The wire is checked with +qr; nothing is sent.
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DAG="${1:-${DAG:-$BIN_DIR/dag}}"
[ -x "$DAG" ] || DAG="./dag"
if [ ! -x "$DAG" ]; then
    echo "SKIP: dag executable not found"
    exit 0
fi

FAILS=0
hexof() {   # the hex columns of the dumps in OUTPUT, as one string without blanks
    printf '%s\n' "$1" | awk '/^[0-9a-f][0-9a-f][0-9a-f][0-9a-f]  / { printf "%s", substr($0, 7, 49) }' | tr -d ' '
}
check() {   # check DESCRIPTION OUTPUT PATTERN: PATTERN is in the text, or (blanks removed) in the hex dump
    if printf '%s\n' "$2" | grep -qi -- "$3" || hexof "$2" | grep -qi -- "$(printf '%s' "$3" | tr -d ' ')"; then echo "  [ OK ] $1"
    else FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; printf '%s\n' "$2" | head -20; fi
}
absent() {
    if printf '%s\n' "$2" | grep -qi -- "$3"; then FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; printf '%s\n' "$2" | head -10
    else echo "  [ OK ] $1"; fi
}
run() { "$DAG" @127.0.0.1 -p 9 example.test SOA +qr +timeout=1 +tries=1 "$@" 2>&1 || true; }

OUT=$(run --update-add 'x.example.test 300 IN TYPE65534 \# 0')
absent "update-add TYPE65534 \\# 0: no serialization failure" "$OUT" "Failed to serialize"
check "update-add TYPE65534 \\# 0: TYPE fffe, CLASS IN, TTL 300, RDLENGTH 0" "$OUT" "ff fe 00 01 00 00 01 2c 00 00"

OUT=$(run --update-add 'x.example.test 300 IN TYPE65534 \# 3 0a0b0c')
check "update-add unknown type with RDATA: RDLENGTH 3 and the octets" "$OUT" "00 03 0a 0b 0c"

OUT=$(run --update-add 'x.example.test 300 IN TXT \# 4 03610062')
absent "update-add TXT \\# 4 (a NUL octet): no serialization failure" "$OUT" "Failed to serialize"
check "update-add TXT with a NUL octet: RDLENGTH 4, 03 61 00 62" "$OUT" "00 04 03 61 00 62"

OUT=$(run --update-add 'x.example.test 300 IN A \# 4 c0000201')
check "update-add A in the generic form: 192.0.2.1" "$OUT" "00 04 c0 00 02 01"

OUT=$(run --update-add 'x.example.test 300 IN TYPE65534 \# 2 0a' )
check "a length that does not match the data is refused" "$OUT" "does not match the declared length"
OUT=$(run --update-add 'x.example.test 300 IN PTR \# 0')
check "RDATA that is not valid for a known type is refused" "$OUT" "Failed to serialize update-add record"
OUT=$(run --update-add 'x.example.test 300 IN A \# 3 c00002')
check "a fixed-size type with the wrong length is refused" "$OUT" "fixed-size"

OUT=$(run --update-del-exact 'x.example.test IN TYPE65534 \# 3 0a0b0c')
absent "update-del-exact generic form: no serialization failure" "$OUT" "Failed to serialize"
check "update-del-exact generic form: CLASS NONE, RDLENGTH 3" "$OUT" "ff fe 00 fe 00 00 00 00 00 03 0a 0b 0c"

OUT=$(run --prereq-yxrrset 'x.example.test TYPE65534 \# 2 0a0b')
absent "yxrrset prerequisite generic form: no serialization failure" "$OUT" "Failed to serialize"
check "yxrrset prerequisite generic form: CLASS ANY... RDLENGTH 2" "$OUT" "00 02 0a 0b"

OUT=$(run --update-add 'x.example.test 300 IN TXT "plain text"')
check "a record in the presentation format still works" "$OUT" "70 6c 61 69 6e"

# batch 13: the operand tokenizer used to drop token 33 and later silently (char *tokens[32]).  The hex of a
# "\# <length> <hex>" RDATA split into one token per octet is far beyond 32 tokens.
HEX=$(awk 'BEGIN { for (i = 0; i < 100; i++) printf "%02x ", i }')
OUT=$(run --update-add "x.example.test 300 IN TYPE65534 \\# 100 $HEX")
check "update-add: 100 hex tokens (> 32) are all kept: RDLENGTH 100, first and last octet" "$OUT" "00 64 00 01 02"
check "update-add: the last of 100 tokens (octet 0x63) is present" "$OUT" "5e 5f 60 61 62 63"
OUT=$(run --update-del-exact "x.example.test IN TYPE65534 \\# 100 $HEX")
check "update-del-exact: 100 hex tokens are all kept" "$OUT" "00 64 00 01 02"
OUT=$(run --prereq-yxrrset "x.example.test TYPE65534 \\# 100 $HEX")
check "yxrrset prerequisite: 100 hex tokens are all kept" "$OUT" "00 64 00 01 02"
HEX=$(awk 'BEGIN { for (i = 0; i < 1500; i++) printf "%02x ", i % 256 }')
OUT=$(run --update-add "x.example.test 300 IN TYPE65534 \\# 1500 $HEX")
absent "update-add: 1500 octets as 1500 tokens: no error" "$OUT" "error:"
check "update-add: 1500 octets: RDLENGTH 1500 (05dc)" "$OUT" "05 dc 00 01 02"
OUT=$(run --prereq-yxrrset "x.example.test TYPE65534 \# 1500 $HEX")
absent "yxrrset prerequisite: 1500 octets (3000+ chars, was cut at 511): no error" "$OUT" "error:"
check "yxrrset prerequisite: 1500 octets: RDLENGTH 1500 (05dc)" "$OUT" "05 dc 00 01 02"
# overflow is an explicit error, nothing is truncated or sent
HEX=$(awk 'BEGIN { for (i = 0; i < 70000; i++) printf "0 " }')
# the operand is one argument of 140 KB; Linux refuses an argument over 128 KiB (MAX_ARG_STRLEN) before dag runs: the checks need a system that takes it
if env true "$HEX x" 2>/dev/null; then
OUT=$(run --update-add "x.example.test 300 IN TYPE65534 \\# 70000 $HEX")
check "update-add: more tokens than the limit is an explicit error" "$OUT" "too many tokens in the update-add operand"
OUT=$(run --update-del-exact "x.example.test IN TYPE65534 \\# 70000 $HEX")
check "update-del-exact: more tokens than the limit is an explicit error" "$OUT" "too many tokens in the update-del-exact operand"
OUT=$(run --prereq-yxrrset "x.example.test TYPE65534 \\# 70000 $HEX")
check "yxrrset prerequisite: more tokens than the limit is an explicit error" "$OUT" "too many tokens in the yxrrset prerequisite operand"
else
    echo "  [SKIP] more tokens than the limit (3 checks): this system does not pass an argument of 140 KB (Linux: MAX_ARG_STRLEN is 128 KiB)"
fi

# an --update-del after an operand that leaves less than the name plus 10 octets of room: the 10 octets after the
# name used to be written past the 65535-octet packet buffer (stack overflow, found by ASan); now the room is
# checked after the name and the operation is dropped with a warning
HEX=$(awk 'BEGIN { for (i = 0; i < 65473; i++) printf "00" }')
OUT=$(run +nohexdump --update-add "a.example 300 IN TYPE65534 \\# 65473 $HEX" --update-del "x.example")
check "update-del that does not fit after a huge update-add is dropped with a warning" "$OUT" "packet buffer full, dropping remaining update ops"
absent "update-del that does not fit: no sanitizer report" "$OUT" "AddressSanitizer"

# the same for the prerequisites: a name that was written but whose 10 octets do not fit must not stay in the packet (the message was longer by
# the name, with a name and no record)
HEX=$(awk 'BEGIN { for (i = 0; i < 65460; i++) printf "00" }')
OUT1=$(run --prereq-yxrrset "a.example.test TYPE65534 \\# 65460 $HEX")
OUT2=$(run --prereq-yxrrset "a.example.test TYPE65534 \\# 65460 $HEX" --prereq-yxdomain "zz.other.test")
check "a prerequisite that does not fit is dropped with a warning" "$OUT2" "packet buffer full, dropping remaining prereqs"
LEN1=$(printf '%s\n' "$OUT1" | grep -m1 -o '[0-9][0-9]* bytes')
LEN2=$(printf '%s\n' "$OUT2" | grep -m1 -o '[0-9][0-9]* bytes')
if [ -n "$LEN1" ] && [ "$LEN1" = "$LEN2" ]; then echo "  [ OK ] ...and its name is not left in the message ($LEN1)"
else FAILS=$((FAILS + 1)); echo "  [FAIL] the message is '$LEN2' long with the dropped prerequisite, '$LEN1' without"; fi

if [ "$FAILS" -eq 0 ]; then echo "PASS: run_dag_update_generic_rdata_test"; exit 0; fi
echo "FAIL: $FAILS check(s)"
exit 1
