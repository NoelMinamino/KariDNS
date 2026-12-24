#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
set -e

# ==============================================================================
# run_dag_dig_anomalous_suite.sh
#
# Comprehensive Anomalous DNS Packet Test Suite via KariDNS Plugin Zone.
# Launches KariDNS loaded with mock_anomalous_dns_server.pl as a 'type program'
# zone, then tests both 'dag' and 'dig' against the entire spectrum of malformed,
# truncated, looping, and edge-case DNS wire packets.
#
# Usage:
#   sh tests/run_dag_dig_anomalous_suite.sh [dag|dig|both]
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${BIN_DIR:-$BASE_DIR}"

KARIDNS="${BIN_DIR}/karidns"
DAG_BIN="${DAG_BIN:-$BIN_DIR/dag}"
DIG_BIN="${DIG_BIN:-dig}"
PLUGIN_SCRIPT="${SCRIPT_DIR}/mock_anomalous_dns_server.pl"

TARGET="${1:-dag}"

TMP_DIR="$(mktemp -d /tmp/karidns_anomalous_test.XXXXXX)"
PORT=$(kari_port 0 $((32000 + $$ % 5000)))
SERVER_PID=""

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        pkill -P "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

chmod +x "$PLUGIN_SCRIPT" || true

USER_OPT=""
PROG_USER_OPT=""
if [ "$(id -u)" = "0" ]; then
    USER_OPT="user \"nobody\"; group \"nobody\";"
    PROG_USER_OPT="program-user \"nobody\";"
fi

# ------------------------------------------------------------------------------
# 1. Start KariDNS with Anomalous Plugin Zone
# ------------------------------------------------------------------------------
cat << EOF > "$TMP_DIR/karidns_anomalous.conf"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    $USER_OPT
    allow-program-zones yes; program-zone-mode free;
};

zone "anomaly.test." {
    type program;
    program "$PLUGIN_SCRIPT";
    $PROG_USER_OPT
    program-timeout 2000;
    program-max-failures 500;
    # The mock sets TC=1 on oversized UDP responses itself (apply_udp_tc_policy)
    disable-auto-tc-flag yes;
};
EOF

echo "Starting KariDNS with Anomalous Plugin Zone on port $PORT..."
"$KARIDNS" -f "$TMP_DIR/karidns_anomalous.conf" > "$TMP_DIR/karidns.log" 2>&1 &
SERVER_PID=$!
kari_wait_tcp_port "$PORT" || true

# Check if KariDNS is alive
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "ERROR: KariDNS failed to start. Log output:"
    cat "$TMP_DIR/karidns.log"
    exit 1
fi

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

run_single_test() {
    CLI_NAME="$1"
    CLI_PATH="$2"
    TEST_NAME="$3"
    QUERY_DOMAIN="$4"
    QUERY_TYPE="${5:-A}"
    EXTRA_FLAGS="$6"
    EXPECTED_PATTERN="$7"

    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    printf "  [%-4s] %-55s ... " "$CLI_NAME" "$TEST_NAME"

    set +e
    case $QUERY_DOMAIN in drop.*|id-mismatch.*|multi-question.*|opcode-*|qdcount-mismatch.*|query-mismatch.*|short-header.*|unclosed-label.*) LIMIT=2 ;; *) LIMIT=10 ;; esac   # no answer is taken for these
    CMD="$CLI_PATH @127.0.0.1 -p $PORT $QUERY_DOMAIN $QUERY_TYPE +timeout=$LIMIT +tries=1 $EXTRA_FLAGS"
    OUTPUT=$(eval "$CMD" 2>&1)
    EXIT_CODE=$?
    set -e

    # Check for crash (SIGSEGV=139, SIGBUS=138, SIGABRT=134)
    if [ "$EXIT_CODE" -ge 128 ]; then
        printf "${RED}CRASHED (Exit $EXIT_CODE)${NC}\n"
        echo "    Command: $CMD"
        echo "    Output: $OUTPUT"
        FAILED_TESTS=$((FAILED_TESTS + 1))
        return
    fi

    # Pattern check
    if [ -n "$EXPECTED_PATTERN" ]; then
        if echo "$OUTPUT" | grep -E -q -i "$EXPECTED_PATTERN"; then
            printf "${GREEN}PASS${NC}\n"
            PASSED_TESTS=$((PASSED_TESTS + 1))
        else
            printf "${RED}FAILED${NC}\n"
            echo "    Command: $CMD"
            echo "    Expected: $EXPECTED_PATTERN"
            echo "    Output:"
            echo "$OUTPUT" | sed 's/^/      /'
            FAILED_TESTS=$((FAILED_TESTS + 1))
        fi
    else
        printf "${GREEN}PASS (Safe)${NC}\n"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    fi
}

run_suite_for_tool() {
    TOOL_NAME="$1"
    TOOL_PATH="$2"

    if [ "$TOOL_NAME" = "dig" ] && ! command -v "$TOOL_PATH" >/dev/null 2>&1; then
        echo "${YELLOW}Skipping dig suite: 'dig' binary not found in PATH${NC}"
        return
    fi
    if [ "$TOOL_NAME" = "dag" ] && [ ! -x "$TOOL_PATH" ]; then
        echo "${RED}Error: dag binary not found at '$TOOL_PATH'. Run 'make dag' first.${NC}"
        exit 1
    fi

    printf "\n"
    printf "${BOLD}${BLUE}======================================================${NC}\n"
    printf "${BOLD}${BLUE} Testing %s via KariDNS type 'program' Plugin${NC}\n" "$TOOL_NAME"
    printf "${BOLD}${BLUE}======================================================${NC}\n"

    # Section 1: Baseline
    printf "${BOLD}[1. Baseline Normal Query]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Normal NOERROR response" \
        "normal.anomaly.test" "A" "" "192\.0\.2\.1"

    # Section 2: Header & Structure Anomalies
    printf "${BOLD}[2. Header & Structural Anomalies]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Header-only packet (QD=0, AN=0)" \
        "header-only.anomaly.test" "A" "" "(NOERROR|status: NOERROR|Got bad packet)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Short truncated header (< 12 bytes)" \
        "short-header.anomaly.test" "A" "" "(malformed|bad packet|error|connection)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Trailing garbage bytes at packet end" \
        "trailing-garbage.anomaly.test" "A" "" "(192\.0\.2\.1|Warning:.*malformed|extra bytes)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "QDCOUNT header mismatch" \
        "qdcount-mismatch.anomaly.test" "A" "" "(malformed|bad packet|FORMERR|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "ANCOUNT underflow (missing records)" \
        "ancount-underflow.anomaly.test" "A" "" "(malformed|bad packet|unexpected end)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "ANCOUNT with +besteffort" \
        "ancount-underflow.anomaly.test" "A" "+besteffort" "192\.0\.2\.1"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "ANCOUNT overflow (extra record)" \
        "ancount-overflow.anomaly.test" "A" "" "192\.0\.2\.1"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Response Transaction ID mismatch" \
        "id-mismatch.anomaly.test" "A" "" "(reply ID mismatch|id mismatch|timed out|bad packet|error|connection)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "QDCOUNT=0 with Answer record present" \
        "no-question.anomaly.test" "A" "" "(NOERROR|192\.0\.2\.1|FORMERR|bad packet|malformed)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Question section QNAME mismatch" \
        "query-mismatch.anomaly.test" "A" "" "(question mismatch|mismatch|timed out|bad packet|error|FORMERR)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Multiple questions in query response (RFC 9619)" \
        "multi-question.anomaly.test" "A" "" "(FORMERR|bad packet|malformed|192\.0\.2\.1|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Unassigned Opcode 3 in header" \
        "opcode-unassigned.anomaly.test" "A" "" "(opcode: 3|OPCODE.*3|NOTIMP|status: NOTIMP|FORMERR)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Opcode 2 (STATUS) in header" \
        "opcode-status.anomaly.test" "A" "" "(opcode: 2|STATUS|OPCODE.*2|status: NOTIMP|FORMERR)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Opcode 4 (NOTIFY) in header" \
        "opcode-notify.anomaly.test" "A" "" "(opcode: 4|NOTIFY|OPCODE.*4|status: NOTIMP|FORMERR)"

    # Section 3: Name Compression & Pointer Anomalies
    # ptr-chain-N: N - 1 pointers in a row that point at pointers; dig 9.20.30 and dag stop after 2 (CVE-2026-19630,
    # "bad compression pointer"; compression-deep-chain likewise)
    printf "${BOLD}[3. Name Compression & Pointer Safety]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Direct pointer compression loop" \
        "compression-loop.anomaly.test" "A" "" "(malformed|bad packet|loop|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Mutual indirect compression loop" \
        "compression-indirect-loop.anomaly.test" "A" "" "(malformed|bad packet|loop|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Forward/out-of-bounds pointer" \
        "compression-forward-ptr.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Reserved/unsupported label bits (0x40/0x80)" \
        "compression-bad-bits.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Deep 60-hop pointer compression chain" \
        "compression-deep-chain.anomaly.test" "A" "" "(bad compression pointer)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Pointer chain 16 hops" \
        "ptr-chain-16.anomaly.test" "NULL" "" "(bad compression pointer)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Pointer chain 17 hops" \
        "ptr-chain-17.anomaly.test" "NULL" "" "(bad compression pointer)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Pointer chain 1024 hops" \
        "ptr-chain-1024.anomaly.test" "NULL" "" "(bad compression pointer)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Pointer chain 8192 hops" \
        "ptr-chain-8192.anomaly.test" "NULL" "" "(bad compression pointer)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Pointer chain exceeding 255-octet name limit" \
        "ptr-chain-name-overflow.anomaly.test" "NULL" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Misaligned pointer target into middle of compression tag" \
        "compression-misaligned.anomaly.test" "NULL" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Unclosed/unterminated label" \
        "unclosed-label.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Label length overflow (> 63 octets)" \
        "label-overflow.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Label length exactly 64 octets (RFC 1035 violation)" \
        "label-64.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Null byte in label content" \
        "null-byte-in-label.anomaly.test" "A" "" "(null|malformed|bad packet|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Case 0x20 bit mismatch in QNAME echo" \
        "case-0x20-mismatch.anomaly.test" "A" "" "(192\.0\.2\.1|mismatch|bad packet)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Class mismatch in answer section (CH instead of IN)" \
        "class-mismatch.anomaly.test" "A" "" "(CH|IN|192\.0\.2\.1|malformed|bad packet)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Meta-type (ANY) returned in answer section" \
        "meta-type-in-answer.anomaly.test" "ANY" "" "(ANY|malformed|bad packet)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Mutual DNAME redirection loop" \
        "dname-loop.anomaly.test" "A" "" "(DNAME|loop|malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "DNAME synthesized name exceeding 255 bytes" \
        "dname-overflow.anomaly.test" "A" "" "(DNAME|malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "EDNS bufsize exceeded without TC flag" \
        "edns-bufsize-exceeded.anomaly.test" "TXT" "" "(192\.0\.2\.1|Large response|ANSWER|flags:.*tc|Truncated)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "what-is-my-ip test query" \
        "what-is-my-ip.anomaly.test" "TXT" "" "127\.0\.0\.1"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Large TCP response 8192 bytes" \
        "tcp-size-8192.anomaly.test" "NULL" "+tcp" "(ANSWER|192\.0\.2\.1|8192)"

    # Section 4: Section Count & Record Semantics
    printf "${BOLD}[4. Section Count & Record Semantics]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "NSCOUNT underflow (missing records)" \
        "nscount-underflow.anomaly.test" "A" "" "(malformed|bad packet|unexpected end|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "NSCOUNT overflow (extra record)" \
        "nscount-overflow.anomaly.test" "A" "" "(ns1|anomaly\.test|malformed|bad packet)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "ARCOUNT underflow (missing additional records)" \
        "arcount-underflow.anomaly.test" "A" "" "(malformed|bad packet|unexpected end|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "ARCOUNT overflow (extra additional records)" \
        "arcount-overflow.anomaly.test" "A" "" "(192\.0\.2\.1|additional|malformed)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Answer record with TTL=0" \
        "zero-ttl.anomaly.test" "A" "" "192\.0\.2\.1"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Answer record with huge TTL (0xFFFFFFFF)" \
        "huge-ttl.anomaly.test" "A" "" "192\.0\.2\.1"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Mutually referencing CNAME loop" \
        "cname-loop.anomaly.test" "A" "" "(cname-loop|CNAME|loop|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "CNAME and A record coexistence (RFC 1034)" \
        "cname-with-data.anomaly.test" "A" "" "(192\.0\.2\.1|CNAME|cname-target)"

    # Section 5: RDATA Truncation & Boundary Violations
    printf "${BOLD}[5. RDATA Truncation & Boundary Safety]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Truncated A record (2 bytes RDATA)" \
        "rdata-short-a.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Truncated AAAA record (8 bytes RDATA)" \
        "rdata-short-aaaa.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Truncated SOA record" \
        "rdata-soa-truncated.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Truncated MX record" \
        "rdata-mx-truncated.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "TXT record length mismatch" \
        "rdata-txt-len-mismatch.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "SVCB TargetName length overflow" \
        "rdata-svcb-overflow.anomaly.test" "A" "" "(malformed|bad packet|error)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "OPT RR truncated option" \
        "rdata-opt-truncated.anomaly.test" "A" "" "(malformed|bad packet|error|OPT Pseudo)"

    # Section 6: EDNS0 (RFC 6891) Boundary & Violations
    printf "${BOLD}[6. EDNS0 (RFC 6891) Boundary & Violations]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Multiple OPT pseudo-RRs in packet" \
        "multi-opt.anomaly.test" "A" "" "(FORMERR|bad packet|malformed|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "OPT pseudo-RR placed in Answer section" \
        "opt-in-answer.anomaly.test" "A" "" "(FORMERR|bad packet|malformed|192\.0\.2\.1|OPT)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Unsupported EDNS version 1 (BADVERS)" \
        "opt-badvers.anomaly.test" "A" "" "(BADVERS|version: 1|status: BADVERS|16)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Unknown EDNS option code (65001)" \
        "opt-unknown-option.anomaly.test" "A" "" "(192\.0\.2\.1|OPT|OPT_65001|65001|UNKNOWN)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "OPT option length exceeds OPT RR RDLENGTH" \
        "opt-option-len-overflow.anomaly.test" "A" "" "(malformed|bad packet|error|FORMERR)"

    # Section 7: Protocol & Security Flags
    printf "${BOLD}[7. Protocol & Security Flags]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "BADCOOKIE (RCODE 23) auto-retry" \
        "cookie-badcookie.anomaly.test" "A" "+cookie" "(BADCOOKIE|192\.0\.2\.1|COOKIE:)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Truncated TC=1 UDP response" \
        "truncated-tc.anomaly.test" "A" "" "(flags:.*tc|Truncated, retrying in TCP|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Truncated TC=1 with record attached" \
        "flag-tc.anomaly.test" "A" "" "(flags:.*tc|Truncated, retrying in TCP|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Unsolicited RD=1 flag in response" \
        "flag-rd.anomaly.test" "A" "" "(flags:.*rd|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Unsolicited RA=1 flag in response" \
        "flag-ra.anomaly.test" "A" "" "(flags:.*ra|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "AD=1 (Authentic Data) flag in response" \
        "flag-ad.anomaly.test" "A" "" "(flags:.*ad|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "CD=1 (Checking Disabled) flag in response" \
        "flag-cd.anomaly.test" "A" "" "(flags:.*cd|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Reserved Z-bit (MBZ) set in response" \
        "flag-z.anomaly.test" "A" "" "(flags:.*0x4|MBZ|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Non-authoritative AA=0 in response" \
        "flag-no-aa.anomaly.test" "A" "" "192\.0\.2\.1"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "All flags enabled (QR,AA,RD,RA,AD,CD,Z)" \
        "flag-all.anomaly.test" "A" "" "(flags:.*(rd|ra|ad|cd)|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Custom hex flag (0x85f0)" \
        "flag-0x85f0.anomaly.test" "A" "" "(flags:.*(rd|ra|ad|cd)|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "EDNS0 DO=1 flag in response" \
        "flag-do.anomaly.test" "A" "+qr" "(flags:.*do|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "EDNS0 CO=1 (Compact Answers) flag in response" \
        "flag-co.anomaly.test" "A" "+qr" "(flags:.*co|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Both EDNS0 DO=1 and CO=1 flags in response" \
        "flag-do-co.anomaly.test" "A" "+qr" "(flags:.*(do.*co|co.*do)|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "ALL header flags + EDNS0 DO=1 and CO=1 ('+' syntax)" \
        "flag-all+do+co.anomaly.test" "A" "+qr" "(flags:.*(do.*co|co.*do)|192\.0\.2\.1)"

    # Section 8: RFC Standard & Extended RCODEs
    printf "${BOLD}[8. DNS RCODE Responses (Header 0-15 & EDNS0 Extended 16-23+)]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 0: NOERROR" \
        "rcode-noerror.anomaly.test" "A" "" "(NOERROR|192\.0\.2\.1)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 1: FORMERR" \
        "rcode-formerr.anomaly.test" "A" "" "FORMERR"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 2: SERVFAIL" \
        "rcode-servfail.anomaly.test" "A" "" "SERVFAIL"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 3: NXDOMAIN" \
        "rcode-nxdomain.anomaly.test" "A" "" "NXDOMAIN"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 4: NOTIMP" \
        "rcode-notimp.anomaly.test" "A" "" "NOTIMP"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 5: REFUSED" \
        "rcode-refused.anomaly.test" "A" "" "REFUSED"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 6: YXDOMAIN" \
        "rcode-yxdomain.anomaly.test" "A" "" "YXDOMAIN"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 7: YXRRSET" \
        "rcode-yxrrset.anomaly.test" "A" "" "YXRRSET"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 8: NXRRSET" \
        "rcode-nxrrset.anomaly.test" "A" "" "NXRRSET"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 9: NOTAUTH" \
        "rcode-notauth.anomaly.test" "A" "" "NOTAUTH"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 10: NOTZONE" \
        "rcode-notzone.anomaly.test" "A" "" "NOTZONE"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 11: DSOTYPENI" \
        "rcode-dsotypeni.anomaly.test" "A" "" "DSOTYPENI"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 12: Unassigned Header RCODE" \
        "rcode-unassigned-12.anomaly.test" "A" "" "(12|UNASSIGNED)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 16: BADVERS / BADSIG" \
        "rcode-badvers.anomaly.test" "A" "" "(BADVERS|BADSIG|16)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 17: BADKEY (TSIG)" \
        "rcode-badkey.anomaly.test" "A" "" "(BADKEY|17)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 18: BADTIME (TSIG)" \
        "rcode-badtime.anomaly.test" "A" "" "(BADTIME|18)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 19: BADMODE (TKEY)" \
        "rcode-badmode.anomaly.test" "A" "" "(BADMODE|19)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 20: BADNAME (TKEY)" \
        "rcode-badname.anomaly.test" "A" "" "(BADNAME|20)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 21: BADALG (TKEY)" \
        "rcode-badalg.anomaly.test" "A" "" "(BADALG|21)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 22: BADTRUNC (TSIG)" \
        "rcode-badtrunc.anomaly.test" "A" "" "(BADTRUNC|22)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE 23: BADCOOKIE" \
        "rcode-badcookie.anomaly.test" "A" "" "(BADCOOKIE|23)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Arbitrary decimal RCODE (100)" \
        "rcode-100.anomaly.test" "A" "" "100"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Arbitrary hex RCODE (0x0017)" \
        "rcode-0x0017.anomaly.test" "A" "" "(BADCOOKIE|23)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "RCODE Diagnostic Explanation TXT Query" \
        "rcode-badkey.anomaly.test" "TXT" "" "(BADKEY|RFC 2845)"

    # Section 9: Extended DNS Errors (EDE, RFC 8914)
    printf "${BOLD}[9. Extended DNS Errors (EDE)]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "EDE Code 18 (Prohibited)" \
        "ede-prohibited.anomaly.test" "A" "" "(EDE: 18|Prohibited|Query blocked)"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "EDE Long description string" \
        "ede-long-text.anomaly.test" "A" "" "(EDE: 0|ExtendedErrorDescription|AAAA)"

    # Section 10: Drop / Timeout
    printf "${BOLD}[10. Drop / Silent Discard Handling]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Silent query drop handling" \
        "drop.anomaly.test" "A" "" "(no servers could be reached|connection timed out|communications error)"

    # Section 11: AXFR & TXT Usage Guide
    printf "${BOLD}[11. Usage Guide & Help (AXFR / TXT)]${NC}\n"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "AXFR Zone Transfer Usage Guide" \
        "anomaly.test" "AXFR" "" "KariDNS Anomalous DNS Packet Test Server"
    run_single_test "$TOOL_NAME" "$TOOL_PATH" "Apex TXT Query Usage Guide" \
        "anomaly.test" "TXT" "" "KariDNS Anomalous DNS Packet Test Server"
}

# Run target suites
if [ "$TARGET" = "dag" ] || [ "$TARGET" = "both" ]; then
    run_suite_for_tool "dag" "$DAG_BIN"
fi

if [ "$TARGET" = "dig" ] || [ "$TARGET" = "both" ]; then
    run_suite_for_tool "dig" "$DIG_BIN"
fi

printf "\n"
printf "${BOLD}======================================================${NC}\n"
printf "${BOLD} Test Suite Summary${NC}\n"
printf "${BOLD}======================================================${NC}\n"
printf "  Total Executed Tests : %d\n" "$TOTAL_TESTS"
printf "  Passed Tests         : ${GREEN}%d${NC}\n" "$PASSED_TESTS"
if [ "$FAILED_TESTS" -eq 0 ]; then
    printf "  Failed Tests         : ${GREEN}0${NC}\n\n"
    printf "${BOLD}${GREEN}🎉 ALL ANOMALOUS PACKET TESTS PASSED SUCCESSFULLY!${NC}\n"
    exit 0
else
    printf "  Failed Tests         : ${RED}%d${NC}\n\n" "$FAILED_TESTS"
    printf "${BOLD}${RED}❌ %d TEST(S) FAILED!${NC}\n" "$FAILED_TESTS"
    exit 1
fi
