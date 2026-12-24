#!/bin/sh
# ==============================================================================
# run_xfr_badvers_test.sh
#
# X-28 (phase 13b): AXFR/IXFR over TCP with an OPT VERSION the server does not
# implement get RCODE=BADVERS with OPT VERSION 0 (RFC 6891 §6.1.3), like ordinary
# queries. Same order as the query path: after the TSIG check (a valid TSIG -> the
# BADVERS answer is signed), before allow-transfer.
#  1. AXFR, EDNS version 1, unsigned (allow-transfer needs a key): BADVERS, not REFUSED
#  2. IXFR, EDNS version 1, signed with the allowed key: BADVERS, signed (MAC verified)
#  3. AXFR, EDNS version 0, signed: the transfer still works (SOA ... SOA)
#  4. A query with EDNS version 1 (query path, shared helper): BADVERS
# 0.7: the other EDNS errors the query path answers FORMERR, found by the same
# functions (dns_edns_resp.h edns_request_opt_check() / edns_request_option_check() /
# edns_request_mqtype_check()) in the same order, before allow-transfer:
#  5. a malformed COOKIE (RFC 7873 §5.2.2), ECS (RFC 7871 §6, §7.2.1: family,
#     padding bits), edns-tcp-keepalive with a length (RFC 7828 §3.2.1), MQTYPE-Response
#     in a request (RFC 10029 §3.3): FORMERR with OPT, unsigned and signed (signed
#     with the request key), not REFUSED and not a transfer; the A query the same
#  6. two OPT RRs, or an option that overruns the OPT RDATA: FORMERR without OPT
#     (RFC 6891 §6.1.1, §6.1.2)
#  7. well-formed COOKIE + ECS options: the signed AXFR / IXFR still transfer, the
#     unsigned AXFR is still REFUSED by allow-transfer
#  8. the xfer-out log names the reason
#  9. the order: a wrong TSIG key with a malformed COOKIE is NOTAUTH; an overrunning option
#     with a good TSIG is a FORMERR without OPT, signed
# 10. MQTYPE-Query in requests that are not served (TSIG NOTAUTH; transfer FORMERR with
#     rfc10029-mqtype yes, REFUSED with no): no MQTYPE-Response (a second server for no)
# 11. rfc10029-mqtype yes (RFC 10029 3.3): an AXFR / IXFR with an MQTYPE-Query option is FORMERR with the OPT, after the TSIG
#     (signed when it verified) and BADVERS, before allow-transfer (an unsigned one is FORMERR, not REFUSED); also over UDP (IXFR)
# ==============================================================================
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${BIN_DIR:-$ROOT_DIR}"
[ -x "$BIN_DIR/karidns" ] && [ -x "$BIN_DIR/dag" ] || kari_make -C "$ROOT_DIR" karidns dag
KARIDNS="$BIN_DIR/karidns"
DAG="$BIN_DIR/dag"
TQ="perl $SCRIPT_DIR/tsig_query.pl"

PORT=$(kari_port 0 $((37000 + $$ % 3000)))
TMP_DIR="$(mktemp -d /tmp/xfr_badvers.XXXXXX)"
chmod 755 "$TMP_DIR"
SERVER_PID=""
SERVER2_PID=""
FAILED=0
cleanup() { kari_kill_tree "$SERVER_PID"; kari_kill_tree "$SERVER2_PID"; rm -rf "$TMP_DIR"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }

USER_OPT=""
if [ "$(id -u)" = "0" ]; then
    USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
fi
SECRET=$(openssl rand -base64 32)
cat > "$TMP_DIR/ax.zone" <<'EOF'
$TTL 300
$ORIGIN ax.test.
@ IN SOA ns1.ax.test. hostmaster.ax.test. ( 5 3600 600 86400 60 )
@ IN NS ns1.ax.test.
ns1 IN A 192.0.2.1
EOF
mkdir -p "$TMP_DIR/logs"
# ecs-enable / rfc10029-mqtype: without them the query path (and so the transfer) ignores a malformed ECS and every MQTYPE option (RFC 6891 §6.1.2)
cat > "$TMP_DIR/k.conf" <<EOF
options { port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; ecs-enable yes; rfc10029-mqtype yes; $USER_OPT };
key "k1" { algorithm hmac-sha256; secret "$SECRET"; };
zone "ax.test" { type master; file "$TMP_DIR/ax.zone"; allow-transfer { key "k1"; }; };
logging {
    channel xo { file "$TMP_DIR/logs/xfer.log"; severity info; print-category yes; };
    category xfer-out { xo; };
};
EOF
chmod 644 "$TMP_DIR"/ax.zone "$TMP_DIR"/k.conf
chmod 777 "$TMP_DIR/logs"

"$KARIDNS" -f "$TMP_DIR/k.conf" > "$TMP_DIR/server.log" 2>&1 &
SERVER_PID=$!
i=0
while kari_poll i 50; do
    "$DAG" @127.0.0.1 -p "$PORT" ns1.ax.test A +short +time=1 +tries=1 2>/dev/null | grep -q 192.0.2.1 && break
    sleep 0.1; i=$((i + 1))
done

echo "=== BADVERS for AXFR/IXFR (X-28) ==="
OUT=$($TQ --port "$PORT" --tcp --name ax.test --type AXFR --edns-version 1)
case "$OUT" in
    "rcode=16 "*"opt=0 tsig=none") pass "AXFR, EDNS version 1, unsigned: BADVERS, OPT version 0 ($OUT)" ;;
    *) fail "AXFR, EDNS version 1, unsigned: $OUT" ;;
esac

OUT=$($TQ --port "$PORT" --tcp --name ax.test --type IXFR --ixfr-serial 1 --edns-version 1 --key "k1:$SECRET")
case "$OUT" in
    "rcode=16 "*"opt=0 tsig=ok") pass "IXFR, EDNS version 1, signed: BADVERS, signed with the request key ($OUT)" ;;
    *) fail "IXFR, EDNS version 1, signed: $OUT" ;;
esac

OUT=$($TQ --port "$PORT" --tcp --name ax.test --type AXFR --edns-version 0 --key "k1:$SECRET")
case "$OUT" in
    "rcode=0 "*"an=4 "*"tsig=ok") pass "AXFR, EDNS version 0, signed: transfer ($OUT)" ;;
    *) fail "AXFR, EDNS version 0, signed: $OUT" ;;
esac

OUT=$($TQ --port "$PORT" --name ns1.ax.test --type A --edns-version 1)
case "$OUT" in
    "rcode=16 "*"opt=0 "*) pass "A query, EDNS version 1: BADVERS ($OUT)" ;;
    *) fail "A query, EDNS version 1: $OUT" ;;
esac

echo "=== malformed EDNS options in AXFR/IXFR: FORMERR before allow-transfer, as the query path ==="
# the option octets (RFC 6891 6.1.2: code, length, data) of each case
for what in cookie ecs-family ecs-padding keepalive mqtype-response; do
    case $what in
        cookie)          hex=000a00050102030405 ;;         # COOKIE of 5 octets (RFC 7873 5.2.2: 8 or 16-40)
        ecs-family)      hex=0008000400030000 ;;           # ECS FAMILY 3 (RFC 7871 6: 1 or 2)
        ecs-padding)     hex=0008000700011400c00002 ;;     # ECS 192.0.2.0/20 with a bit set past the prefix (RFC 7871 6: zero-padded)
        keepalive)       hex=000b00020064 ;;               # edns-tcp-keepalive with a TIMEOUT in a query (RFC 7828 3.2.1)
        mqtype-response) hex=00150000 ;;                   # MQTYPE-Response in a request (RFC 10029 3.3)
    esac
    for t in AXFR IXFR; do
        ix=""; [ "$t" = IXFR ] && ix="--ixfr-serial 1"
        OUT=$($TQ --port "$PORT" --tcp --name ax.test --type $t $ix --edns-version 0 --opt-data "$hex")
        case "$OUT" in
            "rcode=1 "*"qd=1 an=0 "*"opt=0 tsig=none") pass "$t, $what, unsigned: FORMERR with OPT ($OUT)" ;;
            *) fail "$t, $what, unsigned: $OUT" ;;
        esac
        OUT=$($TQ --port "$PORT" --tcp --name ax.test --type $t $ix --edns-version 0 --opt-data "$hex" --key "k1:$SECRET")
        case "$OUT" in
            "rcode=1 "*"qd=1 an=0 "*"opt=0 tsig=ok") pass "$t, $what, signed: FORMERR with OPT, signed ($OUT)" ;;
            *) fail "$t, $what, signed: $OUT" ;;
        esac
    done
    OUT=$($TQ --port "$PORT" --name ns1.ax.test --type A --edns-version 0 --opt-data "$hex")
    case "$OUT" in
        "rcode=1 "*"opt=0 "*) pass "A query, $what: FORMERR with OPT, the same answer ($OUT)" ;;
        *) fail "A query, $what: $OUT" ;;
    esac
done

for t in AXFR IXFR; do
    ix=""; [ "$t" = IXFR ] && ix="--ixfr-serial 1"
    OUT=$($TQ --port "$PORT" --tcp --name ax.test --type $t $ix --edns-version 0 --second-opt --key "k1:$SECRET")
    case "$OUT" in
        "rcode=1 "*"opt=none tsig=ok") pass "$t, two OPT RRs, signed: FORMERR without OPT, signed ($OUT)" ;;
        *) fail "$t, two OPT RRs, signed: $OUT" ;;
    esac
    OUT=$($TQ --port "$PORT" --tcp --name ax.test --type $t $ix --edns-version 0 --opt-data 000a00100102)
    case "$OUT" in
        "rcode=1 "*"opt=none tsig=none") pass "$t, an option that overruns the OPT RDATA, unsigned: FORMERR without OPT ($OUT)" ;;
        *) fail "$t, an option that overruns the OPT RDATA, unsigned: $OUT" ;;
    esac
done

echo "=== the order: OPT -> TSIG -> MQTYPE -> version -> options (as the query path) ==="
BADSECRET=$(openssl rand -base64 32)
for t in AXFR IXFR; do
    ix=""; [ "$t" = IXFR ] && ix="--ixfr-serial 1"
    # a TSIG that fails comes before a malformed COOKIE: NOTAUTH (RFC 8945 5.2), not FORMERR
    OUT=$($TQ --port "$PORT" --tcp --name ax.test --type $t $ix --edns-version 0 --opt-data 000a00050102030405 --key "k1:$BADSECRET")
    case "$OUT" in
        "rcode=9 "*"opt=0 tsig=error-16") pass "$t, malformed COOKIE, wrong TSIG key: NOTAUTH, BADSIG ($OUT)" ;;
        *) fail "$t, malformed COOKIE, wrong TSIG key: $OUT" ;;
    esac
    # an OPT that cannot be used comes before the TSIG: FORMERR without OPT, signed because the TSIG verifies
    OUT=$($TQ --port "$PORT" --tcp --name ax.test --type $t $ix --edns-version 0 --opt-data 000a00100102 --key "k1:$SECRET")
    case "$OUT" in
        "rcode=1 "*"qd=1 an=0 "*"opt=none tsig=ok") pass "$t, option overruns the OPT RDATA, good TSIG: FORMERR without OPT, signed ($OUT)" ;;
        *) fail "$t, option overruns the OPT RDATA, good TSIG: $OUT" ;;
    esac
done

# well-formed: a client cookie (8 octets) and ECS 192.0.2.0/24 (RFC 7871 6): the transfer goes on
GOOD=000a000801020304050607080008000700011800c00002
OUT=$($TQ --port "$PORT" --tcp --name ax.test --type AXFR --edns-version 0 --opt-data "$GOOD" --key "k1:$SECRET")
case "$OUT" in
    "rcode=0 "*"an=4 "*"tsig=ok") pass "AXFR, well-formed COOKIE and ECS, signed: transfer ($OUT)" ;;
    *) fail "AXFR, well-formed COOKIE and ECS, signed: $OUT" ;;
esac
OUT=$($TQ --port "$PORT" --tcp --name ax.test --type IXFR --ixfr-serial 1 --edns-version 0 --opt-data "$GOOD" --key "k1:$SECRET")
case "$OUT" in
    "rcode=0 "*"an=4 "*"tsig=ok") pass "IXFR, well-formed COOKIE and ECS, signed: transfer ($OUT)" ;;
    *) fail "IXFR, well-formed COOKIE and ECS, signed: $OUT" ;;
esac
OUT=$($TQ --port "$PORT" --tcp --name ax.test --type AXFR --edns-version 0 --opt-data "$GOOD")
case "$OUT" in
    "rcode=5 "*) pass "AXFR, well-formed options, unsigned: REFUSED by allow-transfer as before ($OUT)" ;;
    *) fail "AXFR, well-formed options, unsigned: $OUT" ;;
esac

# MQTYPE-Query (RFC 10029 3.4: a valid query gets an MQTYPE-Response, option 21) in requests that are not served: the TSIG NOTAUTH and the
# transfer refusals carry no MQTYPE-Response; $1 = port, $2 = label, $3 = the RCODE of the unsigned AXFR / the IXFR of no zone (1: rfc10029-mqtype
# yes, an MQTYPE-Query with a QTYPE that is not data is a FORMERR before the ACL and the zone, RFC 10029 3.3; 5: no, the option is ignored)
MQ_AAAA=00140002001c                                 # MQTYPE-Query: AAAA
no_mqtype_response() {
    for c in "A query, wrong TSIG key, NOTAUTH|9|--name ns1.ax.test --type A --key k1:$BADSECRET" \
             "TCP AXFR, wrong TSIG key, NOTAUTH|9|--tcp --name ax.test --type AXFR --key k1:$BADSECRET" \
             "TCP AXFR, unsigned|$3|--tcp --name ax.test --type AXFR" \
             "TCP IXFR, no such zone|$3|--tcp --name nx.test --type IXFR --ixfr-serial 1"; do
        what=${c%%|*}; rest=${c#*|}; rc=${rest%%|*}; args=${rest#*|}
        OUT=$($TQ --port "$1" $args --edns-version 0 --opt-data $MQ_AAAA --show-opts)
        case "$OUT" in
            "rcode=$rc "*"opt=0 "*) case "$OUT" in *opts=*21*) fail "$2: $what: an MQTYPE-Response: $OUT" ;; *) pass "$2: $what: no MQTYPE-Response ($OUT)" ;; esac ;;
            *) fail "$2: $what: $OUT" ;;
        esac
    done
}
no_mqtype_response "$PORT" "rfc10029-mqtype yes" 1

lg() { i=0; while [ $i -lt 300 ]; do grep -qF -- "$1" "$TMP_DIR/logs/xfer.log" 2>/dev/null && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
for why in "malformed COOKIE option (RFC 7873 5.2.2)" "malformed EDNS Client Subnet option (RFC 7871 6)" \
           "edns-tcp-keepalive with a length in a query (RFC 7828 3.2.1)" "invalid MQTYPE-Query option (RFC 10029 3.3)" \
           "the OPT record cannot be used (owner name, section, number or RDATA)" "an EDNS option overruns the OPT RDATA" \
           "an MQTYPE-Query option with a QTYPE that is not data (RFC 10029 3.3)"; do
    lg "bad zone transfer request: $why (FORMERR)" && pass "logged: $why" || fail "not logged: $why"
done

echo "=== MQTYPE-Query in a zone transfer request (RFC 10029 3.3) ==="
MQ=00140002000f                                   # MQTYPE-Query (20) asking for MX besides the primary QTYPE
OUT=$($TQ --port "$PORT" --tcp --name ax.test --type AXFR --edns-version 0 --opt-data "$MQ" --key "k1:$SECRET")
case "$OUT" in
    "rcode=1 "*"opt=0 tsig=ok") pass "AXFR over TCP with MQTYPE-Query, signed: FORMERR with OPT, signed ($OUT)" ;;
    *) fail "AXFR over TCP with MQTYPE-Query, signed: $OUT" ;;
esac
OUT=$($TQ --port "$PORT" --tcp --name ax.test --type IXFR --ixfr-serial 1 --edns-version 0 --opt-data "$MQ")
case "$OUT" in
    "rcode=1 "*"opt=0 tsig=none") pass "IXFR over TCP with MQTYPE-Query, unsigned: FORMERR before allow-transfer ($OUT)" ;;
    *) fail "IXFR over TCP with MQTYPE-Query, unsigned: $OUT" ;;
esac
OUT=$($TQ --port "$PORT" --tcp --name ax.test --type AXFR --edns-version 1 --opt-data "$MQ")
case "$OUT" in
    "rcode=16 "*) pass "AXFR over TCP with MQTYPE-Query and EDNS version 1: BADVERS first ($OUT)" ;;
    *) fail "AXFR over TCP with MQTYPE-Query and EDNS version 1: $OUT" ;;
esac
OUT=$($TQ --port "$PORT" --name ax.test --type IXFR --ixfr-serial 1 --edns-version 0 --opt-data "$MQ")
case "$OUT" in
    "rcode=1 "*"opt=0 "*) pass "IXFR over UDP with MQTYPE-Query: FORMERR ($OUT)" ;;
    *) fail "IXFR over UDP with MQTYPE-Query: $OUT" ;;
esac

kill -0 "$SERVER_PID" 2>/dev/null && pass "server still running" || fail "server exited"

echo "=== rfc10029-mqtype no: the MQTYPE options are ignored (RFC 6891 6.1.2) in every answer ==="
PORT2=$(kari_port 1 $((40000 + $$ % 2000)))
sed -e "s/port $PORT;/port $PORT2;/" -e 's/rfc10029-mqtype yes;/rfc10029-mqtype no;/' -e '/^logging/,/^};/d' "$TMP_DIR/k.conf" > "$TMP_DIR/k2.conf"
chmod 644 "$TMP_DIR/k2.conf"
"$KARIDNS" -f "$TMP_DIR/k2.conf" > "$TMP_DIR/server2.log" 2>&1 &
SERVER2_PID=$!
i=0
while kari_poll i 50; do
    "$DAG" @127.0.0.1 -p "$PORT2" ns1.ax.test A +short +time=1 +tries=1 2>/dev/null | grep -q 192.0.2.1 && break
    sleep 0.1; i=$((i + 1))
done
no_mqtype_response "$PORT2" "rfc10029-mqtype no" 5
OUT=$($TQ --port "$PORT2" --name ns1.ax.test --type A --edns-version 0 --opt-data 00150000 --show-opts)
case "$OUT" in
    "rcode=0 "*"an=1 "*) pass "rfc10029-mqtype no: MQTYPE-Response in a query is ignored, the A answer ($OUT)" ;;
    *) fail "rfc10029-mqtype no: MQTYPE-Response in a query: $OUT" ;;
esac
kari_kill_tree "$SERVER2_PID"; SERVER2_PID=""

if [ "$FAILED" -ne 0 ]; then
    echo "=== server log ==="; cat "$TMP_DIR/server.log"
    echo "=== xfer-out log ==="; cat "$TMP_DIR/logs/xfer.log" 2>/dev/null
    echo "FAILED: $FAILED check(s)"; exit 1
fi
echo "PASSED: BADVERS and malformed EDNS options for zone transfers"
exit 0
