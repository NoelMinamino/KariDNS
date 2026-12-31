#!/bin/sh
# ==============================================================================
# tests/run_bind_differential_test.sh - BIND Differential Oracle Verification
#
# Serves tests/matrix/zones/wildcard.zone from KariDNS and from BIND (named)
# and compares the RCODE and the answer RRset of a few wildcard queries
# (RFC 4592), and of queries that lead into a zone whose file could not be
# loaded: asked directly, and through a CNAME, a DNAME and a wildcard CNAME of
# another zone, with RD=0 and RD=1. SKIP when named is not installed.
# ==============================================================================
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${SCRIPT_DIR}/lib_proc.sh"
cd "${ROOT_DIR}"

if ! command -v named >/dev/null 2>&1; then
    echo "SKIP: BIND (named) is not installed on this system"
    exit 0
fi

if [ ! -x "./karidns" ] || [ ! -x "./dag" ]; then
    echo "SKIP: karidns or dag binary not found"
    exit 0
fi

TMP_DIR="$(mktemp -d /tmp/karidns_bind_diff.XXXXXX 2>/dev/null || mktemp -d)"
chmod 0755 "${TMP_DIR}"
KARI_PORT=$(kari_port 0 $((26000 + ( $$ % 10000 ))))
BIND_PORT=$(kari_port 100 $((36000 + ( $$ % 10000 ))))
KARI_PID=""
BIND_PID=""

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    kari_kill_tree "${KARI_PID:-}" "${BIND_PID:-}"
    kari_kill_conf "${TMP_DIR}/karidns.conf"
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# a zone that both refuse (a CNAME beside an A), and one with names that lead into it
cat > "${TMP_DIR}/broken.zone" <<EOF
\$TTL 300
@ SOA ns1.broken.test. h.broken.test. 1 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
w A 192.0.2.2
w CNAME ns1
EOF
cat > "${TMP_DIR}/into.zone" <<EOF
\$TTL 300
@ SOA ns1.into.test. h.into.test. 1 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
c CNAME w.broken.test.
cc CNAME c
d DNAME broken.test.
*.x CNAME w.broken.test.
m MX 10 ns1.broken.test.
EOF

# a good zone below the broken one: who asks for its DS gets its answer
sed 's/broken\.test/ch.broken.test/g; /^w /d' "${TMP_DIR}/broken.zone" > "${TMP_DIR}/child.zone"

# Start KariDNS (user/group: karidns refuses to run as root without them)
cat > "${TMP_DIR}/karidns.conf" <<EOF
options {
    directory "${TMP_DIR}";
    pid-file "${TMP_DIR}/karidns.pid";
    listen-on { 127.0.0.1; };
    port ${KARI_PORT};
    user "nobody";
    group "nobody";
    minimal-responses yes;
};
zone "wildcard.test" {
    type master;
    file "${ROOT_DIR}/tests/matrix/zones/wildcard.zone";
};
zone "broken.test" { type master; file "${TMP_DIR}/broken.zone"; };
zone "into.test" { type master; file "${TMP_DIR}/into.zone"; };
zone "ch.broken.test" { type master; file "${TMP_DIR}/child.zone"; };
EOF

./karidns -f "${TMP_DIR}/karidns.conf" > "${TMP_DIR}/karidns.log" 2>&1 &
KARI_PID=$!

# Start BIND named
cat > "${TMP_DIR}/named.conf" <<EOF
options {
    directory "${TMP_DIR}";
    pid-file "${TMP_DIR}/named.pid";
    listen-on port ${BIND_PORT} { 127.0.0.1; };
    listen-on-v6 { none; };
    minimal-responses yes;
    recursion no;
};
zone "wildcard.test" {
    type primary;
    file "${ROOT_DIR}/tests/matrix/zones/wildcard.zone";
};
zone "broken.test" { type master; file "${TMP_DIR}/broken.zone"; };
zone "into.test" { type master; file "${TMP_DIR}/into.zone"; };
zone "ch.broken.test" { type master; file "${TMP_DIR}/child.zone"; };
EOF

named -c "${TMP_DIR}/named.conf" -g > "${TMP_DIR}/named.log" 2>&1 &
BIND_PID=$!

# Wait for both servers to be ready: the zone is loaded when the SOA is answered. dag +short prints its
# ";; communications error" / ";; no servers could be reached" lines on stdout (as dig does), so only a line that
# is not a ";" comment counts as an answer; "any output" would call a server that is still starting up ready.
# Bounded to 30 s per server; stop waiting early when the server process is gone.
answers_soa() {
    ./dag @127.0.0.1 -p "$1" wildcard.test SOA +short +timeout=${2:-10} +tries=1 2>/dev/null | grep -q '^[^;]'
}
KARI_UP=0
BIND_UP=0
i=0
while kari_poll i 150; do
    i=$((i + 1))
    [ "$KARI_UP" = 1 ] || { answers_soa "${KARI_PORT}" 1 && KARI_UP=1; } || true
    [ "$BIND_UP" = 1 ] || { answers_soa "${BIND_PORT}" 1 && BIND_UP=1; } || true
    [ "$KARI_UP" = 1 ] && [ "$BIND_UP" = 1 ] && break
    kill -0 "${KARI_PID}" 2>/dev/null || break
    kill -0 "${BIND_PID}" 2>/dev/null || break
    sleep 0.2
done
if [ "$KARI_UP" != 1 ]; then
    echo "FAIL: KariDNS did not answer on port ${KARI_PORT}"
    cat "${TMP_DIR}/karidns.log"
    exit 1
fi
if [ "$BIND_UP" != 1 ]; then
    echo "FAIL: named did not answer on port ${BIND_PORT}"
    cat "${TMP_DIR}/named.log"
    exit 1
fi

# (named answers from the first zone before the last one is read)
kari_wait_log "${TMP_DIR}/named.log" "all zones loaded" 30 || { echo "FAIL: named has not loaded its zones"; cat "${TMP_DIR}/named.log"; exit 1; }

echo "[+] Both KariDNS (port ${KARI_PORT}) and BIND (port ${BIND_PORT}) are online. Running differential queries..."

# "<status>|<sorted answer RDATA>" for one query
summarize() {
    _st=$(./dag @127.0.0.1 -p "$1" "$2" "$3" +timeout=10 +tries=1 2>/dev/null |
          sed -n 's/.*status: \([A-Z]*\),.*/\1/p')
    _an=$(./dag @127.0.0.1 -p "$1" "$2" "$3" +short +timeout=10 +tries=1 2>/dev/null | sort | tr '\n' ' ')
    echo "${_st}|${_an}"
}

DIFF_COUNT=0
for q in "foo.wildcard.test A" "foo.sub.wildcard.test AAAA" "exact.wildcard.test A" \
         "foo.wildcard.test TXT" "ent.sub.wildcard.test A" "nonexistent.exact.wildcard.test A"; do
    set -- $q
    KARI_OUT=$(summarize "${KARI_PORT}" "$1" "$2")
    BIND_OUT=$(summarize "${BIND_PORT}" "$1" "$2")
    case "${KARI_OUT}" in
        "|"*) echo "FAIL: no status line from KariDNS for $1 $2"; exit 1 ;;
    esac
    case "${BIND_OUT}" in
        "|"*) echo "FAIL: no status line from named for $1 $2"; exit 1 ;;
    esac
    if [ "${KARI_OUT}" != "${BIND_OUT}" ]; then
        echo "[-] Differential mismatch for $1 $2: Kari=[${KARI_OUT}] vs BIND=[${BIND_OUT}]"
        DIFF_COUNT=$((DIFF_COUNT + 1))
    else
        echo "[+] $1 $2: ${KARI_OUT}"
    fi
done

# a zone without data: the RCODE, the flags AA and RD, and the answer section
nodata() { # nodata PORT NAME TYPE [OPTION]...
    _p=$1; shift
    ./dag @127.0.0.1 -p "${_p}" "$@" +noauthority +noadditional +nohexdump +timeout=10 +tries=1 2>/dev/null |
        awk '/status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); s = $0 }
             /flags: qr/ { aa = / aa/ ? " aa" : ""; rd = / rd/ ? " rd" : "" }
             /^[^;].*[ \t]IN[ \t]/ { a = a "|" $1 " " $4 " " $5 }
             END { print s aa rd a }'
}
for q in "ns1.broken.test A" "broken.test SOA" "c.into.test A" "cc.into.test A" "n.d.into.test A" "n.x.into.test A" \
         "c.into.test CNAME" "m.into.test MX" "ch.broken.test DS" "ns1.ch.broken.test A"; do
    for o in "+norec" "+rec" "+norec +tcp" "+rec +tcp"; do
        KARI_OUT=$(nodata "${KARI_PORT}" $q $o)
        BIND_OUT=$(nodata "${BIND_PORT}" $q $o)
        case "${BIND_OUT}" in
            NOERROR*|SERVFAIL*) ;;
            *) echo "FAIL: no answer from named for $q $o: ${BIND_OUT}"; exit 1 ;;
        esac
        if [ "${KARI_OUT}" != "${BIND_OUT}" ]; then
            echo "[-] Differential mismatch for $q $o: Kari=[${KARI_OUT}] vs BIND=[${BIND_OUT}]"
            DIFF_COUNT=$((DIFF_COUNT + 1))
        else
            echo "[+] $q $o: ${KARI_OUT}"
        fi
    done
done

if [ "${DIFF_COUNT}" -gt 0 ]; then
    echo "FAIL: ${DIFF_COUNT} differential mismatches detected with BIND"
    exit 1
fi

echo "[+] BIND differential tests matched 100%."
exit 0
