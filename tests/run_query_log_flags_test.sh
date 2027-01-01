#!/bin/sh
# run_query_log_flags_test.sh - the flags of a query log line are those of BIND 9.20 (lib/ns/query.c ns_client_log_flags()): "+E(0)TDCK"
#
# Over TLS the flags are those of TCP, as in BIND.
#   + or -  the RD bit;  E(n)  EDNS and its version;  S  a TSIG;  T  over TCP;  D  the DO bit;  C  the CD bit;  K  a cookie, V  one with a valid server cookie
# The queries of the table are sent to karidns, and to named 9.20 too when it is there: the field must be the one of the table in both.
# (karidns writes the names with the dot at the end, named without.)  Bounded waits only.
#
# Usage: sh tests/run_query_log_flags_test.sh      (KARIDNS=./karidns-asan, NAMED=... for other programs)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
BIN="${KARIDNS:-./karidns}"; NAMED="${NAMED:-$(command -v named 2>/dev/null)}"
[ -x "$BIN" ] && [ -x ./dag ] || kari_make karidns dag >/dev/null 2>&1 || { echo "FAIL: karidns or dag cannot be built"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/qlog_flags.XXXXXX") || exit 1
SRV=""
cleanup() { set +e; kari_kill_tree "${SRV:-}"; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
USER_OPT=""
if [ "$(id -u)" = 0 ]; then USER_OPT='user "nobody"; group "nobody";'; chmod 777 "$W"; fi
KEY="hmac-sha256:k.test:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U="
PORT=$(kari_port 0)
cat > "$W/zone" <<'EOZ'
$TTL 300
@ IN SOA ns1.example.test. h.example.test. 1 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
EOZ
cat > "$W/table" <<'EOT'
+|+noedns
-|+noedns +norecurse
+C|+noedns +cd
+T|+noedns +tcp
+E(0)|+nocookie
+E(0)D|+nocookie +dnssec
+E(0)DC|+nocookie +dnssec +cd
-E(0)|+nocookie +norecurse
+E(0)K|+cookie=0102030405060708
+E(0)K|+cookie=01020304050607080100000000000000aabbccddeeff0011
+E(0)V|+cookie=@GOOD@
+E(0)TV|+tcp +cookie=@GOOD@
+E(0)TDCK|+tcp +dnssec +cd +cookie=0102030405060708
+E(0)|+nocookie +subnet=192.0.2.0/24
+E(0)K|+cookie=0102030405060708 +subnet=192.0.2.0/24 +nsid
S|+noedns TSIG
+E(0)S|+nocookie TSIG
+E(0)STDK|+tcp +dnssec +cookie=0102030405060708 TSIG
+T|+noedns +tls
+E(0)T|+nocookie +tls
+E(0)TDCK|+tls +dnssec +cd +cookie=0102030405060708
+E(0)TV|+tls +cookie=@GOOD@
+E(0)STDK|+tls +dnssec +cookie=0102030405060708 TSIG
EOT
# DNS over TLS, where the program and an openssl command are
TLSBIN="${TLSBIN:-./karidns-tls}"; TPORT=$(kari_port 1); TLS_ST=""; TLS_L=""
if [ -x "$TLSBIN" ] && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=one.example.test -keyout "$W/t.key" -out "$W/t.crt" >/dev/null 2>&1; then
    chmod 600 "$W/t.key"; cp "$TLSBIN" "$W/karidns-tls"; chmod 755 "$W/karidns-tls"
    TLS_ST="tls t { cert-file \"$W/t.crt\"; key-file \"$W/t.key\"; };"; TLS_L="listen-on port $TPORT tls t { 127.0.0.1; };"
else
    echo "SKIP: karidns-tls not built, or no openssl command: nothing is asked over TLS"
    sed -i.x '/+tls/d' "$W/table"
fi

# ask LOG: every query of the table, a name each; the field of its line in LOG
ask() {
    ./dag -r @127.0.0.1 -p "$PORT" www.example.test A +nohexdump +time=10 +tries=1 +cookie=0102030405060708 > "$W/out" 2>&1
    GOOD=$(sed -n 's/^; COOKIE: \([0-9a-f]*\).*/\1/p' "$W/out" | head -1)
    [ "${#GOOD}" -eq 48 ] || { fail "$2: no server cookie: $(cat "$W/out")"; return; }
    n=0
    # (+nobadcookie: a made-up server cookie is answered BADCOOKIE, and the retry with the good one is a second line of the same name, by another worker and so in any order)
    while IFS='|' read -r want o; do
        n=$((n + 1)); k=""; p=$PORT
        case "$o" in *+tls*) p=$TPORT ;; esac
        case "$o" in *TSIG) o=${o%TSIG}; k="-y $KEY" ;; esac
        [ "$want" = S ] && want="+S"
        o=$(printf '%s' "$o" | sed "s/@GOOD@/$GOOD/")
        # shellcheck disable=SC2086
        ./dag -r @127.0.0.1 -p "$p" $k "q$n.example.test" A +nohexdump +time=10 +tries=1 +nobadcookie $o > "$W/out" 2>&1 < /dev/null
        kari_wait_log "$1" "query: q$n\\.example\\.test\\.* IN A" 10 || { fail "$2: no line for $o: $(tail -3 "$W/out")"; continue; }
        got=$(sed -n "s/.*query: q$n\\.example\\.test\\.* IN A \([^ ]*\).*/\1/p" "$1" | head -1)
        [ "$got" = "$want" ] || fail "$2, $o $k: '$got', '$want' expected"
    done < "$W/table"
}

cat > "$W/k.conf" <<EOC
$TLS_ST
options { port $PORT; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; $TLS_L tls-proxy-path "$W/karidns-tls"; directory "$W"; pid-file "none"; $USER_OPT };
key "k.test" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U="; };
logging { channel q { file "$W/k.log"; print-time yes; }; channel g { file "$W/kg.log"; }; category queries { q; }; category default { g; }; };
zone "example.test" { type master; file "$W/zone"; };
EOC
"$BIN" -f "$W/k.conf" > "$W/k.out" 2>&1 & SRV=$!
st=$(kari_soa_status ./dag "$PORT" example.test 30)
case "$st" in "NOERROR "*) ;; *) echo "FAIL: the server did not start ($st)"; cat "$W/k.out"; exit 1 ;; esac
ask "$W/k.log" karidns
kill "$SRV"; wait "$SRV" 2>/dev/null; SRV=""
[ "$FAILED" -eq 0 ] && echo "ok: karidns: $n queries, the flags of the table"

if [ -n "$NAMED" ] && "$NAMED" -v 2>/dev/null | grep -q '^BIND 9\.20\.'; then
    B=$FAILED
    cat > "$W/n.conf" <<EOC
$TLS_ST
options { directory "$W"; listen-on port $PORT { 127.0.0.1; }; $TLS_L listen-on-v6 { none; }; pid-file "$W/n.pid"; session-keyfile "$W/s.key"; recursion no; querylog yes; };
controls { };
key "k.test" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U="; };
zone "example.test" { type primary; file "$W/zone"; };
EOC
    "$NAMED" -g -c "$W/n.conf" > "$W/n.log" 2>&1 < /dev/null & SRV=$!
    kari_wait_log "$W/n.log" "all zones loaded" 15              # (before it, named answers REFUSED)
    st=$(kari_soa_status ./dag "$PORT" example.test 30)
    case "$st" in "NOERROR "*) ask "$W/n.log" named ;; *) fail "named did not start ($st): $(tail -3 "$W/n.log")" ;; esac
    kill "$SRV"; wait "$SRV" 2>/dev/null; SRV=""
    [ "$FAILED" -eq "$B" ] && echo "ok: $("$NAMED" -v): the same"
else
    echo "SKIP: no named 9.20: the table is not compared with it"
fi
[ "$FAILED" -eq 0 ] && echo "PASS: the flags of the query log"
exit "$FAILED"
