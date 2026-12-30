#!/bin/sh
# ==============================================================================
# tests/run_zone_type_secondary_test.sh - secondary zone refresh, retry and expiry
# ==============================================================================
# RFC 1034 §4.3.5: a secondary loads the zone by AXFR, checks the primary's SOA
# serial every REFRESH seconds (every RETRY seconds while the check fails) and
# discards its copy when no check succeeded for EXPIRE seconds. With
# "serve-stale no" the expired zone is answered with SERVFAIL and EDE 24 "Invalid
# Data" (RFC 8914 §4.25, R-18); with the default "serve-stale yes" the stale data
# is still served, marked with EDE 3 "Stale Answer" (RFC 8914 §4.4).
# A zone transfer out of the expired secondary follows the same decision (review
# of 2026-12-11, R2-1): SERVFAIL + EDE 24 and no records with "serve-stale no"
# (AXFR, IXFR behind and up to date, over TCP), the zone with EDE 3 when it is
# served stale (secondary-stale-max: tests/test_axfr_ixfr_engine.c).
#
# The primary's zone has a single NS that is also the SOA MNAME, so the primary
# sends no NOTIFY (RFC 1996 §3.2): the new serial must reach the secondary by the
# REFRESH timer alone. Also checks karicheck's acceptance of the zone types.
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"

for b in karicheck karidns dag; do
    [ -x "$ROOT/$b" ] || kari_make -C "$ROOT" "$b"
done
KARICHECK="$ROOT/karicheck"
KARIDNS="$ROOT/karidns"
DAG="$ROOT/dag"

W="$(mktemp -d /tmp/zone_secondary.XXXXXX)"
chmod 755 "$W"
PPORT=$(kari_port 0 $((25000 + $$ % 5000)))
SPORT=$((PPORT + 1))   # secondary, serve-stale no
STALE_PORT=$((PPORT + 2))   # secondary, serve-stale yes (default)
PRIMARY_PID=""
SECONDARY_PID=""
STALE_PID=""
NPORT=$((PPORT + 3))     # named, a secondary of the same primary (when BIND 9.20 is installed)
NAMED_PID=""

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    [ -n "$PRIMARY_PID" ] && kari_kill_tree "$PRIMARY_PID"
    [ -n "$SECONDARY_PID" ] && kari_kill_tree "$SECONDARY_PID"
    [ -n "$STALE_PID" ] && kari_kill_tree "$STALE_PID"
    [ -n "$NAMED_PID" ] && kari_kill_tree "$NAMED_PID"
    kari_kill_conf "$W/primary.conf" "$W/secondary.conf" "$W/stale.conf"
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

fail() {
    echo "[FAIL] $*"
    [ -f "$W/q.txt" ] && sed 's/^/    /' "$W/q.txt"
    exit 1
}

# --- karicheck: zone types ----------------------------------------------------
cat > "$W/type_secondary.conf" <<EOF
zone "example2.test" {
    type secondary;
    masters { 192.0.2.1; };
};
EOF
cat > "$W/type_invalid.conf" <<EOF
zone "example3.test" {
    type invalid_zone_type;
    file "$W/none.zone";
};
EOF
"$KARICHECK" conf "$W/type_secondary.conf" > "$W/kc.txt" 2>&1 || { cat "$W/kc.txt"; fail "karicheck rejected type secondary"; }
if "$KARICHECK" conf "$W/type_invalid.conf" > "$W/kc.txt" 2>&1; then
    cat "$W/kc.txt"
    fail "karicheck accepted an unknown zone type"
fi
echo "[OK] karicheck: type secondary accepted, unknown type rejected"

# --- primary and secondary ----------------------------------------------------
# REFRESH 2 s, RETRY 1 s, EXPIRE 8 s
write_zone() { # serial [extra record]
    cat > "$W/sec.zone.tmp" <<EOF
\$ORIGIN sec.test.
\$TTL 60
@    IN SOA ns1 hostmaster $1 2 1 8 60
@    IN NS  ns1
ns1  IN A   192.0.2.1
www  IN A   192.0.2.80
${2:-}
EOF
    mv "$W/sec.zone.tmp" "$W/sec.zone"
}
write_zone 1

USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"nobody\";"
cat > "$W/primary.conf" <<EOF
options { port $PPORT; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
zone "sec.test" { type primary; file "$W/sec.zone"; allow-transfer { 127.0.0.1; }; };
EOF
cat > "$W/secondary.conf" <<EOF
options { port $SPORT; bind-address { 127.0.0.1; }; pid-file "none"; serve-stale no; min-refresh-time 1; min-retry-time 1; $USER_OPT };
zone "sec.test" { type secondary; masters { 127.0.0.1 port $PPORT; }; allow-transfer { 127.0.0.1; }; };
EOF
cat > "$W/stale.conf" <<EOF
options { port $STALE_PORT; bind-address { 127.0.0.1; }; pid-file "none"; min-refresh-time 1; min-retry-time 1; $USER_OPT };
zone "sec.test" { type secondary; masters { 127.0.0.1 port $PPORT; }; allow-transfer { 127.0.0.1; }; };
EOF
for c in primary secondary stale; do
    "$KARICHECK" conf "$W/$c.conf" > "$W/kc.txt" 2>&1 || { cat "$W/kc.txt"; fail "karicheck rejected $c.conf"; }
done

q() { # port name type
    "$DAG" @127.0.0.1 -p "$1" "$2" "$3" +nohexdump +norec +timeout=10 +tries=1 ${4:-} > "$W/q.txt" 2>&1 || true
}
# xfr <port> <AXFR|IXFR> [client serial]: one transfer over TCP with an OPT (tests/lib_stall_xfr_client.pl):
# "MSGS=n BYTES=n FIRST=serial LAST=serial TSIG=none RCODE=r EDE=code"
XFR_CLIENT=""
command -v perl >/dev/null 2>&1 && perl -MDigest::SHA -e 1 2>/dev/null && XFR_CLIENT="perl $DIR/lib_stall_xfr_client.pl"
xfr() {
    if [ "$2" = IXFR ]; then $XFR_CLIENT --port "$1" --zone sec.test --type IXFR --ixfr-serial "$3" --edns 2>&1
    else $XFR_CLIENT --port "$1" --zone sec.test --edns 2>&1; fi
}
# soa_serial <port>: serial in the SOA answer, empty if none
soa_serial() {
    q "$1" sec.test SOA ${2:-}
    awk '$4 == "SOA" && $1 == "sec.test." { print $7 }' "$W/q.txt"
}
# wait_serial <port> <serial> <seconds>
wait_serial() {
    i=0
    while kari_poll i $(($3 * 5)) $(($3 + 60)); do
        [ "$(soa_serial "$1" +timeout=1)" = "$2" ] && return 0
        sleep 0.2
        i=$((i + 1))
    done
    return 1
}

"$KARIDNS" -f "$W/primary.conf" > "$W/primary.log" 2>&1 &
PRIMARY_PID=$!
wait_serial "$PPORT" 1 10 || { cat "$W/primary.log"; fail "primary did not start"; }

T0=$(date +%s)
"$KARIDNS" -f "$W/secondary.conf" > "$W/secondary.log" 2>&1 &
SECONDARY_PID=$!
"$KARIDNS" -f "$W/stale.conf" > "$W/stale.log" 2>&1 &
STALE_PID=$!

# 1. initial AXFR
wait_serial "$SPORT" 1 10 || { cat "$W/secondary.log"; fail "secondary did not load the zone by AXFR"; }
wait_serial "$STALE_PORT" 1 10 || { cat "$W/stale.log"; fail "secondary (serve-stale) did not load the zone by AXFR"; }
q "$SPORT" www.sec.test A
grep -q "status: NOERROR" "$W/q.txt" && grep -q "flags: qr aa;" "$W/q.txt" &&
    grep -E -q "^www\.sec\.test\.[[:space:]]+60[[:space:]]+IN[[:space:]]+A[[:space:]]+192\.0\.2\.80$" "$W/q.txt" ||
    fail "secondary answer for www.sec.test A after the transfer"
echo "[OK] secondary loaded serial 1 by AXFR ($(( $(date +%s) - T0 )) s) and answers authoritatively"

# 2. serial bump on the primary, picked up by the REFRESH timer (no NOTIFY)
write_zone 2 "new  IN A   192.0.2.81"
kill -HUP "$PRIMARY_PID"
wait_serial "$PPORT" 2 10 || fail "primary did not reload serial 2"
T1=$(date +%s)
wait_serial "$SPORT" 2 10 || { cat "$W/secondary.log"; fail "secondary did not refresh to serial 2"; }
wait_serial "$STALE_PORT" 2 10 || { cat "$W/stale.log"; fail "secondary (serve-stale) did not refresh to serial 2"; }
q "$SPORT" new.sec.test A
grep -E -q "^new\.sec\.test\.[[:space:]]+60[[:space:]]+IN[[:space:]]+A[[:space:]]+192\.0\.2\.81$" "$W/q.txt" ||
    fail "record added with serial 2 missing on the secondary"
echo "[OK] secondary refreshed to serial 2 $(( $(date +%s) - T1 )) s after the primary reload (REFRESH 2 s)"

NAMED=${NAMED:-named}
if command -v "$NAMED" >/dev/null 2>&1 && "$NAMED" -v 2>/dev/null | grep -q '^BIND 9\.20\.'; then
    mkdir "$W/named"
    [ "$(id -u)" = "0" ] && chown nobody "$W/named"
    cat > "$W/named.conf" <<EOF
options { directory "$W/named"; listen-on port $NPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile "$W/named/session.key";
          recursion no; notify no; dnssec-validation no; min-refresh-time 1; min-retry-time 1; };
controls { };
zone "sec.test" { type secondary; primaries port $PPORT { 127.0.0.1; }; file "sec.zone"; };
EOF
    NAMED_USER=""
    [ "$(id -u)" = "0" ] && NAMED_USER="-u nobody"
    # shellcheck disable=SC2086
    "$NAMED" -g $NAMED_USER -c "$W/named.conf" > "$W/named.log" 2>&1 &
    NAMED_PID=$!
    wait_serial "$NPORT" 2 20 || { tail -20 "$W/named.log"; fail "named did not load the zone by AXFR"; }
    # does this named answer ANY over UDP without a cookie with TC=1 (the 9.20 after 9.20.32)?
    q "$NPORT" www.sec.test ANY "+notcp +ignore +nocookie"
    NAMED_ANY_TC=""
    grep -E -q '^;; flags:[^;]* tc( |;)' "$W/q.txt" && NAMED_ANY_TC=1
else
    echo "[SKIP] comparison with named: BIND 9.20 is not installed"
fi

# 3. primary gone: answers continue until EXPIRE, then SERVFAIL + EDE 24
kari_kill_tree "$PRIMARY_PID"
PRIMARY_PID=""
T2=$(date +%s)
q "$SPORT" www.sec.test A
grep -q "status: NOERROR" "$W/q.txt" || fail "secondary stopped answering right after the primary went away (EXPIRE is 8 s)"
grep -q "^; EDE:" "$W/q.txt" && fail "EDE before the zone expired"
i=0
silent=0    # queries without any answer, in all
row=0       # ... and in a row
while :; do
    q "$SPORT" www.sec.test A +timeout=1                     # (the time of the expiry is measured here: a lost query must not add 10 s to it)
    grep -q "status: SERVFAIL" "$W/q.txt" && break
    if grep -q "status: NOERROR" "$W/q.txt"; then row=0
    elif grep -q "status: " "$W/q.txt"; then fail "unexpected answer while waiting for expiry"
    else
        # a query can be lost; a server that stops answering before its zone expires is a failure
        silent=$((silent + 1)); row=$((row + 1))
        [ "$row" -le 2 ] || fail "no answer to $row queries in a row before the zone expired"
    fi
    i=$((i + 1))
    kari_poll i 100 || fail "zone did not expire within 20 s of the primary's shutdown"
    sleep 0.2
done
[ "$silent" -le $((2 + i / 10)) ] || fail "no answer to $silent of $((i + 1)) queries before the zone expired"
T3=$(date +%s)
grep -q "^; EDE: 24 (Invalid Data): (Zone expired (SOA EXPIRE exceeded))$" "$W/q.txt" || fail "expired zone: EDE 24 missing"
grep -q "flags: qr;" "$W/q.txt" || fail "expired zone: SERVFAIL must not have AA"
# the last successful check was at most REFRESH (2 s) before the shutdown
[ $((T3 - T2)) -ge 5 ] || fail "zone expired $((T3 - T2)) s after the shutdown, earlier than EXPIRE (8 s) minus REFRESH (2 s) allows"
echo "[OK] secondary answered SERVFAIL + EDE 24 $((T3 - T2)) s after the primary went away (EXPIRE 8 s)"

# The cookie answers come before the zone is looked at (BIND 9.20), so before the SERVFAIL of the expired zone: BADCOOKIE to a
# server cookie that is not the server's, and TC=1 to ANY over UDP without one (the latter in BIND from the 9.20 after 9.20.32).
# status_of <port> <type> <options>: "STATUS" or "STATUS tc"
status_of() {
    q "$1" www.sec.test "$2" "$3"
    awk '/status: / { s = $0; sub(/.*status: /, "", s); sub(/,.*/, "", s) }
         /^;; flags:/ { f = $0; sub(/^;; flags:/, "", f); sub(/;.*/, "", f); if ((f " ") ~ / tc /) t = " tc" }
         END { print s t }' "$W/q.txt"
}
BADC="+notcp +nobadcookie +cookie=0102030405060708090a0b0c0d0e0f101112131415161718"
ANYU="+notcp +ignore +nocookie"
R=$(status_of "$SPORT" A "$BADC")
[ "$R" = BADCOOKIE ] || fail "expired zone, a bad server cookie: '$R', expected BADCOOKIE"
R=$(status_of "$SPORT" ANY "$ANYU")
[ "$R" = "NOERROR tc" ] || fail "expired zone, ANY over UDP without a cookie: '$R', expected NOERROR with TC=1"
R=$(status_of "$SPORT" A "+notcp +nocookie")
[ "$R" = SERVFAIL ] || fail "expired zone, a query without a cookie: '$R', expected SERVFAIL"
echo "[OK] expired zone: BADCOOKIE and ANY over UDP TC=1 come before the SERVFAIL"
if [ -n "$NAMED_PID" ]; then
    i=0
    while [ "$(status_of "$NPORT" A "+notcp +nocookie")" != SERVFAIL ]; do
        i=$((i + 1))
        kari_poll i 100 || { tail -20 "$W/named.log"; fail "named: the zone did not expire"; }
        sleep 0.2
    done
    for o in "$BADC" "+notcp +nocookie"; do
        K=$(status_of "$SPORT" A "$o")
        N=$(status_of "$NPORT" A "$o")
        [ "$K" = "$N" ] || fail "expired zone, A $o: '$K', named '$N'"
    done
    if [ -n "$NAMED_ANY_TC" ]; then
        K=$(status_of "$SPORT" ANY "$ANYU")
        N=$(status_of "$NPORT" ANY "$ANYU")
        [ "$K" = "$N" ] || fail "expired zone, ANY over UDP: '$K', named '$N'"
        echo "[OK] expired zone: ANY over UDP as named"
    fi
    echo "[OK] expired zone: the same status as named"
fi

# R2-1: the expired zone that queries get SERVFAIL for is not transferred: one SERVFAIL message with EDE 24, no SOA, no records
if [ -n "$XFR_CLIENT" ]; then
    for t in "AXFR" "IXFR 1" "IXFR 2"; do
        # shellcheck disable=SC2086
        R=$(xfr "$SPORT" $t)
        case "$R" in
            "MSGS=1 "*"FIRST=- LAST=- "*"RCODE=2 EDE=24") ;;
            *) q "$SPORT" www.sec.test A; fail "R2-1: $t of the expired zone (serve-stale no): '$R' (expected one SERVFAIL + EDE 24 without records); log: $(tail -5 "$W/secondary.log")" ;;
        esac
    done
    kari_wait_log "$W/secondary.log" "request denied: the zone has expired" 5 || { tail -20 "$W/secondary.log"; fail "R2-1: no xfer-out line for the refused transfer"; }
    echo "[OK] R2-1: AXFR, IXFR (behind) and IXFR (up to date) of the expired zone: SERVFAIL + EDE 24, no records"
else
    echo "SKIP: R2-1 transfer checks: perl with Digest::SHA is not installed"
fi

# serve-stale yes (default): the same expired zone is still answered, marked stale.
# This secondary's expiry is counted from its own last SOA check, which may be up to REFRESH (2 s) later than the first one's: until it
# expires it answers fresh (NOERROR, no EDE), which is correct, so wait for its expiry before checking (CI flake row 126).
i=0
while :; do
    q "$STALE_PORT" www.sec.test A
    grep -q "^; EDE: 3 " "$W/q.txt" && break
    grep -q "status: NOERROR" "$W/q.txt" && ! grep -q "^; EDE:" "$W/q.txt" || fail "serve-stale: unexpected answer while waiting for its expiry"
    i=$((i + 1))
    kari_poll i 100 || fail "serve-stale: zone did not expire within 20 s of the first secondary's expiry"
    sleep 0.2
done
grep -q "status: NOERROR" "$W/q.txt" && grep -q "flags: qr aa;" "$W/q.txt" &&
    grep -E -q "^www\.sec\.test\.[[:space:]]+60[[:space:]]+IN[[:space:]]+A[[:space:]]+192\.0\.2\.80$" "$W/q.txt" ||
    fail "serve-stale: expired zone not answered from the stale data"
grep -q "^; EDE: 3 (Stale Answer): (Stale Answer (Zone EXPIRED))$" "$W/q.txt" || fail "serve-stale: EDE 3 missing"
echo "[OK] serve-stale (default): expired zone answered from stale data with EDE 3"

# R2-1: while it is served stale it is transferred too, the first message marked with EDE 3
if [ -n "$XFR_CLIENT" ]; then
    R=$(xfr "$STALE_PORT" AXFR)
    case "$R" in *"FIRST=2 LAST=2 "*"RCODE=0 EDE=3") ;; *) fail "R2-1: AXFR of the stale-served zone: '$R'; log: $(tail -5 "$W/stale.log")" ;; esac
    R=$(xfr "$STALE_PORT" IXFR 1)
    case "$R" in *"FIRST=2 LAST=2 "*"RCODE=0 EDE=3") ;; *) fail "R2-1: IXFR of the stale-served zone: '$R'" ;; esac
    echo "[OK] R2-1: the stale-served zone is transferred (AXFR, IXFR) with EDE 3"
fi

echo "[PASS] secondary zone refresh / expiry tests passed"
exit 0
