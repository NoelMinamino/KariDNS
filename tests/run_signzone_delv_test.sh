#!/bin/sh
# run_signzone_delv_test.sh - zones signed by karidns-signzone, served by karidns and validated by delv (BIND 9.20), the end-to-end oracle.
#
# One server holds one zone per case, each signed by karidns-signzone with its own keys and algorithm and a chain (NSEC, NSEC3, NSEC3 with salt, opt-out):
# the KSK is the trust anchor of delv, and the answers that the signer has to make provable are asked for with DO=1: the DNSKEY RRset, a positive answer, the
# NXDOMAIN proof, NODATA, a wildcard expansion, the DS of a secure delegation, the missing DS of an insecure one (the Opt-Out proof), a CNAME.  Each must
# be "fully validated".  The zones are also read back by the signer's own verifier and by dnssec-verify when it is there.
#
# Algorithms 8, 13, 14, 15 and 16 are checked (BIND 9.20 has no algorithm 18); the matrix is the algorithm with NSEC, and algorithm 13 / 15 with the NSEC3
# forms.  SKIP (exit 0) without delv or a built karidns / karidns-signzone; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the missing delv a failure (CI on FreeBSD).
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
SZ=${SIGNZONE:-$ROOT/karidns-signzone}
BIN=${KARIDNS:-$ROOT/karidns}
DAG="$ROOT/dag"

echo "=== karidns-signzone: zones served by karidns, validated by delv ==="
command -v delv >/dev/null 2>&1 || { [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && { echo "[FAIL] delv is not installed (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; }; echo "[SKIP] delv is not installed"; exit 0; }
[ -x "$SZ" ] || { echo "[SKIP] $SZ is not built"; exit 0; }
[ -x "$BIN" ] || { echo "[SKIP] $BIN is not built"; exit 0; }
[ -x "$DAG" ] || { echo "[SKIP] $DAG is not built"; exit 0; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac

PORT=$(kari_port 0 15561)
W=$(mktemp -d "${TMPDIR:-/tmp}/karidns-signzone-delv.XXXXXX")
chmod 755 "$W"
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT='user "nobody"; group "nobody";'
SERVER_PID=""
PASS=0
FAIL=0
cleanup() {
    set +e
    kari_kill_tree "$SERVER_PID"
    kari_kill_conf "$W/k.conf"
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
ok() { PASS=$((PASS + 1)); echo "[PASS] $*"; }
bad() { FAIL=$((FAIL + 1)); echo "[FAIL] $*"; }

NOW=$(perl -e 'print time')
CASES="8:nsec 13:nsec 14:nsec 15:nsec 16:nsec 13:nsec3 13:nsec3salt 15:optout 8:optout"
: > "$W/zones.conf"
for c in $CASES; do
    alg=${c%%:*}; chain=${c#*:}
    z="a$alg-$chain.test"
    mkdir "$W/$z.k"
    ksk=$("$SZ" keygen -a $alg --ksk --dir "$W/$z.k" "$z" 2>/dev/null)
    zsk=$("$SZ" keygen -a $alg --dir "$W/$z.k" "$z" 2>/dev/null)
    cat > "$W/$z.in" <<EOF
\$ORIGIN $z.
\$TTL 300
@ IN SOA ns1 hostmaster 1 3600 600 86400 60
@ IN NS ns1
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
www IN AAAA 2001:db8::10
alias IN CNAME www
*.w IN A 192.0.2.20
b.c.d IN TXT "ent"
sec IN NS ns.other.net.
sec IN DS 12345 8 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
insec IN NS ns.insec
ns.insec IN A 192.0.2.50
EOF
    case $chain in
        nsec) copt="--nsec" ;;
        nsec3) copt="--nsec3" ;;
        nsec3salt) copt="--nsec3 --salt AABBCC --iterations 3" ;;
        optout) copt="--nsec3 --opt-out" ;;
    esac
    { grep -v '^;' "$W/$z.k/$ksk.key"; grep -v '^;' "$W/$z.k/$zsk.key"; } | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' >> "$W/$z.in"        # the DNSKEY RRset is the input's (BIND)
    # shellcheck disable=SC2086
    "$SZ" sign --quiet $copt --mode split --key "$W/$z.k/$ksk.private" --key "$W/$z.k/$zsk.private" --now $NOW "$z" "$W/$z.in" "$W/$z.signed" 2>"$W/$z.err" ||
        { bad "$z: karidns-signzone failed: $(head -3 "$W/$z.err")"; continue; }
    awk '$3 == "IN" && $4 == "DNSKEY" && $5 == 257 { printf "trust-anchors { \"'"$z"'.\" static-key %s %s %s \"", $5, $6, $7; for (i = 8; i <= NF; i++) printf "%s", $i; print "\"; };" }' \
        "$W/$z.signed" > "$W/$z.anchor"
    [ -s "$W/$z.anchor" ] || { bad "$z: no DNSKEY line for the trust anchor"; continue; }
    echo "zone \"$z\" { type master; file \"$W/$z.signed\"; };" >> "$W/zones.conf"
    if command -v dnssec-verify >/dev/null 2>&1 && [ "$chain" = nsec ]; then
        if dnssec-verify -x -o "$z" "$W/$z.signed" >/dev/null 2>&1; then ok "$z: dnssec-verify accepts the zone"; else bad "$z: dnssec-verify rejects the zone"; fi
    fi
done
chmod 644 "$W"/*.signed
[ -s "$W/zones.conf" ] || { echo "[FAIL] no zone"; exit 1; }
{ echo "options { port $PORT; bind-address { 127.0.0.1; }; pid-file \"none\"; $USER_OPT };"; cat "$W/zones.conf"; } > "$W/k.conf"
"$BIN" -f "$W/k.conf" > "$W/server.log" 2>&1 &
SERVER_PID=$!
first=$(echo "$CASES" | awk '{ split($1, a, ":"); print "a" a[1] "-" a[2] ".test" }')
i=0
until "$DAG" "$first" SOA @127.0.0.1 -p $PORT +short +nohexdump +tries=1 +time=1 2>/dev/null | grep -q hostmaster; do
    i=$((i + 1)); [ $i -le 60 ] || { tail -n 30 "$W/server.log"; bad "karidns did not start"; exit 1; }
    sleep 0.25
done

# q ZONE "NAME TYPE" WANT: delv with the KSK of the zone as trust anchor says WANT (a regular expression on its output)
q() {
    z=$1; shift; want=$1; shift
    # shellcheck disable=SC2086
    out=$(delv @127.0.0.1 -p $PORT -a "$W/$z.anchor" +root="$z". "$@" 2>&1) || true
    if printf '%s\n' "$out" | grep -E -q "$want"; then ok "$z: $*: validated"
    else bad "$z: $*: $(printf '%s\n' "$out" | grep -v '^$' | head -4 | tr '\n' ' ' | cut -c1-240)"; fi
}
for c in $CASES; do
    alg=${c%%:*}; chain=${c#*:}
    z="a$alg-$chain.test"
    [ -s "$W/$z.anchor" ] || continue
    q $z '; fully validated' www.$z A
    q $z '; fully validated' $z DNSKEY
    q $z '; fully validated' www.$z AAAA
    q $z 'negative response, fully validated' nx.$z A
    q $z 'negative response, fully validated' www.$z TXT
    q $z 'negative response, fully validated' c.d.$z A
    # RFC 5155 section 8.8 / 9.4: under Opt-Out the NSEC3 that covers the next closer name may have the flag, and a validator then takes a wildcard answer as insecure ("unsigned answer"), not as bogus
    if [ "$chain" = optout ]; then q $z '; (fully validated|unsigned answer)' foo.w.$z A; else q $z '; fully validated' foo.w.$z A; fi
    q $z 'negative response, fully validated' foo.w.$z TXT
    q $z '; fully validated' alias.$z A
    q $z '; fully validated' sec.$z DS
    q $z 'negative response, fully validated' insec.$z DS
done
echo "=== signzone delv: $PASS passed, $FAIL failed ==="
[ $FAIL -eq 0 ]
