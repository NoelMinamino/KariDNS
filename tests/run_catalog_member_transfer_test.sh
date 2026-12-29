#!/bin/sh
# run_catalog_member_transfer_test.sh - who may transfer a member of a catalog zone (RFC 9432) from a secondary that has made it.  A member has no zone { }: the allow-transfer of its view, else that of options,
# holds for it, as for a secondary zone { } without a list, and as in BIND 9.20.  An allow-transfer that a KariDNS primary has sent with the member (Extended AXFR) decides first; in 0.7.x only then a member could be transferred.  The primary of this test sends none: its list is in options.
#   1  one table of lists in options and in the view: AXFR of an ordinary secondary zone and of a member, unsigned, with a key of the list and with another one; IXFR over UDP; allow-query.  With named: BIND, the same table
#   2  a member that another view shares (in-view), with in-view-settings owner and view: KariDNS only
#   3  `transport tls` in options: a member goes out over TLS with the key, and not over TCP (SKIP without karidns-tls or the openssl command)
# NAMED: the program to compare with (default: named of the PATH or /usr/local/sbin); not there: SKIP of that part.  About a minute.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
DAG="${DAG:-$ROOT/dag}"
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
PATH="$PATH:/usr/local/sbin"
NAMED="${NAMED:-named}"
[ -x "$KARIDNS" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns dag >/dev/null || exit 1
HAVE_NAMED=0
if command -v "$NAMED" >/dev/null 2>&1; then HAVE_NAMED=1; echo "INFO: $("$NAMED" -v 2>&1 | head -1)"; else echo "SKIP: no named: the comparison with BIND"; fi

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-cmt.XXXXXX")" || exit 1
chmod 755 "$W"; mkdir "$W/k" "$W/b"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && { USER_OPT='user "nobody"; group "nobody";'; chown nobody "$W/k"; }
P=$(kari_port 1 15961)      # the primary
S=$(kari_port 2 15962)      # karidns as the secondary
B=$(kari_port 3 15963)      # named as the secondary
T=$(kari_port 4 15964)      # karidns over TLS
SECRET="ZG90LXRlc3QtdHNpZy1zZWNyZXQtMzItb2N0ZXRzISE="
PPID_=""; SPID=""; BPID=""; FAILS=0; PASSES=0
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
stop_secondaries() {
    [ -z "$SPID" ] || { kari_kill_tree "$SPID"; wait "$SPID" 2>/dev/null; SPID=""; }
    [ -z "$BPID" ] || { kill "$BPID" 2>/dev/null; wait "$BPID" 2>/dev/null; BPID=""; }
}
cleanup() {
    set +e
    stop_secondaries
    kari_kill_tree $PPID_
    [ "$FAILS" -eq 0 ] || for _l in "$W/p.log" "$W/s.log" "$W/b/log"; do echo "--- $_l (tail)"; tail -30 "$_l" 2>/dev/null; done
    rm -rf "${W:?}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
for p in $P $S $B $T; do
    if sockstat -46 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done

KEYS="key \"k1\" { algorithm hmac-sha256; secret \"$SECRET\"; }; key \"k2\" { algorithm hmac-sha256; secret \"$SECRET\"; };"
printf '$TTL 60\n@ IN SOA ns.example. h.example. 1 60 60 86400 60\n@ IN NS invalid.\nversion IN TXT "2"\none.zones IN PTR member.test.\n' > "$W/cat.zone"
printf '$TTL 60\n@ IN SOA ns h 1 60 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.80\n' > "$W/z.zone"      # (5 records in a transfer: the SOA twice)
cat > "$W/p.conf" <<EOC
options { directory "$W"; pid-file "none"; $USER_OPT port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; allow-transfer { any; }; notify no; };
zone "cat.test" { type master; file "$W/cat.zone"; };
zone "member.test" { type master; file "$W/z.zone"; };
zone "plain.test" { type master; file "$W/z.zone"; };
EOC
"$KARIDNS" -f -c "$W/p.conf" > "$W/p.log" 2>&1 &
PPID_=$!
kari_wait_answer "$DAG" "$P" member.test || { fail "the primary does not start"; exit 1; }

ZONES="zone \"cat.test\" { type slave; masters { 127.0.0.1 port $P; }; file \"cat.db\"; }; zone \"plain.test\" { type slave; masters { 127.0.0.1 port $P; }; file \"plain.db\"; };"
CATS="catalog-zones { zone \"cat.test\" default-primaries { 127.0.0.1 port $P; }; };"
start_karidns() { # OPTIONS VIEWS [STATEMENTS]
    rm -rf "${W:?}"/k/* "${W:?}/s.log"      # (the log too: the shell in the background empties it only when it runs, and until then the lines of the server before are read as those of this one)
    echo "$KEYS ${3:-} options { directory \"$W/k\"; pid-file \"none\"; $USER_OPT port $S; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no; $1 }; $2" > "$W/s.conf"
    "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 &
    SPID=$!
}
start_named() { # OPTIONS VIEWS
    rm -rf "${W:?}"/b/*
    echo "$KEYS options { directory \"$W/b\"; pid-file \"$W/b/pid\"; session-keyfile \"$W/b/s\"; listen-on port $B { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; notify no; $1 }; controls { }; $2" > "$W/b.conf"
    "$NAMED" -c "$W/b.conf" -f -L "$W/b/log" > /dev/null 2>&1 &
    BPID=$!
}
ask() { _p=$1; shift; "$DAG" @127.0.0.1 -p "$_p" "$@" +nohexdump +time=5 +tries=1 2>&1; }
rcode() { sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
xfr() { # PORT ZONE [dag options]: yes (the whole zone), no ("Transfer failed": REFUSED), or what came
    _p=$1; _t=$2; shift 2
    _x=$(ask "$_p" "$_t" AXFR "$@"); _n=$(echo "$_x" | grep -v '^;' | grep -c "[[:space:]]IN[[:space:]]")
    case $_n in 5) echo yes ;; 0) echo "$_x" | grep -q "Transfer failed" && echo no || echo "?" ;; *) echo "$_n records" ;; esac
}
up() { # PORT ZONE...: each zone answers
    _q=$1; shift; _i=0
    while kari_poll _i 150 60; do
        _ok=1
        for _z in "$@"; do [ "$(ask "$_q" "www.$_z" A $UPKEY | rcode)" = NOERROR ] || _ok=0; done
        [ $_ok = 1 ] && return 0
        sleep 0.2; _i=$((_i + 1))
    done
    return 1
}
UPKEY=""
K1="-y hmac-sha256:k1:$SECRET"; K2="-y hmac-sha256:k2:$SECRET"
all_of() { # PORT ZONE: a query, AXFR unsigned / with k1 / with k2, IXFR over UDP
    _u=$(ask "$1" "$2" IXFR=1 +notcp)
    case $_u in *"Transfer failed"*) _u=no ;; *"	SOA	"*) _u=SOA ;; *) _u="?" ;; esac
    echo "query $(ask "$1" "www.$2" A | rcode), AXFR $(xfr "$1" "$2")/$(xfr "$1" "$2" $K1)/$(xfr "$1" "$2" $K2), IXFR over UDP $_u"
}

echo "== 1: the lists of options and of the view"
row() { # LABEL OPTIONS VIEW WANT
    start_karidns "$2" "view \"v\" { match-clients { any; }; $3 $CATS $ZONES };"
    [ $HAVE_NAMED = 0 ] || start_named "$2" "view \"v\" { match-clients { any; }; $3 $CATS $ZONES };"
    for _s in "$S karidns $W/s.log" "$B named $W/b/log"; do
        set -- "$1" "$2" "$3" "$4" $_s
        [ "$6" = karidns ] || [ $HAVE_NAMED = 1 ] || continue
        case $4 in
            *"query REFUSED"*)             # (a member that is not there is REFUSED as well: the log says when the zones have come)
                for _z in plain.test member.test; do kari_wait_log "$7" "$( [ "$6" = named ] && echo "zone $_z/IN.*: transferred serial" || echo "Successfully transferred zone $_z")" 30 || fail "$1, $6: no line about the transfer of $_z"; done ;;
            *) up "$5" plain.test member.test || { fail "$1, $6: the zones do not come"; continue; } ;;
        esac
        # an IXFR over UDP is a query for karidns too: allow-query holds for it (docs/karidns.md); for BIND it is not
        _w=$4; case "$6 $4" in "karidns query REFUSED"*) _w="${4% *} no" ;; esac
        for _z in plain.test member.test; do
            _g=$(all_of "$5" $_z)
            [ "$_g" = "$_w" ] && pass "$1, $6, $_z: $_g" || fail "$1, $6, $_z: $_g; not: $_w"
        done
    done
    stop_secondaries
}
NONE="query NOERROR, AXFR no/no/no, IXFR over UDP no"
ALL="query NOERROR, AXFR yes/yes/yes, IXFR over UDP SOA"
row "no list" "" "" "$NONE"
row "options { any; }" "allow-transfer { any; };" "" "$ALL"
row "options { none; }, view { any; }" "allow-transfer { none; };" "allow-transfer { any; };" "$ALL"
row "options { any; }, view { none; }" "allow-transfer { any; };" "allow-transfer { none; };" "$NONE"
row "options { 192.0.2.1; }" "allow-transfer { 192.0.2.1; };" "" "$NONE"
row "options { key k1; }" 'allow-transfer { key "k1"; };' "" "query NOERROR, AXFR no/yes/no, IXFR over UDP no"
row "view { !key k2; any; }" "" 'allow-transfer { !key "k2"; any; };' "query NOERROR, AXFR yes/yes/no, IXFR over UDP SOA"
row "allow-query { none; }, allow-transfer { any; }" "allow-query { none; }; allow-transfer { any; };" "" "query REFUSED, AXFR yes/yes/yes, IXFR over UDP SOA"

echo "== 2: a member that another view shares"
UPKEY=$K2
shared() { # LABEL SETTINGS-OF-THE-STUB OWNER-VIEW'S SHARING-VIEW'S WANT-OWNER WANT-SHARING
    start_karidns "" "view \"v\" { match-clients { !key \"k2\"; any; }; $3 $CATS $ZONES }; view \"w\" { match-clients { any; }; $4 zone \"member.test\" { in-view \"v\"; $2 }; };"
    if up "$S" member.test; then
        _g="$(xfr "$S" member.test)/$(xfr "$S" member.test $K2)"
        [ "$_g" = "$5/$6" ] && pass "$1: through its view $5, through the sharing one $6" || fail "$1: $_g, not $5/$6"
    else fail "$1: the member does not come"; fi
    stop_secondaries
}
shared "in-view-settings owner, the owner's { any; }" "" "allow-transfer { any; };" "allow-transfer { none; };" yes yes
shared "in-view-settings owner, the owner's { none; }" "" "allow-transfer { none; };" "allow-transfer { any; };" no no
shared "in-view-settings view" "in-view-settings view;" "allow-transfer { none; };" "allow-transfer { any; };" no yes
shared "in-view-settings view, a list of the stub" "in-view-settings view; allow-transfer { none; };" "allow-transfer { any; };" "allow-transfer { any; };" yes no
UPKEY=""

echo "== 3: over TLS"
if [ -x "$TLSBIN" ] && command -v openssl >/dev/null 2>&1 &&
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=member.example.test" -addext "subjectAltName=IP:127.0.0.1" -keyout "$W/a.key" -out "$W/a.crt" >/dev/null 2>&1; then
    chmod 600 "$W/a.key"; cp "$TLSBIN" "$W/karidns-tls"; chmod 755 "$W/karidns-tls"
    start_karidns "tls-proxy-path \"$W/karidns-tls\"; listen-on port $T tls m { 127.0.0.1; }; allow-transfer transport tls { key \"k1\"; };" "view \"v\" { match-clients { any; }; $CATS $ZONES };" "tls m { cert-file \"$W/a.crt\"; key-file \"$W/a.key\"; };"
    if up "$S" plain.test member.test; then
        _i=0; while kari_poll _i 100 30; do [ "$(ask "$T" www.member.test A +tls | rcode)" = NOERROR ] && break; sleep 0.2; _i=$((_i + 1)); done
        for _z in plain.test member.test; do
            _g="$(xfr "$T" $_z +tls)/$(xfr "$T" $_z +tls $K1)/$(xfr "$T" $_z +tls $K2)/$(xfr "$S" $_z $K1)"
            [ "$_g" = no/yes/no/no ] && pass "$_z: over TLS with the key only, over TCP not" || fail "$_z: over TLS unsigned/k1/k2, over TCP k1: $_g"
        done
    else fail "over TLS: the zones do not come"; fi
    stop_secondaries
else
    echo "SKIP: no karidns-tls or openssl: a member over TLS"
fi

echo "run_catalog_member_transfer_test: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
