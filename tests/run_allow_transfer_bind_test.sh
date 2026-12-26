#!/bin/sh
# run_allow_transfer_bind_test.sh - `port` and `transport` in front of an allow-transfer list: karicheck conf takes and refuses what named-checkconf of
# BIND 9.20 takes and refuses, with the same words, but for the differences listed in docs/karidns.md ("Port and transport of a transfer").
# SKIP without named-checkconf 9.20 (FreeBSD: package bind920).  The decisions themselves are in tests/test_acl_match.c.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARICHECK="${KARICHECK:-$ROOT/karicheck}"
NCC="${NAMED_CHECKCONF:-named-checkconf}"
[ -x "$KARICHECK" ] || kari_make -C "$ROOT" karicheck >/dev/null || exit 1
case $("$NCC" -v 2>/dev/null) in
    9.20.*) ;;
    *) echo "SKIP: no named-checkconf of BIND 9.20"; exit 0 ;;
esac
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-atb.XXXXXX")" || exit 1
trap 'rm -rf "$W"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
printf '$TTL 300\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' > "$W/z.zone"
KEY='key "k" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; };'
PASS=0; FAILS=0

# both WANT DESC CONFIG [WORDS]: WANT is "ok" or "error" (the same in both), or "ours" (an error of karicheck alone) or "bind" (of BIND alone); WORDS: in both messages
both() {
    printf '%s\n%s\n' "$KEY" "$3" > "$W/c.conf"
    B=$("$NCC" "$W/c.conf" 2>&1); b=$?
    K=$("$KARICHECK" conf "$W/c.conf" 2>&1); k=$?
    case $1 in ok) wb=0 wk=0 ;; error) wb=1 wk=1 ;; ours) wb=0 wk=1 ;; *) wb=1 wk=0 ;; esac
    [ $b -ne 0 ] && b=1; [ $k -ne 0 ] && k=1
    r=OK
    [ "$b$k" = "$wb$wk" ] || r=FAIL
    if [ -n "${4:-}" ]; then
        [ $wb = 0 ] || printf '%s\n' "$B" | grep -qF -- "$4" || r=FAIL
        [ $wk = 0 ] || printf '%s\n' "$K" | grep -qF -- "$4" || r=FAIL
    fi
    if [ $r = OK ]; then PASS=$((PASS + 1)); echo "PASS: $2 ($1)"; return; fi
    FAILS=$((FAILS + 1)); echo "FAIL: $2: expected $1; named-checkconf $b, karicheck $k"
    printf '%s\n' "$B" | head -5 | sed 's/^/    BIND: /'; printf '%s\n' "$K" | grep -v INFO | head -5 | sed 's/^/    ours: /'
}
z() { printf 'zone "z.test" { type primary; file "%s/z.zone"; allow-transfer %s; };' "$W" "$1"; }

for l in zone options view; do      # the same grammar at every level
    lvl() {
        case $l in
            zone) z "$1" ;;
            options) printf 'options { allow-transfer %s; }; zone "z.test" { type primary; file "%s/z.zone"; };' "$1" "$W" ;;
            view) printf 'view "v" { match-clients { any; }; allow-transfer %s; zone "z.test" { type primary; file "%s/z.zone"; }; };' "$1" "$W" ;;
        esac
    }
    both ok "$l: port" "$(lvl 'port 853 { any; }')"
    both ok "$l: port 0" "$(lvl 'port 0 { any; }')"
    both ok "$l: port and transport tcp" "$(lvl 'port 53 transport tcp { any; }')"
    both ok "$l: transport TLS with a key" "$(lvl 'transport TLS { key k; }')"
    both ok "$l: port and transport tls with address and key" "$(lvl 'port 853 transport tls { !{ !192.0.2.0/24; any; }; key k; }')"
    both ok "$l: transport tls, a key beside an address (karicheck warns)" "$(lvl 'transport tls { 192.0.2.1; key k; }')"
    both ok "$l: transport tls, nobody" "$(lvl 'transport tls { none; }')"
    both error "$l: transport in front of port" "$(lvl 'transport tls port 853 { any; }')" "unexpected 'port'"
    both error "$l: transport udp" "$(lvl 'transport udp { any; }')" "'udp' is not a valid transport protocol for zone transfers. Please specify either 'tcp' or 'tls'"
    both error "$l: a port out of range" "$(lvl 'port 65536 { any; }')" "port value '65536' is out of range"
    both error "$l: port without a number" "$(lvl 'port { any; }')"
    both error "$l: a port in quotes" "$(lvl 'port "853" { any; }')"
    both ok "$l: a transport in quotes" "$(lvl 'transport "tcp" { any; }')"
    both error "$l: port with a word" "$(lvl 'port dns { any; }')"
    both error "$l: transport without a name" "$(lvl 'transport { any; }')"
    both error "$l: port twice" "$(lvl 'port 53 port 54 { any; }')"
    both error "$l: no list" "$(lvl 'port 53')"
    # the differences
    both bind "$l: port 65535 is a port (BIND says out of range)" "$(lvl 'port 65535 { any; }')" "port value '65535' is out of range"
    both ours "$l: transport tls, addresses alone (RFC 9103 7.5)" "$(lvl 'transport tls { any; }')" "neither a TSIG nor a certificate"
done
# a list for nobody (or with a key) gets no warning that nobody can transfer with it
for t in 'transport tls { none; }' 'port 5300 { }' 'transport tls { !{ any; }; none; }'; do
    z "$t" > "$W/c.conf"
    if "$KARICHECK" conf "$W/c.conf" 2>&1 | grep -q "nobody can transfer"; then FAILS=$((FAILS + 1)); echo "FAIL: allow-transfer $t: a warning for a list that allows nobody"
    else PASS=$((PASS + 1)); echo "PASS: allow-transfer $t: nothing to say"; fi
done
z 'port 5300 { any; }' > "$W/c.conf"
"$KARICHECK" conf "$W/c.conf" 2>&1 | grep -q "nobody can transfer" && { PASS=$((PASS + 1)); echo "PASS: ... and one for a list that does"; } || { FAILS=$((FAILS + 1)); echo "FAIL: allow-transfer port 5300 { any; }: no warning"; }
both error "allow-query has no port" "$(z '{ none; }; allow-query port 53 { any; }')"
both error "allow-update has no transport" "$(z '{ none; }; allow-update transport tcp { any; }')"
for l in allow-transfer allow-update; do
    both error "$l twice in a zone" "zone \"z.test\" { type primary; file \"$W/z.zone\"; $l { none; }; $l { 192.0.2.1; }; };"
    both error "$l twice in options" "options { $l { none; }; $l { 192.0.2.1; }; };"
    both error "$l twice in a view" "view \"v\" { match-clients { any; }; $l { none; }; $l { 192.0.2.1; }; };"
done
both error "allow-notify has no port" "options { allow-notify port 53 { any; }; };"

echo "$PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
