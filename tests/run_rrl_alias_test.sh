#!/bin/sh
# run_rrl_alias_test.sh - what rate-limit counts an answer for that begins with a DNAME or a CNAME (real karidns; compared with named 9.20 when it is installed).
#
# BIND asks the limiter once, at the first RRset of the answer (lib/ns/query.c query_checkrrl()), as a response (responses-per-second), wherever the chain ends: for the owner of a DNAME, for
# "*.<zone>" when a wildcard made it, else for the QNAME.  Any number of names below a DNAME get an answer, so a limit for each QNAME would be none.
# Forty questions at once, a new name each, with one of the five limits set to 2 and the others to 0 (none): which limit holds for the answer is which kind it is counted as, and that it holds is
# that the forty share an account.  The same for the ones with one name of their own each that are not limited.  At last what `slip` lets through.
# SKIP without karidns or perl; the comparison without named 9.20 (KARIDNS_REQUIRE_BIND_ORACLE=1: FAIL).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-./karidns}
[ -x "$KARIDNS" ] && [ -x ./dag ] || { echo "SKIP: karidns or dag is not built"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
NAMED=""
for n in named /usr/local/sbin/named /usr/sbin/named; do
    if command -v "$n" > /dev/null 2>&1 && "$n" -v 2>/dev/null | grep -q '^BIND 9\.20\.'; then NAMED=$(command -v "$n"); break; fi
done
if [ "${KARIDNS_REQUIRE_BIND_ORACLE:-0}" = 1 ] && [ -z "$NAMED" ]; then echo "FAIL: KARIDNS_REQUIRE_BIND_ORACLE=1 and named 9.20 is not installed"; exit 1; fi

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_rrla.XXXXXX") || exit 1
chmod 755 "$T"
PIDS=""
stop_all() { for p in $PIDS; do kari_kill_tree "$p"; done; PIDS=""; }
cleanup() { stop_all; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
BPORT=$(kari_port 1 $((PORT + 1)))
USER_OPT=""
[ "$(id -u)" = 0 ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
long=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
t90=012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789
{ echo '$TTL 300
@ IN SOA ns1 hostmaster 1 3600 600 86400 60
@ IN NS ns1
ns1 A 192.0.2.1
host A 192.0.2.9
*.all A 192.0.2.7
dn DNAME all
dcase DNAME all
dcache DNAME all
dout DNAME absent.example.
del NS ns.del
ns.del A 192.0.2.2
ddel DNAME del
empty TXT "x"
dnx DNAME empty
*.nod TXT "x"
dnod DNAME nod
dself DNAME x.dself'
  echo "dlong DNAME $long.$long.dlong"
  for i in 1 2 3 4 5 6; do echo "*.big TXT \"$i$t90\""; done
  echo 'dbig DNAME big
dtwo DNAME dtwob
dtwob DNAME all
dwc DNAME wcn
*.wcn CNAME host
*.wcdn CNAME q.dn2
dn2 DNAME all
dn3 DNAME all
*.wcnx CNAME nosuch
*.wcc CNAME host
*.wcc2 A 192.0.2.8'
  i=0; while [ $i -lt 40 ]; do i=$((i + 1)); echo "cd$i CNAME x$i.dn3"; echo "cx$i CNAME nosuch$i"; echo "cw$i CNAME x$i.wcc2"; echo "cl$i CNAME cl$i"; done; } > "$T/a.zone"
if command -v dnssec-signzone > /dev/null 2>&1 && (cd "$T" && cp a.zone a.plain && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK a.test > /dev/null 2>&1 && dnssec-keygen -q -a ECDSAP256SHA256 a.test > /dev/null 2>&1 &&
    cat Ka.test.*.key >> a.zone && dnssec-signzone -q -o a.test -f a.signed a.zone > sign.log 2>&1); then mv "$T/a.signed" "$T/a.zone"
else echo "  (the zone is not signed: no dnssec-keygen / dnssec-signzone)"; [ -f "$T/a.plain" ] && cp "$T/a.plain" "$T/a.zone"; fi
chmod 644 "$T/a.zone"

# the kind it is counted as (`none`: each name has an account of its own), the question, its type and options (tests/rrl_names_probe.pl), what it is  (The ones of a wildcard share an account for each type.)
cat > "$T/cases" <<'EOF'
responses x%d.dn A - a DNAME
responses x%d.dn DS do a DNAME with DO
responses x%d.%cdcase A - the owner of the DNAME in upper and lower case
responses x%d.dcache A - a DNAME, from the response cache
responses x%d.dout A - a DNAME out of the zone
responses x%d.ddel A - a DNAME into a delegation
responses x%d.dnx A - a DNAME to a name that does not exist
responses x%d.dnx TXT do the same with DO
responses x%d.dnod A - a DNAME to a name without the type
responses x%d.dself A - a DNAME below itself, a loop
responses x%d.dself TXT do the same with DO
responses x%d.dlong A - YXDOMAIN
responses x%d.dtwo A - two DNAMEs
responses x%d.dwc A - a DNAME, then a wildcard CNAME
responses x%d.dbig TXT do,size=512 a DNAME in an answer that is cut
responses x%d.wcdn NS - a wildcard CNAME, then a DNAME
responses x%d.wcnx DS - a wildcard CNAME to a name that does not exist
responses x%d.wcc TXT - a wildcard CNAME
none cd%d A - a CNAME, then a DNAME
none cx%d A - a CNAME to a name that does not exist
none cw%d A - a CNAME, then a wildcard
none cl%d A - a CNAME to itself
responses x%d.all A - a wildcard
nodata x%d.all TXT - a wildcard without the type
responses host A - one name
nodata host TXT - one name without the type
responses dn DNAME - the DNAME itself
referrals x%d.del A - a delegation
nxdomains x%d.ns1 A - names that do not exist
errors x%d.nozone.example. A - a name of no zone here
EOF
start() {         # start RATE-LIMIT-STATEMENTS
    if [ -n "$NAMED" ]; then
        { echo "options { directory \"$T\"; listen-on port $BPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile none; recursion no; notify no; dnssec-validation no; rate-limit { $1 }; };"
          echo "controls { };"; echo "zone \"a.test\" { type primary; file \"$T/a.zone\"; };"; } > "$T/named.conf"
        : > "$T/named.log"
        "$NAMED" -g -n 1 -c "$T/named.conf" > "$T/named.log" 2>&1 &
        PIDS="$PIDS $!"
        kari_wait_log "$T/named.log" "all zones loaded" 15 || { fail "named did not start"; tail -5 "$T/named.log"; }
    fi
    { echo "options { pid-file \"none\"; $USER_OPT listen-on { 127.0.0.1; }; port $PORT; rate-limit { $1 }; };"; echo "zone \"a.test\" { type master; file \"$T/a.zone\"; };"; } > "$T/k.conf"
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    PIDS="$PIDS $!"
    i=0; while kari_poll i 100 && ! ./dag @127.0.0.1 -p "$PORT" +tcp +norec +short +time=1 +tries=1 host.a.test A 2>/dev/null | grep -q '^[0-9]'; do sleep 0.1; i=$((i + 1)); done
    perl tests/rrl_names_probe.pl "$PORT" 40 x%d.dcache.a.test A tcp | grep -q '^answered 40 ' || { fail "the server does not answer"; tail -20 "$T/srv.log"; }
}
probe() { case $2 in *.) _n=${2%.} ;; *) _n=$2.a.test ;; esac; perl tests/rrl_names_probe.pl "$1" 40 "$_n" "$3" $(echo "$4" | tr ',-' '  '); }

SERVERS="karidns:$PORT"; [ -n "$NAMED" ] && SERVERS="$SERVERS named:$BPORT" || echo "  (named 9.20 is not installed: not compared)"
for r in responses nodata nxdomains referrals errors; do
    echo "== $r-per-second 2, no other limit"
    l="window 1; slip 0;"; for k in responses nodata nxdomains referrals errors; do v=0; [ $k = $r ] && v=2; l="$l $k-per-second $v;"; done
    start "$l"
    bad=0; n=0
    while read -r kind name type opt text; do
        # (2 at once, and what a slow host earns in the meantime)
        for s in $SERVERS; do
            got=$(probe "${s#*:}" "$name" "$type" "$opt" < /dev/null | awk '{ print $2 }'); n=$((n + 1))
            if [ "$kind" = $r ]; then [ "$got" -ge 1 ] && [ "$got" -le 12 ]; else [ "$got" -ge 36 ]; fi || { fail "$text ($name $type): ${s%:*} answers $got of 40"; bad=1; }
        done
    done < "$T/cases"
    [ $bad = 0 ] && pass "$(grep -c "^$r " "$T/cases") of $(grep -c . "$T/cases") kinds of answers are limited, $n probes"
    stop_all
done
echo "== slip 2"
start "window 1; slip 2; responses-per-second 2; nodata-per-second 0; nxdomains-per-second 0; referrals-per-second 0; errors-per-second 0;"
for c in "x%d.dn A -" "x%d.dnx A do" "x%d.dself A -" "x%d.dlong A -"; do
    set -- $c
    for s in $SERVERS; do
        got=$(probe "${s#*:}" "$1" "$2" "$3"); tc=${got##* }
        [ "$tc" -ge 13 ] && [ "$tc" -le 20 ] && pass "$1: ${s%:*}: $got" || fail "$1: ${s%:*}: $got"
    done
done
stop_all

echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
