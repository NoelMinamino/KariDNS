#!/bin/sh
# run_cds_consistency_test.sh - the CDS / CDNSKEY consistency rule of BIND 9.20 (dns_zone_cdscheck(), lib/dns/zone.c) on every path that loads
# a primary zone.
#
# BIND refuses to load a primary zone (named-checkzone, named: "CDS/CDNSKEY consistency checks failed") when a CDS or CDNSKEY record at the
# apex has an algorithm that no DNSKEY record of the apex has, or when the delete signal of RFC 8078 section 4 ("CDS 0 0 0 00", "CDNSKEY 0 3
# 0 AA==") is not alone in its RRset; the key tag, digest and key are not compared, a CDS below the apex is not looked at, a secondary's file
# is not checked, and an UPDATE is checked only in a zone BIND signs itself (lib/ns/update.c), which KariDNS never does.
#   1. karicheck zone: the exit status of named-checkzone 9.20.31 for each case (measured; compared with named-checkzone when it is installed)
#   2. karidns-zone import into SQLite3 refuses a zone that breaks the rule (the zone checks); karidns-dbloader --dump refuses the zone of the
#      database (the reader), with SQLite3 and, when PostgreSQL is reachable (tests/db/pg_lib.sh), with PostgreSQL
#   3. karidns: a primary zone file that breaks the rule is not loaded ("not loaded from"), a reload of such a file keeps the version in
#      service, a secondary's file is loaded
# Runs as any user.  Parts 2 SKIP without the binaries or the sqlite3 command line tool.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
. "$ROOT/tests/lib_proc.sh"
KARIDNS=${KARIDNS:-./karidns}
KARICHECK=${KARICHECK:-./karicheck}
for b in "$KARICHECK" "$KARIDNS" ./dag; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_cds.XXXXXX") || exit 1
chmod 755 "$T"
SV=""
cleanup() {
    if [ -n "$SV" ]; then
        kill -TERM "$SV" 2>/dev/null
        i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        kill -KILL "$SV" 2>/dev/null
    fi
    if command -v pg_cleanup >/dev/null 2>&1; then pg_cleanup; fi
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
USER_OPT=""   # (karidns run by root drops to a user: the zone files are readable by all)
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }

K1='@ DNSKEY 256 3 13 6l3ISPFdmqu3H4cZ/PBeuB/lkLq2Jo1eonvx67UL+FKFPqQjB5T1XTZD uQJrC4t8eC7CbK9aw34ULvdLhnTi1w=='
K2='@ DNSKEY 257 3 13 8lE8BOM1qqGZ1DuTULKbeCj7PaztBr5/E6dO1tP6TDA8OqhS9UOAWwOG yLb4UUCsoV99SvqtOwT2errgEoxQUQ=='
CDS13='@ CDS 16616 13 2 CFAD3B8EE0C895A2A06BCC9D4336CE9D3B61FCA9B3470E365EC85C9A1CA94C97'
CDS13TAG='@ CDS 1234 13 2 0000000000000000000000000000000000000000000000000000000000000000'
CDS8='@ CDS 1234 8 2 CFAD3B8EE0C895A2A06BCC9D4336CE9D3B61FCA9B3470E365EC85C9A1CA94C97'
CDSDEL='@ CDS 0 0 0 00'
CDSALG0='@ CDS 0 0 0 0000'
CDN13='@ CDNSKEY 257 3 13 AAAABOM1qqGZ1DuTULKbeCj7PaztBr5/E6dO1tP6TDA8OqhS9UOAWwOG yLb4UUCsoV99SvqtOwT2errgEoxQUQ=='
CDN8='@ CDNSKEY 257 3 8 AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk='
CDNDEL='@ CDNSKEY 0 3 0 AA=='
SUB='sub CDS 1234 8 2 CFAD3B8EE0C895A2A06BCC9D4336CE9D3B61FCA9B3470E365EC85C9A1CA94C97'
mkzone() { # mkzone FILE ORIGIN SERIAL LINE...
    _f=$1; _o=$2; _s=$3; shift 3
    { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 900 604800 300\n@ NS ns1\nns1 A 192.0.2.1\n' "$_o" "$_s"
      for _l in "$@"; do printf '%s\n' "$_l"; done; } > "$_f"
}

echo "=== 1. karicheck zone (named-checkzone 9.20.31) ==="
HAVE_NCZ=0
command -v named-checkzone >/dev/null 2>&1 && named-checkzone -v 2>/dev/null | grep -q '^9\.20\.' && HAVE_NCZ=1
case_() { # case_ NAME WANT LINE...
    _n=$1; _w=$2; shift 2
    mkzone "$T/c_$_n.zone" cd.test 1 "$@"
    "$KARICHECK" zone cd.test "$T/c_$_n.zone" > "$T/out" 2>&1; _rc=$?
    if [ "$_rc" = "$_w" ] && { [ "$_w" = 0 ] || grep -q 'CDS/CDNSKEY consistency checks failed' "$T/out"; }; then pass "$_n: exit $_rc"
    else fail "$_n: exit $_rc, want $_w"; sed 's/^/    | /' "$T/out"; fi
    if [ $HAVE_NCZ = 1 ]; then
        named-checkzone cd.test "$T/c_$_n.zone" > "$T/ncz" 2>&1; _b=$?
        [ "$_b" = "$_w" ] && pass "$_n: named-checkzone exits $_b too" || { fail "$_n: named-checkzone exits $_b"; sed 's/^/    | /' "$T/ncz"; }
    fi
}
case_ cds_of_the_key        0 "$K1" "$K2" "$CDS13"
case_ cds_other_tag         0 "$K1" "$K2" "$CDS13TAG"
case_ cds_alg_without_key   1 "$K1" "$K2" "$CDS8"
case_ cds_13_and_8          1 "$K1" "$CDS13" "$CDS8"
case_ cds_no_dnskey         1 "$CDS13"
case_ cds_delete            0 "$K1" "$K2" "$CDSDEL"
case_ cds_delete_no_dnskey  0 "$CDSDEL"
case_ cds_delete_and_other  1 "$K1" "$K2" "$CDSDEL" "$CDS13"
case_ cds_0_0_0_0000        1 "$K1" "$K2" "$CDSALG0"
case_ cdnskey_other_key     0 "$K1" "$K2" "$CDN13"
case_ cdnskey_alg_no_key    1 "$K1" "$K2" "$CDN8"
case_ cdnskey_no_dnskey     1 "$CDN13"
case_ cdnskey_delete        0 "$K1" "$CDNDEL"
case_ cdnskey_delete_other  1 "$K1" "$CDNDEL" "$CDN13"
case_ cds_below_apex        0 "$K1" "$K2" "$SUB"
case_ cds_delete_cdnskey    0 "$K1" "$K2" "$CDSDEL" "$CDN13"
[ $HAVE_NCZ = 1 ] || echo "  (named-checkzone 9.20 not installed: the measured exit statuses only)"

echo "=== 2. database: karidns-zone import, karidns-dbloader --dump ==="
mkzone "$T/good.zone" good.test 1 "$K1" "$K2" "$CDS13" "$CDN13"
mkzone "$T/bad.zone" bad.test 1 "$K1" "$K2" "$CDS8"
mkzone "$T/del.zone" del.test 1 "$K1" "$CDNDEL" "$CDN13"
LOADER=$ROOT/karidns-dbloader
if [ ! -x ./karidns-zone ] || [ ! -x "$LOADER" ] || [ ! -x ./tests/db/zone2sql ] || ! command -v sqlite3 >/dev/null 2>&1 ||
   ! "$LOADER" --drivers | grep -qx sqlite3; then
    echo "SKIP (part 2): karidns-zone, karidns-dbloader with SQLite3, tests/db/zone2sql or the sqlite3 tool is missing"
else
    sqlite3 "$T/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null && sqlite3 "$T/z.db" < db/karidns_ext.sqlite3.sql
    ./karidns-zone import --no-config --sqlite3 "$T/z.db" good.test "$T/good.zone" > "$T/kz" 2>&1 && pass "karidns-zone imports good.test" ||
        { fail "karidns-zone import good.test"; sed 's/^/    | /' "$T/kz"; }
    for z in bad del; do
        if ./karidns-zone import --no-config --sqlite3 "$T/z.db" $z.test "$T/$z.zone" > "$T/kz" 2>&1; then fail "karidns-zone imported $z.test"
        elif grep -q 'CDS/CDNSKEY consistency checks failed' "$T/kz"; then pass "karidns-zone refuses $z.test (the zone checks)"
        else fail "karidns-zone refused $z.test for another reason"; sed 's/^/    | /' "$T/kz"; fi
    done
    # the rows written without the checks (as an editor of the database may): the loader's reader refuses the zone
    for z in bad del; do ./tests/db/zone2sql --dialect sqlite3 "$T/$z.zone" | sqlite3 "$T/z.db"; done
    dump_check() { # dump_check WHAT LOG
        grep -q "bad.test.*CDS/CDNSKEY consistency checks failed.*algorithm 8" "$2" && pass "$1: bad.test refused by the reader" ||
            { fail "$1: bad.test not refused"; sed 's/^/    | /' "$2" | tail -20; }
        grep -q "del.test.*CDS/CDNSKEY consistency checks failed.*delete signal" "$2" && pass "$1: del.test refused by the reader" ||
            { fail "$1: del.test not refused"; sed 's/^/    | /' "$2" | tail -20; }
        grep -q "good.test.*CDS/CDNSKEY" "$2" && fail "$1: good.test refused" || pass "$1: good.test accepted"
    }
    "$LOADER" --dump "$T/sq.kdb" --driver sqlite3 --database-file "$T/z.db" 2> "$T/sq.err"
    dump_check "SQLite3" "$T/sq.err"
    if "$LOADER" --drivers | grep -qx postgresql; then
        . "$ROOT/tests/db/pg_lib.sh"
        if pg_setup cds; then
            pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null
            for z in good bad del; do ./tests/db/zone2sql --dialect pgsql "$T/$z.zone" > "$T/$z.sql" && pf "$T/$z.sql" > /dev/null; done
            pg_conninfo_file "$T/ci"
            mkdir -p "$T/pgout" && chmod 777 "$T/pgout"   # (as_pg runs the loader as the user of the cluster: it writes its image there)
            as_pg "$PGLOADER" --dump "$T/pgout/pg.kdb" --driver postgresql --conninfo-file "$T/ci" 2> "$T/pg.err"
            dump_check "PostgreSQL" "$T/pg.err"
        fi
    else
        echo "SKIP (PostgreSQL): karidns-dbloader has no PostgreSQL driver"
    fi
fi

echo "=== 3. karidns: primary zone files, a reload, a secondary's file ==="
PORT=$(kari_port 0 $((22000 + $$ % 20000)))
mkzone "$T/p_good.zone" pgood.test 1 "$K1" "$K2" "$CDS13"
mkzone "$T/p_bad.zone" pbad.test 1 "$K1" "$K2" "$CDS8"
mkzone "$T/p_del.zone" pdel.test 1 "$K1" "$K2" "$CDSDEL" "$CDS13"
mkzone "$T/s_bad.zone" sbad.test 7 "$K1" "$K2" "$CDS8"
cat > "$T/k.conf" <<EOF
options { listen-on { 127.0.0.1; }; port $PORT; pid-file "none"; $USER_OPT };
zone "pgood.test" { type primary; file "$T/p_good.zone"; };
zone "pbad.test" { type primary; file "$T/p_bad.zone"; };
zone "pdel.test" { type primary; file "$T/p_del.zone"; };
zone "sbad.test" { type secondary; file "$T/s_bad.zone"; masters { 127.0.0.1 port 9; }; };
EOF
"$KARIDNS" -c "$T/k.conf" -f > "$T/k.log" 2>&1 & SV=$!
soa() { ./dag @127.0.0.1 -p "$PORT" "$1" SOA +short +time=${2:-10} +tries=1 2>/dev/null | awk '{print $3}'; }
kari_wait_port "$PORT" 10 || true
i=0; while kari_poll i 300 && [ "$(soa pgood.test 1)" != 1 ]; do sleep 0.1; i=$((i + 1)); done
kari_wait_log "$T/k.log" "pdel.test.' not loaded" 10 || true
[ "$(soa pgood.test)" = 1 ] && pass "pgood.test is served" || { fail "pgood.test is not served"; tail -20 "$T/k.log"; }
grep -q "zone 'pbad.test.' not loaded from.*CDS/CDNSKEY consistency checks failed.*algorithm 8" "$T/k.log" && pass "pbad.test is not loaded (logged)" ||
    { fail "pbad.test: no refusal logged"; tail -20 "$T/k.log"; }
grep -q "zone 'pdel.test.' not loaded from.*CDS/CDNSKEY consistency checks failed.*delete signal" "$T/k.log" && pass "pdel.test is not loaded (logged)" ||
    { fail "pdel.test: no refusal logged"; tail -20 "$T/k.log"; }
[ -z "$(soa pbad.test)" ] && pass "pbad.test has no SOA to give" || fail "pbad.test answers with a SOA"
[ "$(soa sbad.test)" = 7 ] && pass "a secondary's file is not checked (served)" || { fail "sbad.test from its file is not served"; tail -20 "$T/k.log"; }
# a reload with a file that breaks the rule keeps the version in service
mkzone "$T/p_good.zone" pgood.test 2 "$K1" "$CDN8"
kill -HUP "$SV"
kari_wait_log "$T/k.log" "zone 'pgood.test.' not loaded from.*CDNSKEY record" 10 && pass "the reload of pgood.test is refused (logged)" ||
    { fail "the reload of pgood.test: no refusal logged"; tail -20 "$T/k.log"; }
[ "$(soa pgood.test)" = 1 ] && pass "pgood.test keeps serial 1" || fail "pgood.test does not keep serial 1"

echo "passed=$PASS failed=$FAILS"
[ "$FAILS" -eq 0 ] || exit 1
echo "PASS: CDS / CDNSKEY consistency as BIND 9.20"
