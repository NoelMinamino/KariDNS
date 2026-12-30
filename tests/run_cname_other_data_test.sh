#!/bin/sh
# run_cname_other_data_test.sh - a zone with a CNAME beside other data is refused, from every source (0.8; RFC 1034 3.6.2, RFC 2181 10.1; as BIND 9.20.32, measured with a real named).
#
#   F  zone files: at the start SERVFAIL for the whole zone (no other zone is touched), the log names the file, the line, the name and the type; on a reload the version before stays; RRSIG and NSEC may stand
#      beside a CNAME; tinydns data: a CNAME and an A for two locations are a good zone, one of them for everybody is not; karicheck says the same
#   S  a secondary (tests/mock_xfr_notify.pl, mode cname): never loaded: no answer (not-ready-answer drop); with a good version an IXFR and an AXFR that bring one leave it, also over a restart (the copy in the zone store); the next good one is taken
#   D  database zones, SQLite3 and PostgreSQL, without the zone store and with it (root; PostgreSQL where there is one): refused with the reason in the log and in `karictl dbstatus`; a change to such data leaves the
#      version before in service
# Before 0.8 such a zone was loaded and answered with the CNAME and the other data.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-./karidns}; KARICHECK=${KARICHECK:-./karicheck}; LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" "$KARICHECK" ./dag ./karictl; do [ -x "$b" ] || kari_make -C "$ROOT" karidns karicheck dag karictl > /dev/null || exit 1; done
command -v perl > /dev/null 2>&1 || { echo "SKIP: perl not found"; exit 0; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_cname.XXXXXX") || exit 1
chmod 755 "$T"; mkdir "$T/z" "$T/st" "$T/db"
P=$(kari_port 0 $((21000 + $$ % 15000))); PM=$(kari_port 1 $((37000 + $$ % 8000)))
SRV=""; MOCK=""; PGON=""
stop() { [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null; i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null; SRV=""; }
cleanup() { stop; [ -n "$MOCK" ] && kill "$MOCK" 2>/dev/null; [ -n "$PGON" ] && pg_cleanup; if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: got '$2', want '$3'"; }
LOG="$T/s.log"
# ask NAME TYPE: the rcode and the answer, "NOERROR CNAME good.x. A 192.0.2.9"
ask() { ./dag @127.0.0.1 -p "$P" "$1" "$2" +noauthority +noadditional +nohexdump +time=${3:-5} +tries=2 2>/dev/null | awk '/status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); s = $0 } /^[^;].*[ \t]IN[ \t]/ { a = a " " $4 " " $5 } END { print s a }'; }
axfr() { ./dag @127.0.0.1 -p "$P" "$1" AXFR +nohexdump 2>/dev/null | grep -c '[[:space:]]SOA[[:space:]]'; }      # 0: refused
wait_ask() { i=0; while kari_poll i 200; do [ "$(ask "$1" "$2" 1)" = "$3" ] && return 0; sleep 0.1; i=$((i + 1)); done; echo "         (last: $(ask "$1" "$2"))"; return 1; }
said() { grep -qE "$1" "$LOG" && pass "$2" || { fail "$2"; grep -iE "cname|not loaded|not installed|reject" "$LOG" | tail -4 | cut -c1-300 | sed 's/^/         /'; }; }
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
printf 'socket "%s/ctl.sock";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T" "$SECRET" > "$T/karictl.conf"; chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
CTL="control-channel { socket \"$T/ctl.sock\"; secret \"$SECRET\"; };"
USR=""; [ "$(id -u)" = 0 ] && { USR='user "nobody"; group "nobody";'; chown nobody "$T/st" "$T/db"; }
start() { : > "$LOG"; "$KARIDNS" -c "$T/s.conf" -f > "$LOG" 2>&1 & SRV=$!; kari_wait_port "$P" 20 || { fail "the server does not answer"; tail -5 "$LOG"; exit 1; }; }

echo "== F: zone files"
zone() { # zone NAME SERIAL [RECORD]...
    n_=$1; { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.1\ngood A 192.0.2.9\n' "$1" "$2"; shift 2; for r_ in "$@"; do printf '%s\n' "$r_"; done; } > "$T/z/$n_.zone.new"
    mv "$T/z/$n_.zone.new" "$T/z/$n_.zone"; }
SIG='RRSIG CNAME 13 3 300 20370101000000 20260101000000 1 ok.test. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=='
zone bad.test 1 'w CNAME good' 'w A 192.0.2.2'
zone key.test 1 'w CNAME good' 'W KEY 512 3 8 AwEAAQ=='
zone ok.test 1 'w CNAME good' "w $SIG" 'w NSEC x CNAME RRSIG NSEC'
# the types of delegations (draft-ietf-deleg-13) are other data too, whichever comes first
zone d1.test 1 'w CNAME good' 'w DELEG server-ipv4=192.0.2.2'
zone d2.test 1 'w DELEG server-ipv4=192.0.2.2' 'w CNAME good'
zone d3.test 1 'w TYPE61568 \# 1 00' 'w CNAME good'
zone d4.test 1 'w CNAME good' 'w DELEGPARAM server-ipv4=192.0.2.2'
zone live.test 1 'w CNAME good'
td() { printf 'Z%s:ns1.%s:h.%s:%s:3600:600:86400:300:300\n&%s::ns1.%s:300\n+good.%s:192.0.2.9:300\n%%ab:127\n%%cd:10\n' "$1" "$1" "$1" "$2" "$1" "$1" "$1"; }
{ td tloc.test 1; echo 'Cw.tloc.test:good.tloc.test:300::ab'; echo '+w.tloc.test:192.0.2.2:300::cd'; } > "$T/z/tloc.data"
{ td tall.test 1; echo 'Cw.tall.test:good.tall.test:300::ab'; echo '+w.tall.test:192.0.2.2:300'; } > "$T/z/tall.data"
# a line whose end is over stands beside nothing (tend: since 2023); one that ends soon does until then (tsoon)
tai() { printf '4%015x' "$1"; }
{ td tend.test 1; echo 'Cw.tend.test:good.tend.test:0:4000000065000000'; echo '+w.tend.test:192.0.2.2:300'; } > "$T/z/tend.data"
{ td tsoon.test 1; echo "Cw.tsoon.test:good.tsoon.test:0:$(tai $(($(date +%s) + 25)))"; echo '+w.tsoon.test:192.0.2.2:300'; } > "$T/z/tsoon.data"
{ echo "options { $USR port $P; listen-on { 127.0.0.1; }; pid-file \"none\"; notify no; }; $CTL"
  for z in bad key ok live d1 d2 d3 d4; do echo "zone \"$z.test\" { type primary; file \"$T/z/$z.test.zone\"; };"; done
  for z in tloc tall tend tsoon; do echo "zone \"$z.test\" { type primary; file-format tinydns; file \"$T/z/$z.data\"; };"; done; } > "$T/s.conf"
start
is "a CNAME beside an A: no answer from the zone" "$(ask w.bad.test A)" SERVFAIL
is "...nor for another name of it" "$(ask good.bad.test A)" SERVFAIL
is "a CNAME beside a KEY" "$(ask good.key.test A)" SERVFAIL
said "\(zone.load.parse\) zone 'bad.test.?' not loaded .*CNAME and other data at $T/z/bad.test.zone:8: 'w.bad.test.' has a CNAME and a record of type A " "the log names the file, the line, the name and the type"
for z in "d1 DELEG" "d2 DELEG" "d3 TYPE61568" "d4 DELEGPARAM"; do
    is "a CNAME and a ${z#* } (${z% *}.test)" "$(ask good.${z% *}.test A)" SERVFAIL
    said "zone '${z% *}.test.?' not loaded .*CNAME and other data at $T/z/${z% *}.test.zone:8: 'w.${z% *}.test.' has a CNAME and a record of type ${z#* } " "...with the type"
done
is "RRSIG and NSEC beside a CNAME" "$(ask w.ok.test A)" "NOERROR CNAME good.ok.test. A 192.0.2.9"
is "tinydns: a CNAME and an A for two locations" "$(ask w.tloc.test A)" "NOERROR CNAME good.tloc.test. A 192.0.2.9"
is "tinydns: a CNAME for one location, an A for everybody" "$(ask good.tall.test A)" SERVFAIL
said "zone 'tall.test.?' not loaded .*CNAME and other data at $T/z/tall.data:7: 'w.tall.test.'" "...with the line"
is "tinydns: a CNAME that is over, beside an A" "$(ask w.tend.test A)" "NOERROR A 192.0.2.2"
is "tinydns: a CNAME that ends soon, beside an A" "$(ask w.tsoon.test A)" SERVFAIL
"$KARICHECK" zones "$T/s.conf" > "$T/kc" 2>&1
is "karicheck: no word about names that nobody sees together (error, RFC 1912 warning)" "$(grep -cE "(w.tloc|w.tend|w.ok).test.' co-?exists" "$T/kc")" 0
_i=0; while kari_poll _i 400 60 && ! $KCTL reload tsoon.test > /dev/null 2>&1; do sleep 0.5; _i=$((_i + 1)); done
is "... and a reload takes the zone when it is over" "$(ask w.tsoon.test A)" "NOERROR A 192.0.2.2"
for z in bad key ok; do "$KARICHECK" zone $z.test "$T/z/$z.test.zone" > "$T/kc" 2>&1; r=$?; n=$(grep -c "coexists with other record type" "$T/kc"); [ $z = ok ] && is "karicheck: $z.test" "$n" 0 || is "karicheck: $z.test" "$r $n" "1 1"; done
"$KARICHECK" zones "$T/s.conf" > "$T/kc" 2>&1
is "karicheck zones: the names it calls an error" "$(sed -n "s/.*CNAME record at '\([^']*\)' coexists.*/\1/p" "$T/kc" | sort | tr "\n" " ")" "w.bad.test. w.d1.test. w.d2.test. w.d3.test. w.d4.test. w.key.test. w.tall.test. "
zone live.test 2 'w TXT x' 'w CNAME good'
OUT=$($KCTL reload live.test 2>&1); RC=$?
[ $RC -ne 0 ] && pass "karictl reload of a zone that has become one fails" || fail "karictl reload: rc $RC '$OUT'"
is "...the version before stays" "$(ask w.live.test A) $(ask live.test SOA | grep -c SOA)" "NOERROR CNAME good.live.test. A 192.0.2.9 1"
is "...with its serial" "$(./dag @127.0.0.1 -p "$P" live.test SOA +short +nohexdump | awk '{ print $3 }')" 1
zone live.test 3 'w TXT x'
$KCTL reload live.test > /dev/null 2>&1; wait_ask w.live.test TXT 'NOERROR TXT "x"' && pass "corrected: loaded" || fail "corrected: not loaded"
stop

echo "== S: a secondary"
mkdir "$T/m"; echo 11 > "$T/m/serial"
perl tests/mock_xfr_notify.pl xfr-primary --port "$PM" --mode cname --state "$T/m" --log "$T/m.log" & MOCK=$!
i=0; while kari_poll i 100 && ! grep -q READY "$T/m.log" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
{ echo "options { $USR port $P; listen-on { 127.0.0.1; }; pid-file \"none\"; zone-store \"$T/st/store\"; min-refresh-time 1; max-refresh-time 2; min-retry-time 1; max-retry-time 2; }; $CTL"
  echo "zone \"new.test\" { type secondary; masters { 127.0.0.1 port $PM; }; primary-settings no; };"; } > "$T/s.conf"
start
sleep 3
is "a zone that comes with a CNAME beside an A is not taken (AXFR)" "$(ask good.new.test A)" ""
said "zone 'new.test.?' not installed after .*CNAME and other data: 'www.new.test.' has a CNAME and a record of type A " "the log says why"
echo 10 > "$T/m/serial"; $KCTL retransfer new.test > /dev/null 2>&1
wait_ask www.new.test A "NOERROR A 192.0.2.80" && pass "a good version is taken" || fail "the good version is not served"
echo 11 > "$T/m/serial"; $KCTL refresh new.test > /dev/null 2>&1
i=0; while kari_poll i 200 && ! grep -q "serial=11 incremental" "$T/m.log"; do sleep 0.1; i=$((i + 1)); done; sleep 2
grep -q "serial=11 incremental" "$T/m.log" && pass "the primary has sent an IXFR that adds a CNAME beside the A" || { fail "no IXFR"; tail -5 "$T/m.log"; }
is "...the version before stays" "$(ask www.new.test A)" "NOERROR A 192.0.2.80"
is "...with its serial" "$(./dag @127.0.0.1 -p "$P" new.test SOA +short +nohexdump | awk '{ print $3 }')" 10
stop; start
wait_ask www.new.test A "NOERROR A 192.0.2.80" && pass "...also after a restart (the stored copy)" || fail "after a restart"
echo 12 > "$T/m/serial"; $KCTL refresh new.test > /dev/null 2>&1
wait_ask www.new.test A "NOERROR CNAME good.new.test. A 192.0.2.9" && pass "the next good version (the CNAME alone) is taken" || fail "serial 12 is not served"
stop; kill "$MOCK" 2>/dev/null; MOCK=""

# ---- the database
part_db() { # part_db DRIVER on|none
    echo "== D: $1, store $2"
    DB="$T/db/$1.$2.db"
    if [ "$1" = postgresql ]; then
        pq "DROP SCHEMA public CASCADE; CREATE SCHEMA public" > /dev/null; pf tests/db/pdns_schema.pgsql.sql > /dev/null; pf db/karidns_ext.pgsql.sql > /dev/null
        sq() { pq "$1" > /dev/null; }; F=false; pg_conninfo_file "$T/ci"; DS="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
    else
        sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null; sqlite3 "$DB" < db/karidns_ext.sqlite3.sql; chown nobody "$DB"*
        sq() { sqlite3 -cmd ".timeout 10000" "$DB" "$1"; chown nobody "$DB"* 2>/dev/null; }; F=0; DS="driver sqlite3; database-file \"$DB\"; loader-user \"nobody\";"
    fi
    n=0; for z in dgood dbad dend dsoon; do n=$((n + 1))
        sq "INSERT INTO domains (id, name, type) VALUES ($n, '$z.test', 'NATIVE');
            INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES ($n, '$z.test', 'SOA', 'ns1.$z.test h.$z.test 1 3600 600 86400 300', 300, 0, $F), ($n, '$z.test', 'NS', 'ns1.$z.test', 300, 0, $F),
            ($n, 'good.$z.test', 'A', '192.0.2.9', 300, 0, $F), ($n, 'w.$z.test', 'CNAME', 'good.$z.test', 300, 0, $F)"; done
    sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (2, 'w.dbad.test', 'TXT', '\"x\"', 300, 0, $F)"
    # an A record that is over (dend), or will be in 25 s (dsoon), beside the CNAME
    for z in 3:dend:1694498816 4:dsoon:$(($(date +%s) + 25)); do
        _d=${z%%:*}; _t=${z##*:}; z=${z#*:}; z=${z%:*}
        sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES ($_d, 'w.$z.test', 'A', '192.0.2.2', 0, 0, $F)"
        sq "INSERT INTO karidns_record_tinydns (record_id, ttd, countdown) SELECT id, $_t, $([ $F = 0 ] && echo 1 || echo true) FROM records WHERE domain_id = $_d AND name = 'w.$z.test' AND type = 'A'"
    done
    install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
    rm -rf "$T/st/db"; [ "$2" = on ] && ST="store \"$T/st/db\";" || ST="store none;"
    { echo "options { $USR port $P; listen-on { 127.0.0.1; }; pid-file \"none\"; notify no; database { $DS loader-path \"$T/karidns-dbloader\"; $ST auto-reload yes; poll-interval 1; coalesce 100; acl-ceiling { any; }; }; }; $CTL"; } > "$T/s.conf"
    start; kari_wait_log "$LOG" "\[DB\] initial load complete" 30 || fail "no initial load"
    wait_ask w.dgood.test A "NOERROR CNAME good.dgood.test. A 192.0.2.9" && pass "the good zone is served" || fail "dgood.test"
    # (as any refused zone of the database: without the store it is not there; with it the query waits for the zone and is dropped, not-ready-answer)
    is "the other one is not" "$(ask good.dbad.test A)" "$([ "$2" = on ] || echo REFUSED)"
    said "dbad.test.*CNAME and other data: 'w.dbad.test.' has a CNAME and a record of type TXT " "the log says why"
    $KCTL dbstatus dbad.test > "$T/dbst" 2>&1; grep -q "CNAME and other data" "$T/dbst" && pass "dbstatus says why" || { fail "dbstatus dbad.test"; sed 's/^/         /' "$T/dbst" | cut -c1-250; }
    is "an A that is over beside the CNAME" "$(ask w.dend.test A)" "NOERROR CNAME good.dend.test. A 192.0.2.9"
    kari_wait_log "$LOG" "dsoon.test.*CNAME and other data" 10 && pass "... one that ends soon: refused" || fail "dsoon.test is not refused"
    _i=0; while kari_poll _i 400 60 && [ "$(ask w.dsoon.test A 1)" != "NOERROR CNAME good.dsoon.test. A 192.0.2.9" ]; do $KCTL reload dsoon.test > "$T/rl" 2>&1; sleep 0.5; _i=$((_i + 1)); done
    is "... and taken by a reload when it is over" "$(ask w.dsoon.test A)" "NOERROR CNAME good.dsoon.test. A 192.0.2.9"
    sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (1, 'w.dgood.test', 'A', '192.0.2.2', 300, 0, $F)"
    sq "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'ALLOW-AXFR-FROM', '127.0.0.0/8')"      # (the settings that come with the version that is refused)
    sq "UPDATE records SET content = 'ns1.dgood.test h.dgood.test 2 3600 600 86400 300' WHERE domain_id = 1 AND type = 'SOA'"
    kari_wait_log "$LOG" "dgood.test.*CNAME and other data" 20 && pass "a change that puts an A beside the CNAME is refused" || fail "the change of dgood.test is not refused"
    is "...the version before stays" "$(ask w.dgood.test A)" "NOERROR CNAME good.dgood.test. A 192.0.2.9"
    is "...and its settings: nobody may transfer it" "$(axfr dgood.test)" 0
    if [ "$2" = on ]; then stop; start; wait_ask w.dgood.test A "NOERROR CNAME good.dgood.test. A 192.0.2.9" && pass "...also after a restart (the zone store)" || fail "dgood.test after a restart"
        $KCTL dbstatus dgood.test > "$T/dbst" 2>&1; $KCTL zonestatus dgood.test >> "$T/dbst" 2>&1
        [ "$(grep -c "CNAME and other data" "$T/dbst")" = 2 ] && grep -q "status rejected (serving the last good version, serial 1)" "$T/dbst" && grep -q "result=rejected" "$T/dbst" && pass "...and the status still says that the newer version was refused, and why" || { fail "the status after a restart"; sed 's/^/         /' "$T/dbst" | cut -c1-300; }
    fi
    sq "DELETE FROM records WHERE type = 'CNAME'"; sq "UPDATE records SET content = replace(content, ' 3600 600', ' 3601 600') WHERE type = 'SOA'"
    wait_ask w.dgood.test A "NOERROR A 192.0.2.2" && wait_ask w.dbad.test TXT 'NOERROR TXT "x"' && pass "without the CNAME both are served" || fail "corrected, not served"
    is "...with the settings of now" "$(axfr dgood.test)" 2
    stop
}
if [ "$(id -u)" != 0 ]; then echo "SKIP: the database part needs root (the loader runs as another user)"
elif [ ! -x "$LOADER" ]; then echo "SKIP: $LOADER is not built (the database part)"
else
    if "$LOADER" --drivers | grep -qx sqlite3 && command -v sqlite3 > /dev/null 2>&1; then part_db sqlite3 none; part_db sqlite3 on; else echo "SKIP: no SQLite3 driver or command (the SQLite3 part)"; fi
    if "$LOADER" --drivers | grep -qx postgresql; then
        . "$ROOT/tests/db/pg_lib.sh"
        if pg_setup cname; then PGON=1; [ -n "$PG_AS" ] && { part_db postgresql none; part_db postgresql on; } || echo "SKIP: no unprivileged PostgreSQL user"; fi
    else echo "SKIP: $LOADER has no PostgreSQL driver"; fi
fi
[ $FAILS -eq 0 ] && echo "=== run_cname_other_data_test: all $PASS checks passed ===" || echo "=== run_cname_other_data_test: $FAILS check(s) FAILED ($PASS passed) ==="
[ $FAILS -eq 0 ]
