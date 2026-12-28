#!/bin/sh
# run_repl_publish_db_test.sh - publish-feed with zones of a database (0.8 B3; docs/karidns.md "Giving zones to other servers"), SQLite3 and real processes.  The peer is
# tests/ctrl_repl_client.c; what the id of a zone has to be says `karicheck zone --content-id` with a file of the same records.
#   A  with the zone store: every zone with the right id, read from the store and not taken into memory; a zone that is refused, a secondary
#   B  changes: a record, a zone that goes, 60 zones in one transaction (no manifest has a part of them), a zone of the configuration that hides one
#   C  the database is away: a server that starts again without it gives the same list; another source, with a loader that does not know it yet: the feed is another one, and nobody gets
#      anything of the old source, a peer that is new with the same reload least of all; then the new source, whole
#   D  without the store, and with a memory-limit that keeps most zones out of memory
#   E  a feed whose list is too large for the memory of karidns-ctrl
# The check that counts is always the same: no manifest lacks a zone that is in the database.
# SKIP (exit 0, with the reason) without FreeBSD, root, an OpenSSL with ML-KEM, sqlite3 or a karidns-dbloader with its driver.  About 60 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; REPL="${REPL:-$ROOT/ctrl_repl_client}"
ctrl_need
command -v sqlite3 > /dev/null 2>&1 || { echo "SKIP: sqlite3 is not installed"; exit 0; }
[ -x "$REPL" ] && [ -x "$LOADER" ] || kari_make -C "$ROOT" ctrl_repl_client karidns-dbloader > /dev/null || exit 1
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
FAILS=0; CHECKS=0
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
trap ctrl_cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
cp "$REPL" "$W/ctrl_repl_client"; chmod 755 "$W/ctrl_repl_client"
cp "$LOADER" "$W/karidns-dbloader"; chown 0:0 "$W/karidns-dbloader"; chmod 755 "$W/karidns-dbloader"
mkdir "$W/db" "$W/files"

DB=one
sql() { sqlite3 -cmd ".timeout 5000" "$W/db/$DB.db" "$1" > /dev/null; }
db_new() { sqlite3 "$W/db/$1.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$W/db/$1.db" < "$ROOT/db/karidns_ext.sqlite3.sql"; chown -R nobody "$W/db"; }
# the statements that make the zone NAME with SERIAL and N more records, and the same as a file
zone_sql() {
    printf "INSERT INTO domains (name, type) VALUES ('%s', '%s');" "$1" "${4:-NATIVE}"
    _r="INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, "
    printf "%s name, 'SOA', 'ns1.%s h.%s %s 3600 600 86400 60', 300 FROM domains WHERE name = '%s';" "$_r" "$1" "$1" "$2" "$1"
    printf "%s name, 'NS', 'ns1.%s', 300 FROM domains WHERE name = '%s';" "$_r" "$1" "$1"
    printf "%s 'ns1.' || name, 'A', '192.0.2.1', 300 FROM domains WHERE name = '%s';" "$_r" "$1"
    printf "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < %s) INSERT INTO records (domain_id, name, type, content, ttl) SELECT d.id, 't' || i || '.' || d.name, 'TXT', '\"text ' || i || ' of the zone\"', 300 FROM n, domains d WHERE d.name = '%s';" "${3:-1}" "$1"
}
zone_file() {
    { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n' "$1" "$2"; awk -v n="${3:-1}" 'BEGIN { for (i = 1; i <= n; i++) printf "t%d TXT \"text %d of the zone\"\n", i, i }'; } > "$W/files/$1"
}
db_zone() { sql "BEGIN; $(zone_sql "$@") COMMIT;"; zone_file "$@"; }
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
repl() { _d=$1; _f=$2; shift 2; as_nobody "exec '$W/ctrl_repl_client' '$W/cl/$_d' ns1 '$_f' ${T:-40} $*" > "$W/repl.out" 2> "$W/repl.err"; RC=$?; }
# (a zone of the database without settings of its own lets nobody transfer it, and that is a part of what it is)
want() {
    _s='allow-transfer { none; };'; { [ "$1" = filed.test ] || [ -n "$MORE" ]; } && _s=''
    printf 'zone "%s" { type master; file "%s"; %s };\n' "$1" "$W/files/$1" "$_s" > "$W/want.conf"; "$KARICHECK" zone --content-id "$1" "$W/want.conf" 2>/dev/null | sed -n 's/^\[CONTENT-ID\] \([0-9a-f]*\) .*/\1/p'
}
id_of() { sed -n "s/^$1\. [0-9]* [0-9]* \([0-9a-f]*\)$/\1/p" "$W/repl.out"; }
right() { _w=$(want "$1"); [ -n "$_w" ] && [ "$(id_of "$1")" = "$_w" ]; }
names() { sed 's/ .*//' "$W/repl.out" | sort | tr '\n' ' '; }
head_id() { repl r1 all head; cat "$W/repl.out"; }
# next ID: a manifest after this one, in $_n
next() { repl r1 all head "$1" "${2:-20000}"; _n=$(cat "$W/repl.out"); [ "$_n" != "$1" ] && [ "$RC" = 0 ]; }
bad() { echo "status $RC, $(head -4 "$W/repl.out" | cut -c1-250) $(head -3 "$W/repl.err")"; }

STORE="store \"$W/store\";"; LIMIT=""; MORE=""; PEERS='"r1";'; ZONES=""
conf() {
    cat > "$W/s.conf" <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no;
  database { driver sqlite3; database-file "$W/db/$DB.db"; loader-user "nobody"; loader-path "$W/karidns-dbloader"; poll-interval 1; coalesce 100; auto-reload yes; $STORE $LIMIT };
  remote-control {
    listen-on port $CP { 127.0.0.1; };
    permissions-ceiling { read; bulk-get; };
    user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx";
    bulk-rate-limit 1G;
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
zone "filed.test" { type master; file "$W/files/filed.test"; };
$MORE
publish-feed "all" { peers { $PEERS }; $ZONES };
EOC
}
start() { ctrl_start && kari_wait_log "$W/s.log" "feed 'all' has its first complete set" "${1:-40}" || fail "the server does not start, or the feed is not complete: $(tail -5 "$W/s.log")"; }

zone_file filed.test 5
db_new one
db_zone a.test 11 3; db_zone b.test 12 400; db_zone c.test 13 1
sql "BEGIN; $(zone_sql broken.test 1 1) UPDATE records SET content = 'not an address' WHERE name = 'ns1.broken.test'; INSERT INTO domains (name, type, master) VALUES ('slave.test', 'SLAVE', '127.0.0.1'); COMMIT;"
conf
start; ctrl_peer r1 r1 read,bulk-get && ctrl_peer r2 r2 read,bulk-get || { fail "no peer"; exit 1; }

echo "== A: with the zone store"
repl r1 all list; [ "$(names)" = "a.test. b.test. broken.test. c.test. filed.test. " ] && grep -q '^broken\.test\. unavailable$' "$W/repl.out" && pass "the zones of the database and of the configuration; the one that is refused is unavailable, and the secondary is not there" || fail "list: $(bad)"
repl r1 all fetch; [ "$RC" = 0 ] && right a.test && right b.test && right c.test && right filed.test && pass "every zone has come with the id of the same zone in a file" || fail "fetch: $(bad); a.test should be $(want a.test)"
kc zonestatus b.test | grep -q 'in the zone store, not in memory' && pass "nobody has taken them into memory for that" || fail "zonestatus: $(kc zonestatus b.test | head -5)"

echo "== B: changes"
_h=$(head_id); sql "BEGIN; UPDATE records SET content = '192.0.2.7' WHERE name = 'ns1.a.test'; COMMIT;"; sed -i '' 's/192.0.2.1/192.0.2.7/' "$W/files/a.test"
next "$_h"; repl r1 all fetch a.test; right a.test && pass "a record, with the same serial: the new version" || fail "a.test: $(bad)"
_h=$(head_id); sql "BEGIN; DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'c.test'); DELETE FROM domains WHERE name = 'c.test'; COMMIT;"
next "$_h"; repl r1 all changes "$_h"; grep -q '^c\.test\. gone$' "$W/repl.out" && [ "$(wc -l < "$W/repl.out")" -eq 2 ] && pass "a zone that goes" || fail "c.test: $(bad)"
{ echo "BEGIN;"; _i=0; while [ $_i -lt 60 ]; do zone_sql "many$_i.test" 1 1; _i=$((_i + 1)); done; echo "COMMIT;"; } > "$W/many.sql"
_h=$(head_id); sqlite3 -cmd ".timeout 5000" "$W/db/one.db" < "$W/many.sql" > /dev/null
next "$_h"; repl r1 all changes "$_h"; [ "$(grep -c '^many' "$W/repl.out")" -eq 60 ] && pass "60 zones of one transaction come with one manifest" || fail "$(grep -c '^many' "$W/repl.out") of 60 zones in the first one"
_i=0; while repl r1 all list; [ "$(grep -c '^many.* [0-9a-f]*$' "$W/repl.out")" -lt 60 ] || grep -q '^many.* unavailable' "$W/repl.out"; do _i=$((_i + 1)); [ $_i -lt 40 ] || break; sleep 0.5; done
[ $_i -lt 40 ] && pass "... and their data soon after" || fail "after 20 s: $(grep -c unavailable "$W/repl.out") unavailable"
_h=$(head_id); zone_file a.test 99; MORE="zone \"a.test\" { type master; file \"$W/files/a.test\"; };"; conf; kc reconfig > /dev/null
next "$_h"; repl r1 all fetch a.test; right a.test && grep -q '^a.test. 99 ' "$W/repl.out" && pass "a zone of the configuration in front of the one of the database" || fail "a.test: $(bad)"
_h=$(head_id); MORE=""; conf; kc reconfig > /dev/null; next "$_h"; repl r1 all list; grep -q '^a.test. 11 ' "$W/repl.out" && pass "... and the one of the database again" || fail "a.test: $(bad)"

_h=$(head_id); sql "BEGIN; INSERT INTO domains (name, type) VALUES (x'ff00fe', 'NATIVE'); COMMIT;"; sleep 3; db_zone after.test 1 1
kari_wait_log "$W/s.log" "feed 'all' has had no complete set for 60 s: the name of 1 domain in the database cannot be read" 100 && repl r1 all head && [ "$(cat "$W/repl.out")" = "$_h" ] && pass "a domain without a readable name: the list stays as it was, and the log says why" || fail "$(bad) $(grep 'incomplete' "$W/s.log" | tail -1)"
sql "BEGIN; DELETE FROM domains WHERE typeof(name) = 'blob'; COMMIT;"; next "$_h"; repl r1 all fetch; right after.test && pass "... and goes on when the row is gone" || fail "after.test: $(bad)"

echo "== C: a database that is away"
repl r1 all list; _all=$(names)
mv "$W/db/one.db" "$W/db/away.db"; ctrl_stop; start
repl r1 all list; [ "$(names)" = "$_all" ] && ! grep -q '^b.test. unavailable' "$W/repl.out" && pass "a server that starts without it has the same list, with the data" || fail "without the database: $(names)"
mv "$W/db/away.db" "$W/db/one.db"; kari_wait_log "$W/s.log" "\[DB\] initial load complete" 60 || fail "the database is not read again: $(grep '\[DB\]' "$W/s.log" | tail -3)"
DB=two; db_new two; db_zone b.test 77 2; db_zone new.test 1 1
repl r1 all fetch; _h=$(head_id)                  # (a batch of all zones is in the spool)
LP=$(for _m in "$PID" $(pgrep -P "$PID"); do pgrep -P "$_m" -f karidns-dbloader; done | head -1); kill -STOP "$LP"
# what a peer gets while the loader stands: "none", and no zone at all
nothing() {
    _t=0; _seen=""
    while [ $_t -lt 6 ]; do
        repl "$1" all head; [ "$(cat "$W/repl.out")" = none ] || _seen="$_seen head: $(bad)"
        for _c in list fetch; do repl "$1" all $_c; grep -q '\.test\.' "$W/repl.out" && _seen="$_seen $_c: $(names)"; done
        repl "$1" all object 1 "$_h"; [ "$RC" = 1 ] || _seen="$_seen root: $(bad)"
        _t=$((_t + 1)); sleep 0.3
    done
    [ -z "$_seen" ]
}
taken() { _i=0; while repl r1 all head; [ "$RC/$(cat "$W/repl.out")" != "$1" ] && [ $_i -lt 60 ]; do _i=$((_i + 1)); sleep 0.5; done; [ $_i -lt 60 ]; }      # the reload has reached karidns-ctrl
PEERS='"r2";'; ZONES='zones { "b.test"; };'; conf; kc reload > "$W/reload.out" 2>&1 & _x=$!
taken "1/status 5" && nothing r2 && pass "another source, another list and another peer, and a loader that does not know the source yet: the peer gets nothing" || fail "r2 gets what it must not have: $_seen"
PEERS='"r1"; "r2";'; ZONES=""; conf; kc reload > "$W/reload2.out" 2>&1 & _y=$!
taken "0/none" && nothing r1 && nothing r2 && pass "... and neither does the one that had the feed before: its zones are to stay as they are" || fail "a list that is not whole: $_seen"
kill -CONT "$LP"; wait $_x; wait $_y; _i=0; while repl r1 all list; [ "$(names)" != "b.test. filed.test. new.test. " ] && [ $_i -lt 80 ]; do _i=$((_i + 1)); sleep 0.5; done
repl r1 all fetch; [ "$(names)" = "b.test. filed.test. new.test. " ] && right b.test && right new.test && pass "... until it has read the new one" || fail "the new source: $(bad)"
repl r2 all fetch; [ "$(names)" = "b.test. filed.test. new.test. " ] && right new.test && pass "... for both" || fail "the new source for r2: $(bad)"
PEERS='"r1";'; conf; kc reconfig > /dev/null

echo "== D: without the store"
STORE="store none;"; ctrl_stop; conf; start
repl r1 all fetch; [ "$(names)" = "b.test. filed.test. new.test. " ] && right b.test && right new.test && pass "the same zones with the same ids" || fail "without the store: $(bad)"
_h=$(head_id); sql "BEGIN; UPDATE records SET content = '192.0.2.9' WHERE name = 'ns1.b.test'; COMMIT;"; sed -i '' 's/192.0.2.1/192.0.2.9/' "$W/files/b.test"
next "$_h"; repl r1 all fetch b.test; right b.test && pass "a change" || fail "b.test: $(bad)"
_h=$(head_id); sql "BEGIN; DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'new.test'); DELETE FROM domains WHERE name = 'new.test'; COMMIT;"
next "$_h"; repl r1 all list; [ "$(names)" = "b.test. filed.test. " ] && pass "a zone that goes" || fail "new.test: $(bad)"
_i=0; while [ $_i -lt 24 ]; do db_zone "large$_i.test" 3 1500; _i=$((_i + 1)); done
LIMIT="memory-limit 1M;"; ctrl_stop; conf; start 90
T=90 repl r1 all fetch; _ok=0; _i=0; while [ $_i -lt 24 ]; do right "large$_i.test" && _ok=$((_ok + 1)); _i=$((_i + 1)); done
[ $_ok = 24 ] && pass "24 zones, of which most are not in memory" || fail "$_ok of 24 zones are right: $(bad)"

echo "== E: 8000 zones, whose list is in files of the spool"
DB=three; db_new three; LIMIT=""; STORE="store \"$W/store3\";"
sql "BEGIN; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 8000) INSERT INTO domains (name, type) SELECT 'm' || i || '.test', 'NATIVE' FROM n;
 INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.' || name || ' h.' || name || ' 7 3600 600 86400 60', 300 FROM domains;
 INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'NS', 'ns1.' || name, 300 FROM domains;
 INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'ns1.' || name, 'A', '192.0.2.1', 300 FROM domains;
 INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 't1.' || name, 'TXT', '\"text 1 of the zone\"', 300 FROM domains; COMMIT;"
ctrl_stop; conf; start 90
T=90 repl r1 all list; zone_file m77.test 7; zone_file m7999.test 7
[ "$(grep -c '^m.* 7 ' "$W/repl.out")" -eq 8000 ] && right m77.test && right m7999.test && pass "all of them, with the right ids" || fail "$(grep -c '^m' "$W/repl.out") zones: $(bad)"
_n=$(ls "$W/state/spool" | grep -c '^t'); [ "$_n" -gt 100 ] && pass "$_n files" || fail "$_n files in the spool"
_h=$(head_id); sql "BEGIN; UPDATE records SET content = '192.0.2.7' WHERE name = 'ns1.m77.test'; COMMIT;"; sed -i '' 's/192.0.2.1/192.0.2.7/' "$W/files/m77.test"
next "$_h"; repl r1 all fetch m77.test; right m77.test && pass "a change of one" || fail "m77.test: $(bad)"
grep 'ctrl.link.broken\|ctrl.feed.incomplete' "$W/s.log" | cut -c1-200
ctrl_stop || fail "the server does not end"
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]
