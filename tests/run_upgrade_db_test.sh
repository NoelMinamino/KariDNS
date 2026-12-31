#!/bin/sh
# run_upgrade_db_test.sh - the upgrade from the previous release of a SQLite3 database installation with the zone store, and the way back.
#
# Needs a built tree of the previous release: KARI_OLD_TREE=/path (karidns, karidns-dbloader, karidns-zone, db/*.sqlite3.sql), and the sqlite3 tool;
# SKIP (exit 0) otherwise.  This tree serves the database as the old release left it (no SQL applied), the SQL files of this tree are applied twice to
# the database in use, and the previous release then runs on the new schema.  The answers must stay, and a change made with karidns-zone of the release
# that serves must be served.  Two zones hold data that this tree refuses and the previous release took, a CNAME beside an A and an EUI48 with colons: what
# docs/UPGRADING.md says of them ("Three things", 1).  As root the server runs its loader as nobody.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/tests/lib_proc.sh"

OLD=${KARI_OLD_TREE:-}
NEW=$ROOT
DAG=${DAG:-$ROOT/dag}
[ -n "$OLD" ] || { echo "SKIP: set KARI_OLD_TREE to a built tree of the previous release"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
for d in "$OLD" "$NEW"; do
    for b in karidns karictl karidns-dbloader karidns-zone; do [ -x "$d/$b" ] || { echo "SKIP: $d/$b is not built"; exit 0; }; done
    "$d/karidns-dbloader" --drivers | grep -qx sqlite3 || { echo "SKIP: $d/karidns-dbloader has no SQLite3 driver"; exit 0; }
done
[ -x "$DAG" ] || { echo "SKIP: $DAG is not built"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_upg_d.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT
trap "exit 130" INT TERM

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

PORT=$(kari_port 0 $((22000 + $$ % 20000)))
DB=$T/db/z.sqlite3
mkdir "$T/db" "$T/ctl" "$T/old" "$T/new"
# as root the server drops to nobody, and so does its loader; the zone store is nobody's (the control socket stays in a directory of root)
USERLINE=""; LOADERLINE=""
if [ "$(id -u)" = 0 ]; then USERLINE='user "nobody"; group "nobody";'; LOADERLINE='loader-user "nobody";'; mkdir "$T/store"; chmod 700 "$T/store"; chown nobody "$T/store"; fi
# the database is in WAL mode: the loader that reads it needs to write its -wal and -shm files
dbmode() { if [ "$(id -u)" = 0 ]; then chmod 777 "$T/db"; chmod 666 "$DB"*; fi; }
for v in old new; do
    src=$OLD; [ $v = new ] && src=$NEW
    cp "$src/karidns-dbloader" "$T/$v/karidns-dbloader"; chmod 755 "$T/$v" "$T/$v/karidns-dbloader"
done
sql() { sqlite3 -bail -cmd '.timeout 10000' "$DB" < "$1" > "$T/sql.out" 2>&1; }
for f in "$OLD/tests/db/pdns_schema.sqlite3.sql" "$OLD/db/karidns_ext.sqlite3.sql" "$OLD/db/karidns_audit.sqlite3.sql"; do
    sql "$f" || { bad "the schema of the previous release: $f" "$(cat "$T/sql.out")"; exit 1; }
done
printf '$ORIGIN ex.test.\n$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 30\n@ IN NS ns1\n@ IN MX 10 www\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\nwww IN AAAA 2001:db8::10\n*.wild IN TXT "w"\n' > "$T/ex.zone"
"$OLD/karidns-zone" import --no-config --sqlite3 "$DB" ex.test "$T/ex.zone" > "$T/zone.out" 2>&1 || { bad "the import" "$(cat "$T/zone.out")"; exit 1; }
sqlite3 "$DB" "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains WHERE name = 'ex.test'"
for z in cn eui; do
    sed "s/ex\\.test/$z.test/" "$T/ex.zone" > "$T/$z.zone"
    "$OLD/karidns-zone" import --no-config --sqlite3 "$DB" $z.test "$T/$z.zone" > "$T/zone.out" 2>&1 || { bad "the import of $z.test" "$(cat "$T/zone.out")"; exit 1; }
done
addrow() { sqlite3 "$DB" "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, '$2.$1', '$3', '$4', 300, 0, 0 FROM domains WHERE name = '$1'"; }
addrow cn.test www CNAME ns1.cn.test
addrow eui.test e EUI48 00:11:22:33:44:55
dbmode

printf 'socket "%s";\nkey "karictl" { algorithm "hmac-sha256"; secret "dXBncmFkZXVwZ3JhZGV1cGdyYWRldXBncmFkZXVwZ3I="; };\n' "$T/ctl/s" > "$T/karictl.conf"
chmod 600 "$T/karictl.conf"
conf() {        # conf old|new
    cat > "$T/k.conf" <<EOF
options { directory "$T"; listen-on port $PORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file "none"; $USERLINE
    database { driver sqlite3; database-file "$DB"; loader-path "$T/$1/karidns-dbloader"; $LOADERLINE store "$T/store"; acl-ceiling { 127.0.0.1; }; }; };
control-channel { socket "$T/ctl/s"; secret "dXBncmFkZXVwZ3JhZGV1cGdyYWRldXBncmFkZXVwZ3I="; };
EOF
}
dump() { "$DAG" -r @127.0.0.1 -p "$PORT" ex.test AXFR +noall +answer +nohexdump +time=5 2>/dev/null | awk '$3 == "IN" { $1 = $1; print }' | LC_ALL=C sort; }
answers() {     # answers NAME TYPE ADDRESS
    _i=0
    while [ "$_i" -lt 200 ]; do "$DAG" -r @127.0.0.1 -p "$PORT" "$1" "$2" +short +norecurse +nohexdump +time=2 +tries=1 2>/dev/null | grep -qx -- "$3" && return 0; sleep 0.1; _i=$((_i + 1)); done
    return 1
}
start() {       # start TREE old|new
    conf "$2"
    "$1/karidns" -f -c "$T/k.conf" > "$T/log" 2>&1 &
    SRV=$!
    answers www.ex.test A 192.0.2.10 || { bad "the server does not serve ex.test" "$(tail -10 "$T/log")"; exit 1; }
}
stop() {
    kill -TERM "$SRV" 2>/dev/null
    _i=0; while [ "$_i" -lt 300 ] && kari_alive "$SRV"; do sleep 0.1; _i=$((_i + 1)); done
    if kari_alive "$SRV"; then bad "the server did not stop"; kari_kill_tree "$SRV"; fi
    wait "$SRV" 2>/dev/null; SRV=""
}
change() {      # change TREE N LABEL: karidns-zone of the tree adds rN, karictl makes the server read it
    printf 'rr r%s.ex.test. 300 A 192.0.2.%s\n' "$2" "$2" > "$T/chg"
    "$1/karidns-zone" apply --no-config --sqlite3 "$DB" --changes "$T/chg" ex.test > "$T/zone.out" 2>&1 || { bad "$3: karidns-zone apply" "$(cat "$T/zone.out")"; return; }
    "$1/karictl" -c "$T/karictl.conf" reload ex.test > "$T/ctl.out" 2>&1 || { bad "$3: karictl reload" "$(cat "$T/ctl.out")"; return; }
    if answers "r$2.ex.test" A "192.0.2.$2"; then ok "$3: a change is served"; else bad "$3: the change is not served" "$(tail -8 "$T/log")"; fi
}
same() { if [ -s "$2" ] && cmp -s "$2" "$3"; then ok "$1"; else bad "$1" "$(diff "$2" "$3")"; fi; }

echo "-- the previous release on its schema"
start "$OLD" old
change "$OLD" 2 "previous release"
if answers e.eui.test EUI48 00-11-22-33-44-55 && answers www.cn.test CNAME ns1.cn.test.; then ok "the previous release serves the two zones that this tree refuses"; else bad "cn.test and eui.test" "$(tail -8 "$T/log")"; fi
dump > "$T/before"
stop

echo "-- this tree on the same database and store, no SQL applied"
start "$NEW" new
dump > "$T/after"
same "the answers of this tree on the old schema are those of the previous release" "$T/before" "$T/after"
change "$NEW" 3 "old schema"
if answers e.eui.test EUI48 00-11-22-33-44-55; then ok "text that this tree refuses: the version in the store is served"; else bad "eui.test is not served from the store" "$(tail -8 "$T/log")"; fi
O=$("$DAG" -r @127.0.0.1 -p "$PORT" ns1.cn.test A +norecurse +nohexdump +time=5 +tries=2 2>&1)
case $O in *status:\ SERVFAIL*) ok "a CNAME beside an A: the version in the store is not used, SERVFAIL" ;; *) bad "a CNAME beside an A: not SERVFAIL" "$O" ;; esac
grep -q '(store\.damaged).*cn\.test.*CNAME and other data' "$T/log" && grep -q '(db\.zone\.rejected).*cn\.test.*CNAME and other data' "$T/log" && ok "...and the log says so: store.damaged, db.zone.rejected" || bad "the log of cn.test" "$(grep cn.test "$T/log")"
addrow eui.test late A 192.0.2.77
"$NEW/karictl" -c "$T/karictl.conf" reload eui.test > "$T/ctl.out" 2>&1 && bad "a later change of eui.test is taken" "$(cat "$T/ctl.out")"
if answers e.eui.test EUI48 00-11-22-33-44-55 && ! "$DAG" -r @127.0.0.1 -p "$PORT" late.eui.test A +short +norecurse +nohexdump | grep -q 192.0.2.77; then ok "...a later change of it is not served, the version before stays"; else bad "eui.test after a change" "$(tail -8 "$T/log")"; fi
sqlite3 "$DB" "UPDATE records SET content = '00-11-22-33-44-55' WHERE name = 'e.eui.test'; DELETE FROM records WHERE name = 'www.cn.test' AND type <> 'CNAME'"
for z in cn eui; do "$NEW/karictl" -c "$T/karictl.conf" reload $z.test > "$T/ctl.out" 2>&1 || bad "reload of the corrected $z.test" "$(cat "$T/ctl.out")"; done
if answers late.eui.test A 192.0.2.77 && answers www.cn.test CNAME ns1.cn.test.; then ok "both are served when their records are corrected"; else bad "the corrected zones" "$(tail -8 "$T/log")"; fi

echo "-- the SQL files of this tree, twice, while the server runs"
for round in 1 2; do
    for f in karidns_ext karidns_ext_key_algorithms karidns_audit; do
        if [ -f "$NEW/db/$f.sqlite3.sql" ]; then
            sql "$NEW/db/$f.sqlite3.sql" && ok "$f.sqlite3.sql, run $round" || bad "$f.sqlite3.sql, run $round" "$(cat "$T/sql.out")"
        fi
    done
    if [ -f "$NEW/db/karidns_ext_last_warning.sqlite3.sql" ]; then
        if sql "$NEW/db/karidns_ext_last_warning.sqlite3.sql"; then [ $round = 1 ] && ok "karidns_ext_last_warning.sqlite3.sql, run 1" || bad "karidns_ext_last_warning.sqlite3.sql: run 2 did not report the column as present"
        else [ $round = 2 ] && grep -q "duplicate column name" "$T/sql.out" && ok "karidns_ext_last_warning.sqlite3.sql, run 2: duplicate column name, as UPGRADING.md says" || bad "karidns_ext_last_warning.sqlite3.sql, run $round" "$(cat "$T/sql.out")"; fi
    fi
done
dbmode
change "$NEW" 4 "new schema"
dump > "$T/served"
stop

echo "-- the way back: the previous release on the new schema and the store this tree has used"
start "$OLD" old
dump > "$T/back"
same "the previous release answers on the new schema as this tree did" "$T/served" "$T/back"
change "$OLD" 5 "previous release on the new schema"
stop

echo
echo "=== run_upgrade_db_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]
