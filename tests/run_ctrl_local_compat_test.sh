#!/bin/sh
# ==============================================================================
# run_ctrl_local_compat_test.sh - every answer of the control socket and of karictl, compared with the record tests/ctrl_replies.ref (0.8 B1)
#
# The operations of the control channel are shared by karictl and by the remote control channel, and what karictl shows must not change with that.  The
# commands are given in every form: right, wrong and incomplete arguments, no such zone, several views, a zone of a file, of a primary, of a program and of a
# database (whose `reload <zone>` waits for the loader), a file that is damaged, a key that may only read, several commands on one connection.
#
#   A  a server with zones of files, two views, a secondary without its primary and a program zone.  Before the first command it has had queries of many kinds
#      (tests/lib/ctrl_replies_queries.pl), transfers in and out and a NOTIFY, each in a number of its own, so that a counter shown in the place of another is seen
#   B  a server with a SQLite3 database (needs root, sqlite3 and karidns-dbloader)
#   C  the same with a zone store: `reload -force` lists the zones again and `reload` does not, although both answer the same
#
# At the end of A and B are the lines that the server has written about the commands ("[Control]").
# Times, process ids, counters of memory and of the host are replaced by <...> below.  When an answer is changed on purpose:
#   KARI_REPLIES_RECORD=1 sh tests/run_ctrl_local_compat_test.sh      (as root, with all programs built)
# writes the record again, and the difference in git is what users see.
# SKIP (exit 0) without the programs, perl or root: the record holds both parts.
# ==============================================================================
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
REF=${KARI_REPLIES_REF:-$ROOT/tests/ctrl_replies.ref}

[ "$(id -u)" = 0 ] || { echo "SKIP: needs root (the loader of the database runs as another user)"; exit 0; }
for b in ./karidns ./karictl ./karidns-dbloader ./tests/db/zone2sql; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
./karidns-dbloader --drivers | grep -qx sqlite3 || { echo "SKIP: karidns-dbloader has no SQLite3 driver"; exit 0; }
PERL=$(command -v perl) && "$PERL" -MDigest::SHA -MMIME::Base64 -e 1 2>/dev/null || { echo "SKIP: perl with Digest::SHA is needed"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/kari_replies.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
PRI=""
cleanup() {
    set +e
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    [ -n "$PRI" ] && kari_kill_tree "$PRI"
    for i in a b c p; do kari_kill_conf "$T/$i.conf"; done
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

FAILS=0
die() { echo "  [FAIL] $1"; tail -20 "$T/$2.log" 2>/dev/null; echo "FAIL: run_ctrl_local_compat_test"; exit 1; }
PORT=$(kari_port 0 $((21000 + $$ % 2000)))
DEAD=$(kari_port 1 $((23000 + $$ % 2000)))
PRIM=$(kari_port 2 $((25000 + $$ % 2000)))
SECRET=$(printf 'replies-test-secret-0123456789abcd' | openssl base64 -A)
RSECRET=$(printf 'replies-test-reader-0123456789abcd' | openssl base64 -A)

zone() {   # zone NAME SERIAL ADDRESS
    printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 host %s 7200 3600 1209600 300\n@ NS ns1\nns1 A 192.0.2.1\nwww A %s\n' "$1" "$2" "$3"
}
mkdir "$T/z" "$T/db"
printf '#!%s\n$| = 1;\nwhile (<STDIN>) { print "END\\n"; }\n' "$PERL" > "$T/prog.pl"
chmod 755 "$T/prog.pl"

for i in one two shared copied closed limited; do zone $i.test 1 192.0.2.10 > "$T/z/$i"; done
for i in a b c p; do
    printf 'socket "%s";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T/$i.sock" "$SECRET" > "$T/$i.kc"
    chmod 600 "$T/$i.kc"
done
COMMON="user \"nobody\"; pid-file \"none\"; bind-address { 127.0.0.1; }; port $PORT; worker-threads 1;"
KEYS="key \"reader\" { algorithm hmac-sha256; secret \"$RSECRET\"; };"
cat > "$T/a.conf" <<EOC
options { $COMMON allow-program-zones yes; program-zone-mode free; notify no; zone-store none; tcp-connection-reuse yes; querylog yes; dnstap { auth; }; dnstap-output unix "$T/no-collector"; };
$KEYS
control-channel { socket "$T/a.sock"; secret "$SECRET"; keys { "reader" read-only yes; }; };
view "inside" {
    match-clients { 127.0.0.2; };
    zone "shared.test" { type master; file "$T/z/shared"; };
};
view "outside" {
    match-clients { any; };
    zone "one.test" { type master; file "$T/z/one"; };
    zone "two.test" { type master; file "$T/z/two"; allow-transfer { any; }; notify explicit; also-notify { 127.0.0.1 port $PRIM; 127.0.0.1 port $DEAD; }; };
    zone "shared.test" { type master; file "$T/z/shared"; };
    zone "copied.test" { type secondary; masters { 127.0.0.1 port $PRIM; }; };
    zone "closed.test" { type master; file "$T/z/closed"; allow-query { none; }; };
    zone "limited.test" { type master; file "$T/z/limited"; rate-limit { responses-per-second 1; window 1; slip 3; }; };
    zone "sec.test" { type secondary; masters { 127.0.0.1 port $DEAD; }; };
    zone "prog.test" { type program; program "$T/prog.pl"; program-user "nobody"; program-timeout 2000; };
};
EOC
# the primary of copied.test, which also takes the NOTIFY for two.test
cat > "$T/p.conf" <<EOC
options { user "nobody"; pid-file "none"; bind-address { 127.0.0.1; }; port $PRIM; worker-threads 1; notify no; zone-store none; };
control-channel { socket "$T/p.sock"; secret "$SECRET"; };
zone "copied.test" { type master; file "$T/z/copied"; allow-transfer { any; }; notify explicit; also-notify { 127.0.0.1 port $PORT; }; };
zone "two.test" { type secondary; masters { 127.0.0.1 port $DEAD; }; };
EOC

# ---- what differs from run to run and from host to host
mask() {
    "$PERL" -pe '
        BEGIN { ($t, $port, $dead) = splice(@ARGV, 0, 3); }
        s/\Q$t\E/<dir>/g; s/\b\Q$port\E\b/<port>/g; s/\b\Q$dead\E\b/<dead>/g;
        # karictl status, stats
        s/^(version: ).*/$1<version>/; s/^(running on ).*/$1<host>/; s/^(boot time: |last configured: ).*/$1<time>/; s/^(number of cpus|CPUs found|worker threads)(: ).*/$1$2<n>/i;
        s/^(karidns_build_info\{version=)"[^"]*"/$1<version>/; s/^(karidns_(?:boot_time|last_configured_time|store_fill_since|db_start|alerts_check|alerts_build|reclaim_oldest_snapshot_age)_seconds) .*/$1 <time>/;
        s/^(karidns_(?:zone_bytes|reclaim_snapshots_waiting|reclaim_zone_versions_waiting)\S*) .*/$1 <n>/;
        s/"(version)":"[^"]*"/"$1":<version>/g; s/"(boot_time|last_configured_time|oldest_snapshot_age_ms|db_start_ms|check_us|build_us|pid|resident|retired|previous|snapshots_waiting|zone_versions_waiting)":[0-9.]+/"$1":<n>/g;
        s/\b[0-9]+( bytes)/<n>$1/g; s/(Failed-refreshes=)[0-9]+/$1<n>/; s/^(< OK 2 1\.8\.)[0-9a-f]+/$1<version>/;
        s/^(karidns_(?:zone_)?transfer_failures_total\S*) [1-9][0-9]*$/$1 <some>/; s/("failures":)[1-9][0-9]*/$1<some>/g;
        # what rate-limit does with 90 queries depends on where a second ends: two in three are dropped, one is answered with TC
        s/^((?:RRL |karidns_(?:zone_)?rrl_).*(?::|\}) *)([0-9]+)$/$1 . ($2 > 24 && $2 < 33 ? "<one in three>" : $2 > 50 && $2 < 64 ? "<two in three>" : $2)/e;
        s/("rrl":\{"dropped":)(\d+)(,"slipped":)(\d+)/$2 > 50 && $2 < 64 && $4 > 24 && $4 < 33 ? "$1<two in three>$3<one in three>" : "$1$2$3$4"/ge;
        $_ = "" if /^< ipcrouter\.[0-9]+\./;      # (as many as the processors of the host call for)
        s/^(< ipcbuf\S*=)[0-9]+/$1<n>/; s/\b((?:mono_ms|validate_ns\w*|\w+_bytes|fit_pct|ram_\w+|\w+_us)(?:"?[:=]| = ))[0-9]+(?: \([0-9.]+ [KMG]?B\))?/$1<n>/g; s/\b(store\.memory\.level"?[:=]"?)\w+/$1<level>/g; s/^(<?   level = )\w+/$1<level>/;
        s/^(\[Control\] .*\bconnection )[0-9]+/$1<n>/;      # (a descriptor)
        # zones, plugins, the database
        s/\b(pid)([ =:]+)[0-9]+/$1$2<pid>/g; s/\b[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9:.]+(?: ?[+-][0-9]{4}|Z| [A-Z]{3,4})?/<time>/g;
        s/\b[0-9.]+( ms| s left| s\))/<n>$1/g; s/\b[0-9]+ (seconds?|minutes?|hours?)\b/<n> $1/g; s/\b1[7-9][0-9]{8}\b/<epoch>/g; s/(request )[0-9]+/$1<n>/g;
    ' "$T" "$PORT" "$DEAD"
}
raw() { printf '%s\n' "$@" | "$PERL" tests/lib/ctrl_replies.pl "$T/$S.sock" "${KEY:-$SECRET}" >> "$T/out" || die "the control socket cannot be used" "$S"; }
kc() {   # as a user sees it, with the exit status
    echo "\$ karictl $*" >> "$T/out"
    ./karictl -c "$T/$S.kc" "$@" >> "$T/out" 2>&1
    echo "= $?" >> "$T/out"
}
part() { echo "==== $1" >> "$T/out"; }
start() {   # start NAME LOG-PATTERN
    S=$1
    ./karidns -c "$T/$1.conf" -f > "$T/$1.log" 2>&1 &
    SRV=$!
    kari_wait_log "$T/$1.log" "$2" 30 || die "server $1 does not start" "$1"
    i=0; until ./karictl -c "$T/$1.kc" status > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt 300 ] || die "server $1 has no control socket" "$1"; sleep 0.1; done
}
stopped() { i=0; while kari_alive "$SRV"; do i=$((i + 1)); [ $i -lt 300 ] || die "the server did not stop" "$S"; sleep 0.1; done; wait "$SRV" 2>/dev/null; SRV=""; }
: > "$T/out"
# the lines about the commands since the mark: how often it was asked whether the server is ready is not the same in every run
marked() { MARK=$(wc -l < "$T/$S.log"); }
control_log() { part "the log"; tail -n +$((MARK + 1)) "$T/$S.log" | sed -n -e '/Executing manual NOTIFY/d' -e 's/^.*\(\[Control\] .*\)$/\1/p' >> "$T/out"; }      # (that one is of the timer)
until_says() {   # until_says TEXT COMMAND...: karictl -c <this server> COMMAND... says it, within 30 s
    want=$1; shift
    i=0; until ./karictl -c "$T/$S.kc" "$@" 2>/dev/null | grep -q "$want"; do i=$((i + 1)); [ $i -lt 300 ] || die "karictl $* does not say '$want'" "$S"; sleep 0.1; done
}

echo "== A: files, views, a secondary, a program zone"
start p "."
PRI=$SRV
start a "the plugin is up"
until_says "serial=1 " zonestatus copied.test
for i in 2 3; do
    zone copied.test $i 192.0.2.$i > "$T/z/copied"
    ./karictl -c "$T/p.kc" reload copied.test > /dev/null
    until_says "serial=$i " zonestatus copied.test
done
"$PERL" tests/lib/ctrl_replies_queries.pl "$PORT" || die "the queries are not answered as they should be" a
until_says "^tcp clients: 0 " status      # (the most at one time stays the four of these queries)
"$PERL" tests/lib/ctrl_replies_queries.pl "$PORT" transfers || die "the zone transfers are not answered as they should be" a
until_says "^tcp clients: 0 " status
./karictl -c "$T/a.kc" notify two.test > /dev/null
until_says '^karidns_notify_total{event="acknowledged"} 1$' stats      # (of the two that are sent, one is taken)
until_says '^karidns_transfers_out_total{proto="tcp",result="done"} 5$' stats
D0=x      # (the thread that counts what dnstap could not send may be behind)
i=0; while D1=$(./karictl -c "$T/a.kc" status | grep "^dnstap dropped (not connected)"); [ "$D0" != "$D1" ] && [ $i -lt 60 ]; do D0=$D1; i=$((i + 1)); sleep 0.5; done
marked
part "server"
raw status stats ipcstats "status x" "stats x"
kc status; kc stats; kc stats -f json; kc stats one.test; kc stats nosuch.test
part "zones"
raw "zonestatus one.test" "zonestatus one.test outside" "zonestatus one.test inside" "zonestatus ONE.test." "zonestatus one.test nosuch" "zonestatus nosuch.test" "zonestatus shared.test" "zonestatus shared.test inside" \
    "zonestatus sec.test" "zonestatus"
kc zonestatus one.test; kc zonestatus shared.test; kc zonestatus nosuch.test
raw observatory "observatory one.test" "observatory shared.test" "observatory shared.test inside" "observatory nosuch.test"
kc observatory; kc observatory shared.test inside
raw "obspage 2 - -" "obspage 100 - -" "obspage 100 s* -" "obspage 100 nosuch* -" "obspage 0 - -" "obspage 5001 - -" "obspage x - -" "obspage 5" "obspage 5 -" "obspage 5 *a*b*c*d*e* -" "obspage 5 - 0.0.ffffffff" "obspage 5 - rubbish" obspage
part "programs"
raw plugins "plugins prog.test" "plugins prog.test outside" "plugins prog.test inside" "plugins one.test" "zonestatus prog.test"
raw "reload prog.test"
part "reload of a zone"
raw "reload one.test" "reload two.test outside" "reload two.test inside" "reload shared.test" "reload shared.test inside" "reload nosuch.test" "reload sec.test" "reload one.test outside force"
kc reload one.test; kc reload nosuch.test
zone one.test 2 192.0.2.20 > "$T/z/one"
raw "reload one.test" "zonestatus one.test"
echo 'www A not-an-address' >> "$T/z/one"
raw "reload one.test"
printf '$ORIGIN one.test.\n$TTL 300\n@ NS ns1\nns1 A 192.0.2.1\n' > "$T/z/one"
raw "reload one.test"
rm "$T/z/one"
raw "reload one.test"; kc reload one.test
part "rollback"
raw rollback "rollback two.test" "rollback nosuch.test" "rollback shared.test" "rollback sec.test" "rollback prog.test"
zone one.test 3 192.0.2.30 > "$T/z/one"
raw "reload one.test" "zonestatus one.test" "rollback one.test" "zonestatus one.test" "rollback one.test" "reload one.test" "reload one.test force" "zonestatus one.test"
raw "rollback one.test local" "zonestatus one.test" "reload one.test force" "rollback one.test outside local" "reload one.test force" "rollback one.test local local"
kc rollback one.test; kc rollback one.test
part "notify, retransfer"
raw notify "notify one.test" "notify one.test outside" "notify shared.test" "notify nosuch.test" retransfer "retransfer one.test" "retransfer sec.test" "retransfer sec.test outside" "retransfer nosuch.test" "retransfer shared.test"
kc notify one.test; kc retransfer one.test
part "reload, reconfig"
raw reload "reload -force" reconfig "reconfig x"
kc reload; kc reconfig
printf '$ORIGIN two.test.\n@ rubbish\n' > "$T/z/two"
raw reload; kc reload
cp "$T/a.conf" "$T/a.good"; echo 'options { nonsense' >> "$T/a.conf"
raw reload reconfig; kc reconfig
cp "$T/a.good" "$T/a.conf"
raw reconfig
./karictl -c "$T/a.kc" stats | grep '^karidns_reload_failures_total ' >> "$T/out"
part "no database, no store"
raw dbstatus "dbstatus one.test" store "store -j" "store -k" "store zone one.test" "store nonsense" storeop "storeop compact" "storeop checkpoint" "storeop scrub start" "storeop scrub stop" "storeop nonsense"
kc dbstatus; kc store
part "trace"
raw "trace 1" "status" "trace" "trace 99" "trace x" "notrace" "trace 2 one.test" "notrace"
part "lines that are no command"
raw "" nonsense "nonsense x" " status" "STATUS" "tlsstats"
part "a key that may only read"
KEY=$RSECRET; raw "zonestatus one.test" 'reload\nreload one.test\nreconfig\nnotify one.test\nretransfer sec.test\nrollback one.test\nstop\ntrace 1\nstoreop compact\nzonestatus one.test' plugins; KEY=""
KEY=$(printf 'not-the-secret-at-all-0123456789ab' | openssl base64 -A); raw status; KEY=""
part "stop"
raw "stop"
stopped
control_log
SRV=$PRI; PRI=""; S=p; ./karictl -c "$T/p.kc" stop > /dev/null; stopped

echo "== B: a database"
zone db1.test 10 192.0.2.10 > "$T/z/db1"
zone db2.test 10 192.0.2.10 > "$T/z/db2"
sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
sqlite3 "$T/db/z.db" < db/karidns_ext.sqlite3.sql
for z in db1 db2; do ./tests/db/zone2sql --dialect sqlite3 "$T/z/$z" --origin "$z.test" 2>/dev/null > "$T/z/$z.sql" || ./tests/db/zone2sql --dialect sqlite3 "$T/z/$z" > "$T/z/$z.sql" 2>> "$T/b.log"; sqlite3 "$T/db/z.db" < "$T/z/$z.sql"; done
chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
install -o root -g wheel -m 755 ./karidns-dbloader "$T/karidns-dbloader" 2>/dev/null || { cp ./karidns-dbloader "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
sq() { sqlite3 "$T/db/z.db" "$@"; }
zone file.test 1 192.0.2.10 > "$T/z/file"
cat > "$T/b.conf" <<EOC
options { $COMMON
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; store none; db-reload-timeout 10; };
};
control-channel { socket "$T/b.sock"; secret "$SECRET"; };
zone "file.test" { type master; file "$T/z/file"; };
EOC
start b "\[DB\] initial load complete"
marked
part "database"
raw "zonestatus db1.test" "zonestatus file.test" "zonestatus nosuch.test" "dbstatus db1.test" "dbstatus nosuch.test" "dbstatus file.test" "obspage 100 - -" "observatory db1.test"
kc zonestatus db1.test
raw "reload db1.test" "reload db1.test force" "reload nosuch.test" "reload file.test" "rollback db1.test" "notify db1.test" "retransfer db1.test"
kc reload db1.test; kc reload nosuch.test
sq "UPDATE records SET content = replace(content, ' 10 7200', ' 11 7200') WHERE type = 'SOA' AND name = 'db1.test'"
sq "UPDATE records SET content = '192.0.2.66' WHERE name = 'www.db1.test'"
raw "reload db1.test" "zonestatus db1.test" "dbstatus db1.test" "rollback db1.test" "zonestatus db1.test" "rollback db1.test" "reload db1.test" "reload db1.test force" "zonestatus db1.test"
raw reload "store" "store -k" "storeop compact"
part "a loader that does not answer"
LP=$(pgrep -P "$SRV" -f 'karidns-dbloader' | head -1)
if [ -n "$LP" ]; then
    kill -STOP "$LP"; raw "reload db2.test"; kill -CONT "$LP"
else
    die "no loader process" b
fi
part "stop"
kc stop
stopped
control_log

echo "== C: a database and a zone store"
sed -e "s|store none|store \"$T/store\"|" -e "s|$T/b.sock|$T/c.sock|" "$T/b.conf" > "$T/c.conf"
start c "\[DB\] initial load complete"
part "reload, reload -force with a zone store"
passes() { ./karictl -c "$T/c.kc" store -k | grep '^store\.recon\.passes=' >> "$T/out"; }
until_says "^store.zones.stored=2$" store -k
passes; kc reload; sleep 3
passes; kc reload -force
i=0; until [ "$(grep -c 'a manifest pass starts' "$T/c.log")" -ge 2 ] || [ $i -ge 100 ]; do i=$((i + 1)); sleep 0.1; done
sleep 1; passes
kc stop
stopped

mask < "$T/out" > "$T/now"
if [ -n "${KARI_REPLIES_RECORD:-}" ]; then
    cp "$T/now" "$REF" && echo "recorded: $(grep -c '^[>$] ' "$REF") commands in $REF"
    exit 0
fi
N=$(grep -c '^[>$] ' "$T/now")
if diff -u "$REF" "$T/now" > "$T/diff"; then
    echo "  [ OK ] $N commands are answered as in the record"
else
    echo "  [FAIL] of $N commands not all are answered as in the record (- the record, + now)"
    head -80 "$T/diff"; FAILS=1
fi
if [ "$FAILS" -eq 0 ]; then echo "PASS: run_ctrl_local_compat_test"; exit 0; fi
echo "FAIL: run_ctrl_local_compat_test"; exit 1
