#!/bin/sh
# run_store_start_test.sh - the first answers after a start whose disk is slow (0.8): the checkpoint of the start is behind them.  Real karidns and karidns-dbloader, SQLite3, the zone store.
#
# The start replays the journal of the store and then makes a checkpoint, with up to six fsync()s.  Up to 0.7 the server answered nobody before that was over.  Every fsync() takes 3 s here, then 7 s (LD_PRELOAD, slow_fsync.c),
# from before the start on; the primary of the secondary zone is away:
#   1  after kill -9 and after a clean stop: a zone of the database and the stored copy of a secondary are answered within a second (2.5 s are allowed: less than one fsync())
#   2  a zone that changed and one that came while the server was down: served later, and stored (the next start has them with the database away)
#   2b every fsync() takes 15 s: a WARNING after 10 s, `karictl store`, `dbstatus` and `reload` say that the checkpoint of the start runs, and its end is said
#   3  SIGTERM during the checkpoint: the server ends by itself, the next start finds a store that was closed clean; two SIGTERMs: it ends at once, and nothing is lost
#   4  kill -9 at any time of the start, again and again: the store is whole
#   5  the checkpoint fails (EIO), as when a write of the journal fails: an ERROR, the zones of the store go on answering with what they have, `karictl store` says `failed`; the next start follows the database again
#   6  the disk is full (a small tmpfs; root): the zones of the store are answered, `nospace`; when there is room again the server follows the database by itself
# Needs cc and sqlite3; no root but for 6 (as root the server and the loader run as nobody).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" "$LOADER" ./dag ./karictl; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
for c in cc sqlite3 perl; do command -v $c >/dev/null 2>&1 || { echo "SKIP: $c is not installed"; exit 0; }; done
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_storestart.XXXXXX") || exit 1
[ -n "$T" ] || exit 1
chmod 755 "$T"
SRV=""; PRI=""; MOUNTED=""; PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
# slow MS [EIO]: every fsync() from now on
slow() { perl -e 'open(F, "+<", $ARGV[0]) or exit 1; syswrite F, pack("i3", $ARGV[1], 0, $ARGV[2])' "$T/ms" "$1" "${2:-0}"; }
cleanup() {
    slow 0
    [ $FAILS -ne 0 ] && { echo "--- the server"; tail -40 "$T/k.log" 2>/dev/null | cut -c1-240; }
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    [ -n "$PRI" ] && kari_kill_tree "$PRI"
    kari_kill_conf "$T/k.conf"; kari_kill_conf "$T/p.conf"
    [ -n "$MOUNTED" ] && { umount "$T/small" 2>/dev/null || umount -f "$T/small"; }
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
perl -e 'print pack("i3", 0, 0, 0)' > "$T/ms"; chmod 644 "$T/ms"
cc -shared -fPIC -o "$T/slow_fsync.so" tests/slow_fsync.c > "$T/cc.out" 2>&1 || { echo "SKIP: cc makes no shared library: $(head -1 "$T/cc.out")"; exit 0; }
PORT=$(kari_port 0); PORT2=$((PORT + 1))
ME=$(id -un); GR=$(id -gn); [ "$(id -u)" = 0 ] && { ME=nobody; GR=nobody; }

mkdir "$T/db" "$T/st"; DB="$T/db/z.db"
sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$1"; }
{ cat tests/db/pdns_schema.sqlite3.sql; echo "PRAGMA journal_mode=WAL;"; cat db/karidns_ext.sqlite3.sql; } | sqlite3 "$DB" > /dev/null || { fail "the database"; exit 1; }
new() {   # new ZONE: serial 1, address 192.0.2.1
    sq "BEGIN; INSERT INTO domains (name, type) VALUES ('$1.test', 'MASTER');
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.x.test host.x.test 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = '$1.test';
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid', 300, 0, 0 FROM domains WHERE name = '$1.test';
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.1', 300, 0, 0 FROM domains WHERE name = '$1.test'; COMMIT"
}
version() { sq "BEGIN; UPDATE records SET content = 'ns1.x.test host.x.test $2 3600 600 86400 300' WHERE type = 'SOA' AND name = '$1.test'; UPDATE records SET content = '192.0.2.$2' WHERE name = 'www.$1.test'; COMMIT"; }
for z in a b c d; do new $z; done
printf '$ORIGIN sec.test.\n$TTL 300\n@ SOA ns1 h 7 3600 600 864000 300\n@ NS ns1\nns1 A 192.0.2.53\nwww A 192.0.2.7\n' > "$T/sec.zone"
[ "$ME" = nobody ] && chown -R nobody "$T/db" "$T/st"
cp "$LOADER" "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
printf 'socket "%s/ctl.sock";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T" "$SECRET" > "$T/karictl.conf"; chmod 600 "$T/karictl.conf"
cat > "$T/p.conf" <<EOT
options { user "$ME"; group "$GR"; pid-file "none"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; port $PORT2; allow-transfer { 127.0.0.1; }; notify no; };
zone "sec.test" { type primary; file "$T/sec.zone"; };
EOT
cat > "$T/k.conf" <<EOT
options { user "$ME"; group "$GR"; pid-file "none"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; port $PORT; notify no;
    database { driver sqlite3; database-file "$DB"; loader-user "$ME"; loader-path "$T/karidns-dbloader"; auto-reload yes; poll-interval 1; coalesce 0; db-reload-timeout 3; store "$T/st/store"; store-hot-list no; }; };
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
zone "sec.test" { type secondary; primaries port $PORT2 { 127.0.0.1; }; };
EOT
now() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
q() { ./dag @127.0.0.1 -p "$PORT" "www.$1.test" A +short +nohexdump +time=1 +tries=1 2>/dev/null | head -1; }
# within SECONDS ZONE N: the zone answers 192.0.2.N; the time since T0 (ms) in W
within() {
    while :; do
        a=$(q "$2"); W=$(($(now) - T0)); [ "$a" = "192.0.2.$3" ] && return 0
        [ $W -gt $(($1 * 1000)) ] && return 1; sleep 0.05
    done
}
start() {
    : > "$T/k.log"; T0=$(now)
    env SLOW_FSYNC="$T/ms" LD_PRELOAD="$T/slow_fsync.so" ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verify_asan_link_order=0" "$KARIDNS" -c "$T/k.conf" -f >> "$T/k.log" 2>&1 & SRV=$!
}
san() { grep -E "ERROR: AddressSanitizer|runtime error:|WARNING: ThreadSanitizer" "$T/k.log" && fail "a sanitizer report"; }
crash() { san; kill -KILL "$SRV" $(pgrep -f -- "-c $T/k.conf") $(pgrep -f "$T/karidns-dbloader") 2>/dev/null; wait "$SRV" 2>/dev/null; SRV=""; }
# ended SECONDS: the server has ended by itself
ended() { i=0; while [ $i -lt $(($1 * 10)) ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; kill -0 "$SRV" 2>/dev/null && return 1; wait "$SRV" 2>/dev/null; SRV=""; san; return 0; }
stop() { kill -TERM "$SRV"; ended 100 || { fail "the server does not end"; crash; }; }
away() { mv "$DB" "$DB.away"; }; back() { mv "$DB.away" "$DB"; }
# all WHAT A SEC: every zone of the store, a.test in version A, sec.test
all() { ok=1; T0=$(now); within "${ALLS:-20}" a "$2" && within 20 b 1 && within 20 c 1 && within 20 d 1 && within 20 sec 7 || ok=0; [ $ok = 1 ] && pass "$1" || fail "$1: a $(q a), b $(q b), c $(q c), d $(q d), sec $(q sec)"; }

env "$KARIDNS" -c "$T/p.conf" -f > "$T/p.log" 2>&1 & PRI=$!
kari_wait_port "$PORT2" 20 || { fail "the primary does not start: $(tail -3 "$T/p.log")"; exit 1; }
start
kari_wait_log "$T/k.log" "initial load complete" 60 || { fail "the server did not start"; exit 1; }
all "the first start: the zones of the database and the secondary" 1
stop; start
all "a start after a clean stop" 1
kari_kill_tree "$PRI"; PRI=""

V=1; NEW=""
for ms in 3000 7000; do
    for how in "kill -9" "a clean stop"; do
        echo "== 1: every fsync() takes $((ms / 1000)) s, after $how"
        # (a record behind the last checkpoint, so that there is a journal to replay)
        V=$((V + 1)); version a $V; T0=$(now); within 30 a $V || fail "the change is not served"; sleep 2
        if [ "$how" = "kill -9" ]; then crash; else stop; fi
        V=$((V + 1)); version a $V; n="n$V"; new "$n"; NEW="$NEW $n"
        slow $ms; start
        if within 60 b 1; then [ $W -le 2500 ] && pass "a zone of the store is answered after $W ms" || fail "a zone of the store is answered only after $W ms"; else fail "a zone of the store is not answered"; fi
        within 60 sec 7; [ "$a" = 192.0.2.7 ] && [ $W -le 3000 ] && pass "... and the copy of the secondary after $W ms" || fail "the copy of the secondary: '$a' after $W ms"
        a=$(q a); case $a in 192.0.2.$V|192.0.2.$((V - 1))) pass "... the changed zone in one of its versions";; *) fail "the changed zone: '$a'";; esac
        within 150 a $V && pass "2: the change is served after $W ms" || fail "2: the change is not served: $(q a)"
        within 150 "$n" 1 && pass "2: the new zone is served after $W ms" || fail "2: the new zone is not served"
        slow 0; sleep 3
    done
done
stop; away; start
T0=$(now); ok=1; within 30 a $V || ok=0; for n in $NEW; do within 30 "$n" 1 || ok=0; done
[ $ok = 1 ] && pass "2: a start with the database away has all of it" || fail "2: with the database away: a $(q a), $(for n in $NEW; do echo "$n $(q "$n")"; done)"
crash; back

echo "== 2b: a disk that hangs is said"
K="./karictl -c $T/karictl.conf"
V=$((V + 1)); version a $V; slow 15000; start
within 20 b 1 && pass "a zone of the store is answered after $W ms" || fail "no answer"
R=$($K reload b.test 2>&1); echo "$R" | grep -q "^ERROR timeout: the zone store takes no changes yet: the checkpoint of its start has run for" && pass "karictl reload: $R" || fail "karictl reload: $R"
kari_wait_log "$T/k.log" "store: the checkpoint of the start has been running for 1[0-9] s" 20 && pass "a WARNING after 10 s" || fail "no WARNING after 10 s"
R=$($K store -k 2>/dev/null | sed -n "s/^store.checkpoint.start_running_ms=//p"); [ "${R:-0}" -ge 10000 ] && pass "karictl store: it has run for $R ms" || fail "karictl store: start_running_ms '$R'"
$K dbstatus 2>&1 | grep -q "the checkpoint of the start has run for [0-9]* s" && pass "karictl dbstatus says it" || fail "karictl dbstatus does not say it"
$K dbstatus b.test 2>&1 | grep -q "the database may have a newer version: the zone store takes no changes yet" && pass "karictl dbstatus <zone> says it" || { fail "karictl dbstatus b.test"; $K dbstatus b.test | head -5; }
slow 0; kari_wait_log "$T/k.log" "the checkpoint of the start took [0-9]* ms" 60 && pass "its end is said" || fail "its end is not said"
T0=$(now); within 60 a $V && pass "the change is served" || fail "the change is not served: $(q a)"
R=$($K reload b.test 2>&1); case $R in OK*) pass "karictl reload: $R";; *) fail "karictl reload: $R";; esac
[ "$($K store -k 2>/dev/null | sed -n "s/^store.checkpoint.start_running_ms=//p")" = 0 ] || fail "karictl store: start_running_ms is not 0"
sleep 3; stop

echo "== 3: SIGTERM during the checkpoint of the start"
for n in 1 2; do
    slow 3000; start; within 60 b 1 || fail "no answer"
    kill -TERM "$SRV"; t=$(now)
    [ $n = 2 ] && { sleep 0.5; kill -TERM "$SRV"; }
    if [ $n = 1 ]; then ended 100 && pass "the server ends by itself after $(($(now) - t)) ms" || { fail "the server does not end"; crash; }
    else ended 5 && pass "two SIGTERMs: it ends after $(($(now) - t)) ms" || { fail "two SIGTERMs: the server does not end"; crash; }; pkill -KILL -f -- "-c $T/k.conf"; pkill -KILL -f "$T/karidns-dbloader"; fi
    slow 0; away; start
    all "... and the next start has the store" $V
    if [ $n = 1 ]; then grep -q "the last stop was not clean" "$T/k.log" && fail "the stop was not clean" || pass "... which was closed clean"; fi
    crash; back
done

echo "== 4: kill -9 during the start, again and again"
i=0; bad=0
while [ $i -lt 14 ]; do
    slow $((100 + (i * 7 % 5) * 150)); start; sleep "$(perl -e 'printf "%.2f", 0.1 + ($ARGV[0] * 13 % 14) * 0.25' "$i")"
    [ $((i % 3)) = 0 ] && { V=$((V + 1)); version a $V; sleep 0.5; }
    grep -qE "\(store.open\)|\(store.damaged\)|moved aside" "$T/k.log" && { bad=1; grep -E "store" "$T/k.log" | head -5 | cut -c1-240; }
    crash; i=$((i + 1))
done
[ $bad = 0 ] && pass "no start found a damaged store" || fail "a start found a damaged store"
slow 0; start; all "every zone is there" $V; sleep 3; stop
away; start; all "... also from the store alone" $V; crash; back

echo "== 5: the checkpoint of the start fails"
V=$((V + 1)); version a $V; new late
# state WORD: `karictl store` says that of the journal
state() { ./karictl -c "$T/karictl.conf" store > "$T/ks" 2>&1; sed -n "/^journal:/,/^[a-z]*:\$/s/^ *state = //p" "$T/ks" | head -1; }
slow 300 1; start
all "the zones of the store are answered" $((V - 1))
kari_wait_log "$T/k.log" "the checkpoint of the start failed" 20 && pass "an ERROR says so" || fail "no ERROR"
[ "$(state)" = failed ] && pass "karictl store: the journal is failed" || { fail "karictl store: the state is '$(state)'"; head -30 "$T/ks"; }
R=$($K reload a.test 2>&1); case $R in ERROR*"the zone store takes no changes: a write to its disk failed"*) pass "karictl reload: $R";; *) fail "karictl reload: $R";; esac
$K dbstatus a.test 2>&1 | grep -q "the database may have a newer version: the zone store takes no changes: a write to its disk failed" && pass "karictl dbstatus <zone> says it" || { fail "karictl dbstatus a.test"; $K dbstatus a.test | head -5; }
sleep 45; all "... and later" $((V - 1))
n=$(grep -c "batch [0-9]* ([a-z]*) sent" "$T/k.log"); [ "$n" -ge 2 ] && [ "$n" -le 9 ] && pass "the loader reads the database again after growing pauses: $n times in 45 s" || fail "the loader read the database $n times in 45 s"
stop; slow 0; start
within 30 a $V && within 30 late 1 && pass "the next start follows the database" || fail "the next start: a $(q a), late $(q late)"
sleep 3; stop

MNT="$T/small"; mkdir "$MNT"
if [ "$(id -u)" = 0 ] && mount -t tmpfs -o size=64m tmpfs "$MNT" 2> "$T/mount.err"; then
    MOUNTED=1
    echo "== 6: the disk is full"
    chown "$ME" "$MNT"; chmod 700 "$MNT"; rm -rf "$MNT/store"; sed "s|store \"$T/st/store\";|store \"$MNT/store\"; store-segment-size 1m;|" "$T/k.conf" > "$T/k2.conf"; mv "$T/k2.conf" "$T/k.conf"
    slow 0; env "$KARIDNS" -c "$T/p.conf" -f > "$T/p.log" 2>&1 & PRI=$!
    kari_wait_port "$PORT2" 20 || fail "the primary does not start"
    start; all "a new store on a small file system" $V; sleep 3; stop
    kari_kill_tree "$PRI"; PRI=""
    for how in "a clean stop" "kill -9"; do
        start; all "the store on the small file system" $V
        V=$((V + 1)); version a $V; T0=$(now); within 30 a $V || fail "the change is not served"
        if [ "$how" = "kill -9" ]; then crash; else sleep 2; stop; fi
        dd if=/dev/zero of="$MNT/fill" bs=64k > /dev/null 2>&1; dd if=/dev/zero bs=512 >> "$MNT/fill" 2> /dev/null
        V=$((V + 1)); version a $V; new "room$V"
        start
        within 20 b 1 && pass "after $how, with a full disk: a zone of the store is answered after $W ms" || fail "a zone of the store is not answered"
        # (a change is taken into memory, or waits: which of the two is not looked at)
        T0=$(now); within 20 c 1 && within 20 d 1 && within 20 sec 7 && [ -n "$(q a)" ] && pass "... all of them" || fail "... not all of them: a $(q a), c $(q c), d $(q d), sec $(q sec)"
        kari_wait_log "$T/k.log" "the journal cannot be written: no space" 20 && pass "... it is said" || fail "nothing is said of the full disk"
        [ "$(state)" = nospace ] && pass "karictl store: the journal is nospace" || { fail "karictl store: the state is '$(state)'"; head -30 "$T/ks"; }
        sleep 5; [ "$(q b)" = 192.0.2.1 ] && [ "$(q sec)" = 192.0.2.7 ] || fail "... later: b $(q b), sec $(q sec)"
        rm "$MNT/fill"; T0=$(now)
        within 90 a $V && pass "room again: the change is served after $W ms" || fail "room again: the change is not served: $(q a)"
        within 90 "room$V" 1 && pass "... and the new zone" || fail "... the new zone is not served"
        kari_wait_log "$T/k.log" "the journal is written again" 5 && [ "$(state)" = ok ] && pass "... the journal is ok" || fail "... the state is '$(state)'"
        sleep 3; crash; away; start
        T0=$(now); within 30 a $V && within 30 "room$V" 1 && pass "... and stored" || fail "... not stored: a $(q a), room$V $(q "room$V")"
        crash; back
    done
else
    echo "SKIP: 6: needs root and a tmpfs"
fi
echo "run_store_start_test: $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]
