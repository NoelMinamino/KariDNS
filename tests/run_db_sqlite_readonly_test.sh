#!/bin/sh
# run_db_sqlite_readonly_test.sh - the SQLite3 loader opens the database file read only (least privilege; docs/karidns-dbloader.md).
#
# A WAL database whose file is owned by root with mode 0444, in a directory that the user "nobody" may write (nobody makes -wal and
# -shm, which a WAL reader needs).  karidns-dbloader runs as nobody:
#   - --dump gives the same bytes as the dump made by root (the loader needs no write permission on the file);
#   - --check works;
#   - the database file is the same afterwards (checksum and modification time);
#   - the file is opened with O_RDONLY (ktrace, where it is available; the SQLite3 fallback of READWRITE to read only for a file
#     without write permission would pass the checks above too);
#   - a database in a directory that nobody cannot write, with no -wal and -shm yet: a clear error (nothing is created, nothing hangs).
#     --check says it from its own look at the permissions; the loader (--dump, as the supervisor runs it) names the -wal and -shm files, the
#     directory and loader-user in its error (L8: it was only SQLite's "attempt to write a readonly database" at PRAGMA journal_mode).
#
# Needs root (su to nobody).  SKIP otherwise, and without karidns-dbloader (SQLite3 driver), zone2sql or the sqlite3 CLI.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as nobody)"; exit 0; fi
for b in ./karidns-dbloader ./tests/db/zone2sql; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
./karidns-dbloader --drivers | grep -qx sqlite3 || { echo "SKIP: karidns-dbloader has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

LOADER=$ROOT/karidns-dbloader
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_dbro.XXXXXX") || exit 1
chmod 755 "$T"
trap 'rm -rf "$T"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }

cat > "$T/ro.test.zone" <<'ZEOF'
$ORIGIN ro.test.
$TTL 300
@ SOA ns1.ro.test. host.ro.test. 1 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
www A 192.0.2.10
ZEOF
mkdir "$T/rw" "$T/ro"
for d in rw ro; do
    sqlite3 "$T/$d/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null &&
        sqlite3 "$T/$d/z.db" < db/karidns_ext.sqlite3.sql &&
        ./tests/db/zone2sql --dialect sqlite3 "$T/ro.test.zone" | sqlite3 "$T/$d/z.db" || { fail "making $d/z.db"; exit 1; }
    [ "$(sqlite3 "$T/$d/z.db" 'PRAGMA journal_mode')" = wal ] || { fail "$d/z.db is not in WAL mode"; exit 1; }
    rm -f "$T/$d/z.db-wal" "$T/$d/z.db-shm"
    chown root:wheel "$T/$d/z.db" "$T/$d"
    chmod 0444 "$T/$d/z.db"
done
chmod 0777 "$T/rw"          # nobody makes -wal and -shm here
chmod 0755 "$T/ro"          # nobody cannot write here

as_nobody() { su -m nobody -c "$*"; }

"$LOADER" --dump "$T/root.kdb" --driver sqlite3 --database-file "$T/rw/z.db" 2> "$T/root.err" || { fail "the dump by root failed"; cat "$T/root.err"; exit 1; }
SUM0=$(cksum < "$T/rw/z.db"); MT0=$(stat -f %m "$T/rw/z.db" 2>/dev/null || stat -c %Y "$T/rw/z.db")

echo "== the file is read only for the loader user, the directory is writable"
mkdir "$T/out"; chown nobody "$T/out"
if as_nobody "'$LOADER' --dump '$T/out/nobody.kdb' --driver sqlite3 --database-file '$T/rw/z.db'" 2> "$T/n.err"; then pass "--dump as nobody exits 0"
else fail "--dump as nobody failed: $(head -3 "$T/n.err")"; fi
cmp -s "$T/root.kdb" "$T/out/nobody.kdb" && pass "the dump of nobody equals the dump of root" || fail "the dumps differ"
if as_nobody "'$LOADER' --check --driver sqlite3 --database-file '$T/rw/z.db'" > "$T/c.out" 2>&1; then pass "--check as nobody exits 0"
else fail "--check as nobody failed: $(head -3 "$T/c.out")"; fi
SUM1=$(cksum < "$T/rw/z.db"); MT1=$(stat -f %m "$T/rw/z.db" 2>/dev/null || stat -c %Y "$T/rw/z.db")
[ "$SUM0" = "$SUM1" ] && [ "$MT0" = "$MT1" ] && pass "the database file is not changed" || fail "the database file changed"
[ "$(stat -f %Su "$T/rw/z.db" 2>/dev/null || stat -c %U "$T/rw/z.db")" = root ] && pass "the file still belongs to root" || fail "the owner of the file changed"

echo "== O_RDONLY"
if command -v ktrace >/dev/null 2>&1 && command -v kdump >/dev/null 2>&1; then
    if ktrace -i -t cn -f "$T/k.out" "$LOADER" --check --driver sqlite3 --database-file "$T/rw/z.db" > /dev/null 2>&1 &&
       kdump -f "$T/k.out" > "$T/k.txt" 2>/dev/null && grep -q 'rw/z.db"' "$T/k.txt"; then
        # the open of the database file: kdump prints NAMI "<path>" and the call that follows it
        grep -B1 'NAMI  ".*rw/z\.db"$' "$T/k.txt" | grep 'CALL  openat' > "$T/open.txt"
        if [ -s "$T/open.txt" ] && ! grep -q 'O_RDWR\|O_WRONLY' "$T/open.txt"; then pass "the database file is opened without write access"
        else fail "the database file is opened for writing, or not at all"; head -4 "$T/open.txt"; fi
    else echo "  SKIP: ktrace did not run here (or kdump is empty)"; fi
else echo "  SKIP: no ktrace"; fi

echo "== no -wal and -shm and a directory that cannot be written"
as_nobody "'$LOADER' --check --driver sqlite3 --database-file '$T/ro/z.db'" > "$T/d.out" 2>&1
RC=$?
if [ $RC -ne 0 ] && grep -q "is not writable by the user nobody" "$T/d.out"; then pass "an error that says why (exit $RC)"
else fail "exit $RC: $(head -3 "$T/d.out")"; fi
[ ! -e "$T/ro/z.db-wal" ] && [ ! -e "$T/ro/z.db-shm" ] && pass "nothing was created" || fail "-wal or -shm appeared"
# the loader itself (what the supervisor starts: --dump reads the same way) has no check of its own before the open: SQLite says "attempt to write a readonly database" at
# PRAGMA journal_mode, and the loader's message must name the files, the directory and the way out (L8)
mkdir "$T/out2"; chown nobody "$T/out2"
as_nobody "'$LOADER' --dump '$T/out2/ro.kdb' --driver sqlite3 --database-file '$T/ro/z.db'" > "$T/d2.out" 2>&1
RC=$?
if [ $RC -ne 0 ] && grep -q "PRAGMA journal_mode: attempt to write a readonly database" "$T/d2.out" && grep -q "cannot write '$T/ro/z.db-wal' and '$T/ro/z.db-shm'" "$T/d2.out" &&
   grep -q "make '$T/ro' writable for loader-user" "$T/d2.out"; then pass "the loader names the files, the directory and the fix (exit $RC)"
else fail "exit $RC: $(head -3 "$T/d2.out")"; fi
[ ! -e "$T/ro/z.db-wal" ] && [ ! -e "$T/ro/z.db-shm" ] && pass "... and created nothing" || fail "-wal or -shm appeared"

echo "Passed: $PASS Failed: $FAILS"
[ "$FAILS" -eq 0 ]
