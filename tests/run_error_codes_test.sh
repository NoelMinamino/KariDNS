#!/bin/sh
# run_error_codes_test.sh - the error codes of the server's log, "[Prefix] (code) text" (0.8 B4; src/lib/dns_error_codes.h, docs/errors.md).
#
# 1. The table, the calls in src/ and docs/errors.md agree (tests/check_error_codes.pl), and the check finds each kind of difference in a copy.
# 2. A running server writes the codes for real failures: zone files (a syntax error, a missing file, max-records), the start (a second instance, a
#    port in use, a log file, the user, a store that is no directory), a reload, a wrong control key, a dead primary, a wrong TSIG secret, a NOTIFY nobody takes.
# 3. A crash with restart-on-crash; an ordinary stop writes no code; no restart after a SIGKILL, and the log says so.
# 4. Needs root, karidns-dbloader (SQLite3 driver) and the sqlite3 tool: a zone of the database that is refused, a database that cannot be read.
# Every code the servers wrote is one of the table.
# Part 1 runs everywhere, the others on FreeBSD (root or not).  About 30 seconds.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"
CHECK="$DIR/check_error_codes.pl"
[ -f "$ROOT/src/lib/dns_error_codes.h" ] || { echo "SKIP: the sources are not here"; exit 0; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_codes.XXXXXX") || exit 1
T=$(cd "$T" && pwd -P)
chmod 755 "$T"
ASRV=""; BSRV=""; DSRV=""; HOLD=""
cleanup() {
    for _p in $ASRV $BSRV $DSRV $HOLD; do kari_kill_tree "$_p" 2>/dev/null; done
    kari_kill_conf "$T/a.conf" "$T/b.conf" "$T/d.conf" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
trap "exit 130" INT TERM
ulimit -c 0
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | tail -20 | cut -c1-300 | sed 's/^/         /'; }
finish() { echo; echo "error codes: $PASS passed, $FAILS failed"; [ "$FAILS" = 0 ]; exit $?; }

echo "=== 1. the table, the sources and the documentation ==="
out=$(perl "$CHECK" 2>&1) && ok "$out" || bad "they differ" "$out"
mkdir "$T/m"
cp -R "$ROOT/src" "$ROOT/docs" "$T/m/" && cp "$ROOT/README.md" "$T/m/"
perl "$CHECK" --root "$T/m" > /dev/null 2>&1 && ok "(control: the copy is good)" || bad "the check fails on a copy" "$(perl "$CHECK" --root "$T/m" 2>&1)"
# mutant NAME FILE PERL-CODE EXPECTED: the change of FILE is found, with a message that has EXPECTED
mutant() {
    cp "$T/m/$2" "$T/keep"
    perl -pi -e "$3" "$T/m/$2"
    if cmp -s "$T/keep" "$T/m/$2"; then bad "$1: the change did nothing"; return; fi
    out=$(perl "$CHECK" --root "$T/m" 2>&1); _st=$?
    cp "$T/keep" "$T/m/$2"
    [ $_st = 1 ] && printf '%s\n' "$out" | grep -qF -- "$4" && ok "found: $1" || bad "$1: exit $_st, wanted '$4'" "$out"
}
H=src/lib/dns_error_codes.h
mutant "a code without a row in the docs" docs/errors.md '$_ = "" if /^\| `store\.full`/' "docs/errors.md: no row for store.full"
mutant "a row for a code that is not there" docs/errors.md 's/^\| `store\.full`/| `store.gone`/' "(store.gone): not a code of dns_error_codes.h"
mutant "a row twice" docs/errors.md '$_ .= $_ if /^\| `store\.full`/' "(store.full): two rows"
mutant "rows in another order" docs/errors.md 'if (/^\| `xfr\.tsig`/) { $k = $_; $_ = "" } elsif ($k && /^\| `xfr\.limit`/) { $_ .= $k }' "not in the order"
mutant "another severity in the docs" docs/errors.md 's/error, warning/error/ if /^\| `xfr\.tsig`/' "(xfr.tsig): the second cell must be: error, warning; \`[AXFR]\`"
mutant "a row without an action" docs/errors.md 's/\| [^|]* \|$/| |/ if /^\| `xfr\.tsig`/' "(xfr.tsig): no action"
mutant "a quoted line with an unknown code" docs/karidns.md 's/\(xfr\.failed\)/(xfr.fail)/' "docs/karidns.md: quotes (xfr.fail)"
mutant "a call with a code that is not in the table" src/server/xfr/dns_axfr_ixfr.c 's/\(xfr\.failed\) Failed to transfer/(xfr.nope) Failed to transfer/' "(xfr.nope) is not in dns_error_codes.h"
mutant "a call with another severity" src/server/xfr/dns_axfr_ixfr.c 's/LOG_ERR, "\[AXFR\] \(xfr\.limit\)/LOG_WARNING, "[AXFR] (xfr.limit)/' "xfr.limit: a line of severity W"
mutant "a call with a severity below warning" src/server/xfr/dns_axfr_ixfr.c 's/LOG_ERR, "\[AXFR\] \(xfr\.limit\)/LOG_INFO, "[AXFR] (xfr.limit)/' "(xfr.limit) is not in a line of severity"
mutant "a call with another prefix" src/server/core/dns_control.c 's/"\[Control\] \(alert\.raised\)/"[Alert] (alert.raised)/' "alert.raised: the prefix [Alert]"
mutant "a code without a prefix" src/server/core/dns_control.c 's/"\[Control\] \(alert\.raised\)/"(alert.raised)/' '(alert.raised) has no "[Prefix] " in front'
mutant "a code no call uses" src/server/core/dns_control.c 's/\(alert\.raised\) //' "alert.raised: no call in src/ writes it"
mutant "a code twice in the table" $H '$_ .= $_ if /^X \(XFR_TSIG/' "(xfr.tsig): code used twice"
mutant "an ID that is not the name" $H 's/^X \(XFR_TSIG,/X (XFR_KEY,/' "it must be XFR_TSIG"
M=src/server/core/dns_snapshot_rcu.c
mutant "a code with an underscore" $M 's/\(zone\.load\.parse\) Missing SOA/(zone.load_parse) Missing SOA/' "a malformed code"
mutant "a code with a capital" $M 's/\(zone\.load\.parse\) Missing SOA/(zone.load.Parse) Missing SOA/' "a malformed code"
mutant "a code without a dot" $M 's/\(zone\.load\.parse\) Missing SOA/(zoneparse) Missing SOA/' "a malformed code"
mutant "no blank after a code" $M 's/\(zone\.load\.parse\) Missing SOA/(zone.load.parse)Missing SOA/' "a malformed code"
mutant "two blanks before a code" $M 's/\] \(zone\.load\.parse\) Missing SOA/]  (zone.load.parse) Missing SOA/' "a malformed code"
mutant "two blanks after a code" $M 's/\(zone\.load\.parse\) Missing SOA/(zone.load.parse)  Missing SOA/' "a malformed code"
mutant "a code lost at one of its calls" $M 's/\(zone\.load\.parse\) Missing SOA/Missing SOA/' "(a code lost or added at a call?"
mutant "a malformed code in the store" src/server/store/dns_store.c 's/"\(store\.write\) store: the index/"(store_write) store: the index/' "a malformed code"
mutant "a malformed code in the loader" src/db/karidns_dbloader.c 's/server_code\("\(db\.signer\.stuck\) "\)/server_code("(db.signer.stuck)")/' "a malformed code"
mutant "a malformed code in a quoted line" docs/karidns.md 's/\(xfr\.failed\)/(xfr_failed)/' "docs/karidns.md: quotes (xfr_failed)"
mutant "a quoted line without its code" docs/karidns.md 's/\(db\.queries\.dropped\) 120/120/' "without its code (db.queries.dropped)"
mutant "a code of a helper program that is not taken from its constant" src/server/core/dns_child_sup.c 's/g->codes\.stopped, g->name, why/g->name, g->name, why/' "must be a field of \`codes\`"
mutant "a helper program with a code that is not in the table" src/server/core/dns_tls_sup.c 's/"tls\.proxy\.stopped"/"tls.proxy.gone"/' "(tls.proxy.gone) is not in dns_error_codes.h"
mutant "a helper program that lacks a code" src/server/core/dns_tls_sup.c 's/, \.unusable = "tls\.proxy\.unusable"//' "needs .stopped and .unusable"
mutant "an unknown area" $H 's/^X \(XFR_TSIG, "xfr/X (AXFR_TSIG, "axfr/' "(axfr.tsig): not '<area>.<subject>"
mutant "an entry of another form" $H 's/"\)$/" )/ if /^X \(XFR_TSIG/' "not in the form X (ID"
mutant "a code of karicheck" $H 's/^X \(XFR_TSIG, "xfr\.tsig"/X (ZONE_SOA_MISSING, "zone.soa.missing"/; ' "is a code of karicheck too"

[ "$(uname -s)" = FreeBSD ] || { echo "(the server runs on FreeBSD only: parts 2 to 4 are not run)"; finish; }
KARIDNS=${KARIDNS:-$ROOT/karidns}
case "$KARIDNS" in /*) ;; *) KARIDNS=$PWD/$KARIDNS ;; esac
[ -x "$KARIDNS" ] && [ -x "$ROOT/dag" ] && [ -x "$ROOT/karictl" ] || { echo "SKIP: $KARIDNS, dag or karictl is not built: parts 2 to 4 are not run"; finish; }

echo "=== 2. a running server ==="
PA=$(kari_port 0); PB=$(kari_port 1); PD=$(kari_port 2); DEAD=$(kari_port 3); PC=$(kari_port 4)
SEC1="ZXJyb3ItY29kZXMtdGVzdC1rZXktMS0wMDAwMDAwMDA="
SEC2="ZXJyb3ItY29kZXMtdGVzdC1rZXktMi0wMDAwMDAwMDA="
U=""; [ "$(id -u)" = 0 ] && U='user "nobody"; group "nobody";'
mkdir "$T/logs" "$T/logs/adir" "$T/run"; chmod 777 "$T/logs"
zone() { printf '$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n'; }
zone > "$T/good.zone"; zone > "$T/big.zone"
{ zone; echo 'bad IN A 192.0.2.999'; } > "$T/broken.zone"
chmod 644 "$T"/*.zone
printf 'key "ctl" { algorithm hmac-sha256; secret "%s"; };\n' "$SEC1" > "$T/ctl.key"
printf 'key "ctl" { algorithm hmac-sha256; secret "%s"; };\n' "$SEC2" > "$T/bad.key"
chmod 600 "$T/ctl.key" "$T/bad.key"
# a_conf FILE OPTIONS PORT SOCKET LOGFILE: server A
a_conf() {
    cat > "$1" <<EOC
options { listen-on { 127.0.0.1; }; port $3; min-retry-time 1; $2 };
control-channel { socket "$4"; algorithm hmac-sha256; secret "$SEC1"; };
key "k" { algorithm hmac-sha256; secret "$SEC2"; };
logging {
    channel all { file "$5"; severity debug 1; print-category yes; print-severity yes; };
    category default { all; }; category security { all; };
};
zone "good.test" { type primary; file "$T/good.zone"; notify explicit; also-notify { 127.0.0.1 port $DEAD; }; };
zone "broken.test" { type primary; file "$T/broken.zone"; };
zone "missing.test" { type primary; file "$T/missing.zone"; };
zone "big.test" { type primary; file "$T/big.zone"; max-records 3; };
zone "dead.test" { type secondary; primaries { 127.0.0.1 port $DEAD; }; };
zone "key.test" { type secondary; primaries { 127.0.0.1 port $PB key k; }; };
EOC
    chmod 644 "$1"
}
a_conf "$T/a.conf" "$U pid-file \"$T/run/a.pid\";" "$PA" "$T/a.sock" "$T/logs/a.log"
cat > "$T/b.conf" <<EOC
options { $U listen-on { 127.0.0.1; }; port $PB; pid-file "$T/run/b.pid"; restart-on-crash yes; };
key "k" { algorithm hmac-sha256; secret "$SEC1"; };
zone "key.test" { type primary; file "$T/good.zone"; allow-transfer { key k; }; };
EOC
chmod 644 "$T/b.conf"
ctl() { "$ROOT/karictl" -t 10 -s "$T/a.sock" -f "$T/ctl.key" "$@" 2>&1; }
answers() { [ "$("$ROOT/dag" @127.0.0.1 -p "$1" "$2" A +short +time=1 +tries=1 2>/dev/null)" = 192.0.2.10 ]; }
wait_answers() { _wa=0; while kari_poll _wa 150; do answers "$1" "$2" && return 0; sleep 0.1; _wa=$((_wa + 1)); done; return 1; }
# has WHAT LOG PATTERN [SECONDS]: a line of LOG matches PATTERN
has() { if kari_wait_log "$2" "$3" "${4:-10}"; then ok "$1: $(grep -- "$3" "$2" | head -1 | sed 's/^KariDNS [0-9]* - - //' | cut -c1-130)"; else bad "$1: no line '$3'" "$(tail -n 12 "$2" 2>/dev/null)"; fi; }
gone() { _g=0; while [ $_g -lt 200 ] && kari_alive "$1"; do sleep 0.1; _g=$((_g + 1)); done; ! kari_alive "$1"; }

"$KARIDNS" -f -c "$T/b.conf" > "$T/b.log" 2>&1 & BSRV=$!
wait_answers "$PB" www.key.test || bad "server B does not answer" "$(cat "$T/b.log")"
"$KARIDNS" -f -c "$T/a.conf" > "$T/a.err" 2>&1 & ASRV=$!
wait_answers "$PA" www.good.test && ok "a server with three bad zones answers for the good one" || bad "server A does not answer" "$(cat "$T/a.err")"
L=$T/logs/a.log
has "a mistake in a zone file" "$L" "^zoneload: error: \[Zone\] (zone\.load\.parse) .*broken\.test"
has "a missing zone file" "$L" "^zoneload: error: \[Zone\] (zone\.load\.read) .*missing\.test"
has "max-records" "$L" "^zoneload: error: \[Zone\] (zone\.load\.limit) .*big\.test"
has "the summary of the start" "$L" "^general: error: \[Startup\] (zone\.load\.failed) 3 zone(s) failed to load"
has "a primary that is not there" "$L" "^xfer-in: error: \[AXFR\] (xfr\.failed) Failed to transfer zone dead\.test" 20
has "another TSIG secret" "$L" "^xfer-in: [a-z]*: \[AXFR\] (xfr\.tsig) .*key\.test" 20
"$ROOT/karictl" -t 10 -s "$T/a.sock" -f "$T/bad.key" status > /dev/null 2>&1 && bad "a wrong control key was taken" || ok "a wrong control key is refused"
has "a wrong control key" "$L" "^general: error: \[Control\] (ctl\.auth) connection"
ctl notify good.test > /dev/null
has "a NOTIFY nobody takes" "$L" "^notify: warning: \[Notify\] (notify\.failed) .*good\.test" 30
cp "$T/a.conf" "$T/a.good"
sed "s/port $PA;/port $PC;/" "$T/a.good" > "$T/a.conf"; ctl reload > /dev/null
has "a reload with another port" "$L" "^config: warning: \[Config\] (conf\.reload\.restart-needed) .*port"
has "the summary of the reload" "$L" "^config: error: \[Config\] (zone\.load\.failed) Configuration reloaded, but 3 zone(s)"
{ zone; echo 'bad IN A 192.0.2.999'; } > "$T/good.zone"; cp "$T/a.good" "$T/a.conf"; ctl reload > /dev/null
has "the summary of a reload that breaks a zone in service" "$L" "^config: error: \[Config\] (zone\.load\.failed) Configuration reloaded, but 4 zone(s)"
answers "$PA" www.good.test && ok "that zone answers with its old version" || bad "good.test does not answer after a reload of a broken file"
zone > "$T/good.zone"; ctl reload > /dev/null
echo 'options { nonsense yes; };' >> "$T/a.conf"; ctl reload > /dev/null
has "a configuration with an error" "$L" "\[Config\] (conf\.reload\.failed) Failed to reload"
cp "$T/a.good" "$T/a.conf"

# refused CODE WHAT CONF [PREFIX]: a start that is refused says so with that code on standard error
refused() {
    "$KARIDNS" -f -c "$3" > "$T/r.log" 2>&1 & _r=$!
    if gone "$_r"; then wait "$_r"; _rc=$?; else kari_kill_tree "$_r"; _rc=0; fi
    cat "$T/r.log" >> "$T/refused.log"
    [ $_rc != 0 ] && grep -q "\[$4\] ($1) " "$T/r.log" && ok "$2: $(grep "($1) " "$T/r.log" | head -1 | sed 's/^KariDNS [0-9]* - - //' | cut -c1-130)" || bad "$2: exit $_rc, no ($1)" "$(cat "$T/r.log")"
}
refused start.config "no configuration file" "$T/nofile.conf" Config
echo 'options { nonsense yes; };' > "$T/c.conf"
refused start.config "a mistake in the configuration" "$T/c.conf" Config
refused start.running "a second instance" "$T/a.conf" Startup
# (another program: two servers of one user may share a port, SO_REUSEPORT_LB)
perl -MIO::Socket::INET -e 'my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $ARGV[0], Proto => "tcp", Listen => 1) or die "port $ARGV[0]: $!\n"; sleep 120' "$PC" & HOLD=$!
kari_wait_tcp_port "$PC"
a_conf "$T/c.conf" "$U pid-file none;" "$PC" "$T/c.sock" "$T/logs/c.log"
refused start.bind "a port in use" "$T/c.conf" Startup
kari_kill_tree "$HOLD"; wait "$HOLD" 2>/dev/null; HOLD=""
a_conf "$T/c.conf" "$U pid-file none;" "$PC" "$T/c.sock" "$T/logs/adir"
refused log.open "a log file that is a directory" "$T/c.conf" Logging
if [ "$(id -u)" = 0 ]; then a_conf "$T/c.conf" "pid-file none;" "$PC" "$T/c.sock" "$T/logs/c.log"; else a_conf "$T/c.conf" 'user "root"; pid-file none;' "$PC" "$T/c.sock" "$T/logs/c.log"; fi
refused start.identity "no user to run as" "$T/c.conf" Config
ln -s "$T/nothing" "$T/run/link.pid"
a_conf "$T/c.conf" "$U pid-file \"$T/run/link.pid\";" "$PC" "$T/c.sock" "$T/logs/c.log"
refused start.directory "a PID file that is a symbolic link" "$T/c.conf" Startup
if [ "$(id -u)" = 0 ]; then
    mkdir "$T/open"; chmod 777 "$T/open"
    a_conf "$T/c.conf" "$U pid-file \"$T/open/c.pid\";" "$PC" "$T/c.sock" "$T/logs/c.log"
    refused start.directory "a PID file directory others can write to" "$T/c.conf" Startup
fi
kill -TERM "$ASRV"
gone "$ASRV" && ok "server A stopped" || bad "server A did not stop"
ASRV=""
: > "$T/notadir"
sed "s#^options {#options { zone-store \"$T/notadir\";#; s#logs/a\.log#logs/a2.log#" "$T/a.good" > "$T/a.conf"
"$KARIDNS" -f -c "$T/a.conf" > "$T/a2.err" 2>&1 & ASRV=$!
wait_answers "$PA" www.good.test || bad "server A does not answer with a store that cannot be opened" "$(cat "$T/a2.err")"
has "a zone store that is no directory" "$T/logs/a2.log" "^general: error: \[Startup\] (store\.open) the zone store is off"
kill -TERM "$ASRV"
gone "$ASRV" || bad "server A did not stop"
ASRV=""

echo "=== 3. a crash and a restart ==="
# router: the PID of the first router of server B
router() { for _k in $(pgrep -P "$BSRV"); do procstat -t "$_k" 2>/dev/null | awk 'NR > 1 { print $4 }' | grep -qx kd-router0 && { echo "$_k"; return 0; }; done; return 1; }
R=""; i=0; while kari_poll i 100 && ! R=$(router); do sleep 0.1; i=$((i + 1)); done
[ -n "$R" ] && kill -SEGV "$R" || bad "no router of server B"
has "a process was killed by a signal" "$T/b.log" "\[Manager\] (proc\.died) Child process $R (.*) killed by signal 11" 20
if grep -q __asan_init "$KARIDNS" || grep -q __tsan_init "$KARIDNS"; then echo "  (a sanitizer: no crash record)"; else
    has "the crash record" "$T/b.log" "\[Manager\] (proc\.crashed) .* crashed: signal 11" 20; fi
has "the restart" "$T/b.log" "\[Manager\] (proc\.restart\.scheduled) restart-on-crash: the server starts again" 20
kari_wait_log "$T/b.log" "Restarted after a crash" 20
wait_answers "$PB" www.key.test && ok "server B is back" || bad "server B did not come back" "$(tail "$T/b.log")"
n=$(grep -c '\] ([a-z]*\.' "$T/b.log")
kill -TERM "$BSRV"
gone "$BSRV" && [ "$(grep -c '\] ([a-z]*\.' "$T/b.log")" = "$n" ] && ok "an ordinary stop writes no code" || bad "the stop of server B" "$(tail "$T/b.log")"
BSRV=""
"$KARIDNS" -f -c "$T/b.conf" > "$T/b2.log" 2>&1 & BSRV=$!
wait_answers "$PB" www.key.test || bad "server B does not start again" "$(tail "$T/b2.log")"
R=""; i=0; while kari_poll i 100 && ! R=$(router); do sleep 0.1; i=$((i + 1)); done
[ -n "$R" ] && kill -KILL "$R" || bad "no router of server B"
has "no restart after a SIGKILL" "$T/b2.log" "\[Manager\] (proc\.restart\.gave-up) restart-on-crash: no restart after a SIGKILL" 20
gone "$BSRV" && ! grep -q "proc\.restart\.scheduled" "$T/b2.log" && ok "the server stays down" || bad "server B after the SIGKILL" "$(tail "$T/b2.log")"
BSRV=""

echo "=== 4. the database ==="
if [ "$(id -u)" != 0 ]; then echo "  (needs root: not run)"
elif ! { [ -x "$ROOT/karidns-dbloader" ] && "$ROOT/karidns-dbloader" --drivers | grep -qx sqlite3 && command -v sqlite3 > /dev/null 2>&1; }; then echo "  (karidns-dbloader with SQLite3 or the sqlite3 tool is missing: not run)"
else
    mkdir "$T/db"
    sqlite3 "$T/db/z.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null
    sqlite3 "$T/db/z.db" "INSERT INTO domains(id, name, type) VALUES (1, 'db.test', 'NATIVE'), (2, 'nosoa.test', 'NATIVE');
     INSERT INTO records(domain_id, name, type, content, ttl, disabled) VALUES (1, 'db.test', 'SOA', 'ns.db.test. host.db.test. 1 3600 600 86400 300', 300, 0),
      (1, 'db.test', 'NS', 'ns.db.test.', 300, 0), (1, 'www.db.test', 'A', '192.0.2.10', 300, 0), (2, 'www.nosoa.test', 'A', '192.0.2.10', 300, 0);"
    chown -R nobody "$T/db"
    install -o root -g wheel -m 755 "$ROOT/karidns-dbloader" "$T/karidns-dbloader"
    cat > "$T/d.conf" <<EOC
options { user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PD;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; poll-interval 1; }; };
logging { channel all { file "$T/logs/d.log"; severity info; print-category yes; print-severity yes; }; category default { all; }; category database { all; }; };
zone "good.test" { type primary; file "$T/good.zone"; };
EOC
    "$KARIDNS" -f -c "$T/d.conf" > "$T/d.err" 2>&1 & DSRV=$!
    wait_answers "$PD" www.db.test && ok "the database zone is served" || bad "db.test is not served" "$(cat "$T/logs/d.log" "$T/d.err")"
    has "a database zone without a SOA" "$T/logs/d.log" "^database: error: \[DB\] (db\.zone\.rejected) zone 'nosoa\.test'" 20
    has "the server's own line about it" "$T/logs/d.log" "^database: warning: \[DB\] (db\.zone\.rejected) the loader could not read zone 'nosoa\.test"
    mv "$T/db/z.db" "$T/db/away.db"; echo "this is no database, only some text that is long enough" > "$T/db/z.db"; chown nobody "$T/db/z.db"
    L4=$(pgrep -P "$DSRV" -f karidns-dbloader | head -1)
    [ -n "$L4" ] && kill -KILL "$L4" || bad "no loader process"
    has "the loader was killed" "$T/logs/d.log" "\[Manager\] (db\.loader\.stopped) Database loader (pid $L4) killed by signal 9" 20
    has "a database that cannot be read" "$T/logs/d.log" "^database: error: \[DB\] (db\.source\.failed) " 40
    kill -TERM "$DSRV"; gone "$DSRV" || bad "server D did not stop"
    DSRV=""
fi

echo "=== every code in the logs is one of the table ==="
perl "$CHECK" --list | sort -u > "$T/codes"
cat "$T"/logs/*.log "$T"/*.log "$T"/*.err 2>/dev/null | sed -n 's/^.*\[[A-Z][A-Za-z]*\( [0-9]*\)\{0,1\}\] (\([a-z][a-z0-9-]*\(\.[a-z0-9-]*\)\{1,\}\)) .*/\2/p' | sort -u > "$T/seen"
n=$(grep -c . "$T/seen"); x=$(comm -23 "$T/seen" "$T/codes")
[ -z "$x" ] && [ "$n" -ge 15 ] && ok "$n different codes, all of the table" || bad "$n codes, unknown: $x" "$(cat "$T/seen")"
finish
