#!/bin/sh
# ==============================================================================
# run_karictl_support_report_test.sh - karictl support-report [-o FILE] [-c CONFIG] [--names] (0.8 B4)
#
#   A  no server: the report is written all the same (exit 0), mode 0600 whatever the umask is, "not asked" for the replies, no secret with and
#      without --names, no name, address or path without --names, the same pseudonyms every time
#   B  the output file: an existing file and a symbolic link (to a file, dangling) are refused and what they name is not touched
#   C  usage errors (exit 2), an unreadable -c (exit 1), -h, the crash records (named, never copied)
#   D  a running server: the replies are in the report, the configuration is the one the server runs with, no secret, no name; --names
#   E  every example of the help text and of docs/karictl.md runs
#   F  the vocabulary of the anonymizer has every word the configuration parser compares with (src/SIBLINGS [config-vocabulary])
#
# SKIP (exit 0, with the reason) without karictl; D without karidns, F without the sources or test_karictl_report.
# ==============================================================================
. "$(dirname "$0")/lib_proc.sh"
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
KARIDNS=${KARIDNS:-$ROOT_DIR/karidns}
KARICTL=${KARICTL:-$ROOT_DIR/karictl}
VOCAB_BIN=${VOCAB_BIN:-$ROOT_DIR/test_karictl_report}
[ -x "$KARICTL" ] || { echo "SKIP: $KARICTL is not built"; exit 0; }

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karictl_support.XXXXXX") || exit 1
chmod 755 "$T"
SERVER_PID=""
cleanup() {
    set +e
    [ -n "$SERVER_PID" ] && kari_kill_tree "$SERVER_PID"
    kari_kill_conf "$T/live.conf"
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

mode_of() { ls -ld "$1" | cut -c1-10; }      # (stat has other options on every system; perl may be missing)
RW="-rw-------"
# in_file FILE WORD...: the words that are in the file (letter case ignored)
in_file() { f=$1; shift; for w in "$@"; do grep -q -i -F -e "$w" "$f" && printf '%s ' "$w"; done; }

TSIG_SECRET="c3VwcG9ydC1yZXBvcnQtdHNpZy1zZWNyZXQtMDAx"
CTL_SECRET="c3VwcG9ydC1yZXBvcnQtY29udHJvbC1zZWNyZXQ="
COOKIE_SECRET="00112233445566778899aabbccddeeff"

# ---------------------------------------------------------------- the configurations
# (rich.conf is only read by karictl: it has every place a secret or a name can be in, also some karidns refuses)
mkdir "$T/state" "$T/secretdir"
cat > "$T/rich.conf" <<EOF
// a comment with Comment-Secret-1 and zone commentzone.test
options {
    directory "$T/state";
    listen-on port 5353 { 10.20.30.40; 127.0.0.1; };
    listen-on-v6 { fd12:3456:789a::53; ::1; };
    cookie-secret "$COOKIE_SECRET";   # Comment-Secret-2
    server-id "nameserver-osaka";
    /* Comment-Secret-3
       over two lines */
};
acl officenet { 10.20.0.0/16; fd12:3456::/32; !10.20.30.99; };
key "partner-xfer" { algorithm hmac-sha256; secret "$TSIG_SECRET"; };
key
  'bare' { algorithm "hmac-sha256"; secret
     BareSecretWithoutQuotes123; };
control-channel { socket "$T/secretdir/ctl.sock"; keys { "partner-xfer"; }; };
database "customers" {
    type postgresql;
    conninfo "host=10.20.30.41 user=dbaccount password=DsnPassword1 dbname=dnsdata";
    conninfo-file "$T/secretdir/pg.conninfo";
    dsn "postgres://dbaccount:UriPassword2@10.20.30.41:5432/dnsdata?sslpassword=UriPassword3";
    password "PlainPassword4";
    webhook-secret "WebhookSecret5"; totp-secret WebhookSecret6;
};
view "internal-tokyo" {
    match-clients { officenet; key "partner-xfer"; };
    zone "corp-payroll.test" {
        type primary; file "$T/secretdir/corp-payroll.zone"; also-notify { 10.20.30.42 key "partner-xfer"; };
        allow-transfer { key "partner-xfer"; 10.20.30.42; };
    };
    zone "30.20.10.in-addr.arpa" { type secondary; primaries { 10.20.30.43 port 5300; }; file "$T/secretdir/rev.zone"; };
    zone "app.corp-payroll.test" { type program; program "/opt/acmeplugins/run-me"; program-args "--token" "ArgSecret7"; program-user "acmeuser"; };
};
include "$T/secretdir/more-keys.conf";
EOF
echo 'key "inc" { secret "IncludedSecret8"; };' > "$T/secretdir/more-keys.conf"
cat > "$T/karictl.conf" <<EOF
socket "$T/control.sock";
key "karictl" { algorithm hmac-sha256; secret "$CTL_SECRET"; };
EOF
chmod 600 "$T/karictl.conf" "$T/rich.conf"
SECRETS="$TSIG_SECRET $CTL_SECRET $COOKIE_SECRET BareSecretWithoutQuotes123 DsnPassword1 UriPassword2 UriPassword3 PlainPassword4 WebhookSecret5
         WebhookSecret6 ArgSecret7 IncludedSecret8 Comment-Secret commentzone CrashRecordBody9"
NAMES="corp-payroll 30.20.10 10.20. fd12: partner-xfer officenet internal-tokyo nameserver-osaka customers dbaccount dnsdata acmeplugins run-me acmeuser
       secretdir more-keys $T"
rep() { "$KARICTL" -c "$T/karictl.conf" -t 5 support-report "$@"; }

# ---------------------------------------------------------------- A
echo "== A. without a server"
(umask 000; rep -c "$T/rich.conf" -o "$T/a1.txt") > "$T/a1.out" 2>&1; st=$?
[ "$st" = 0 ] && [ -s "$T/a1.txt" ] && ok "a report without a server: exit 0" || bad "report: exit $st" "$(cat "$T/a1.out")"
[ "$(mode_of "$T/a1.txt")" = "$RW" ] && ok "mode 0600 (umask 000)" || bad "mode $(mode_of "$T/a1.txt")"
grep -q "The report is in $T/a1.txt (mode 0600). Nothing was sent anywhere." "$T/a1.out" && grep -q '^The server did not answer' "$T/a1.out" \
    && ok "karictl says where the report is and that the server did not answer" || bad "messages" "$(cat "$T/a1.out")"
miss=""
for h in "versions and system" "karictl status" "karictl stats" "karictl ipcstats" "karictl tlsstats" "karictl store -k" "karictl dbstatus" "karictl plugins" "configuration" \
         "crash records" "end of the report"; do grep -q "^==== $h" "$T/a1.txt" || miss="$miss [$h]"; done
[ -z "$miss" ] && ok "every section is there" || bad "sections missing:$miss"
grep -q '^karictl: [0-9]' "$T/a1.txt" && grep -q '^system: [A-Z]' "$T/a1.txt" && ok "the versions and the system" || bad "versions" "$(head -20 "$T/a1.txt")"
[ "$(grep -c '^not asked: karictl status failed$' "$T/a1.txt")" = 6 ] && ok "the six other commands were not asked" || bad "not asked" "$(cat "$T/a1.txt")"
l=$(in_file "$T/a1.txt" $SECRETS); [ -z "$l" ] && ok "no secret in it" || bad "SECRETS in the report: $l"
l=$(in_file "$T/a1.txt" $NAMES); [ -z "$l" ] && ok "no name, address or path in it" || bad "NAMES in the report: $l"
[ "$(grep -c -F '[REDACTED]' "$T/a1.txt")" -ge 8 ] && grep -q 'zone "zone-001.example"' "$T/a1.txt" && grep -q 'allow-transfer' "$T/a1.txt" \
    && grep -q '127\.0\.0\.1' "$T/a1.txt" && ok "the statements stay, with pseudonyms and [REDACTED]" || bad "the configuration" "$(sed -n '/==== conf/,$p' "$T/a1.txt")"
rep -c "$T/rich.conf" -o "$T/a2.txt" > /dev/null 2>&1
# (the time of the report and the free memory differ)
norm() { sed -e '1d' -e '/^memory: /d' "$1"; }
norm "$T/a1.txt" > "$T/a1.n"; norm "$T/a2.txt" > "$T/a2.n"
cmp -s "$T/a1.n" "$T/a2.n" && ok "a second report has the same pseudonyms" || bad "two reports differ" "$(diff "$T/a1.n" "$T/a2.n")"
rep --names -c "$T/rich.conf" -o "$T/a3.txt" > "$T/a3.out" 2>&1; st=$?
l=$(in_file "$T/a3.txt" $SECRETS); [ "$st" = 0 ] && [ -z "$l" ] && ok "--names: no secret in it" || bad "--names: exit $st, SECRETS in the report: $l" "$(cat "$T/a3.out")"
miss=""; for w in corp-payroll.test 10.20.30.42 fd12:3456:789a::53 partner-xfer internal-tokyo "$T/secretdir/corp-payroll.zone"; do grep -q -F "$w" "$T/a3.txt" || miss="$miss $w"; done
[ -z "$miss" ] && grep -q '^NAMES: real zone names' "$T/a3.txt" && grep -q 'real names' "$T/a3.out" && ok "--names: the names are there and the report says so" || bad "--names: missing$miss"
[ "$(mode_of "$T/a3.txt")" = "$RW" ] && ok "--names: mode 0600" || bad "--names: mode $(mode_of "$T/a3.txt")"

# ---------------------------------------------------------------- B
echo "== B. the output file"
echo "precious" > "$T/victim"
ln -s "$T/victim" "$T/link.txt"; ln -s "$T/nothing-here" "$T/dangling.txt"
for f in victim link.txt dangling.txt; do
    rep -c "$T/rich.conf" -o "$T/$f" > "$T/b.out" 2>&1; st=$?
    [ "$st" = 1 ] && grep -q "$T/$f" "$T/b.out" && ok "$f is refused (exit 1)" || bad "$f: exit $st" "$(cat "$T/b.out")"
done
[ "$(cat "$T/victim")" = precious ] && [ -L "$T/link.txt" ] && [ -L "$T/dangling.txt" ] && [ ! -e "$T/nothing-here" ] && ok "nothing was written through them" || bad "a file was touched"
rep -c "$T/rich.conf" -o "$T/no/such/dir.txt" > "$T/b.out" 2>&1; st=$?
[ "$st" = 1 ] && ok "a directory that does not exist: exit 1" || bad "no directory: exit $st" "$(cat "$T/b.out")"
# the size limit stops the write: no half report stays (a coverage profile would be cut as well: none)
(trap '' XFSZ; ulimit -f 1; export LLVM_PROFILE_FILE=/dev/null; rep -c "$T/rich.conf" -o "$T/full.txt") > "$T/b.out" 2>&1; st=$?
[ "$st" = 1 ] && [ ! -e "$T/full.txt" ] && ok "a failed write: exit 1 and no file stays" || bad "failed write: exit $st" "$(cat "$T/b.out"; ls -l "$T/full.txt")"

# a server that never answers, and a signal while karictl waits for it: no empty file stays
if command -v nc > /dev/null 2>&1; then
    mkfifo "$T/hold"
    nc -lU "$T/mute.sock" < "$T/hold" > /dev/null 2>&1 & NC_PID=$!
    exec 9> "$T/hold"
    i=0; while [ $i -lt 300 ] && ! [ -S "$T/mute.sock" ]; do sleep 0.1; i=$((i + 1)); done
    "$KARICTL" -c "$T/karictl.conf" -s "$T/mute.sock" -t 10 support-report -c "$T/rich.conf" -o "$T/sig.txt" > "$T/b.out" 2>&1 & REP_PID=$!
    # (karictl is there when its child, which asks the server, is)
    i=0; while [ $i -lt 300 ] && ! ps -axo ppid= | grep -q -w "$REP_PID"; do sleep 0.1; i=$((i + 1)); done
    there=no; [ -e "$T/sig.txt" ] && there=yes
    kill -TERM "$REP_PID"; wait "$REP_PID"; st=$?
    exec 9>&-
    kill "$NC_PID" 2>/dev/null; wait "$NC_PID" 2>/dev/null
    [ $i -lt 100 ] && [ "$st" = 143 ] && [ "$there" = no ] && [ ! -e "$T/sig.txt" ] && ok "a signal while the server is asked: no file is left" \
        || bad "a signal while the server is asked: exit $st, waited $i, the file was there: $there" "$(cat "$T/b.out"; ls -l "$T/sig.txt" 2>&1)"
else
    echo "  (no nc: the signal test is not run)"
fi

# ---------------------------------------------------------------- C
echo "== C. usage, -c, crash records"
usage() { rep "$@" > "$T/c.out" 2>&1; st=$?; [ "$st" = 2 ] && ok "support-report $*: exit 2" || bad "support-report $*: exit $st" "$(cat "$T/c.out")"; }
usage -o; usage -c; usage -o ""; usage --bogus; usage report.txt; usage -o -
rep -c "$T/not-there.conf" -o "$T/c1.txt" > "$T/c.out" 2>&1; st=$?
[ "$st" = 1 ] && grep -q 'cannot read' "$T/c.out" && [ ! -e "$T/c1.txt" ] && ok "-c with a file that is not there: exit 1, no report" || bad "-c missing: exit $st" "$(cat "$T/c.out")"
rep -c "$T/state" -o "$T/c1.txt" > "$T/c.out" 2>&1; st=$?
[ "$st" = 1 ] && [ ! -e "$T/c1.txt" ] && ok "-c with a directory: exit 1, no report" || bad "-c directory: exit $st" "$(cat "$T/c.out")"
for h in -h --help; do rep $h > "$T/c.out" 2>&1 && grep -q 'support-report \[-o FILE\] \[-c CONFIG\] \[--names\]' "$T/c.out" && ok "support-report $h: the usage" || bad "support-report $h" "$(cat "$T/c.out")"; done
grep -q '^none found$' "$T/a1.txt" && ok "no crash record: none found" || bad "crash records" "$(sed -n '/==== crash/,$p' "$T/a1.txt")"
echo "CrashRecordBody9" > "$T/state/karidns.crash"; echo "CrashRecordBody9 older" > "$T/state/karidns.crash.2"; echo "CrashRecordBody9 core" > "$T/state/karidns.core"
rep -c "$T/rich.conf" -o "$T/c2.txt" > /dev/null 2>&1
rep --names -c "$T/rich.conf" -o "$T/c3.txt" > /dev/null 2>&1
[ "$(grep -c ' bytes, written 20' "$T/c2.txt")" = 3 ] && [ "$(grep -c "^$T/state/karidns\.\(core\|crash\|crash\.2\): [0-9]* bytes, written 20" "$T/c3.txt")" = 3 ] \
    && grep -q 'never attach one' "$T/c2.txt" && ok "crash records and a core file: named with size and time" || bad "crash records" "$(sed -n '/==== crash/,$p' "$T/c2.txt" "$T/c3.txt")"
l=$(in_file "$T/c2.txt" $SECRETS $NAMES)$(in_file "$T/c3.txt" $SECRETS); [ -z "$l" ] && ok "their content is not in the report" || bad "in the report: $l"
printf 'pid-file "%s/state/karidns.pid";\n' "$T" > "$T/pid.conf"
rep -c "$T/pid.conf" -o "$T/c4.txt" > /dev/null 2>&1
[ "$(grep -c ' bytes, written 20' "$T/c4.txt")" = 3 ] && ok "without a directory statement: next to the PID file" || bad "pid-file" "$(cat "$T/c4.txt")"

# ---------------------------------------------------------------- D
echo "== D. a running server"
if [ -x "$KARIDNS" ]; then
    PORT=$(kari_port 0 $((26000 + $$ % 4000)))
    USER_OPT=""
    [ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"nobody\";"
    cat > "$T/live.zone" <<'EOF'
$TTL 300
@ IN SOA ns1 hostmaster 2026122301 3600 600 86400 300
@ IN NS ns1
ns1 IN A 127.0.0.1
EOF
    cat > "$T/live.conf" <<EOF
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    cookie-secret "$COOKIE_SECRET";
    $USER_OPT
};
key "partner-xfer" { algorithm hmac-sha256; secret "$TSIG_SECRET"; };
key "ctlkey" { algorithm hmac-sha256; secret "$CTL_SECRET"; };
control-channel { socket "$T/control.sock"; keys { "ctlkey"; }; };
view "internal-tokyo" {
    match-clients { any; };
    zone "corp-payroll.test" { type primary; file "$T/live.zone"; allow-transfer { key "partner-xfer"; 10.20.30.42; }; };
    zone "shop.corp-payroll.test" { type primary; file "$T/live.zone"; };
};
EOF
    chmod 644 "$T/live.zone" "$T/live.conf"
    "$KARIDNS" -f "$T/live.conf" > "$T/karidns.out" 2>&1 &
    SERVER_PID=$!
    i=0
    while kari_poll i 100; do
        [ -S "$T/control.sock" ] && "$KARICTL" -c "$T/karictl.conf" -t 5 status > /dev/null 2>&1 && break
        kill -0 "$SERVER_PID" 2>/dev/null || break
        sleep 0.3
        i=$((i + 1))
    done
    if ! "$KARICTL" -c "$T/karictl.conf" status > "$T/status.txt" 2>&1; then
        bad "karidns does not answer on the control channel" "$(tail -20 "$T/karidns.out")"
    else
        LIVE_NAMES="corp-payroll internal-tokyo partner-xfer ctlkey 10.20.30.42 live.zone live.conf $T"
        rep -o "$T/d1.txt" > "$T/d.out" 2>&1; st=$?
        [ "$st" = 0 ] && ! grep -q 'did not answer' "$T/d.out" && ok "a report with the server: exit 0" || bad "live: exit $st" "$(cat "$T/d.out")"
        grep -q '^version: KariDNS' "$T/d1.txt" && grep -q '^karidns_' "$T/d1.txt" && grep -q '^store\.state=none$' "$T/d1.txt" && ! grep -q '^not asked' "$T/d1.txt" \
            && ok "the replies of status, stats and store are in it" || bad "live replies" "$(head -60 "$T/d1.txt")"
        grep -q '^# HELP' "$T/d1.txt" && bad "comment lines of stats" || ok "stats without its comment lines"
        grep -q 'zone="zone-00[0-9]\.example\.*",view="view-00[0-9]"' "$T/d1.txt" && ok "the labels of stats have the pseudonyms" || bad "stats labels" "$(grep 'zone=' "$T/d1.txt" | head)"
        # (no -c: the file is the one the server names)
        grep -q 'bind-address { 127\.0\.0\.1; }' "$T/d1.txt" && ok "the configuration is the file the server runs with" || bad "live configuration" "$(sed -n '/==== conf/,$p' "$T/d1.txt")"
        l=$(in_file "$T/d1.txt" $SECRETS); [ -z "$l" ] && ok "no secret in it" || bad "SECRETS in the report: $l"
        l=$(in_file "$T/d1.txt" $LIVE_NAMES); [ -z "$l" ] && ok "no name, address or path in it" || bad "NAMES in the report: $l" "$(grep -i -F "${l%% *}" "$T/d1.txt")"
        host=$(uname -n); h1=${host%%.*}
        if [ "$h1" = localhost ]; then :; else grep -v '^system: ' "$T/d1.txt" | grep -q -i -w -F "$h1" && bad "the host name is in the report" "$(grep -v '^system: ' "$T/d1.txt" | grep -i -w -F "$h1")" || ok "the host name is not in it"; fi
        [ "$(mode_of "$T/d1.txt")" = "$RW" ] && ok "mode 0600" || bad "mode $(mode_of "$T/d1.txt")"
        rep --names -o "$T/d2.txt" > "$T/d.out" 2>&1; st=$?
        l=$(in_file "$T/d2.txt" $SECRETS)
        [ "$st" = 0 ] && [ -z "$l" ] && grep -q 'zone="shop.corp-payroll.test\.*"' "$T/d2.txt" && grep -q "configuration file: $T/live.conf" "$T/d2.txt" \
            && ok "--names: the names, no secret" || bad "--names: exit $st, SECRETS: $l" "$(cat "$T/d.out")"
        "$KARICTL" -s "$T/control.sock" -f "$T/karictl.conf" support-report -o "$T/d3.txt" > /dev/null 2>&1 && grep -q '^version: KariDNS' "$T/d3.txt" \
            && ok "-s before the command is used" || bad "-s"
        [ -z "$(find "$T" -name 'd*.txt' -size 0)" ] || bad "an empty report"
        # a configuration this user may not read
        if [ "$(id -u)" != 0 ]; then
            chmod 000 "$T/live.conf"
            rep -o "$T/d4.txt" > "$T/d.out" 2>&1; st=$?
            [ "$st" = 0 ] && grep -q '^not readable: ' "$T/d4.txt" && grep -q 'is not in it' "$T/d.out" && ok "the server's file is not readable: a report without it, and karictl says so" \
                || bad "unreadable live.conf: exit $st" "$(cat "$T/d.out")"
            l=$(in_file "$T/d4.txt" $SECRETS $LIVE_NAMES); [ -z "$l" ] && ok "still no name in it (the zones come from the replies only)" || bad "NAMES in the report: $l"
            chmod 644 "$T/live.conf"
        fi
    fi
else
    echo "  (karidns is not built: part D is not run)"
fi

# ---------------------------------------------------------------- E
echo "== E. the examples"
mkdir "$T/ex"; cp "$T/rich.conf" "$T/ex/karidns.conf"
{ "$KARICTL" -h; [ -f "$ROOT_DIR/docs/karictl.md" ] && cat "$ROOT_DIR/docs/karictl.md"; } | sed -n 's/^[ ]*\(karictl support-report[^][|]*\)$/\1/p' | sed 's/ *#.*//' | sort -u > "$T/examples"
n=0
while read -r line; do
    n=$((n + 1))
    rm -f "$T/ex/"*.txt
    # (the example as it is written, in a directory with a karidns.conf; the words after karictl are the arguments)
    (cd "$T/ex" && "$KARICTL" -c "$T/karictl.conf" ${line#karictl }) > "$T/e.out" 2>&1; st=$?
    set -- "$T/ex/"*.txt
    [ "$st" = 0 ] && [ -s "$1" ] && [ "$(mode_of "$1")" = "$RW" ] && ok "$line" || bad "$line: exit $st" "$(cat "$T/e.out")"
done < "$T/examples"
[ "$n" -ge 2 ] && ok "$n examples found" || bad "only $n examples in the help text and the manual"

# ---------------------------------------------------------------- F
echo "== F. the vocabulary"
PARSER="$ROOT_DIR/src/config/dns_config_parser.c"
if [ -f "$PARSER" ] && [ -x "$VOCAB_BIN" ]; then
    words=$(grep -E -o 'str(case)?cmp\([^"]*, *"[A-Za-z0-9_.-]+"\)' "$PARSER" | sed -e 's/")$//' -e 's/.*"//' | grep "[A-Za-z]" | sort -u)
    # shellcheck disable=SC2086
    set -- $words
    unknown=$("$VOCAB_BIN" --unknown "$@"); st=$?
    [ "$st" = 0 ] && [ $# -gt 200 ] && [ -z "$unknown" ] && ok "the $# words the parser compares with are known to the anonymizer" \
        || bad "words of $PARSER that are not in k_vocab of tools/admin/karictl_report.c ($# read, exit $st):" "$unknown"
    [ "$("$VOCAB_BIN" --unknown corp-payroll)" = corp-payroll ] && ok "(control: a zone name is not)" || bad "--unknown does not report an unknown word"
else
    echo "  (the sources or test_karictl_report are missing: part F is not run)"
fi

echo
echo "karictl support-report: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]
