#!/bin/sh
# t3_xfr_convergence.sh - how AXFR / IXFR bring secondaries up to date, and where they do not.
# Not part of the test suite: it measures.  One KariDNS primary and M KariDNS secondaries (BIND / NSD secondaries too, when
# given) run on 127.0.0.1; each change pattern is applied to the primary, then the time until every secondary shows it, what the primary
# sent, CPU and RSS are recorded and the content of every zone is compared (canonical RRsets from AXFR, SHA-256).
#
# Usage: sh tests/perf/t3_xfr_convergence.sh [options]        (run it from the top of the source tree, or give the binaries)
#   --zones N          zones (default 10; 1e3, 1e5 ... are accepted)
#   --records R        records per zone, SOA included (default 20, at least 4)
#   --secondaries M    KariDNS secondaries (default 2)
#   --patterns LIST    comma-separated, run in the order given (default bump,same-serial,journal-cut,mass-delete)
#   --delete D         zones removed by mass-delete (default half of the zones, at least 1)
#   --out DIR          report directory (default ./t3_out)
#   --timeout SEC      longest wait for convergence (default 120)
#                      the primary runs with -d 1 (log rate limit 1000 lines/s); XFR counts marked ">=" are lower bounds
#   --window SEC       how long same-serial and mass-delete watch the secondaries (default 10)
#   --options STMTS    extra statements for options { } of every KariDNS server, e.g. 'serial-query-rate 200;'
#   --transfers-out N  transfers-out of the primary.  Default: twice what the secondaries may ask for at a time, 2 * secondaries * (the smaller of transfers-in
#                      and transfers-per-ns in --options; 10 and 2 without them) + 4, at least 10; a transfers-out in --options is used as it is.  Over
#                      transfers-out a request is answered SERVFAIL and its zone waits for the SOA retry time (600 s here)
#   --karidns P --karictl P --dag P    binaries (default ./karidns ./karictl ./dag)
#   --bind-named P     add a BIND secondary run with this named
#   --nsd P            add an NSD secondary run with this nsd
# Exit status: 0; 1 when bump or journal-cut did not converge to identical content; 2 for a usage or set-up error.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/../lib_proc.sh"

die() { echo "t3: $*" >&2; exit 2; }
usage() { sed -n '/^# Usage:/,/^# Exit status:/p' "$0" | sed 's/^# \{0,1\}//'; }
count_arg() {  # count_arg NAME VALUE MIN : VALUE (1000, 1e3, ...) as a plain integer
    awk -v v="$2" -v m="$3" 'BEGIN { if (v !~ /^[0-9]+([eE][0-9]+)?$/ || v + 0 < m) exit 1; printf "%d\n", v + 0 }' \
        || die "$1: '$2' is not a number of at least $3"
}

ZONES=10; RECORDS=20; SECONDARIES=2; PATTERNS=bump,same-serial,journal-cut,mass-delete; DELETE=""; OUT=t3_out
TIMEOUT=120; WINDOW=10; EXTRA=""; TOUT=""; KARIDNS=./karidns; KARICTL=./karictl; DAG=./dag; NAMED=""; NSD=""
while [ $# -gt 0 ]; do
    case "$1" in
    -h|--help) usage; exit 0 ;;
    --zones|--records|--secondaries|--patterns|--delete|--out|--timeout|--window|--options|--transfers-out|--karidns|--karictl|--dag|--bind-named|--nsd)
        [ $# -ge 2 ] || die "$1 needs a value" ;;
    *) die "unknown argument '$1' (--help)" ;;
    esac
    case "$1" in
    --zones) ZONES=$2 ;; --records) RECORDS=$2 ;; --secondaries) SECONDARIES=$2 ;; --patterns) PATTERNS=$2 ;;
    --delete) DELETE=$2 ;; --out) OUT=$2 ;; --timeout) TIMEOUT=$2 ;; --window) WINDOW=$2 ;; --options) EXTRA=$2 ;;
    --transfers-out) TOUT=$2 ;;
    --karidns) KARIDNS=$2 ;; --karictl) KARICTL=$2 ;; --dag) DAG=$2 ;; --bind-named) NAMED=$2 ;; --nsd) NSD=$2 ;;
    esac
    shift 2
done
ZONES=$(count_arg --zones "$ZONES" 1) || exit 2
RECORDS=$(count_arg --records "$RECORDS" 4) || exit 2
SECONDARIES=$(count_arg --secondaries "$SECONDARIES" 1) || exit 2
TIMEOUT=$(count_arg --timeout "$TIMEOUT" 1) || exit 2
WINDOW=$(count_arg --window "$WINDOW" 1) || exit 2
# the value of a statement in --options (the last one), or the default
option_value() { printf '%s\n' "$EXTRA" | tr ';' '\n' | awk -v k="$1" -v v="$2" '$1 == k && $2 ~ /^[0-9]+$/ { v = $2 } END { print v }'; }
_out=$(option_value transfers-out "")
if [ -n "$_out" ]; then
    [ -z "$TOUT" ] || die "--transfers-out, and transfers-out in --options: give one of them"
    TOUT=$_out; TOUT_STMT=""                          # (it is in --options, which the primary gets too)
else
    if [ -z "$TOUT" ]; then
        # BIND's default of 10 would refuse requests with many secondaries or raised limits and hide the protocol behind the quota
        # (twice: the primary frees the place of a transfer a moment after the secondary has its last message and asks for the next zone)
        _in=$(option_value transfers-in 10); _ns=$(option_value transfers-per-ns 2)
        [ "$_ns" -le "$_in" ] || _ns=$_in
        TOUT=$((2 * SECONDARIES * _ns + 4)); [ "$TOUT" -ge 10 ] || TOUT=10
    fi
    TOUT=$(count_arg --transfers-out "$TOUT" 1) || exit 2
    TOUT_STMT="transfers-out $TOUT;"
fi
if [ -z "$DELETE" ]; then DELETE=$((ZONES / 2)); [ "$DELETE" -ge 1 ] || DELETE=1; fi
DELETE=$(count_arg --delete "$DELETE" 1) || exit 2
[ "$DELETE" -le "$ZONES" ] || die "--delete is larger than --zones"
PATTERN_LIST=$(echo "$PATTERNS" | tr ',' ' ')
[ -n "$PATTERN_LIST" ] || die "--patterns is empty"
for p in $PATTERN_LIST; do
    case "$p" in bump|same-serial|journal-cut|mass-delete) ;; *) die "unknown pattern '$p'" ;; esac
done
for b in "$KARIDNS" "$KARICTL" "$DAG"; do [ -x "$b" ] || die "$b is not executable (make karidns karictl dag)"; done

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum < "$1" | awk '{ print $1 }'; }
elif command -v sha256 >/dev/null 2>&1; then sha() { sha256 -q < "$1"; }
elif command -v openssl >/dev/null 2>&1; then sha() { openssl dgst -sha256 < "$1" | awk '{ print $NF }'; }
else die "no sha256sum, sha256 or openssl"; fi

case "$(date +%N 2>/dev/null)" in
[0-9]*) now_ms() { echo $(($(date +%s%N) / 1000000)); }; CLOCK="milliseconds" ;;
*) now_ms() { echo $(($(date +%s) * 1000)); }; CLOCK="whole seconds (date has no %N)" ;;
esac

mkdir -p "$OUT" || die "cannot create $OUT"
W=$(mktemp -d "${TMPDIR:-/tmp}/t3xfr.XXXXXX") || die "mktemp failed"
chmod 755 "$W"
PIDS=""
NPID=""                      # the background NOTIFY loop of journal-cut

tree_pids() {  # tree_pids PID... : the processes and all their descendants
    for _tp in "$@"; do
        echo "$_tp"
        # shellcheck disable=SC2046
        tree_pids $(pgrep -P "$_tp" 2>/dev/null)
    done
}
stop_server() {  # stop_server PID : SIGTERM, then SIGKILL whatever of its tree is left
    [ -n "$1" ] || return 0
    _sp_all=$(tree_pids "$1")
    kill "$1" 2>/dev/null
    _sp_i=0
    while [ $_sp_i -lt 100 ]; do
        _sp_left=""
        for _sp_p in $_sp_all; do kari_alive "$_sp_p" && _sp_left="$_sp_left $_sp_p"; done
        [ -z "$_sp_left" ] && break
        sleep 0.1; _sp_i=$((_sp_i + 1))
    done
    # shellcheck disable=SC2086
    [ -z "${_sp_left:-}" ] || kari_kill_tree $_sp_left
    wait "$1" 2>/dev/null
    # forget it, so that cleanup never signals a process that got the same PID later
    _sp_keep=""
    for _sp_p in $PIDS; do [ "$_sp_p" = "$1" ] || _sp_keep="$_sp_keep $_sp_p"; done
    PIDS=$_sp_keep
    return 0
}
cleanup() {
    _rc=$?
    [ -z "$NPID" ] || kari_kill_tree "$NPID"
    for _p in $PIDS; do stop_server "$_p"; done
    if [ "$_rc" -ne 0 ]; then
        mkdir -p "$OUT/logs" && cp "$W"/*.log "$W"/*.conf "$OUT/logs/" 2>/dev/null
        echo "t3: server logs and configurations are in $OUT/logs" >&2
    fi
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

# ---------------------------------------------------------------- servers
EXTRA_KINDS=""
if [ -n "$NAMED" ]; then
    if command -v "$NAMED" >/dev/null 2>&1; then EXTRA_KINDS="$EXTRA_KINDS bind"; else echo "t3: note: $NAMED not found, BIND secondary skipped"; fi
fi
if [ -n "$NSD" ]; then
    if command -v "$NSD" >/dev/null 2>&1; then EXTRA_KINDS="$EXTRA_KINDS nsd"; else echo "t3: note: $NSD not found, NSD secondary skipped"; fi
fi
SECS=""
i=1; while [ $i -le "$SECONDARIES" ]; do SECS="$SECS s$i"; i=$((i + 1)); done
SECS="$SECS$EXTRA_KINDS"
NSERVERS=$(echo "p $SECS" | wc -w | tr -d ' ')

port_busy() {
    if command -v sockstat >/dev/null 2>&1; then sockstat -46 -l -p "$1" 2>/dev/null | grep -q ":$1 "
    elif command -v ss >/dev/null 2>&1; then ss -lntu 2>/dev/null | grep -q ":$1 "
    else return 1; fi
}
try=0; BASE=""
while [ $try -lt 50 ]; do
    b=$((20000 + ($$ * 7 + try * 211) % 30000)); k=0
    while [ $k -lt "$NSERVERS" ]; do port_busy $((b + k)) && break; k=$((k + 1)); done
    [ $k -eq "$NSERVERS" ] && { BASE=$b; break; }
    try=$((try + 1))
done
[ -n "$BASE" ] || die "no free port range"
PP=$BASE
port_p=$PP; k=1
for s in $SECS; do eval "port_$s=$((BASE + k))"; k=$((k + 1)); done
port_of() { eval "echo \$port_$1"; }

USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-44)
printf 'key "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$SECRET" > "$W/ctl.conf"
chmod 600 "$W/ctl.conf"
ctl() { _c=$1; shift; "$KARICTL" -s "$W/$_c.sock" -f "$W/ctl.conf" -t 600 "$@"; }

# a configuration holds the control-channel secret; as root the server reads it again on reload after it became nobody
private_conf() {
    chmod 600 "$1"
    [ "$(id -u)" -ne 0 ] || chown nobody "$1"
}

# zone names z<i>.t3.test, i = 1..ZONES
awk -v n="$ZONES" 'BEGIN { for (i = 1; i <= n; i++) print "z" i ".t3.test" }' > "$W/zones.all"
mkdir "$W/zones"
SERIAL=1; REV=0
gen_zones() {  # every zone file with the current SERIAL and REV; the TXT of h1 changes (and grows) with REV
    awk -v n="$ZONES" -v r="$RECORDS" -v s="$SERIAL" -v rev="$REV" -v d="$W/zones" 'BEGIN {
        pad = ""; for (i = 0; i < rev; i++) pad = pad "x"
        for (z = 1; z <= n; z++) {
            f = d "/z" z ".zone"
            printf "$TTL 300\n$ORIGIN z%d.t3.test.\n@ IN SOA ns1 hostmaster %d 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n", z, s > f
            printf "h1 IN TXT \"rev-%d%s\"\n", rev, pad >> f
            for (i = 2; i <= r - 3; i++) printf "h%d IN A 192.0.2.%d\n", i, i % 250 + 1 >> f
            close(f)
        }
    }' </dev/null || die "cannot write the zone files"
    chmod 644 "$W"/zones/* 2>/dev/null || find "$W/zones" -type f -exec chmod 644 {} +
}

also=""
for s in $SECS; do also="$also 127.0.0.1 port $(port_of "$s");"; done
write_primary_conf() {  # write_primary_conf ZONE-LIST
    {
        printf 'options { port %s; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; pid-file "none"; directory "%s"; %s\n' "$PP" "$W" "$USER_OPT"
        printf '          notify explicit; also-notify {%s }; allow-transfer { 127.0.0.1; }; %s %s };\n' "$also" "$TOUT_STMT" "$EXTRA"
        printf 'control-channel { socket "%s/p.sock"; algorithm hmac-sha256; secret "%s"; };\n' "$W" "$SECRET"
        printf 'logging { channel xfer { file "%s/xfer.log"; severity info; print-category yes; }; category xfer-out { xfer; }; };\n' "$W"
        awk -v d="$W/zones" '{ n = $0; sub(/\.t3\.test$/, "", n); printf "zone \"%s\" { type master; file \"%s/%s.zone\"; };\n", $0, d, n }' "$1"
    } > "$W/p.conf"
    private_conf "$W/p.conf"
}
write_secondary_conf() {  # write_secondary_conf NAME KIND
    _n=$1; _pt=$(port_of "$_n")
    case "$2" in
    karidns)
        {
            printf 'options { port %s; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; pid-file "none"; directory "%s"; %s\n' "$_pt" "$W" "$USER_OPT"
            printf '          notify no; allow-transfer { 127.0.0.1; }; %s };\n' "$EXTRA"
            printf 'control-channel { socket "%s/%s.sock"; algorithm hmac-sha256; secret "%s"; };\n' "$W" "$_n" "$SECRET"
            awk -v p="$PP" '{ printf "zone \"%s\" { type slave; masters { 127.0.0.1 port %s; }; };\n", $0, p }' "$W/zones.all"
        } > "$W/$_n.conf"
        private_conf "$W/$_n.conf" ;;
    bind)
        mkdir -p "$W/bind"
        {
            printf 'options { directory "%s/bind"; listen-on port %s { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none;\n' "$W" "$_pt"
            printf '          session-keyfile "%s/bind/session.key"; recursion no; notify no; allow-transfer { 127.0.0.1; }; dnssec-validation no; };\ncontrols { };\n' "$W"
            awk -v p="$PP" '{ printf "zone \"%s\" { type secondary; primaries { 127.0.0.1 port %s; }; };\n", $0, p }' "$W/zones.all"
        } > "$W/$_n.conf"
        private_conf "$W/$_n.conf" ;;
    nsd)
        mkdir -p "$W/nsd"
        {
            printf 'server:\n  ip-address: 127.0.0.1@%s\n  do-ip6: no\n  username: ""\n  database: ""\n  pidfile: "%s/nsd/nsd.pid"\n' "$_pt" "$W"
            printf '  zonesdir: "%s/nsd"\n  xfrdir: "%s/nsd"\n  xfrdfile: "%s/nsd/xfrd.state"\n  zonelistfile: "%s/nsd/zone.list"\n' "$W" "$W" "$W" "$W"
            printf 'remote-control:\n  control-enable: no\n'
            awk -v p="$PP" '{ printf "zone:\n  name: \"%s\"\n  request-xfr: 127.0.0.1@%s NOKEY\n  allow-notify: 127.0.0.1 NOKEY\n  provide-xfr: 127.0.0.1 NOKEY\n", $0, p }' "$W/zones.all"
        } > "$W/$_n.conf"
        private_conf "$W/$_n.conf" ;;
    esac
}
kind_of() { case "$1" in bind|nsd) echo "$1" ;; *) echo karidns ;; esac; }
start_server() {  # start_server NAME KIND
    case "$2" in
    karidns)
        # -d 1 on the primary: the xfer-out lines are counted, and at level 0 only 50 a second are written
        _dbg=""; [ "$1" != p ] || _dbg="-d 1"
        # shellcheck disable=SC2086
        "$KARIDNS" $_dbg -f "$W/$1.conf" >> "$W/$1.log" 2>&1 & ;;
    bind) "$NAMED" -g -c "$W/$1.conf" >> "$W/$1.log" 2>&1 & ;;
    nsd) "$NSD" -d -c "$W/$1.conf" >> "$W/$1.log" 2>&1 & ;;
    esac
    eval "pid_$1=$!"
    PIDS="$PIDS $!"
}
pid_of() { eval "echo \$pid_$1"; }

soa_query() { "$DAG" @127.0.0.1 -p "$1" +nohexdump +noall +answer +time=1 +tries=1 -f "$2" 2>/dev/null; }

wait_primary() {  # until the primary answers for the first zone of its list
    _i=0
    printf '%s SOA\n' "$(head -n 1 "$1")" > "$W/q.first"
    while [ $_i -lt $((600 + ZONES / 100)) ]; do
        kari_alive "$(pid_of p)" || die "the primary ended (see p.log)"
        soa_query "$PP" "$W/q.first" | grep -q 'SOA' && return 0
        sleep 0.2; _i=$((_i + 1))
    done
    die "the primary does not answer"
}

# ---------------------------------------------------------------- convergence, resources, content
# responds NAME ZONE-LIST : NAME answers anything at all (any rcode) for the first zone of the list
responds() {
    "$DAG" @127.0.0.1 -p "$(port_of "$1")" +nohexdump +noall +comments +time=2 +tries=2 "$(head -n 1 "$2")" SOA 2>/dev/null | grep -q 'status:'
}

# poll_chunk PORT QUERY-FILE SEC : soa_query, ended after SEC seconds (where timeout(1) exists)
if command -v timeout >/dev/null 2>&1; then
    poll_chunk() { timeout "$3" "$DAG" @127.0.0.1 -p "$1" +nohexdump +noall +answer +time=1 +tries=1 -f "$2" 2>/dev/null; }
else
    poll_chunk() { soa_query "$1" "$2"; }
fi

# wait_serial T0_MS SERIAL ZONE-LIST TIMEOUT_SEC : "secondary zone ms" lines in $W/conv for every pair that showed SERIAL.
# The time of a pair is taken when its batch of at most 100 SOA answers came back, so it is an upper bound.  The batches of the
# secondaries take turns, and the deadline is looked at before each one.
wait_serial() {
    : > "$W/conv"
    for s in $SECS; do cp "$3" "$W/pend.$s"; done
    _end=$(($1 + $4 * 1000))
    while :; do
        _left=0
        find "$W" -maxdepth 1 \( -name 'chunk.*' -o -name 'got.*' \) -exec rm -f {} +
        for s in $SECS; do
            [ -s "$W/pend.$s" ] || continue
            : > "$W/got.$s"
            # a mute server is left out of this turn: its batches would eat the deadline of the others
            responds "$s" "$W/pend.$s" || continue
            awk -v d="$W/chunk." -v s="$s" '{ f = sprintf("%s%08d.%s", d, int((NR - 1) / 100), s); print $0 " SOA" > f; if (NR % 100 == 0) close(f) }' "$W/pend.$s"
        done
        for c in "$W"/chunk.*; do
            [ -e "$c" ] || break
            _rem=$((_end - $(now_ms)))
            [ $_rem -gt 0 ] || break
            s=${c##*.}
            poll_chunk "$(port_of "$s")" "$c" $((_rem / 1000 + 1)) > "$W/ans"
            _t=$(($(now_ms) - $1))
            awk -v want="$2" -v s="$s" -v t="$_t" '$4 == "SOA" && $7 == want { z = tolower($1); sub(/\.$/, "", z); print s, z, t }' "$W/ans" >> "$W/got.$s"
        done
        for s in $SECS; do
            [ -s "$W/pend.$s" ] || continue
            cat "$W/got.$s" >> "$W/conv"
            awk 'FILENAME == ARGV[1] { done[$2] = 1; next } !($1 in done)' "$W/got.$s" "$W/pend.$s" > "$W/pend.new"
            mv "$W/pend.new" "$W/pend.$s"
            [ -s "$W/pend.$s" ] && _left=1
        done
        [ $_left -eq 0 ] && return 0
        [ "$(now_ms)" -lt $_end ] || return 1
        sleep 0.05
    done
}
percentiles() {  # p50 p95 max of the third column of $W/conv ("- - -" when empty)
    awk '{ print $3 }' "$W/conv" | sort -n | awk '{ a[NR] = $1 }
        function rank(q,   r) { r = int(q * NR); if (r < q * NR) r++; if (r < 1) r = 1; return a[r] }
        END { if (NR == 0) print "- - -"; else print rank(0.50), rank(0.95), a[NR] }'
}
rss_kb() {  # rss_kb NAME : the RSS of the server's processes, added up (shared pages are counted once per process)
    ps -o rss= -p "$(tree_pids "$(pid_of "$1")" | tr '\n' ',' | sed 's/,$//')" 2>/dev/null | awk '{ s += $1 } END { print s + 0 }'
}
cpu_s() {  # cpu_s NAME : the CPU time of the server's processes, seconds ([dd-][hh:]mm:ss[.cc])
    ps -o time= -p "$(tree_pids "$(pid_of "$1")" | tr '\n' ',' | sed 's/,$//')" 2>/dev/null | awk '{
        d = 0; t = $1; if (split(t, q, "-") == 2) { d = q[1]; t = q[2] }
        n = split(t, f, ":"); v = 0; for (i = 1; i <= n; i++) v = v * 60 + f[i]; s += d * 86400 + v } END { printf "%.2f\n", s }'
}
sec_cpu_s() { for s in $SECS; do cpu_s "$s"; done | awk '{ t += $1 } END { printf "%.2f\n", t }'; }
sec_rss_kb() { for s in $SECS; do rss_kb "$s"; done | sort -n | tail -n 1; }

# canon NAME ZONE-LIST FILE : the zones of NAME by AXFR as sorted lines "zone owner ttl class type rdata" (owner, class, type in lower
# case, the two SOA of a transfer folded into one).  A zone whose transfer did not end with its SOA has no line.
canon() {
    # a server that answers nothing at all would cost 10 s for every zone of the list: none of its zones then, without asking
    if ! responds "$1" "$2"; then
        echo "t3: $1 does not answer: its content is not read" >&2
        : > "$3"
        return 0
    fi
    awk '{ print $0 " AXFR" }' "$2" > "$W/q.axfr"
    "$DAG" @127.0.0.1 -p "$(port_of "$1")" +nohexdump +noall +answer +time=5 +tries=2 -f "$W/q.axfr" 2>/dev/null | awk '
        function drop(   i) { for (i = 1; i <= n; i++) delete buf[i]; n = 0; zone = "" }
        /^;/ { drop(); next }
        NF >= 5 {
            owner = tolower($1); class = tolower($3); type = tolower($4)
            rdata = $0; sub(/^[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", rdata)
            if (zone == "") { if (type != "soa") next; zone = owner; sub(/\.$/, "", zone) }
            else if (type == "soa" && owner == zone ".") { for (i = 1; i <= n; i++) print buf[i]; drop(); next }
            buf[++n] = zone "\t" owner "\t" $2 "\t" class "\t" type "\t" rdata
        }' | LC_ALL=C sort -u > "$3"
}
# compare ZONE-LIST [digests] : AGREED / DIVERGED zone counts over every secondary, the diverged zones in $W/diverged, with a second argument the digests are appended to t3_digests.tsv
compare() {
    canon p "$1" "$W/c.p"
    [ -z "${2:-}" ] || printf '%s\tp\t%s\t%s\n' "$PAT" "$(sha "$W/c.p")" "$(wc -l < "$W/c.p" | tr -d ' ')" >> "$OUT/t3_digests.tsv"
    : > "$W/diverged.all"
    for s in $SECS; do
        canon "$s" "$1" "$W/c.$s"
        [ -z "${2:-}" ] || printf '%s\t%s\t%s\t%s\n' "$PAT" "$s" "$(sha "$W/c.$s")" "$(wc -l < "$W/c.$s" | tr -d ' ')" >> "$OUT/t3_digests.tsv"
        awk -F '\t' -v s="$s" 'FILENAME == ARGV[1] { a[$1] = a[$1] $0 "\n"; next } FILENAME == ARGV[2] { b[$1] = b[$1] $0 "\n"; next }
            { if (!($1 in a) || !($1 in b) || a[$1] != b[$1]) print s, $1 }' "$W/c.p" "$W/c.$s" "$1" >> "$W/diverged.all"
    done
    awk '{ print $2 }' "$W/diverged.all" | sort -u > "$W/diverged"
    DIVERGED=$(wc -l < "$W/diverged" | tr -d ' ')
    AGREED=$(($(wc -l < "$1") - DIVERGED))
}
log_lines() { if [ -f "$W/xfer.log" ]; then wc -l < "$W/xfer.log" | tr -d ' '; else echo 0; fi; }
# xfer_stats FIRST-LINE WANTED : the transfers the primary logged after line FIRST-LINE (waits up to 5 s for WANTED of them)
xfer_stats() {
    _want=$2
    _i=0
    while [ $_i -lt 50 ]; do
        [ "$(tail -n +$(($1 + 1)) "$W/xfer.log" 2>/dev/null | grep -c 'XFR ended:')" -ge "$2" ] && break
        sleep 0.1; _i=$((_i + 1))
    done
    set -- $(tail -n +$(($1 + 1)) "$W/xfer.log" 2>/dev/null | awk '/XFR ended:/ {
            n++; if (/AXFR/) full++; else inc++
            if (match($0, /[0-9]+ bytes, /)) b += substr($0, RSTART, RLENGTH - 8) + 0 }
        END { printf "%d %.0f %d %d\n", n, b, full, inc }')
    XN=$1; XBYTES=$2; XFULL=$3; XINC=$4
    # lines the primary did not write make the counts too low: say so
    XLB=""
    if tail -n +$((L0 + 1)) "$W/xfer.log" 2>/dev/null | grep -q 'suppressed by the rate limit'; then
        XLB="; XFR counts are a lower bound (log rate limit)"
    elif [ "$XN" -lt "$_want" ]; then
        XLB="; XFR counts are a lower bound (fewer 'XFR ended' lines than converged pairs)"
    fi
    [ -z "$XLB" ] || { XBYTES=">=$XBYTES"; XFULL=">=$XFULL"; XINC=">=$XINC"; }
}

# resync : every secondary back to the primary's content before the next pattern (the operator's way: retransfer / restart)
resync() {
    compare "$W/zones.all"
    [ "$DIVERGED" -eq 0 ] && return 0
    echo "t3: resync: $DIVERGED zone(s) differ before $1; transferring them again"
    for s in $SECS; do
        case "$(kind_of "$s")" in
        karidns) awk -v s="$s" '$1 == s { print $2 }' "$W/diverged.all" | while read -r z; do ctl "$s" retransfer "$z" >/dev/null 2>&1; done ;;
        *) stop_server "$(pid_of "$s")"; start_server "$s" "$(kind_of "$s")" ;;
        esac
    done
    _i=0
    while [ $_i -lt "$TIMEOUT" ]; do
        sleep 1; compare "$W/zones.all"; [ "$DIVERGED" -eq 0 ] && return 0; _i=$((_i + 1))
    done
    die "the secondaries do not agree with the primary after a retransfer"
}

# record : one row of t3_results.tsv from AGREED DIVERGED XN... CPU/RSS and NOTE
record() {
    set -- $(percentiles)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$PAT" "$ZONES" "$NSEC" "$CONVERGED" "$PAIRS" "$1" "$2" "$3" "$AGREED" "$DIVERGED" "$XBYTES" "$XFULL" "$XINC" \
        "$PRSS" "$PCPU" "$SRSS" "$SCPU" "$NOTE" >> "$OUT/t3_results.tsv"
    awk -v p="$PAT" '{ print p "\t" $1 "\t" $2 "\t" $3 }' "$W/conv" >> "$OUT/t3_convergence.tsv"
}

# ---------------------------------------------------------------- run
echo "t3: $ZONES zone(s) of $RECORDS records, secondaries:$SECS, patterns: $PATTERN_LIST, clock: $CLOCK"
NSEC=$(echo "$SECS" | wc -w | tr -d ' ')
printf 'pattern\tzones\tsecondaries\tconverged_pairs\tpairs\tp50_ms\tp95_ms\tmax_ms\tagreed_zones\tdiverged_zones\txfr_bytes\tfull_xfrs\tincremental_xfrs\tprimary_rss_kb\tprimary_cpu_s\tsecondary_rss_kb\tsecondary_cpu_s\tnote\n' > "$OUT/t3_results.tsv"
printf 'pattern\tserver\tsha256\trecords\n' > "$OUT/t3_digests.tsv"
printf 'pattern\tsecondary\tzone\tms\n' > "$OUT/t3_convergence.tsv"

gen_zones
write_primary_conf "$W/zones.all"
start_server p karidns
wait_primary "$W/zones.all"
for s in $SECS; do write_secondary_conf "$s" "$(kind_of "$s")"; start_server "$s" "$(kind_of "$s")"; done
INIT=$((TIMEOUT + ZONES / 5))
wait_serial "$(now_ms)" "$SERIAL" "$W/zones.all" "$INIT" || die "initial transfer: not every secondary loaded every zone within $INIT s"
for s in $SECS; do kari_alive "$(pid_of "$s")" || die "secondary $s ended"; done
sleep 1

FAILED=0
for PAT in $PATTERN_LIST; do
    resync "$PAT"
    PAIRS=$((ZONES * NSEC)); NOTE=""; XLB=""
    sleep 2                      # a "suppressed" report of the second before (initial transfer, resync) is not this pattern's
    L0=$(log_lines); PC0=$(cpu_s p); SC0=$(sec_cpu_s)
    case "$PAT" in
    bump|journal-cut)
        REV=$((REV + 1))
        if [ "$PAT" = bump ]; then
            SERIAL=$((SERIAL + 1)); gen_zones
            T0=$(now_ms)
            ctl p reload > "$W/ctl.out" 2>&1 || die "reload: $(cat "$W/ctl.out")"
            NOTE="reload, NOTIFY from the reload"
        else
            # a serial jump across a restart of the primary: its IXFR history (memory only) is gone, so only a full transfer can follow
            SERIAL=$((SERIAL + 1000)); gen_zones
            stop_server "$(pid_of p)"; start_server p karidns; wait_primary "$W/zones.all"
            L0=$(log_lines); PC0=$(cpu_s p); SC0=$(sec_cpu_s)     # the start and zone load of the new primary are not counted
            T0=$(now_ms)
            # in the background: the secondaries are polled while the NOTIFY messages are still going out
            (while read -r z; do ctl p notify "$z" >/dev/null 2>&1; done < "$W/zones.all") &
            NPID=$!
            NOTE="primary restarted, serial +1000, karictl notify per zone"
        fi
        wait_serial "$T0" "$SERIAL" "$W/zones.all" "$TIMEOUT" || NOTE="$NOTE; TIMEOUT after $TIMEOUT s"
        [ -z "$NPID" ] || { wait "$NPID" 2>/dev/null; NPID=""; }
        CONVERGED=$(wc -l < "$W/conv" | tr -d ' ')
        PCPU=$(echo "$(cpu_s p) $PC0" | awk '{ printf "%.2f", $1 - $2 }'); SCPU=$(echo "$(sec_cpu_s) $SC0" | awk '{ printf "%.2f", $1 - $2 }')
        PRSS=$(rss_kb p); SRSS=$(sec_rss_kb)
        xfer_stats "$L0" "$CONVERGED"
        compare "$W/zones.all" digests
        if [ "$CONVERGED" -ne "$PAIRS" ] || [ "$DIVERGED" -ne 0 ]; then FAILED=1; fi
        ;;
    same-serial)
        REV=$((REV + 1)); gen_zones
        ctl p reload > "$W/ctl.out" 2>&1 || die "reload: $(cat "$W/ctl.out")"
        # ask for more than a reload does: a NOTIFY for every zone, so that each secondary looks at the primary
        while read -r z; do ctl p notify "$z" >/dev/null 2>&1; done < "$W/zones.all"
        sleep "$WINDOW"
        : > "$W/conv"; CONVERGED=0
        PCPU=$(echo "$(cpu_s p) $PC0" | awk '{ printf "%.2f", $1 - $2 }'); SCPU=$(echo "$(sec_cpu_s) $SC0" | awk '{ printf "%.2f", $1 - $2 }')
        PRSS=$(rss_kb p); SRSS=$(sec_rss_kb)
        xfer_stats "$L0" 0
        compare "$W/zones.all" digests
        NEW=$(awk -F '\t' -v want="\"rev-$REV" '$5 == "txt" && index($6, want) == 1 { n++ } END { print n + 0 }' "$W/c.p")
        [ "$NEW" -eq "$ZONES" ] || die "same-serial: the primary serves the new content in $NEW of $ZONES zones only"
        NOTE="content changed, serial not; watched $WINDOW s"
        [ "$DIVERGED" -gt 0 ] || NOTE="$NOTE; no divergence seen"
        DRAIN=$((ZONES * NSEC / 20 + 5))     # notify-rate 20/s per destination, notify-delay 5 s
        [ "$WINDOW" -ge "$DRAIN" ] || NOTE="$NOTE; --window may be shorter than the NOTIFY drain (about $DRAIN s at the default rates), so not every secondary may have asked"
        ;;
    mass-delete)
        KEEP_N=$((ZONES - DELETE))
        if [ "$KEEP_N" -gt 0 ]; then head -n "$KEEP_N" "$W/zones.all" > "$W/zones.kept"
        else : > "$W/zones.kept"; fi      # (FreeBSD head refuses -n 0)
        tail -n "$DELETE" "$W/zones.all" > "$W/zones.gone"
        write_primary_conf "$W/zones.kept"
        ctl p reload > "$W/ctl.out" 2>&1 || die "reload: $(cat "$W/ctl.out")"
        sleep "$WINDOW"
        : > "$W/conv"; CONVERGED=0; PAIRS=0
        PCPU=$(echo "$(cpu_s p) $PC0" | awk '{ printf "%.2f", $1 - $2 }'); SCPU=$(echo "$(sec_cpu_s) $SC0" | awk '{ printf "%.2f", $1 - $2 }')
        PRSS=$(rss_kb p); SRSS=$(sec_rss_kb)
        xfer_stats "$L0" 0
        awk '{ print $0 " SOA" }' "$W/zones.gone" > "$W/q.gone"
        PGONE=$(soa_query "$PP" "$W/q.gone" | grep -c 'SOA')
        [ "$PGONE" -eq 0 ] || die "mass-delete: the primary still serves $PGONE removed zone(s)"
        RET=""; NOSOA=""; SILENT=""; MAXRET=0
        for s in $SECS; do
            # served: an SOA came back; no SOA: a response without one (REFUSED, SERVFAIL ...); the rest got no response at all
            "$DAG" @127.0.0.1 -p "$(port_of "$s")" +nohexdump +noall +comments +answer +time=1 +tries=1 -f "$W/q.gone" > "$W/ans" 2>/dev/null
            set -- $(awk '/status: [A-Z]+/ { r++ } !/^;/ && $4 == "SOA" { n++ } END { print n + 0, r + 0 }' "$W/ans")
            n=$1; _resp=$2
            RET="$RET $s=$n/$DELETE"
            NOSOA="$NOSOA $s=$((_resp - n))/$DELETE"
            SILENT="$SILENT $s=$((DELETE - _resp))/$DELETE"
            [ "$n" -le "$MAXRET" ] || MAXRET=$n
        done
        AGREED=0; DIVERGED=0
        [ "$KEEP_N" -eq 0 ] || compare "$W/zones.kept" digests
        DIVERGED=$((DIVERGED + MAXRET))
        NOTE="$DELETE zone(s) removed from the primary; still served after $WINDOW s:$RET; answered without SOA:$NOSOA; no response:$SILENT"
        ;;
    esac
    NOTE="$NOTE$XLB"
    record
    echo "t3: $PAT: converged $CONVERGED/$PAIRS, p50/p95/max $(percentiles | tr ' ' '/') ms, agreed $AGREED, diverged $DIVERGED ($NOTE)"
    if [ "$PAT" = mass-delete ]; then  # back to the full set for a pattern that follows
        write_primary_conf "$W/zones.all"
        ctl p reload > "$W/ctl.out" 2>&1 || die "reload: $(cat "$W/ctl.out")"
    fi
done

{
    echo "# T3 transfer convergence"
    echo
    echo "- host: $(uname -srm)"
    echo "- version: $("$KARIDNS" -v 2>&1 | head -n 1)"
    echo "- zones: $ZONES, records per zone: $RECORDS, secondaries:$SECS"
    echo "- clock: $CLOCK; a convergence time is taken when the SOA poll saw the new serial (upper bound)"
    echo "- primary transfers-out: $TOUT; extra options: ${EXTRA:-none}"
    echo
    echo "| pattern | zones | secondaries | converged | p50 ms | p95 ms | max ms | agreed | diverged | XFR bytes | full / incr | primary RSS KB / CPU s | secondary RSS KB / CPU s |"
    echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|"
    awk -F '\t' 'NR > 1 { printf "| %s | %s | %s | %s/%s | %s | %s | %s | %s | %s | %s | %s / %s | %s / %s | %s / %s |\n",
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17 }' "$OUT/t3_results.tsv"
    echo
    echo "Notes:"
    echo
    awk -F '\t' 'NR > 1 { print "- " $1 ": " $18 }' "$OUT/t3_results.tsv"
    echo
    echo "RSS adds up the processes of a server (the primary; the largest secondary).  CPU is the primary's, and the sum of the secondaries',"
    echo "during the pattern, including the answers to the SOA polls.  XFR bytes are the DNS messages the primary logged as sent."
    echo "Per server SHA-256 of the canonical records: t3_digests.tsv."
} > "$OUT/t3_summary.md"
cat "$OUT/t3_summary.md"
exit $FAILED
