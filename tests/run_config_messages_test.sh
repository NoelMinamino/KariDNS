#!/bin/sh
# ==============================================================================
# tests/run_config_messages_test.sh - what a start, a reload and karicheck say about the configuration (0.7.1)
# ==============================================================================
#   A  the configuration of an ordinary secondary (17 slave zones without TSIG, some with a primary that is down, two masters, a program zone) and an
#      ordinary BIND named.conf (recursion no, dnssec-validation, a hint zone, ...): karicheck, the terminal and the log have no line at warning or
#      above, and no message twice; a start as a daemon prints one line
#   B  with `severity debug 1` in a channel for category config the same facts are there, each once, and once more after a reload; never on the terminal
#   C  a real mistake is a warning: one line from karicheck, one from the server, where its `logging` statement says
#   D  a refused configuration, and a start that is refused later, show the reason on the terminal once, whatever `logging` says; the same at a reload, in
#      the log, and the server goes on with the configuration it has
#   G  a reload that adds a program zone: the manager reads the file again for it, and what the Backend has said about the file is not said a second
#      time; when the file does not parse any more at that moment, the manager writes what it found
#   E  a primary that is down is an info line with its port when the next one serves the zone; one error with every primary when none does
# The lines of a start are read from standard error: KARIDNS_NOSYSLOG=1 (lib_proc.sh) gives the copy that syslog(3) with LOG_PERROR prints there.
# No root is needed (everything is on 127.0.0.1 and ::1).
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
KARICHECK="${KARICHECK:-$ROOT/karicheck}"
DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$KARICHECK" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karictl karicheck dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-confmsg.XXXXXX")"
chmod 755 "$W"
RUNAS="$(id -un)"
[ "$(id -u)" -eq 0 ] && RUNAS=nobody
USER_OPT="user \"$RUNAS\"; group \"$(id -gn "$RUNAS")\";"
SECRET=$(openssl rand -base64 32)
KEY=$(openssl rand -base64 32)
(umask 077; echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf")

PP=$(kari_port 0) PS=$(kari_port 1) PB=$(kari_port 2) PX=$(kari_port 3) DEAD=$(kari_port 4) DEAD2=$(kari_port 5)
PIDS=""
FAILS=0
PASSES=0
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
    set +e
    [ -n "${PID_g:-}" ] && kill -CONT "$PID_g" 2>/dev/null   # (part G stops the manager for a while)
    kari_kill_tree $PIDS
    kari_kill_conf "$W/p.conf" "$W/s.conf" "$W/b.conf" "$W/bd.conf" "$W/d.conf" "$W/m.conf" "$W/r.conf" "$W/e.conf" "$W/g.conf"
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

for p in $PP $PS $PB $PX $DEAD $DEAD2; do
    if sockstat -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done

same() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1: '$2', expected '$3'"; fi; }
none() { # none TEXT FILE : FILE is empty
    if [ -s "$2" ]; then fail "$1:"; head -8 "$2"; else pass "$1"; fi
}
zone() { # zone FILE ORIGIN SERIAL
    printf '$TTL 300\n$ORIGIN %s.\n@ IN SOA ns1 hostmaster %s 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n' "$2" "$3" > "$1"
}
start() { # start NAME : karidns in the foreground on $W/NAME.conf, its terminal is $W/NAME.term
    "$KARIDNS" -f "$W/$1.conf" > "$W/$1.term" 2>&1 < /dev/null &
    eval "PID_$1=$!"
    PIDS="$PIDS $!"
}
stop() { # stop NAME
    eval "_sp=\$PID_$1"
    kill -TERM "$_sp" 2>/dev/null
    _si=0
    while kari_alive "$_sp" && [ $_si -lt 200 ]; do sleep 0.1; _si=$((_si + 1)); done
    wait "$_sp" 2>/dev/null
}
ctl() { n=$1; shift; "$KARICTL" -s "$W/$n.sock" -f "$W/ctl.conf" "$@" 2>&1; }
control() { echo "control-channel { socket \"$W/$1.sock\"; algorithm hmac-sha256; secret \"$SECRET\"; };"; }
wait_up() { # wait_up PORT ZONE
    _wi=0
    while kari_poll _wi 200; do
        [ -n "$("$DAG" @127.0.0.1 -p "$1" "$2" SOA +short +nohexdump +time=1 +tries=1 2>/dev/null | grep hostmaster)" ] && return 0
        sleep 0.1; _wi=$((_wi + 1))
    done
    return 1
}
# the texts of the lines of a terminal (without "KariDNS <pid> - - ") or of a channel with print-category and print-severity (category and severity kept)
texts() { sed -E 's/^KariDNS [0-9]+ - - //' "$1"; }
# the lines of a channel at warning or above
bad_lines() { grep -E '^[a-z-]+: (warning|error|critical): ' "$1"; }
# lines that stand twice.  Not looked at: the info lines of a zone that waits for its turn (transfers-per-ns): the scheduler starts its refresh again
# every second, and that asks the primaries from the first one on (the dead one too; E4 checks one line for one try)
twice() { texts "$1" | grep -v "deferred due to quota\|Failed to connect to 127.0.0.1 port $DEAD for" | sort | uniq -d; }

# ------------------------------------------------------------------------------------------------ the primary of the secondaries
mkdir "$W/zones"
{
    echo "options { $USER_OPT port $PP; bind-address { 127.0.0.1; ::1; }; pid-file \"none\"; notify no; };"
    for i in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17; do
        zone "$W/zones/s$i" "s$i.example.test" 1
        echo "zone \"s$i.example.test\" { type master; file \"$W/zones/s$i\"; allow-transfer { 127.0.0.1; ::1; }; };"
    done
} > "$W/p.conf"
start p
wait_up "$PP" s17.example.test || { echo "FAIL: the primary does not answer"; cat "$W/p.term"; exit 1; }

# ------------------------------------------------------------------------------------------------ A: an ordinary secondary
zone "$W/zones/m01" m01.example.test 1
zone "$W/zones/m02" m02.example.test 1
PERL=$(command -v perl) || { echo "SKIP: perl not found"; exit 0; }
cat > "$W/prog.pl" <<EOP
#!$PERL
\$| = 1;
while (<STDIN>) { print "END\\n"; }
EOP
chmod 755 "$W/prog.pl"
: > "$W/s.log"; : > "$W/b.log"; : > "$W/d.log"; : > "$W/m.log"; : > "$W/r.log"; : > "$W/e.log"; : > "$W/g.log"; chmod 666 "$W"/*.log
[ "$(id -u)" -eq 0 ] && chown nobody "$W"/*.log
secondary() { # secondary NAME EXTRA-LOGGING : the shape of a production secondary
    cat <<EOC
options {
    port $PS;
    bind-address { 127.0.0.1; ::1; };
    $USER_OPT
    directory "$W";
    pid-file "none";
    notify explicit;
    serve-stale yes;
    send-extended-errors yes;
    minimal-responses no;
    minimal-any no;
    minimal-any-ttl 86400;
    max-mqtypes 4;
    rfc10029-mqtype yes;
    additional-from-auth yes;
    allow-program-zones yes; program-zone-mode free;
};
logging {
    channel qlog { file "$W/queries.log" versions 10 size 10M; print-time yes; print-category yes; print-severity yes; };
    category queries { qlog; };
    channel sev { file "$W/$1.log"; severity info; print-category yes; print-severity yes; };
    category default { default_syslog; sev; };
    $2
};
$(control "$1")
EOC
    for i in 01 02 04 05 06; do echo "zone \"s$i.example.test\" { type slave; masters { 127.0.0.1 port $PP; }; };"; done
    echo "zone \"s03.example.test\" { type slave; masters { 127.0.0.1 port $PP; }; allow-transfer { 127.0.0.1; ::1; 192.0.2.5; }; };"
    for i in 07 08 09; do echo "zone \"s$i.example.test\" { type slave; masters { 127.0.0.1 port $DEAD; 127.0.0.1 port $PP; }; };"; done
    for i in 10 11 12; do echo "zone \"s$i.example.test\" { type slave; masters { 127.0.0.1 port $PP; ::1 port $PP; }; };"; done
    for i in 13 14 15 16 17; do echo "zone \"s$i.example.test\" { type slave; masters { 127.0.0.1 port $PP; 127.0.0.1 port $DEAD; ::1 port $PP; }; };"; done
    cat <<EOC
zone "m01.example.test" { type master; file "zones/m01"; allow-transfer { 127.0.0.1; ::1; }; };
zone "m02.example.test" { type master; file "zones/m02"; allow-transfer { 127.0.0.1; ::1; }; allow-transfer { 0.0.0.0/0; }; };
zone "prog.example.test" { type program; program "$W/prog.pl"; program-user "$RUNAS"; program-timeout 2000; };
EOC
}
secondary s "" > "$W/s.conf"
"$KARICHECK" conf "$W/s.conf" > "$W/kc.out" 2> "$W/kc.err"; same "A1: karicheck conf accepts the secondary" $? 0
none "A2: ... and prints nothing on standard error" "$W/kc.err"
start s
wait_all() { for i in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17; do wait_up "$PS" "s$i.example.test" || return 1; done; }
if wait_all; then pass "A3: the 17 zones are transferred"; else fail "A3: not every zone of the secondary answers"; tail -20 "$W/s.term"; fi
kari_wait_log "$W/s.log" "the plugin is up" 10
# the one warning of this configuration that stays: program-zone-mode free runs the plugin unconfined (0.8 A2)
bad_lines "$W/s.log" | grep -v 'program-zone-mode free: .* plugin(s) run unconfined' > "$W/bad"
none "A4: no line at warning or above in the log" "$W/bad"
twice "$W/s.log" > "$W/dup"
none "A5: no message twice in the log" "$W/dup"
twice "$W/s.term" > "$W/dup"
none "A6: no message twice on the terminal" "$W/dup"
grep -E '^\[(WARNING|ERROR)\]|no TSIG key' "$W/s.term" > "$W/bad"
none "A7: the terminal has no warning" "$W/bad"
n0=$(wc -l < "$W/s.log")
same "A8: karictl reload" "$(ctl s reload | grep -c '^OK')" 1
kari_wait_log "$W/s.log" "reloaded successfully" 20
tail -n +$((n0 + 1)) "$W/s.log" > "$W/s.log2"
bad_lines "$W/s.log2" > "$W/bad"
none "A9: the reload: no line at warning or above" "$W/bad"

# E: the dead primary of s07 (first in its list).  At start-up all 17 zones hit 127.0.0.1 at once under the default
# transfers-per-ns 2 (keyed by IP, not port), so s07's first primary ($DEAD) can be deferred by quota before connect()
# and its second ($PP) then answers once a slot frees, leaving no Failed-to-connect line from start-up.  Trigger a solo
# retransfer now that all 17 zones are idle so $DEAD is always tried and fails over to $PP without quota contention.
n_e=$(wc -l < "$W/s.log")
e_ctl=$(ctl s retransfer s07.example.test)
_ei=0
while kari_poll _ei 200; do
    tail -n +$((n_e + 1)) "$W/s.log" > "$W/s.loge"
    grep -q "^xfer-in: info: \[AXFR\] Failed to connect to 127.0.0.1 port $DEAD for zone s07.example.test" "$W/s.loge" \
        && grep -q "Successfully transferred zone s07.example.test" "$W/s.loge" && break
    sleep 0.1; _ei=$((_ei + 1))
done
e1_got=$(grep -c "^xfer-in: info: \[AXFR\] Failed to connect to 127.0.0.1 port $DEAD for zone s07.example.test" "$W/s.loge" | sed 's/^[1-9][0-9]*$/yes/')
e2_got=$(grep -c "Successfully transferred zone s07.example.test" "$W/s.loge" | sed 's/^[1-9][0-9]*$/yes/')
same "E1: a primary that is down is an info line with its port" "$e1_got" yes
same "E2: ... and the zone came from the next one" "$e2_got" yes
if [ "$e1_got" != yes ] || [ "$e2_got" != yes ]; then
    echo "  retransfer output: $e_ctl"
    tail -20 "$W/s.loge"
fi
bad_lines "$W/s.loge" > "$W/bad"
none "E2b: ... with no line at warning or above" "$W/bad"
stop s

# ------------------------------------------------------------------------------------------------ A: an ordinary BIND configuration
printf '. 3600000 NS a.root-servers.example.\na.root-servers.example. 3600000 A 192.0.2.53\n' > "$W/root.hints"
bind_conf() { # bind_conf NAME PORT EXTRA-OPTIONS EXTRA-STATEMENTS
    cat <<EOC
options {
    directory "$W";
    pid-file "none";
    $USER_OPT
    listen-on port $2 { 127.0.0.1; };
    listen-on-v6 port $2 { ::1; };
    recursion no;
    allow-recursion { none; };
    allow-query-cache { none; };
    dnssec-validation no;
    empty-zones-enable no;
    auth-nxdomain no;
    max-cache-size 16m;
    managed-keys-directory "dynamic";
    session-keyfile "session.key";
    dump-file "dump.db";
    statistics-file "named.stats";
    tcp-clients 1000;
    transfer-format many-answers;
    interface-interval 0;
    max-journal-size 10m;
    zone-statistics yes;
    forwarders { 192.0.2.53; };
    notify explicit;
    $3
};
$4
zone "." { type hint; file "root.hints"; };
zone "p01.example.test" { type master; file "zones/m01"; };
$(control "$1")
EOC
}
BIND_OPTS="recursion allow-recursion allow-query-cache dnssec-validation empty-zones-enable auth-nxdomain max-cache-size managed-keys-directory session-keyfile dump-file statistics-file tcp-clients transfer-format interface-interval max-journal-size zone-statistics forwarders"
zone "$W/zones/m01" p01.example.test 1
bind_conf b "$PB" "" "" > "$W/b.conf"
"$KARICHECK" conf "$W/b.conf" > "$W/kc.out" 2> "$W/kc.err"; same "A10: karicheck conf accepts the BIND configuration" $? 0
none "A11: ... and prints nothing on standard error" "$W/kc.err"
# as a daemon: what the terminal of `service karidns start` gets from the server
bind_conf bd "$PB" "" "" | sed "s|pid-file \"none\"|pid-file \"$W/run/bd.pid\"|" > "$W/bd.conf"
mkdir "$W/run"
"$KARIDNS" "$W/bd.conf" > "$W/bd.term" 2>&1 < /dev/null; same "A12: the start as a daemon" $? 0
wait_up "$PB" p01.example.test || fail "A12: the daemon does not answer"
texts "$W/bd.term" | grep -v '^Starting KariDNS ' > "$W/bad"
same "A13: ... prints one line" "$(wc -l < "$W/bd.term" | tr -d ' ')" 1
none "A14: ... which is 'Starting KariDNS'" "$W/bad"
BDPID=$(cat "$W/run/bd.pid" 2>/dev/null)
PIDS="$PIDS $BDPID"
kill -TERM "$BDPID" 2>/dev/null; kari_wait_no_proc "karidns $W/bd.conf" 20 || fail "A14: the daemon did not stop"

# ------------------------------------------------------------------------------------------------ B: the same at debug 1
# count_opts FILE N : every option of the list is named N times at debug 1 in FILE
count_opts() {
    _co=""
    for o in $BIND_OPTS; do
        _n=$(grep -c "^config: debug 1: \[Config\] $W/b.conf:[0-9]*: options: '$o' is a BIND option without an effect" "$1")
        [ "$_n" = "$2" ] || _co="$_co $o:$_n"
    done
    _n=$(grep -c "^config: debug 1: \[Config\] $W/b.conf:[0-9]*: zone '\.': type 'hint' is for a resolver" "$1")
    [ "$_n" = "$2" ] || _co="$_co hint:$_n"
    echo "$_co"
}
bind_conf b "$PB" "" "logging { channel dbg { file \"$W/b.log\"; severity debug 1; print-category yes; print-severity yes; }; category config { dbg; }; };" > "$W/b.conf"
"$KARICHECK" conf "$W/b.conf" > "$W/kc.out" 2> "$W/kc.err"; same "B1: karicheck conf with the debug channel" $? 0
none "B2: ... prints nothing on standard error" "$W/kc.err"
start b
wait_up "$PB" p01.example.test || fail "B: the server does not answer"
same "B3: every option and the hint zone is in the channel once at debug 1" "$(count_opts "$W/b.log" 1)" ""
grep -E "Config|BIND|hint" "$W/b.term" > "$W/bad"
none "B4: ... and not on the terminal" "$W/bad"
same "B5: karictl reload" "$(ctl b reload | grep -c '^OK')" 1
kari_wait_log "$W/b.log" "type 'hint'" 20 2
same "B6: the reload says each once more" "$(count_opts "$W/b.log" 2)" ""
stop b
secondary d "channel dbg { file \"$W/dbg.log\"; severity debug 1; print-category yes; print-severity yes; }; category config { dbg; };" > "$W/d.conf"
: > "$W/dbg.log"; [ "$(id -u)" -eq 0 ] && chown nobody "$W/dbg.log"
start d
wait_up "$PS" m02.example.test || fail "B: the secondary with the debug channel does not answer"
same "B7: a secondary zone without TSIG is named once (17 zones)" "$(grep -c "^config: debug 1: .*primary-settings yes and primary .* has no TSIG key" "$W/dbg.log") $(grep "no TSIG key" "$W/dbg.log" | sort | uniq -d | wc -l | tr -d ' ')" "17 0"
stop d

# ------------------------------------------------------------------------------------------------ C: a real mistake
bind_conf m "$PB" "dnssec-policy default; recursion yes;" "key \"k\" { algorithm hmac-md5; secret \"$KEY\"; };" > "$W/m.conf"
"$KARICHECK" conf "$W/m.conf" > "$W/kc.out" 2> "$W/kc.err"; same "C1: karicheck conf accepts it with warnings" $? 0
same "C2: karicheck: one warning for each of the three" "$(grep -c '^\[WARNING\]' "$W/kc.err") $(grep -c "'dnssec-policy' is a BIND option that KariDNS does not implement" "$W/kc.err") $(grep -c "'recursion' is a BIND option that KariDNS does not implement" "$W/kc.err") $(grep -ci "hmac-md5' is deprecated" "$W/kc.err")" "3 1 1 1"
start m
wait_up "$PB" p01.example.test || fail "C: the server does not answer"
same "C3: the server: one line for each on the terminal" "$(grep -c "\[Config\]" "$W/m.term") $(grep -c "'dnssec-policy' is" "$W/m.term") $(grep -c "'recursion' is" "$W/m.term") $(grep -ci "hmac-md5' is deprecated" "$W/m.term")" "3 1 1 1"
stop m
bind_conf m "$PB" "dnssec-policy default;" "logging { channel f { file \"$W/m.log\"; print-category yes; print-severity yes; }; category config { f; }; };" > "$W/m.conf"
start m
wait_up "$PB" p01.example.test || fail "C: the server with a config channel does not answer"
same "C4: category config { file } has the line once, the terminal none" "$(grep -c "^config: warning: .*'dnssec-policy' is" "$W/m.log") $(grep -c "dnssec-policy" "$W/m.term")" "1 0"

# a reload with another `logging`: the messages of the new file go where the new file says
: > "$W/m2.log"; chmod 666 "$W/m2.log"; [ "$(id -u)" -eq 0 ] && chown nobody "$W/m2.log"
sed "s|$W/m.log|$W/m2.log|" "$W/m.conf" > "$W/m.new"; cp "$W/m.new" "$W/m.conf"
same "C5: karictl reload with another config channel" "$(ctl m reload | grep -c '^OK')" 1
kari_wait_log "$W/m2.log" "dnssec-policy" 10
same "C6: ... the line is in the new channel once, not again in the old one" "$(grep -c "dnssec-policy" "$W/m2.log") $(grep -c "dnssec-policy" "$W/m.log") $(grep -c "dnssec-policy" "$W/m.term")" "1 1 0"

# ------------------------------------------------------------------------------------------------ D: refused
# a reload that is refused: the reason once in the channel, the server goes on
cp "$W/m.conf" "$W/m.good"
sed 's/notify explicit;/notify explicit; recursionn no;/' "$W/m.good" > "$W/m.conf"
ctl m reload > "$W/out"; grep -q "^OK" "$W/out" && fail "D1: the reload of a broken configuration is not refused" || pass "D1: the reload of a broken configuration is refused"
kari_wait_log "$W/m2.log" "unknown option 'recursionn'" 10
same "D2: ... with the reason once in the channel of its category, none on the terminal" "$(grep -c "^config: error: .*unknown option 'recursionn'" "$W/m2.log") $(grep -c "recursionn" "$W/m.term")" "1 0"
wait_up "$PB" p01.example.test && pass "D3: ... and the server still answers" || fail "D3: the server does not answer after the refused reload"
cp "$W/m.good" "$W/m.conf"

refused() { # refused TAG PATTERN : $W/r.conf is refused, with one line of PATTERN on the terminal
    "$KARIDNS" -f "$W/r.conf" > "$W/r.term" 2>&1 < /dev/null; _rc=$?
    [ "$_rc" -ne 0 ] && pass "$1: the start is refused (status $_rc)" || fail "$1: the start is not refused"
    same "$1: the reason is on the terminal once" "$(grep -c -- "$2" "$W/r.term")" 1
    [ "$(grep -c -- "$2" "$W/r.term")" = 1 ] || cat "$W/r.term"
}
TOFILE="logging { channel f { file \"$W/r.log\"; }; category default { f; }; };"
bind_conf r "$PX" "recursionn no;" "$TOFILE" > "$W/r.conf"
refused "D4: a misspelt option" "unknown option 'recursionn'"
bind_conf r "$PX" "dnssec-policy default;" "$TOFILE /* not closed" > "$W/r.conf"
refused "D5: a comment that is not closed" "unterminated"
same "D5: ... and the warning found before it" "$(grep -c "'dnssec-policy' is" "$W/r.term")" 1
bind_conf r "$PX" "" "$TOFILE" | sed "s|directory \"$W\";|directory \"$W/missing\";|; s|pid-file \"none\"|pid-file \"none\"; dnssec-policy default|" > "$W/r.conf"
refused "D6: a directory that does not exist" "missing"
bind_conf r "$PB" "" "$TOFILE" > "$W/r.conf"        # (the port of the server m)
sed "s|$W/r.sock|$W/m.sock|" "$W/r.conf" > "$W/r.conf2"; mv "$W/r.conf2" "$W/r.conf"
refused "D7: another server runs, with every category in a file" "already running"
stop m

# ------------------------------------------------------------------------------------------------ G: the manager reads the file again
# g_conf EXTRA-STATEMENTS : one warning (qps-scale) and one line at debug 1 (recursion no) about the file
g_conf() {
    bind_conf g "$PX" "allow-program-zones yes; program-zone-mode free; rate-limit { responses-per-second 1000; qps-scale 250; };" \
        "logging { channel g { file \"$W/g.log\"; severity debug 1; print-category yes; print-severity yes; }; category default { g; }; }; $1"
}
prog() { echo "zone \"$1.example.test\" { type program; program \"$W/prog.pl\"; program-user \"$RUNAS\"; program-timeout 2000; };"; }
said() { echo "$(cat "$W/g.log" "$W/g.term" | grep -c "'qps-scale' is accepted") $(cat "$W/g.log" "$W/g.term" | grep -c "'recursion' is a BIND option without an effect")"; }
g_conf "" > "$W/g.conf"
start g
wait_up "$PX" p01.example.test || fail "G: the server does not answer"
same "G1: the start: the warning and the debug line once" "$(said)" "1 1"
g_conf "$(prog g1)" > "$W/g.conf"
same "G2: a reload that adds a program zone" "$(ctl g reload | grep -c '^OK')" 1
# the manager does not know g1 from its first reading: the plugin can start only after it read the file again
kari_wait_log "$W/g.log" "'g1.example.test.*the plugin is up" 20 && pass "G3: ... the manager read the file again and started the plugin" || { fail "G3: the plugin of g1 does not start"; tail -20 "$W/g.log" "$W/g.term"; }
same "G4: ... each line once for the reload, none from the manager" "$(said)" "2 2"
# the file is broken between the reading of the Backend and the one of the manager, which is stopped meanwhile
g_conf "$(prog g1) $(prog g2)" > "$W/g.conf"
cp "$W/g.conf" "$W/g.good"
sleep 1.2                                    # (the manager reads the file at most once a second)
kill -STOP "$PID_g"
same "G5: a reload while the manager is stopped" "$(ctl g reload | grep -c '^OK')" 1
sed 's/qps-scale 250; };/qps-scale 250; }; recursionn no;/' "$W/g.good" > "$W/g.conf"
kill -CONT "$PID_g"
if kari_wait_log "$W/g.log" "g.conf does not parse" 20; then pass "G6: the manager says that the file does not parse"; else fail "G6: no line about the broken file"; tail -20 "$W/g.log" "$W/g.term"; fi
mv "$W/g.good" "$W/g.conf"
kari_wait_log "$W/g.log" "'g2.example.test.*the plugin is up" 30 && pass "G7: ... and starts the new zone when the file is good again" || { fail "G7: the plugin of g2 does not start"; tail -20 "$W/g.log" "$W/g.term"; }
# (the Backend asks again after a refusal, so the broken file may have been read more than once)
broken=$(cat "$W/g.log" "$W/g.term" | grep -c "g.conf does not parse")
same "G8: each reading of the broken file gave its reason and the warning once, the good one nothing" \
    "$(cat "$W/g.log" "$W/g.term" | grep -c "unknown option 'recursionn'") $(said | cut -d' ' -f1)" "$broken $((3 + broken))"
stop g

# ------------------------------------------------------------------------------------------------ E: no primary answers
cat > "$W/e.conf" <<EOC
options { $USER_OPT port $PX; bind-address { 127.0.0.1; }; directory "$W"; pid-file "none"; };
logging { channel f { file "$W/e.log"; print-category yes; print-severity yes; }; category xfer-in { f; }; };
zone "dead.example.test" { type slave; masters { 127.0.0.1 port $DEAD; 127.0.0.1 port $DEAD2; }; };
zone "one.example.test" { type slave; masters { 127.0.0.1 port $DEAD; }; };
EOC
start e
kari_wait_log "$W/e.log" "Failed to transfer zone dead.example.test" 30 || fail "E3: no error for a zone whose primaries are all down"
kari_wait_log "$W/e.log" "Failed to transfer zone one.example.test" 30 || fail "E3: no error for a zone whose one primary is down"
stop e
# (a refresh that is tried again says it again: one error for each time the last primary was asked)
for z in "dead $DEAD2" "one $DEAD"; do
    set -- $z
    tries=$(grep -c "^xfer-in: info: \[AXFR\] Failed to connect to 127.0.0.1 port $2 for zone $1.example.test" "$W/e.log")
    errs=$(grep -c "^xfer-in: error: .*$1.example.test" "$W/e.log")
    same "E4: $1.example.test: one error for a refresh" "$errs" "$tries"
done
if grep -q "^xfer-in: error: \[AXFR\] (xfr.failed) Failed to transfer zone dead.example.test. from 127.0.0.1 port $DEAD (cannot connect), 127.0.0.1 port $DEAD2 (cannot connect)$" "$W/e.log"; then
    pass "E5: the error names both primaries and the reason"
else
    fail "E5: the error of dead.example.test"; cat "$W/e.log"
fi

# ------------------------------------------------------------------------------------------------ the sample configuration
"$KARICHECK" conf "$ROOT/karidns.conf.sample" > "$W/kc.out" 2> "$W/kc.err"; same "S1: karicheck conf accepts karidns.conf.sample" $? 0
none "S2: ... without a warning" "$W/kc.err"

echo "run_config_messages_test.sh: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ] || exit 1
exit 0
