#!/bin/sh
# run_bind920_ignored_test.sh - the options and statements of BIND 9.20 that KariDNS reads and ignores: one configuration has them all, in options, a view, a
# zone and at the top level (tests/fuzz/corpus_fuzz_conf_parser/seed_bind920_ignored.conf; each of its lines says "W" or "D").
#   karicheck conf   accepts it, one warning for every W line and nothing about a D line
#   karidns          starts and answers; its log has one warning for every W line and one line at debug 1 for every D line, and the same again after a reload
#   an ordinary configuration of BIND with none of the W lines stays without a warning
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}" KARICTL="${KARICTL:-$ROOT/karictl}" KARICHECK="${KARICHECK:-$ROOT/karicheck}" DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$KARICHECK" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karictl karicheck dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-b920.XXXXXX")" || exit 1
chmod 755 "$W"
PORT=$(kari_port 0) PID="" PASSES=0 FAILS=0
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
same() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1: '$2', expected '$3'"; fi; }
cleanup() { set +e; kari_kill_tree "$PID"; kari_kill_conf "$W/n.conf"; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

RUNAS="$(id -un)"; [ "$(id -u)" -eq 0 ] && RUNAS=nobody
SECRET=$(openssl rand -base64 32)
(umask 077; echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf")
printf '$TTL 300\n@ IN SOA ns host 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n' > "$W/a.zone"
SEED="$DIR/fuzz/corpus_fuzz_conf_parser/seed_bind920_ignored.conf"
sed -e "s|directory \"/var/empty\"|directory \"$W\"; user \"$RUNAS\"; group \"$(id -gn "$RUNAS")\"|" -e "s|port 5300|port $PORT|" "$SEED" > "$W/n.conf"
cat >> "$W/n.conf" <<EOC
logging { channel c { file "$W/c.log"; severity debug 1; print-category yes; print-severity yes; }; category config { c; }; };
control-channel { socket "$W/n.sock"; algorithm hmac-sha256; secret "$SECRET"; };
EOC
: > "$W/c.log"; chmod 666 "$W/c.log"; [ "$(id -u)" -eq 0 ] && chown nobody "$W/c.log"

# expected.W / expected.D: PLACE<TAB>NAME, sorted; a plugin, dlz or dyndb is known by the name it is given
awk '/^options/ { p = "options" } /^view/ { p = "view" } /^ *zone/ { p = "zone" } /^}/ { p = "" }
     $NF == "W" || $NF == "D" {
         n = $1; if (n == "plugin") { n = $3 } else if (n == "dlz" || n == "dyndb") { n = $2 }
         gsub(/[";]/, "", n); print (p == "" ? "top" : p) "\t" n > (out "." $NF) }' out="$W/expected" "$W/n.conf"
for k in W D; do sort -o "$W/expected.$k" "$W/expected.$k"; done
# names FILE : the same list from the messages
names() {
    sed -E -n -e "s/.*zone '[^']*'( \(view '[^']*'\))?: (option )?'([a-z0-9-]+)' is a BIND option.*/zone	\3/p;t" -e "s/.*view '[^']*': (option )?'([a-z0-9-]+)' is a BIND option.*/view	\2/p;t" \
        -e "s/.*options: '([a-z0-9-]+)' is a BIND option.*/options	\1/p;t" -e "s/.*view '[^']*': (plugin|dlz|dyndb) \"([^\"]*)\".* is ignored: .*/view	\2/p;t" \
        -e "s/.*configuration: (plugin|dlz|dyndb) \"([^\"]*)\".* is ignored: .*/top	\2/p;t" -e "s/.*'([a-z-]+)' is for a resolver that validates.*/top	\1/p" "$1" | sort
}
lists() { # lists TEXT GOT WANTED
    if cmp -s "$2" "$3"; then pass "$1 ($(wc -l < "$3" | tr -d ' '))"; else fail "$1:"; diff "$3" "$2" | head -20; fi
}
[ "$(wc -l < "$W/expected.W")" -ge 70 ] && [ "$(wc -l < "$W/expected.D")" -ge 30 ] || fail "the configuration was not read as expected"

"$KARICHECK" conf "$W/n.conf" > "$W/kc.out" 2>&1; same "karicheck conf accepts the configuration" $? 0
names "$W/kc.out" > "$W/got"
lists "karicheck: one warning for each W line, none for a D line" "$W/got" "$W/expected.W"
same "karicheck: no other warning" "$(grep -c 'WARNING' "$W/kc.out")" "$(wc -l < "$W/expected.W" | tr -d ' ')"
same "karicheck says what BIND itself calls deprecated, obsolete or experimental" "$(grep -c 'BIND 9.20 calls it' "$W/kc.out")" 49

"$KARIDNS" -f "$W/n.conf" > "$W/term" 2>&1 < /dev/null &
PID=$!
up() { "$DAG" @127.0.0.1 -p "$PORT" ns.a.test A +short +time=${1:-10} +tries=1 2>/dev/null | grep -q '^192.0.2.1$'; }
i=0; while ! up 1 && kari_poll i 150; do sleep 0.1; i=$((i + 1)); done
if up; then pass "karidns starts and answers"; else fail "karidns does not answer"; tail -20 "$W/term"; exit 1; fi
round() { # round TEXT FIRST-LINE
    tail -n +"$2" "$W/c.log" > "$W/part"
    grep '^config: warning: ' "$W/part" > "$W/w"; grep '^config: debug 1: ' "$W/part" > "$W/d"
    names "$W/w" > "$W/got"; lists "$1: one warning for each W line" "$W/got" "$W/expected.W"
    names "$W/d" > "$W/got"; lists "$1: one line at debug 1 for each D line" "$W/got" "$W/expected.D"
}
round "start" 1
n0=$(wc -l < "$W/c.log")
same "karictl reload" "$("$KARICTL" -s "$W/n.sock" -f "$W/ctl.conf" reload 2>&1 | grep -c '^OK')" 1
want=$(wc -l < "$W/expected.D"); i=0
while [ "$(tail -n +$((n0 + 1)) "$W/c.log" | grep -c '^config: debug 1: ')" -lt "$want" ] && [ $i -lt 150 ]; do sleep 0.1; i=$((i + 1)); done
sleep 0.5
round "reload" $((n0 + 1))
up && pass "the server answers after the reload" || fail "no answer after the reload"

grep -v '# W$' "$W/n.conf" > "$W/q.conf"
"$KARICHECK" conf "$W/q.conf" > "$W/kc.out" 2> "$W/kc.err"; same "karicheck conf accepts the configuration without the W lines" $? 0
if [ -s "$W/kc.err" ]; then fail "... with a message:"; head -5 "$W/kc.err"; else pass "... without a word on standard error"; fi

echo "run_bind920_ignored_test.sh: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
