#!/bin/sh
# ==============================================================================
# run_dag_escape_test.sh - dag findings dag#3, H8-1, H8-2 (review 3): text fields of an answer are escaped as dig 9.20 escapes them, in
# every output style (normal, +short, +multiline, +yaml), against tests/mock_dag_escape_server.pl on 127.0.0.1:
#   URI target, SVCB alpn ids, DOA media type: '"' '\' and \DDD (were printed raw, or '?' for DOA); a CAA tag that is not letters and
#   digits (RFC 8659 4.1): the generic form (dig refuses the answer); EDE EXTRA-TEXT: control bytes and NUL as '.', the whole text
#   (a NUL cut it before), and in YAML a valid double-quoted scalar.
# The expected strings are what dig 9.20.30 prints for the same answers; with dig 9.20 installed the answers are also compared with dig.
# Bounded waits only.  No real names (.test).  SKIP without perl.
# ==============================================================================
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
cd "$DIR/.." || exit 1
DAG="${DAG:-./dag}"
[ -x "$DAG" ] || { echo "SKIP: no $DAG"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
P=$(kari_port 0 25761)
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_escape.XXXXXX") || exit 1
MPID=""
cleanup() {
    set +e
    [ -n "$MPID" ] && kill "$MPID" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
PASSED=0
fail() { echo "FAIL: $*"; FAILED=$((FAILED + 1)); }
perl "$DIR/mock_dag_escape_server.pl" --port "$P" > "$W/mock.log" 2>&1 &
MPID=$!
kari_wait_log "$W/mock.log" '^ready' 10 || { cat "$W/mock.log"; echo "FAIL: the mock did not start"; exit 1; }
S="@127.0.0.1 -p $P +time=10 +tries=1"
OUT="$W/out.txt"
CUR=""
run() { CUR="$*"; eval "\"$DAG\" $S $* +nohexdump" > "$OUT" 2>&1; }
has() {
    if grep -qF -- "$1" "$OUT"; then return 0; fi
    fail "[$CUR]: expected '$1'"; sed 's/^/    | /' "$OUT" | head -40; return 1
}
hasnt() {
    if ! grep -qF -- "$1" "$OUT"; then return 0; fi
    fail "[$CUR]: unexpected '$1'"; sed 's/^/    | /' "$OUT" | head -40; return 1
}
ok() { PASSED=$((PASSED + 1)); echo "ok: $CUR"; }
noctl() { # no control byte (other than tab and newline) and no ESC in the output
    if LC_ALL=C grep -q "$(printf '[\001-\010\013-\037\177]')" "$OUT"; then
        fail "[$CUR]: a control byte reached the output"; od -c "$OUT" | head -20; return 1
    fi
    return 0
}

URI1='10 1 "a\"b\\c\001 d\127\195\169;@(x)"'
ALPN1='1 . alpn="h2,a\\,b,q\"x,b\\\\s,c\001d,sp\032ace,\195\169,s;@(x)"'
DOA1='1 2 3 "te\"x\001t\\ \195\169" AQI='
for style in "+noall +answer" "+short" "+noall +answer +multiline"; do
    run uri1.example.test URI $style;  has "$URI1" && noctl && ok
    run sv1.example.test SVCB $style;  has "$ALPN1" && noctl && ok
    run doa1.example.test DOA $style;  has "$DOA1" && noctl && ok
done
run uri1.example.test URI +yaml;    has "- 'uri1.example.test. 300 IN URI $URI1'" && noctl && ok
run sv1.example.test SVCB +yaml;    has "- 'sv1.example.test. 300 IN SVCB $ALPN1'" && noctl && ok
run doa1.example.test DOA +yaml;    has "- 'doa1.example.test. 300 IN DOA $DOA1'" && noctl && ok
run uri2.example.test URI +short;   has '10 1 "https://www.example.test/"' && ok
run sv2.example.test SVCB +short;   has '1 . alpn="h3,h2"' && ok
run sv3.example.test SVCB +short;   has '1 . key65000="a b,c\"d\\e\001\195\169;"' && ok
run doa2.example.test DOA +short;   has '1 2 3 "image/png\"" AQI=' && ok
run caa2.example.test CAA +short;   has '128 issue "ca.example.test"' && ok
# a tag that is not letters and digits: BIND 9.20 fromwire_caa() refuses it, dig 9.20 says "Got bad packet: FORMERR" (and +yaml prints nothing)
run caa1.example.test CAA +noall +answer; has ';; Got bad packet: FORMERR' && noctl && ok
run caa1.example.test CAA +yaml;    if [ ! -s "$OUT" ]; then ok; else fail "[$CUR]: output for a bad packet, dig prints none"; fi

# EDE EXTRA-TEXT
run ede1.example.test A;            has '; EDE: 3 (Stale Answer): (a.b.c)' && noctl && ok
run ede2.example.test A;            has '; EDE: 3 (Stale Answer): (ab.cd)' && ok
run ede3.example.test A;            has '; EDE: 3 (Stale Answer): (ab.cd)' && ok
run ede4.example.test A;            has "; EDE: 3 (Stale Answer): (caf$(printf '\303\251'))" && ok
run ede5.example.test A;            has "; EDE: 3 (Stale Answer): (q\"x\\y'z)" && ok
run ede6.example.test A;            has '; EDE: 3 (Stale Answer): (tab.here.!)' && noctl && ok
run ede7.example.test A;            has "; EDE: 3 (Stale Answer): (.[31mred$(printf '\302\233')ok)" && noctl && ok
run ede1.example.test A +yaml;      has 'EXTRA-TEXT: "a.b.c"' && noctl && ok
# YAML 1.2 c-printable (5.1): a C1 control is the \uXXXX escape of a double-quoted scalar (text mode keeps dig's raw character); a
# surrogate and U+FFFF, which no YAML stream may hold, are '.' per octet
run ede7.example.test A +yaml;      has 'EXTRA-TEXT: ".[31mred\u009Bok"' && noctl && ok
run ede8.example.test A +yaml;      has 'EXTRA-TEXT: "a...b...c"' && ok
run ede9.example.test A +yaml;      has 'EXTRA-TEXT: "a\u2028b\u2029c"' && noctl && ok
run ede9.example.test A;            has "; EDE: 3 (Stale Answer): (a$(printf '\342\200\250')b$(printf '\342\200\251')c)" && ok
run ede2.example.test A +yaml;      has 'EXTRA-TEXT: "ab.cd"' && ok
run ede5.example.test A +yaml;      has "EXTRA-TEXT: \"q\\\"x\\\\y'z\"" && ok
# every +yaml document above is well formed: the scalars dag writes are checked here (no module needed: a single-quoted one holds its
# quote only doubled, a double-quoted one only escaped, neither a control byte); with a YAML module of Perl (YAML::XS or YAML::PP) each document is also parsed whole
YMOD=""
for m in YAML::XS YAML::PP; do [ -z "$YMOD" ] && perl -M$m -e 1 2>/dev/null && YMOD=$m; done
yaml_check() {
    perl -ne 'chomp; next unless /^\s*(?:- |[A-Za-z_-]+: )(.*)$/; my $v = $1;
              if ($v =~ /^\x27(.*)\x27$/) { my $in = $1; $in =~ s/\x27\x27//g; if ($in =~ /\x27/) { print STDERR "line $.: a lone quote\n"; $bad = 1 } }
              elsif ($v =~ /^"(.*)"$/) { my $in = $1; $in =~ s/\x5c.//g; if ($in =~ /["\x5c]/) { print STDERR "line $.: an unescaped quote\n"; $bad = 1 } }
              if (/[\x00-\x08\x0b-\x1f\x7f]/) { print STDERR "line $.: a control byte\n"; $bad = 1 }
              if (/\xc2[\x80-\x9f]/) { print STDERR "line $.: a raw C1 control (not c-printable, YAML 1.2 5.1)\n"; $bad = 1 }
              if (/\xe2\x80[\xa8\xa9]/) { print STDERR "line $.: a raw U+2028/U+2029 (YAML parsers fold it)\n"; $bad = 1 }
              if (/\xed[\xa0-\xbf][\x80-\xbf]|\xef\xbf[\xbe\xbf]/) { print STDERR "line $.: a surrogate or U+FFFE/U+FFFF (not c-printable)\n"; $bad = 1 }
              END { exit($bad ? 1 : 0) }' < "$OUT" 2> "$W/yaml.err" || return 1
    [ -z "$YMOD" ] || perl -M$YMOD -0777 -ne "my @d = ${YMOD}::Load(\$_); exit(@d ? 0 : 1)" < "$OUT" 2> "$W/yaml.err"
}
for n in ede1 ede2 ede5 ede6 ede7 ede8 ede9 uri1 sv1 doa1; do
    t=A; case $n in uri*) t=URI;; sv*) t=SVCB;; doa*) t=DOA;; caa*) t=CAA;; esac
    run $n.example.test $t +yaml
    if yaml_check; then ok; else fail "[$CUR]: not well-formed YAML: $(head -3 "$W/yaml.err")"; sed 's/^/    | /' "$OUT" | head -30; fi
done

# the same answers as dig 9.20 prints them
if command -v dig >/dev/null 2>&1 && dig -v 2>&1 | grep -q "DiG 9\.20\."; then
    echo "=== comparison with $(dig -v 2>&1) ==="
    norm() {
        sed -E -e '/^; <<>> /d' -e '/^;; global options/d' -e '/^;; WHEN:/d' -e '/^;; Query time:/d' -e 's/id: [0-9]+/id: X/' \
            -e 's/(query_time|response_time): !!timestamp .*/\1: T/' -e 's/[[:space:]]+/ /g' -e 's/ $//'
    }
    while IFS= read -r c; do
        eval "dig $S $c" 2>/dev/null | norm > "$W/dig.txt"
        eval "\"$DAG\" $S $c +nohexdump" 2>/dev/null | norm > "$W/dag.txt"
        CUR="$c (vs dig)"
        if cmp -s "$W/dig.txt" "$W/dag.txt"; then
            PASSED=$((PASSED + 1)); echo "ok: $CUR"
        else
            fail "[$CUR]"; diff "$W/dig.txt" "$W/dag.txt" | head -20 | sed 's/^/    /'
        fi
    done <<EOF
uri1.example.test URI +nocookie
uri1.example.test URI +short
uri1.example.test URI +yaml +nocookie
sv1.example.test SVCB +nocookie
sv1.example.test SVCB +multiline +nocookie
sv1.example.test SVCB +yaml +nocookie
sv3.example.test SVCB +short
doa1.example.test DOA +nocookie
doa1.example.test DOA +yaml +nocookie
doa2.example.test DOA +short
caa2.example.test CAA +short
ede1.example.test A +nocookie
ede1.example.test A +yaml +nocookie
ede2.example.test A +nocookie
ede4.example.test A +nocookie
ede5.example.test A +nocookie
ede5.example.test A +yaml +nocookie
ede6.example.test A +nocookie
ede7.example.test A +nocookie
EOF
else
    echo "SKIP: dig 9.20 not installed; direct comparison not run"
fi

grep -qE "AddressSanitizer|runtime error:" "$W"/*.txt 2>/dev/null && fail "sanitizer report"
echo "passed=$PASSED failed=$FAILED"
[ "$FAILED" -eq 0 ] || { echo "FAIL: dag escape test"; exit 1; }
echo "PASS: dag escape test"
exit 0
