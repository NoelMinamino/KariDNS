#!/bin/sh
# ==============================================================================
# run_update_policy_wildcard_test.sh
#
# `*` in update-policy, as BIND 9.20 reads it (lib/dns/ssu.c dns_ssutable_checkrules(), lib/dns/name.c dns_name_matcheswildcard()): as the identity of a rule it is every key, as the name of a
# `wildcard` rule every name; `*.suffix` is what is below the suffix.  0.8 development versions took `*` for a key of that name: `grant * ...` refused everybody, and `deny * ...` before a grant
# denied nobody.  Signed updates to zones with such policies: each is answered as the table says, and as `named` answers it where BIND 9.20 is installed (NAMED: another binary).  karicheck has
# nothing to say about `*`.
# Needs perl with Digest::SHA.
# ==============================================================================
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
perl -MDigest::SHA -e 1 2>/dev/null || { echo "SKIP: perl with Digest::SHA is not installed"; exit 0; }
KARIDNS=${KARIDNS:-$ROOT_DIR/karidns}
DAG=${DAG:-$ROOT_DIR/dag}
KARICHECK=${KARICHECK:-$ROOT_DIR/karicheck}
[ -x "$KARIDNS" ] && [ -x "$DAG" ] && [ -x "$KARICHECK" ] || kari_make -C "$ROOT_DIR" karidns dag karicheck >/dev/null || exit 1
NAMED=${NAMED:-$(PATH=$PATH:/usr/local/sbin:/usr/sbin command -v named 2>/dev/null)}
[ -n "$NAMED" ] && "$NAMED" -v 2>/dev/null | grep -q '^BIND 9\.20\.' || { echo "  (named of BIND 9.20 is not installed: KariDNS is held against the table alone)"; NAMED=""; }

PORT=$(kari_port 0 $((30000 + $$ % 3000)))
PB=$(kari_port 1 $((33100 + $$ % 3000)))
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-updwild.XXXXXX")"
chmod 755 "$W"
PIDS=""
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
RC=1
cleanup() {
    kari_kill_tree $PIDS
    [ "$RC" -eq 0 ] || { echo "--- the logs"; tail -8 "$W/karidns.log"; [ -f "$W/named.log" ] && tail -8 "$W/named.log"; }
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

SECRET=$(perl -MMIME::Base64 -e 'print encode_base64("k" x 32, "")')
mkdir "$W/b"
for d in "$W" "$W/b"; do printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nkeep IN A 192.0.2.2\nx.sub IN A 192.0.2.3\n' > "$d/z.zone"; done
{ for k in k1 a.dyn b.a.dyn dyn; do echo "key \"$k\" { algorithm hmac-sha256; secret \"$SECRET\"; };"; done
  z() { echo "zone \"$1.test\" { type primary; file \"@DIR@/$1.zone\"; update-policy { $2 }; };"; }
  z all 'grant * zonesub A;'
  z dot 'grant *. zonesub A;'
  z deny 'deny * name keep.deny.test. ANY; grant k1 zonesub ANY;'
  z below 'grant *.dyn zonesub A;'
  z name 'grant * wildcard * A; grant k1 wildcard *.sub.name.test. TXT;'
  z self 'deny * self * TXT; grant * selfsub * ANY;'
} > "$W/common.conf"
for z in all dot deny below name self; do cp "$W/z.zone" "$W/$z.zone"; cp "$W/z.zone" "$W/b/$z.zone"; done
{ echo "options { port $PORT; bind-address { 127.0.0.1; }; pid-file \"none\"; $USER_OPT };"; sed "s|@DIR@|$W|" "$W/common.conf"; } > "$W/karidns.conf"
{ echo "options { directory \"$W/b\"; listen-on port $PB { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile none; recursion no; dnssec-validation no; notify no; }; controls { };"
  sed "s|@DIR@|$W/b|" "$W/common.conf"; } > "$W/b/named.conf"
chmod 644 "$W"/*.conf "$W"/*.zone

cat > "$W/t.pl" <<'PERL'
use strict; use warnings; use Socket qw(:all); use Digest::SHA qw(hmac_sha256);
my ($port, $who, $out) = @ARGV; my $fails = 0;
sub wire { return join('', map { chr(length $_) . $_ } grep { length } split /\./, $_[0]) . "\0" }
sub ask { my ($key, $zone, $name, $type) = @_; my %rd = (A => [1, pack('C4', 192, 0, 2, 9)], TXT => [16, "\1x"], AAAA => [28, "\0" x 15 . "\1"], NS => [2, wire('ns9.example')]);
    my $m = pack('nnnnnn', 1, 5 << 11, 1, 0, 1, 0) . wire("$zone.test") . pack('nn', 6, 1) . wire($name) . pack('nnNn', $rd{$type}[0], 1, 300, length $rd{$type}[1]) . $rd{$type}[1];
    if ($key) { my ($k, $alg, $t) = (wire($key), wire('hmac-sha256'), pack('nNn', 0, time(), 300)); my $rd = $alg . $t . pack('n', 32) . hmac_sha256($m . $k . pack('nN', 255, 0) . $alg . $t . pack('nn', 0, 0), 'k' x 32) . pack('nnn', 1, 0, 0);
        substr($m, 10, 2) = pack('n', 1); $m .= $k . pack('nnNn', 250, 255, 0, length $rd) . $rd }
    socket(my $s, PF_INET, SOCK_DGRAM, 0) or die; connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or die;
    for (1 .. 3) { syswrite($s, $m); my $r = ''; vec($r, fileno $s, 1) = 1; next unless select($r, undef, undef, 5) > 0; sysread($s, my $a, 4096) or next; return unpack('x3 C', $a) & 15 } return 'none' }
# key, zone, name, type, RCODE (0 done, 5 REFUSED)
my @t = (['k1', 'all', 'w.all.test', 'A', 0], ['a.dyn', 'all', 'w.all.test', 'A', 0], ['k1', 'all', 'w.all.test', 'TXT', 5], ['', 'all', 'w.all.test', 'A', 5], ['k1', 'dot', 'w.dot.test', 'A', 0],
    ['k1', 'dot', 'w.dot.test', 'TXT', 5], ['k1', 'deny', 'keep.deny.test', 'A', 5], ['k1', 'deny', 'keep.deny.test', 'TXT', 5], ['k1', 'deny', 'w.deny.test', 'A', 0], ['a.dyn', 'deny', 'w.deny.test', 'A', 5],
    ['a.dyn', 'below', 'w.below.test', 'A', 0], ['b.a.dyn', 'below', 'w.below.test', 'A', 0], ['dyn', 'below', 'w.below.test', 'A', 5], ['k1', 'below', 'w.below.test', 'A', 5], ['dyn', 'name', 'name.test', 'A', 0],
    ['dyn', 'name', 'w.name.test', 'A', 0], ['dyn', 'name', 'y.sub.name.test', 'TXT', 5], ['k1', 'name', 'y.sub.name.test', 'TXT', 0], ['k1', 'name', 'sub.name.test', 'TXT', 5], ['k1', 'self', 'w.self.test', 'A', 5]);
@t = map { [split /,/] } split / /, $ARGV[3] if $ARGV[3];      # (other ones: "key,zone,name,type,RCODE ...")
open my $f, '>', $out or die;
for (@t) { my ($k, $z, $n, $ty, $want) = @$_; my $rc = ask($k, $z, $n, $ty); print $f "$rc\n"; if ($rc ne $want) { print "  FAIL: $who: key '$k', $n $ty: $rc, not $want\n"; $fails++ } }
print "  PASS: $who: " . @t . " updates are answered as BIND's rules say\n" unless $fails; exit($fails != 0);
PERL

echo "=== update-policy: * is every key, and every name ==="
FAILED=0
# The key of the sample configuration, whose secret everybody knows, and a grant for every key: an error only where that key could change the zone.  karicheck and the server say the same
PH=$(sed -n 's/.*secret "\(UkVQTEFD[^"]*\)".*/\1/p' "$ROOT_DIR/karidns.conf.sample" | head -1)
[ -n "$PH" ] || { echo "  FAIL: no placeholder in karidns.conf.sample"; FAILED=1; }
while IFS='|' read -r key want policy view; do
    { echo "options { port $PB; bind-address { 127.0.0.1; }; pid-file \"none\"; $USER_OPT };"; echo "key \"$key\" { algorithm hmac-sha256; secret \"$PH\"; };"
      echo "zone \"all.test\" { type primary; file \"$W/all.zone\"; update-policy { $policy }; };"; } > "$W/ph.conf"
    # (view: the zone is in v1, and v2, which has the key of the sample, shares it; the clients here are those of v2)
    [ -z "$view" ] || { echo "options { port $PB; bind-address { 127.0.0.1; }; pid-file \"none\"; $USER_OPT };"
      echo "view \"v1\" { match-clients { 192.0.2.1; }; key \"k\" { algorithm hmac-sha256; secret \"$SECRET\"; }; zone \"all.test\" { type primary; file \"$W/all.zone\"; update-policy { $policy }; }; };"
      echo "view \"v2\" { key \"$key\" { algorithm hmac-sha256; secret \"$PH\"; }; zone \"all.test\" { in-view \"v1\"; }; };"; } > "$W/ph.conf"
    chmod 644 "$W/ph.conf"
    "$KARICHECK" conf "$W/ph.conf" > "$W/ph.out" 2>&1 && c=ok || c=error
    "$KARIDNS" -f "$W/ph.conf" > "$W/ph.log" 2>&1 & p=$!; PIDS="${PIDS:-} $p"
    s=error; i=0
    while kill -0 "$p" 2>/dev/null && [ "$i" -lt 300 ]; do
        [ -n "$("$DAG" @127.0.0.1 -p "$PB" all.test SOA +short +time=1 +tries=1 2>/dev/null | grep hostmaster\\\|ns1)" ] && { s=ok; break; }
        sleep 0.1; i=$((i + 1))
    done
    kill "$p" 2>/dev/null; wait "$p" 2>/dev/null
    if [ "$c $s" = "$want $want" ]; then echo "  PASS: key $key, $policy${view:+ (in-view)}: $want"; else echo "  FAIL: key $key, $policy${view:+ (in-view)}: karicheck $c, the server $s, not $want"; tail -3 "$W/ph.out" "$W/ph.log"; FAILED=1; fi
done <<'ROWS'
tsig-key-example|error|grant * zonesub A;
tsig-key-example|ok|grant * self * A;
tsig-key-example|ok|grant * selfsub * A;
tsig-key-example|ok|grant * selfwild * A;
h.all.test|error|grant * self * A;
test|ok|grant * self * A;
test|error|grant * selfsub * A;
test|error|grant * selfwild * A;
tsig-key-example|ok|deny tsig-key-example zonesub ANY; grant * zonesub A;
tsig-key-example|ok|deny * zonesub ANY; grant * zonesub A;
tsig-key-example|error|deny tsig-key-example zonesub A; grant * zonesub A;
tsig-key-example|error|grant * zonesub A;|v
k|error|grant k zonesub A;|v
other|ok|grant k zonesub A;|v
tsig-key-example|ok|grant * self * A;|v
ROWS
"$KARICHECK" conf "$W/karidns.conf" > "$W/check.out" 2>&1; r=$?
if [ $r -eq 0 ] && ! grep -i "policy\|unknown\|not defined" "$W/check.out"; then echo "  PASS: karicheck has nothing to say about it"; else echo "  FAIL: karicheck conf: exit $r"; cat "$W/check.out"; FAILED=1; fi
"$KARIDNS" -f "$W/karidns.conf" > "$W/karidns.log" 2>&1 & PIDS="${PIDS:-} $!"
kari_wait_answer "$DAG" "$PORT" self.test 30 || { echo "FAIL: the server did not start"; exit 1; }
perl "$W/t.pl" "$PORT" KariDNS "$W/ours" || FAILED=1
# allow-query comes before the policy, as in BIND: who may not ask costs no look at the changes, and the log does not say that the rules decide.  And the logs have the port of the client
mkdir "$W/l"; chmod 777 "$W/l"
{ echo "options { port $PB; bind-address { 127.0.0.1; }; pid-file \"none\"; $USER_OPT };"; echo "key \"k1\" { algorithm hmac-sha256; secret \"$SECRET\"; };"
  echo "logging { channel u { file \"$W/l/u.log\"; severity debug 2; print-category yes; }; category update { u; }; category update-security { u; }; category responses { u; }; };"
  echo "zone \"all.test\" { type primary; file \"$W/all.zone\"; update-policy { grant k1 zonesub A; }; };"
  echo "zone \"self.test\" { type primary; file \"$W/self.zone\"; allow-query { none; }; update-policy { grant k1 zonesub A; }; };"; } > "$W/aq.conf"
chmod 644 "$W/aq.conf"
"$KARIDNS" -f "$W/aq.conf" > "$W/aq.log" 2>&1 & AQ=$!; PIDS="$PIDS $AQ"
if kari_wait_answer "$DAG" "$PB" all.test 30; then
    perl "$W/t.pl" "$PB" "allow-query" "$W/aq.out" "k1,self,w.self.test,A,5 k1,self,w.self.test,TXT,5 k1,all,w.all.test,A,0 k1,all,w.all.test,TXT,5" || FAILED=1
    sleep 1; kill "$AQ"; wait "$AQ" 2>/dev/null
    grep "self.test" "$W/l/u.log" | grep -q "denied due to allow-query" && ! grep "self.test" "$W/l/u.log" | grep -q "update-policy\|secure update" && grep "all.test" "$W/l/u.log" | grep -q "its rules decide" \
        && echo "  PASS: allow-query refuses before the policy is asked, and the log says so" || { echo "  FAIL: the log of an update that allow-query refuses"; cat "$W/l/u.log"; FAILED=1; }
    n=$(grep -c "client 127.0.0.1#[1-9]" "$W/l/u.log"); z=$(grep -c "127.0.0.1#0" "$W/l/u.log"); r=$(grep -c "^.*responses.*all.test" "$W/l/u.log")
    [ "$n" -ge 4 ] && [ "$z" -eq 0 ] && [ "$r" -ge 2 ] && echo "  PASS: $n lines of the log have the port of the client, also those of the answers from the queue ($r)" \
        || { echo "  FAIL: $n lines with a port, $z with #0, $r about answers"; cat "$W/l/u.log"; FAILED=1; }
else echo "  FAIL: the server did not start"; tail -5 "$W/aq.log"; FAILED=1; fi
if [ -n "$NAMED" ]; then
    "$NAMED" -g -c "$W/b/named.conf" > "$W/named.log" 2>&1 & PIDS="$PIDS $!"
    if kari_wait_log "$W/named.log" "all zones loaded" 15 && kari_wait_answer "$DAG" "$PB" self.test 30; then
        perl "$W/t.pl" "$PB" named "$W/theirs" || FAILED=1
        cmp -s "$W/ours" "$W/theirs" && echo "  PASS: named says the same" || { echo "  FAIL: named says something else"; paste "$W/ours" "$W/theirs"; FAILED=1; }
    else echo "  FAIL: named did not start"; FAILED=1; fi
fi
RC=$FAILED
[ "$RC" -eq 0 ] && echo "=== PASS ===" || echo "=== FAIL ==="
exit "$RC"
