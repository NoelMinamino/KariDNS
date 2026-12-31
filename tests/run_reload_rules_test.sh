#!/bin/sh
# ==============================================================================
# run_reload_rules_test.sh
#
# A reload applies the zones and the rules of the new configuration together: at every moment a request is judged by the zone and the rules of one configuration, the one before or the new one.
# The new configuration has a zone with 600,000 records, whose file takes a second and more to read; all the while a client asks for every zone below over UDP and TCP (query, AXFR, UPDATE, NOTIFY).  What it
# gets has to be what one of the two configurations gives.  Each zone has another change:
#   gone     its own allow-query (none), and the zone is taken out
#   gonex    its own allow-transfer (none; options: any), taken out
#   goneu    its own allow-update (none; options: any), taken out
#   gonen    its own allow-notify (none), a secondary, taken out
#   open     allow-query none -> any, and other data in its file
#   openx    allow-transfer none -> any, and other data
#   openu    allow-update none -> any, and other data (what an update leaves is that of the new file)
#   shutu    allow-update any -> none, and other data: an update that waits while the file is read is judged by the new rules, and leaves nothing in the new data
#   shut     allow-query any -> none, and other data
#   shutx    allow-transfer any -> none, and other data
#   opts     no list of its own; the acl that its view names changes from none to any, and other data
#   moved    a zone of a view that does not take the client -> the view of the client, with other data
#   type     a zone of a view that goes: the client falls to the next view, which has a zone of that name too
#   dbz      (as root, with karidns-dbloader and sqlite3) hides a zone of the database that has the same name; taken out: the database's zone, never the file's data
# Then the same with `reconfig`, back to the first configuration, with a configuration that cannot be applied (nothing changes), and 60 short reloads to and fro.
# SKIP without perl; the part for the database needs root and the loader.
# ==============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR" || exit 1

command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
for b in ./karidns ./karictl; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done

T=$(mktemp -d "${TMPDIR:-/tmp}/reload_rules.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
ASK=""
cleanup() {
    [ -n "$ASK" ] && kill $ASK 2>/dev/null
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    rm -rf "$T" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=0:detect_leaks=0}"
P=$(kari_port 0 $((27000 + $$ % 4000)))
SECRET="cmVsb2FkLXJ1bGVzLXRlc3Qta2V5LTAwMDAwMDAwMDA="
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$T/ctl.conf"
chmod 600 "$T/ctl.conf"
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"

perl -e 'my ($f, $n) = @ARGV; open my $h, ">", $f or die; print $h "\$TTL 300\n\@ IN SOA ns1 h 1 3600 600 86400 60\n\@ IN NS ns1\nns1 IN A 192.0.2.1\n"; printf $h "h%d IN A 10.%d.%d.%d\n", $_, $_ >> 16, $_ >> 8 & 255, $_ & 255 for 1 .. $n; close $h or die' "$T/big.zone" 600000
# zfile NAME VERSION SERIAL: what is served says which file it is from
zfile() { printf '$TTL 300\n@ IN SOA ns1 h %d 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nt IN TXT "%s"\n' "$3" "$2" > "$T/$1.new"; chmod 644 "$T/$1.new"; mv "$T/$1.new" "$T/$1.zone"; }
zones() { for z in gone gonex goneu open openx openu shutu shut shutx opts moved dbz; do zfile $z "$1" "$2"; done; zfile a.type "$1" "$2"; zfile b.type "$1" "$2"; zfile gonen "$1" "$2"; }
m() { echo "zone \"$1.test\" { type master; file \"$T/${3:-$1}.zone\"; $2 };"; }
BIG=1
DB=""
if [ "$(id -u)" = 0 ] && [ -x ./karidns-dbloader ] && command -v sqlite3 >/dev/null 2>&1 && ./karidns-dbloader --drivers | grep -qx sqlite3; then
    mkdir "$T/db"
    sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    sqlite3 "$T/db/z.db" "INSERT INTO domains (name, type) VALUES ('dbz.test', 'NATIVE');
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.dbz.test h.dbz.test 5 3600 600 86400 300', 900, 0, 0 FROM domains;
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.dbz.test', 900, 0, 0 FROM domains;
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 't.dbz.test', 'TXT', '\"dbz\"', 900, 0, 0 FROM domains;"
    chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
    cp ./karidns-dbloader "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
    DB="database { driver sqlite3; database-file \"$T/db/z.db\"; loader-user \"nobody\"; loader-path \"$T/karidns-dbloader\"; };"
fi
conf() { # conf old|new
    echo "options { port $P; directory \"$T\"; pid-file \"none\"; $USER_OPT worker-threads 1; zone-store none; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; rollback-window 0; allow-query { any; }; allow-transfer { any; }; allow-update { any; }; $DB };"
    echo "key \"k\" { algorithm hmac-sha256; secret \"$SECRET\"; };"
    echo "control-channel { socket \"$T/c.sock\"; secret \"$SECRET\"; };"
    if [ "$1" = old ]; then
        echo 'acl "who" { none; };'
        echo 'view "first" { match-clients { 10.0.0.0/8; };'; m moved ""; echo '};'
        echo 'view "leaves" { match-clients { key "k"; };'; m type "allow-query { none; };" a.type; echo '};'
    else
        echo 'acl "who" { any; };'
        echo 'view "first" { match-clients { 10.0.0.0/8; }; };'
    fi
    echo 'view "all" { match-clients { any; };'
    m type "" b.type
    if [ "$1" = old ]; then
        m gone "allow-query { none; }; allow-transfer { none; };"; m gonex "allow-transfer { none; };"; m goneu "allow-update { none; };"
        echo "zone \"gonen.test\" { type slave; masters { 127.0.0.3 port 9; }; file \"$T/gonen.zone\"; allow-notify { none; }; };"
        m open "allow-query { none; };"; m openx "allow-transfer { none; };"; m openu "allow-update { none; };"
        m shut "allow-query { any; };"; m shutx "allow-transfer { any; };"; m shutu "allow-update { any; };"
        [ -n "$DB" ] && m dbz "allow-query { none; };"
    else
        m open "allow-query { any; };"; m openx "allow-transfer { any; };"; m openu "allow-update { any; };"
        m shut "allow-query { none; };"; m shutx "allow-transfer { none; };"; m shutu "allow-update { none; };"
        m moved ""; [ -n "$BIG" ] && m big ""
    fi
    m opts "allow-query { who; };"
    echo '};'
}
ctl() { ./karictl -t 300 -s "$T/c.sock" -f "$T/ctl.conf" "$@" 2>&1; }

# ask.pl PORT OUT READY query|update|shutu: asks until it is told to stop; every different answer once, with the times it was seen first and last and how often:  "<what> <name> <answer> <count> <first> <last>"
cat > "$T/ask.pl" <<'E'
use strict; use Socket; use IO::Socket::INET; use Time::HiRes qw(time); use Digest::SHA qw(hmac_sha256); use MIME::Base64; use POSIX qw(:signal_h);
my ($port, $out, $ready, $part) = @ARGV; my (%seen, $stop); $SIG{TERM} = sub { $stop = 1 }; my $id = 0; my $t0 = time;
sub name { join('', map { pack('C/a', $_) } split /\./, $_[0]) . "\0" }
sub query { my ($n, $type, $op) = @_; pack('n6', ++$id & 0xffff, $op << 11, 1, 0, 0, 0) . name($n) . pack('n2', $type, 1) }
# with a TSIG of the key "k" (RFC 8945 section 4.3): the view "leaves" takes who has it
sub signed { my ($m) = @_; my $now = time; my $t = pack('nN', 0, int $now); my ($k, $alg) = (name('k'), name('hmac-sha256'));
  my $mac = hmac_sha256($m . $k . pack('nN', 255, 0) . $alg . $t . pack('n3', 300, 0, 0), decode_base64($ENV{KEY})); my $rd = $alg . $t . pack('n2', 300, 32) . $mac . substr($m, 0, 2) . pack('n2', 0, 0);
  substr($m, 10, 2) = pack('n', 1); return $m . $k . pack('n2Nn', 250, 255, 0, length $rd) . $rd }
my $rr = sub { my ($n, $type, $class, $ttl, $rd) = @_; name($n) . pack('n2Nn', $type, $class, $ttl, length $rd) . $rd };
# the RCODE, and the text of the TXT record "t" when there is one
sub said { my ($m) = @_; return 'none' unless length($m) >= 12; my $rc = (unpack 'n', substr($m, 2, 2))[0] & 15; my %t; $t{$1} = 1 while $m =~ /\0\x10\0\x01....\0.[\x03]((?:old|new|upd|dbz))/gs; return $rc . (%t ? ':' . join('+', sort keys %t) : '') }
my %from; # source address => sockets
# a "none" is told with what is known at that moment (why.sh): how it ended, how long it took, the connection as the kernel has it, the server's threads, counters and log.  Three times at most
my $told = 0;
sub none { my ($s, $t1, $how) = @_; my $lp = $s ? $s->sockport : 0;
  if ($told++ < 3) { my $f = "$ENV{WHY}.$$"; open my $h, '>>', $f; printf $h "port %s: %s after %.3f s (from %.2f to %.2f s of this client)\n", $lp || '?', $how, time - $t1, $t1 - $t0, time - $t0; close $h; system("sh '$ENV{WHY}' $lp >> '$f' 2>&1") }
  return 'none' }
sub udp { my ($m, $src) = @_; my $t1 = time; my $s = $from{$src} //= IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, LocalAddr => $src, Proto => 'udp') or return none(undef, $t1, "no socket: $!"); $s->send($m);
  for (1 .. ($part =~ /update|shutu/ ? 1200 : 50)) { my $r = ''; vec($r, fileno($s), 1) = 1; select($r, undef, undef, 0.1) > 0 or next; $s->recv(my $a, 65535); return said($a) if substr($a, 0, 2) eq substr($m, 0, 2) } none($s, $t1, 'UDP, nothing came') }
sub tcp { my ($m, $src) = @_; my $t1 = time; my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, LocalAddr => $src, Proto => 'tcp', Timeout => 2) or return none(undef, $t1, "TCP, connect: $! ($@)");
  my $t2 = time; my $how = 'nothing came'; my $w = $s->syswrite(pack('n/a', $m)); $how = "write: $!" unless defined $w; my $b = '';
  for (1 .. 40) { my $r = ''; vec($r, fileno($s), 1) = 1; select($r, undef, undef, 0.1) > 0 or next; my $n = $s->sysread($b, 65535, length $b); $how = defined $n ? 'the connection ended (EOF)' : "read: $!" unless $n; last unless $n; next if length($b) < 2 || length($b) < 2 + unpack('n', $b);
    my $x = said(substr($b, 2)); return $x if unpack('n', substr($m, 14 + length((split /\0/, substr($m, 12))[0]) - 0, 2)) != 252 || $x ne '0' || (() = $b =~ /\0\x06\0\x01/g) > 1 } length($b) >= 14 ? said(substr($b, 2)) : none($s, $t1, sprintf('TCP, connected after %.3f s, %d octets read, %s', $t2 - $t1, length $b, $how)) }
my @c = '127.0.0.1';
my @q = (map({ my $z = $_; (["udp", $z, sub { udp(query("t.$z.test", 16, 0), $c[0]) }], ["tcp", $z, sub { tcp(query("t.$z.test", 16, 0), $c[0]) }]) } qw(gone open shut opts moved), $ENV{DBZ} ? 'dbz' : ()),
  map({ my $z = $_; ["axfr", $z, sub { tcp(query("$z.test", 252, 0), $c[0]) }] } qw(gonex openx shutx gone)),
  map({ my $z = $_; ["update", $z, sub { my $m = query("$z.test", 6, 5); substr($m, 8, 2) = pack('n', 1); udp($m . $rr->("u.$z.test", 16, 1, 60, "\3upd"), $c[0]) }] } qw(goneu openu shutu)),
  ["udp", "openu", sub { udp(query("t.openu.test", 16, 0), $c[0]) }],
  ["notify", "gonen", sub { udp(query("gonen.test", 6, 4), $c[0]) }],
  ["udp", "type", sub { udp(signed(query("t.type.test", 16, 0)), $c[0]) }]);
# an update waits while the file of its zone is read: those of shutu by themselves, so that one of them waits in every reload
@q = grep { $part eq ($_->[0] ne 'update' ? 'query' : $_->[1] eq 'shutu' ? 'shutu' : 'update') } @q;
if ($part eq 'left') { print "u.shutu.test ", udp(query('u.shutu.test', 16, 0), $c[0]), "\n"; exit 0 }
# told to stop between two questions, never inside one: a connect() that the signal interrupts looks like a server that does not answer
my $n = 0; my $term = POSIX::SigSet->new(SIGTERM); sigprocmask(SIG_BLOCK, $term);
until ($stop) { for my $q (@q) { sigprocmask(SIG_UNBLOCK, $term); sigprocmask(SIG_BLOCK, $term); my $a = $q->[2]->(); my $k = "$q->[0] $q->[1] $a"; my $t = time - $t0; $seen{$k} //= [0, $t, $t]; $seen{$k}[0]++; $seen{$k}[2] = $t } unless ($n++) { open my $h, '>', $ready; close $h } }
open my $h, '>', $out or die; printf $h "%s %d %.2f %.2f\n", $_, @{$seen{$_}} for sort keys %seen; close $h or die;
E
# why.sh PORT: the server and the client's socket (its port) now.  The threads twice: a worker whose time and switches stand still in state R waits for a CPU
cat > "$T/why.sh" <<E
TMPDIR="$T"; . "$SCRIPT_DIR/lib_proc.sh"
echo "  at \$(kari_now) UTC; load \$(sysctl -n vm.loadavg 2>/dev/null); net.inet.ip.intr_queue_drops \$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null)"
netstat -an 2>/dev/null | awk -v s="[.]$P\$" -v c="[.]\$1\$" 'NR == 2 || ((\$4 ~ s || \$5 ~ s) && (\$4 ~ c || \$5 ~ c || \$NF == "LISTEN" || /^udp/))' | head -12
kari_proc_state "$T/s.conf"
echo "  counters:"
./karictl -t 5 -s "$T/c.sock" -f "$T/ctl.conf" ipcstats 2>&1 | grep -E 'ERROR|worker|dropped|tcp' | grep -v '=0\$' | head -20
./karictl -t 5 -s "$T/c.sock" -f "$T/ctl.conf" store -k 2>&1 | grep -E 'ERROR|park|lookup' | grep -v '=0\$' | head -20
./karictl -t 5 -s "$T/c.sock" -f "$T/ctl.conf" stats 2>&1 | grep -E '^ERROR|^karidns_(tcp_clients|not_ready)' | head -8
kari_proc_state "$T/s.conf"
echo "  the end of the log:"
tail -12 "$T/s.log" | cut -c1-300
E
export WHY="$T/why.sh"
ask_begin() {
    rm -f "$T"/ready.* "$T"/out.* "$T"/why.sh.*
    ASK=""
    for a in query query update shutu; do
        n=$(echo $ASK | wc -w | tr -d ' ')
        perl "$T/ask.pl" "$P" "$T/out.$n" "$T/ready.$n" $a &
        ASK="$ASK $!"
    done
    i=0; while [ "$(ls "$T"/ready.* 2>/dev/null | wc -l)" -lt 4 ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done
}
ask_end() {
    sleep 0.5
    kill $ASK
    for a in $ASK; do wait "$a" 2>/dev/null; done
    ASK=""
    awk '{ k = $1 " " $2 " " $3; n[k] += $4; if (!(k in f) || $5 < f[k]) f[k] = $5; if ($6 > l[k]) l[k] = $6 } END { for (k in n) print k, n[k], f[k], l[k] }' "$T"/out.* | sort > "$T/out"
}
# judge TITLE ALLOWED...: each "<what> <name> <answer>" that is right before or after; everything else is a failure.  A transfer whose zone gets other rules and other data between its check and its
# start is answered SERVFAIL (send_axfr_response_in_view()): right, and rare
judge() {
    title=$1; shift
    printf '%s\n' "$@" > "$T/right"
    bad=$(awk 'NR == FNR { ok[$0] = 1; next } $1 == "axfr" && $2 ~ /^(openx|shutx)$/ && $3 == 2 { next } !(($1 " " $2 " " $3) in ok)' "$T/right" "$T/out")
    miss=$(awk 'NR == FNR { s[$1 " " $2 " " $3] = 1; next } !($0 in s)' "$T/out" "$T/right")
    if [ -n "$bad" ]; then fail "$title: answers that neither configuration gives (what, zone, RCODE and data, how often, first and last second):"; echo "$bad" | sed 's/^/        /'; cat "$T"/why.sh.* 2>/dev/null | sed 's/^/        /'; else pass "$title: only answers that one of the two configurations gives"; fi
    [ -n "$miss" ] && { fail "$title: not seen (the test did not reach both configurations)"; echo "$miss" | sed 's/^/        /'; }
}

echo "=== a reload applies the zones and the rules together ==="
zones old 1
conf old > "$T/s.conf"
KARIDNS_NOSYSLOG=1 ./karidns -f -c "$T/s.conf" > "$T/s.log" 2>&1 &
SRV=$!
i=0
until ctl status > /dev/null 2>&1; do
    sleep 0.3; i=$((i + 1))
    kill -0 "$SRV" 2>/dev/null && [ $i -lt 100 ] || { echo "  FAIL: the server does not start"; tail -5 "$T/s.log"; exit 1; }
done

export DBZ="" KEY="$SECRET"
[ -n "$DB" ] && DBZ=1
i=0; while [ -n "$DB" ] && [ $i -lt 300 ] && ! grep -q "\[DB\] initial load complete" "$T/s.log"; do sleep 0.1; i=$((i + 1)); done
echo "  (a zone of the database: ${DBZ:-no}; 1: yes)"
BOTH="udp gone 5|tcp gone 5|axfr gone 5"
OLD="udp open 5|tcp open 5|udp opts 5|tcp opts 5|udp shut 0:old|tcp shut 0:old|udp moved 5|tcp moved 5|axfr openx 5|axfr shutx 0:old|update openu 5|udp openu 0:old|notify gonen 5|update goneu 5|axfr gonex 5|update shutu 0|udp type 5${DBZ:+|udp dbz 5|tcp dbz 5}"
NEW="udp open 0:new|tcp open 0:new|udp opts 0:new|tcp opts 0:new|udp shut 5|tcp shut 5|udp moved 0:new|tcp moved 0:new|axfr openx 0:new|axfr shutx 5|update openu 0|udp openu 0:new|notify gonen 9|update goneu 9|axfr gonex 5|update shutu 5|udp type 0:new${DBZ:+|udp dbz 0:dbz|tcp dbz 0:dbz}"
for how in reload reconfig; do
    echo "== $how"
    ask_begin
    zones new 2
    conf new > "$T/s.conf"
    R=$(ctl $how | head -1)
    ask_end
    case $R in OK*) ;; *) fail "$how: $R" ;; esac
    IFS='|'; set -- $BOTH $OLD $NEW; unset IFS
    judge "$how" "$@"
    perl "$T/ask.pl" "$P" "$T/left" "$T/ready" left > "$T/left"
    grep -qx 'u.shutu.test 3' "$T/left" && pass "$how: no update of before is in the new data" || fail "$how: $(cat "$T/left")"
    zones old 1
    conf old > "$T/s.conf"
    R=$(ctl reload | head -1)
    case $R in OK*) ;; *) fail "back: $R" ;; esac
done

echo "== a configuration that is refused changes nothing"
ask_begin
zones new 2
{ conf new; echo 'zone "x" { nonsense'; } > "$T/s.conf"
R=$(ctl reload | head -1)
ask_end
case $R in ERROR*) ;; *) fail "refused: $R" ;; esac
IFS='|'; set -- $BOTH $OLD; unset IFS
judge "refused" "$@"

echo "== 60 short reloads, to and fro"
BIG=""
conf old > "$T/s.conf"
zones old 1
ctl reload > /dev/null
ask_begin
i=0
while [ $i -lt 30 ]; do
    for v in new old; do
        zones $v $((i * 2 + 3)); conf $v > "$T/s.conf"
        R=$(ctl reload | head -1)
        case $R in OK*) ;; *) fail "reload $i $v: $R" ;; esac
    done
    i=$((i + 1))
done
ask_end
IFS='|'; set -- $BOTH $OLD $NEW; unset IFS
judge "to and fro" "$@"

if grep -q "ERROR: AddressSanitizer\|runtime error:\|ERROR: ThreadSanitizer" "$T/s.log"; then fail "a sanitizer report: $(grep -m1 'Sanitizer\|runtime error:' "$T/s.log")"; fi
[ $FAILED -eq 0 ] && { echo "ALL PASSED"; exit 0; }
echo "$FAILED FAILED"
exit 1
