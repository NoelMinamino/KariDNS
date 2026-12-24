#!/usr/bin/env perl
# ==============================================================================
# tcp_msg_compare.pl - what the server says to about two thousand messages over TCP, whatever way they arrive, and whatever binary answers
#
#   perl tests/tcp_msg_compare.pl [--new BIN] [--old BIN] [--tls KARIDNS-TLS] [--karictl BIN] [--port N] [--seed N] [--random N] [--keep]
#
# The messages: every opcode, every kind of query (zone data, delegations, CNAME, DNAME, wildcards, no such name, not ours, refused, a view chosen by a key), every EDNS option good and
# broken, TSIG good and broken, NOTIFY, UPDATE, AXFR and IXFR (allowed, refused, malformed), a secondary without data, a forward and a program zone, random octets and valid messages with
# changed octets.
#   1. Each message alone on a connection, then all of them in groups on one connection: in one write, cut at random places with pauses, with the end of the client's side behind them.  A
#      message gets the same answer both times (UPDATE, which changes what follows, is not in this comparison).
#   2. With --old: the same octets go to both servers.  The answers are the same octet by octet but for times and what is computed from them (TSIG time and MAC, server cookies), so are the
#      ends of the connections, and afterwards the lines of the query and response logs and of the events of transfers and updates, and the counters of karictl (but for times, ports, sizes of
#      memory).
#   3. With --tls: each message once more over TLS (openssl s_client).  Its answer is the one over TCP but for the padding (RFC 8467: a request with the option, and only that, gets an answer
#      of a multiple of 468 octets) and the time in edns-tcp-keepalive, and: the connection stays open where TCP closes it after an answer; a transfer that TCP starts is REFUSED with
#      EDE 21.  The UPDATEs, sent once more, are done, and leave the zones as they were but for their serials.
# Parts 1 and 2 are run with tcp-connection-reuse yes and no.
# Exit status: 0 the same, 1 a difference, 77 not run.
# ==============================================================================
use strict;
use warnings;
use Digest::SHA qw(hmac_sha256);
use File::Temp qw(tempdir);
use Getopt::Long;
use IO::Select;
use IO::Socket::INET;
use IPC::Open3 qw(open3);
use MIME::Base64 qw(decode_base64);
use POSIX qw(:sys_wait_h);
use Socket qw(TCP_NODELAY IPPROTO_TCP);
use Time::HiRes qw(sleep time);

my ($new, $old, $karictl, $port, $seed, $nrandom, $keep, $tls) = ('./karidns', undef, './karictl', undef, 1, 500, 0, undef);
GetOptions('new=s' => \$new, 'old=s' => \$old, 'tls=s' => \$tls, 'karictl=s' => \$karictl, 'port=i' => \$port, 'seed=i' => \$seed, 'random=i' => \$nrandom, 'keep' => \$keep) or die "bad options\n";
for my $b ($new, $karictl, defined $old ? $old : ()) { -x $b or do { print "SKIP: $b not found\n"; exit 77; }; }
$port //= 20000 + $$ % 20000;
$ENV{KARIDNS_NOSYSLOG} = 1 unless defined $ENV{KARIDNS_NOSYSLOG};
$ENV{KARIDNS_NO_DEFAULT_STORE} = 1;
umask 022;
srand $seed;
$SIG{PIPE} = 'IGNORE';
$| = 1;

my $root = $0 =~ m{^(.*)/tests/[^/]+$} ? $1 : '.';
my $top = tempdir('/tmp/karidns_tcpcmp.XXXXXX', CLEANUP => 0);
chmod 0755, $top;
my %pid;                                 # the processes this script started
END { my $st = $?; if (%pid) { stop_all(); } if ($top && -d $top && !$keep) { system 'rm', '-rf', $top; } $? = $st; }
$SIG{INT} = $SIG{TERM} = sub { exit 143; };

my ($checks, $fails) = (0, 0);
sub ok { my ($c, $what) = @_; $checks++; if ($c) { print "  [PASS] $what\n"; } else { $fails++; print "  [FAIL] $what\n"; } return $c; }

# ---- messages ----
sub name { my ($n) = @_; $n =~ s/\.$//; return "\0" if $n eq ''; return join('', map { chr(length $_) . $_ } split /\./, $n) . "\0"; }
sub question { my ($n, $t, $c) = @_; return name($n) . pack('nn', $t, $c // 1); }
sub head { my ($flags, @n) = @_; return pack('n6', int(rand(65500)), $flags, map { $_ // 0 } @n[0..3]); }
sub rr { my ($n, $t, $c, $ttl, $rd) = @_; return (ref $n ? $$n : name($n)) . pack('nnNn', $t, $c, $ttl, length $rd) . $rd; }
sub opt { my ($data, %o) = @_; return "\0" . pack('nnCCnn', 41, $o{size} // 1232, $o{rc} // 0, $o{ver} // 0, $o{do} ? 0x8000 : 0, $o{len} // length $data) . $data; }
sub o { my ($code, $data) = @_; return pack('nn', $code, length $data) . $data; }
sub query { my ($n, $t, %o) = @_;
  my $edns = exists $o{opt} ? $o{opt} : '';
  return head($o{flags} // 0x0100, 1, 0, 0, $edns ne '' ? 1 : 0) . question($n, $t, $o{class}) . $edns; }
sub soa { my ($serial) = @_; return name('ns.cmp.test') . name('h.cmp.test') . pack('N5', $serial, 3600, 600, 86400, 300); }

my %key = (k1 => decode_base64('c2VjcmV0LWtleS1vbmUtMTIzNDU2Nzg5MDEyMzQ1Ng=='), k2 => decode_base64('c2VjcmV0LWtleS10d28tMTIzNDU2Nzg5MDEyMzQ1Ng=='));
sub sign { my ($m, $k, %o) = @_;                          # RFC 8945 4.2, 4.3
  my $when = time + ($o{skew} // 0);
  my $t48 = pack('nN', int($when / 4294967296), int($when) % 4294967296);
  my $alg = name($o{alg} // 'hmac-sha256');
  my $vars = name($k) . pack('nN', 255, 0) . $alg . $t48 . pack('nnn', 3600, 0, 0);
  my $mac = hmac_sha256($m . $vars, $key{$k} // 'x' x 32);
  $mac = substr($mac, 0, $o{cut}) if defined $o{cut};
  $mac ^= "\1" if $o{bad};
  my $rd = $alg . $t48 . pack('nn', 3600, length $mac) . $mac . substr($m, 0, 2) . pack('nn', 0, 0);
  my $out = $m . rr($k, 250, 255, 0, $rd);
  substr($out, 10, 2) = pack('n', unpack('n', substr($m, 10, 2)) + 1);
  return $out; }

# { m => octets, last => no message behind it is answered, own => it changes the zones or the answer depends on more than the message }
my @msg;
sub add { my ($m, %o) = @_; push @msg, { m => $m, %o }; }
sub corpus {
  my @types = (1, 2, 5, 6, 15, 16, 28, 33, 39, 43, 46, 47, 48, 50, 65, 255, 0, 10, 41, 253, 254, 257, 65280);
  my @names = qw(cmp.test www.cmp.test WwW.CmP.TeSt nx.cmp.test a.wild.cmp.test alias.cmp.test chain.cmp.test out.cmp.test sub.cmp.test x.sub.cmp.test ent.cmp.test x.dn.cmp.test big.cmp.test
                 huge.cmp.test nsec.example ns1.nsec.example ns15.nsec.example refused.test www.refused.test sec.test www.sec.test other.test . test);
  for my $n (@names) { add(query($n, $_)) for @types; add(query($n, $_, opt => opt('', do => 1))) for (1, 6, 43, 255); }
  add(query('www.cmp.test', $_->[0], class => $_->[1])) for [1, 3], [1, 4], [1, 255], [16, 3], [1, 254], [252, 3], [251, 255];
  add(query($_, 16, class => 3)) for qw(version.bind hostname.bind id.server version.server authors.bind x.bind);
  # the header: every opcode with every flag, the counts
  for my $op (0..15) { for my $f (0, 0x0400, 0x0200, 0x0100, 0x0080, 0x0040, 0x0020, 0x0010, 0x0005) { add(head(($op << 11) | $f, 1) . question('www.cmp.test', 1), own => $op == 5); } }
  add(head(0x0100, @$_) . question('www.cmp.test', 1)) for [0], [2], [1, 1], [1, 0, 1], [1, 0, 0, 1], [65535, 65535, 65535, 65535];
  add(head(0x0100, 2) . question('www.cmp.test', 1) . question($_, 1)) for qw(www.cmp.test nx.cmp.test);
  add(head(0x0100, 0)); add(head(0x0100, 1)); add(head(0x0100, 1) . "\0"); add(head(0x0100, 1) . "\xC0\x0C" . pack('nn', 1, 1)); add(head(0x0100, 1) . chr(64) . 'x' x 64 . "\0\0\1\0\1");
  add(query('www.cmp.test', 1) . 'trailing');
  add(head(0x0100, 1) . ("\x3f" . 'a' x 63) x 4 . "\0" . pack('nn', 1, 1));
  # EDNS
  my $c8 = 'clientck';
  my @opt = (o(10, $c8), o(10, $c8 . 'x' x 16), o(10, $c8 . 'x' x 8), o(10, 'short'), o(10, $c8 . 'x' x 33), o(3, ''), o(3, 'data'), o(11, ''), o(11, pack('n', 5)), o(11, 'xyz'), o(12, ''), o(12, "\0" x 100),
             o(8, pack('nCC', 1, 24, 0) . "\xC0\0\2"), o(8, pack('nCC', 1, 24, 0) . "\xC0\0\2\1"), o(8, pack('nCC', 1, 33, 0) . "\xC0\0\2\1\0"), o(8, pack('nCC', 1, 24, 24) . "\xC0\0\2"),
             o(8, pack('nCC', 9, 0, 0)), o(8, ''), o(9, ''), o(15, pack('n', 3)), o(65001, 'x'), o(10, $c8) . o(3, '') . o(11, '') . o(12, "\0" x 20), pack('nn', 3, 50), 'x');
  for my $o (@opt) { for my $n (qw(www.cmp.test nx.cmp.test www.refused.test other.test)) { add(query($n, 1, opt => opt($o))); } add(query('notrans.test', 252, opt => opt($o))); add(query('notrans.test', 251, opt => opt($o))); }
  for my $t (1, 252, 251, 6) {
    add(query('notrans.test', $t, opt => opt('', ver => $_))) for 0, 1, 255;
    add(query('notrans.test', $t, opt => opt('', size => $_))) for 0, 100, 512, 65535;
    add(query('notrans.test', $t, opt => opt('', len => 9)));
    add(head(0x0100, 1, 0, 0, 2) . question('notrans.test', $t) . opt('') . opt(''));
    add(head(0x0100, 1, 1, 0, 0) . question('notrans.test', $t) . opt(''));
    add(head(0x0100, 1, 0, 0, 1) . question('notrans.test', $t) . rr('x', 41, 1232, 0, ''));
  }
  # TSIG
  for my $q (query('www.cmp.test', 1), query('www.cmp.test', 1, opt => opt(o(10, $c8))), query('notrans.test', 252), query('notrans.test', 252, opt => opt('')), query('sec.test', 6), query('nx.cmp.test', 1)) {
    add(sign($q, 'k1')); add(sign($q, 'k2')); add(sign($q, 'k1', bad => 1)); add(sign($q, 'k1', skew => -90000)); add(sign($q, 'nokey')); add(sign($q, 'k1', alg => 'hmac-sha512')); add(sign($q, 'k1', alg => 'no-such'));
    add(sign($q, 'k1', cut => $_)) for 16, 10, 9, 0;
    my $s = sign($q, 'k1'); add($s . 'x'); add(substr($s, 0, -3)); add(sign($s, 'k1'));
  }
  # transfers: the connection goes to another thread, or is closed
  add(query('cmp.test', 252), last => 1); add(query('CMP.test', 252, opt => opt('')), last => 1); add(sign(query('cmp.test', 252), 'k1'), last => 1); add(sign(query('cmp.test', 252), 'k2'), last => 1);
  add(query($_, 252), last => 1) for qw(notrans.test sec.test other.test www.cmp.test nsec.example refused.test fw.test pr.test);
  for my $s (0, 1, 2, 4000000000) { add(head(0, 1, 0, 1) . question('cmp.test', 251) . rr('cmp.test', 6, 1, 0, soa($s)), last => 1); }
  add(head(0, 1, 0, 1) . question('cmp.test', 251) . rr('cmp.test', 1, 1, 0, "\xC0\0\2\1"), last => 1); add(query('cmp.test', 251), last => 1);
  add(head(0, 1, 0, 1) . question('notrans.test', 251) . rr('notrans.test', 6, 1, 0, soa(1)), last => 1);
  add(query('cmp.test', 252) . 'xx', last => 1); add(head(0, 2) . question('cmp.test', 252) x 2, last => 1); add(head(0x2000, 1) . question('cmp.test', 252), last => 1);
  # the longest refusals: a long name, NSID, a cookie, the reason and a signature
  my $long = join '.', 'a' x 60, 'b' x 60, 'c' x 60, 'd' x 50, 'other.test';
  add(sign(query($long, $_, opt => opt(o(3, '') . o(10, $c8), do => 1)), 'k1'), last => 1, least => 300) for 252, 251;
  $_->{last} = 1 for grep { length $_->{m} > 16 && $_->{m} =~ /\0\0[\xFB\xFC]\0/ } @msg;            # (a refused one closes the connection too)
  # NOTIFY
  add(head(0x2400, 1) . question($_, 6)) for qw(sec.test cmp.test other.test www.sec.test);
  add(head(0x2400, 1, 1) . question('sec.test', 6) . rr('sec.test', 6, 1, 0, soa(5))); add(sign(head(0x2400, 1) . question('sec.test', 6), 'k1')); add(head(0x2400, 1) . question('sec.test', 1)); add(head(0x2400, 0));
  # forward and program zones: an asynchronous thread answers and closes
  for my $z (qw(a.fw.test nx.fw.test normal.pr.test a.dead.test)) { add(query($z, $_), last => 1) for 1, 16; add(query($z, 1, opt => opt(o(10, $c8), do => 1)), last => 1); }
  add(sign(query('a.fw.test', 1), 'k1'), last => 1);
  # not a request: closed.  Short, a response
  add('', last => 1); add('x' x $_, last => 1) for 1, 2, 11; add(query('www.cmp.test', 1, flags => 0x8100), last => 1);
  # UPDATE, in this order
  my @u = ([0, rr('n1.dyn.test', 1, 1, 60, "\xC0\0\2\1")], [0, rr('n1.dyn.test', 1, 1, 60, "\xC0\0\2\2") . rr('n2.dyn.test', 16, 1, 60, "\3abc"), 2], [0, rr('n1.dyn.test', 1, 254, 0, "\xC0\0\2\1")],
           [1, rr('n1.dyn.test', 1, 255, 0, '') . rr('n3.dyn.test', 1, 1, 60, "\xC0\0\2\3")], [1, rr('zz.dyn.test', 1, 255, 0, '') . rr('n4.dyn.test', 1, 1, 60, "\xC0\0\2\3")],
           [1, rr('n1.dyn.test', 255, 254, 0, '') . rr('n5.dyn.test', 1, 1, 60, "\xC0\0\2\3")], [0, rr('n2.dyn.test', 255, 255, 0, '')], [0, rr('n1.dyn.test', 1, 255, 0, '')], [0, rr('x.other.test', 1, 1, 60, "\xC0\0\2\3")],
           [0, rr('n6.dyn.test', 1, 1, 60, 'xx')], [0, rr('dyn.test', 6, 255, 0, '')], [0, '', 0]);
  for my $u (@u) { for my $z (qw(dyn.test keyed-dyn.test cmp.test sec.test other.test)) {
    (my $b = $u->[1]) =~ s/\x03dyn\x04test/name($z eq 'dyn.test' ? 'dyn.test' : $z) =~ s{\0$}{}r/ge;
    my $m = head(0x2800, 1, $u->[0], $u->[2] // 1) . question($z, 6) . $b;
    add($m, own => 1); add(sign($m, 'k1'), own => 1) if $z ne 'other.test'; } }
  add(query($_, 255), own => 1) for qw(n1.dyn.test n2.dyn.test n3.dyn.test n4.dyn.test n5.dyn.test dyn.test keyed-dyn.test n1.keyed-dyn.test);
  # random octets, and valid messages with changed ones
  my @valid = grep { !$_->{own} && length $_->{m} > 12 } @msg;
  for (1..$nrandom) {
    my $m = join('', map { chr int rand 256 } 1..(12 + int rand 90));
    substr($m, 2, 1) = chr(ord(substr($m, 2, 1)) & 0x7F); add($m, wild => 1);
    $m = $valid[rand @valid]{m};
    substr($m, int(rand(length($m) - 2)) + 2, 1) = chr int rand 256 for 0..int rand 3;
    substr($m, 2, 1) = chr(ord(substr($m, 2, 1)) & 0x7F); add($m, wild => 1);
  }
}

# ---- answers: what depends on the time is left out ----
sub skip_name { my ($m, $o) = @_; while ($o < length $m) { my $l = ord substr($m, $o, 1); return $o + 2 if $l >= 192; $o += 1 + $l; return $o if !$l; } return -1; }
sub plain { my ($m) = @_;
  return $m if length $m < 12;
  my ($qd, $an, $ns, $ar) = unpack('x4n4', $m);
  my $o = 12;
  for (1..$qd) { $o = skip_name($m, $o); return $m if $o < 0; $o += 4; }
  for (1..$an + $ns + $ar) {
    $o = skip_name($m, $o); return $m if $o < 0 || $o + 10 > length $m;
    my ($t, $l) = (unpack('n', substr($m, $o, 2)), unpack('n', substr($m, $o + 8, 2)));
    $o += 10; return $m if $o + $l > length $m;
    if ($t == 41) { my $p = $o; while ($p + 4 <= $o + $l) { my ($c, $n) = unpack('nn', substr($m, $p, 4)); substr($m, $p + 16, 12) = 'T' x 12 if $c == 10 && $n == 24; $p += 4 + $n; } }
    if ($t == 250) { my $p = skip_name($m, $o); my $n = unpack('n', substr($m, $p + 8, 2)); substr($m, $p, 6) = 'T' x 6; substr($m, $p + 10, $n) = 'M' x $n;
      my $ol = unpack('n', substr($m, $p + 14 + $n, 2)); substr($m, $p + 16 + $n, $ol) = 'T' x $ol; }     # (BADTIME: the server's time)
    $o += $l;
  }
  return $m; }

# ---- one connection: the octets go out as `how` says, everything that comes back until the last question's answer or the end ----
my $LASTID = 65501;
sub talk { my ($p, $list, $how) = @_;
  my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $p, Proto => 'tcp', Timeout => 5) or return ['TIMEOUT'];
  setsockopt($s, IPPROTO_TCP, TCP_NODELAY, 1);
  my $end = query('www.cmp.test', 1); substr($end, 0, 2) = pack('n', $LASTID);
  my $out = join '', map { pack('n', length $_) . $_ } (@$list, $end);
  my $sel = IO::Select->new($s);
  my ($in, @ans, $eof) = ('');
  my $take = sub { my $n = sysread($s, my $b, 65536); if (!$n) { $eof = 1; return; } $in .= $b;
    while (length $in >= 2 && length $in >= 2 + unpack('n', $in)) { my $l = unpack('n', $in); push @ans, substr($in, 2, $l); substr($in, 0, 2 + $l) = ''; } };
  if ($how eq 'cut') {
    while (length $out && !$eof) { my $n = 1 + int rand(rand() < 0.3 ? 3 : 200); my $w = syswrite($s, $out, $n); last if !$w; substr($out, 0, $w) = ''; sleep 0.002 if rand() < 0.2; $take->() while !$eof && $sel->can_read(0); }
  } else { my $at = 0; while ($at < length $out) { my $w = syswrite($s, $out, length($out) - $at, $at) or last; $at += $w; } }
  shutdown($s, 1) if $how eq 'end' && !$eof;
  my $until = time + 6;
  while (!$eof && !(@ans && unpack('n', $ans[-1]) == $LASTID && $how ne 'end')) {
    my $left = $until - time; if ($left <= 0 || !$sel->can_read($left)) { push @ans, 'TIMEOUT'; last; }
    $take->(); }
  push @ans, $eof ? "END" . length $in : 'OPEN';
  return [map { plain($_) } @ans]; }

# ---- the same over TLS: what comes back until the last question's answer and `want` others, or the end ----
sub talk_tls { my ($p, $m, $want) = @_;
  my $end = query('www.cmp.test', 1); substr($end, 0, 2) = pack('n', $LASTID);
  open my $null, '>', '/dev/null' or die;
  my $kid = open3(my $w, my $r, '>&' . fileno($null), 'openssl', 's_client', '-quiet', '-connect', "127.0.0.1:$p");
  syswrite $w, join '', map { pack('n', length $_) . $_ } ($m, $end);
  my $sel = IO::Select->new($r); my ($in, @ans, $eof, $last) = (''); my $until = time + 6;
  while (!$eof && !($last && @ans >= $want)) {
    my $left = $until - time; if ($left <= 0 || !$sel->can_read($left)) { push @ans, 'TIMEOUT'; last; }
    my $n = sysread($r, my $b, 65536); if (!$n) { $eof = 1; last; } $in .= $b;
    while (length $in >= 2 && length $in >= 2 + unpack('n', $in)) { my $l = unpack('n', $in); my $a = substr($in, 2, $l); substr($in, 0, 2 + $l) = ''; if (unpack('n', $a) == $LASTID) { $last = 1; } else { push @ans, $a; } } }
  kill 'KILL', $kid; close $w; close $r; waitpid $kid, 0;
  return ([@ans], $eof ? 1 : 0); }
# The options of the OPT record: { code => [data...] }; and the message without padding and with a keepalive that says nothing
sub no_transport { my ($m, $codes) = @_;
  return $m if length $m < 12;
  my ($qd, $an, $ns, $ar) = unpack('x4n4', $m);
  my $o = 12;
  for (1..$qd) { $o = skip_name($m, $o); return $m if $o < 0; $o += 4; }
  for (1..$an + $ns + $ar) {
    $o = skip_name($m, $o); return $m if $o < 0 || $o + 10 > length $m;
    my ($t, $l) = (unpack('n', substr($m, $o, 2)), unpack('n', substr($m, $o + 8, 2)));
    return $m if $o + 10 + $l > length $m;
    if ($t == 41) {
      my ($p, $new) = ($o + 10, '');
      while ($p + 4 <= $o + 10 + $l) { my ($c, $n) = unpack('nn', substr($m, $p, 4)); my $d = substr($m, $p + 4, $n); push @{$codes->{$c}}, $d if $codes; $d = 'KA' if $c == 11 && $n == 2; $new .= o($c, $d) if $c != 12; $p += 4 + $n; }
      substr($m, $o + 8, 2 + $l) = pack('n', length $new) . $new; $l = length $new; }
    $o += 10 + $l;
  }
  return $m; }

# ---- the servers ----
sub put { my ($f, $t) = @_; open my $h, '>', $f or die "$f: $!"; print $h $t; close $h; chmod 0644, $f; }
sub stop_all { for my $p (values %pid) { kill 'TERM', $p; } my $until = time + 10; for my $p (values %pid) { while (time < $until && waitpid($p, WNOHANG) == 0) { sleep 0.05; } kill 'KILL', $p if kill 0, $p; waitpid($p, 0); } %pid = (); }
my $upstream = $port + 9;
sub start_upstream {                      # the forwarder: UDP and TCP, an A record for everything but nx
  my $kid = fork // die; if ($kid) { $pid{upstream} = $kid; return; }
  $SIG{TERM} = 'DEFAULT';
  my $u = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $upstream, Proto => 'udp') or POSIX::_exit(1);
  while (defined $u->recv(my $q, 4096)) {
    next if length $q < 17; my $e = skip_name($q, 12); next if $e < 0;
    my $nx = $q =~ /\x02nx/;
    $u->send(substr($q, 0, 2) . pack('n5', $nx ? 0x8583 : 0x8580, 1, $nx ? 0 : 1, 0, 0) . substr($q, 12, $e + 4 - 12) . ($nx ? '' : pack('nnnNn', 0xC00C, 1, 1, 60, 4) . "\xC0\0\2\x35")); }
  POSIX::_exit(0); }
sub start { my ($name, $bin, $p, $reuse) = @_;
  my $d = "$top/$name-$reuse"; mkdir $d; chmod 0755, $d; mkdir "$d/log"; chmod 0777, "$d/log";      # (not the directory of the control socket: karidns refuses that as root)
  my $big = join '', map { "big TXT \"" . sprintf('%03d', $_) . 'x' x 240 . "\"\n" } 1..60;
  my $huge = join '', map { "huge TXT \"" . sprintf('%03d', $_) . 'y' x 245 . "\"\n" } 1..250;
  my $hosts = join '', map { "h$_ A 192.0.2." . ($_ % 250 + 1) . "\nh$_ TXT \"" . 'z' x 60 . "\"\n" } 1..3000;
  my $soa = "\$TTL 300\n@ SOA ns h 1 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\n";
  put("$d/cmp.zone", $soa . "www A 192.0.2.80\nwww AAAA 2001:db8::80\n@ MX 10 www\n*.wild A 192.0.2.81\nalias CNAME www\nchain CNAME alias\nout CNAME www.example.\nsub NS ns.sub\nns.sub A 192.0.2.53\nx.ent TXT \"e\"\n"
      . "dn DNAME www.cmp.test.\n" . $big . $huge . $hosts);
  put("$d/view.zone", $soa . "www A 198.51.100.80\n"); put("$d/small.zone", $soa . "www A 192.0.2.80\n"); put("$d/dyn.zone", $soa); put("$d/keyed-dyn.zone", $soa);
  my $nsec = do { open my $h, '<', "$root/tests/zones/nsec.zone" or die; local $/; <$h> }; put("$d/nsec.zone", $nsec);
  my $user = $> == 0 ? 'user "nobody"; group "nobody";' : ''; my $puser = $> == 0 ? 'program-user "nobody";' : '';
  my $tl = '';
  if (defined $tls && $name eq 'new') {
    system("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3 -subj /CN=cmp.test -keyout $d/t.key -out $d/t.crt 2>/dev/null") == 0 or do { print "SKIP: openssl makes no certificate\n"; exit 77; };
    system 'cp', $tls, "$d/karidns-tls"; chmod 0755, "$d/karidns-tls"; chmod 0600, "$d/t.key";
    $tl = "listen-on port " . ($p + 2) . " tls t { 127.0.0.1; }; tls-proxy-path \"$d/karidns-tls\";"; }
  put("$d/k.conf", ($tl ? "tls t { cert-file \"$d/t.crt\"; key-file \"$d/t.key\"; };\n" : '') . <<"X");
options { $user pid-file "none"; directory "$d"; listen-on { 127.0.0.1; }; port $p; notify no; zone-store none; worker-threads 1; send-extended-errors yes; nsid "cmp"; querylog yes;
  $tl tcp-connection-reuse $reuse; tcp-idle-timeout 50; cookie-secret "00112233445566778899aabbccddeeff"; allow-program-zones yes; program-zone-mode free; allow-transfer { 127.0.0.1; key k1; }; };
key "k1" { algorithm hmac-sha256; secret "c2VjcmV0LWtleS1vbmUtMTIzNDU2Nzg5MDEyMzQ1Ng=="; };
key "k2" { algorithm hmac-sha256; secret "c2VjcmV0LWtleS10d28tMTIzNDU2Nzg5MDEyMzQ1Ng=="; };
control-channel { socket "$d/ctl.sock"; secret "dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"; };
logging { channel q { file "$d/log/q.log"; }; channel r { file "$d/log/r.log"; }; channel e { file "$d/log/e.log"; print-category yes; print-severity yes; };
  category queries { q; }; category responses { r; }; category xfer-out { e; }; category update { e; }; category update-security { e; }; };
view "keyed" { match-clients { key k2; }; zone "cmp.test" { type master; file "view.zone"; }; };
view "default" { match-clients { any; };
  zone "cmp.test" { type master; file "cmp.zone"; zone-tcp-mss 1200; };
  zone "nsec.example" { type master; file "nsec.zone"; };
  zone "refused.test" { type master; file "small.zone"; allow-query { none; }; };
  zone "notrans.test" { type master; file "small.zone"; allow-transfer { none; }; };
  zone "dyn.test" { type master; file "dyn.zone"; allow-update { any; }; };
  zone "keyed-dyn.test" { type master; file "keyed-dyn.zone"; allow-update { key k1; }; };
  zone "sec.test" { type slave; masters { 127.0.0.1 port $upstream; }; primary-settings no; file "sec.zone"; };
  zone "fw.test" { type forward; forwarders { 127.0.0.1 port $upstream; }; };
  zone "dead.test" { type forward; forwarders { 127.0.0.1 port 1; }; forward-timeout 300; };
  zone "pr.test" { type program; program "$d/plugin.pl"; $puser program-timeout 2000; };
};
X
  put("$d/ctl.conf", "socket \"$d/ctl.sock\";\nkey \"karictl\" { algorithm hmac-sha256; secret \"dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3\"; };\n"); chmod 0600, "$d/ctl.conf";
  system 'cp', "$root/tests/plugins/dnstestscript.pl", "$d/plugin.pl"; chmod 0755, "$d/plugin.pl";
  my $kid = fork // die;
  if (!$kid) { open STDOUT, '>', "$d/srv.log"; open STDERR, '>&', \*STDOUT; exec $bin, '-c', "$d/k.conf", '-f' or POSIX::_exit(127); }
  $pid{$name} = $kid;
  my $until = time + 30;
  while (time < $until) { my $a = talk($p, [], 'one'); return { name => $name, dir => $d, port => $p } if $a->[0] ne 'TIMEOUT' && length $a->[0] > 12; last if waitpid($kid, WNOHANG); sleep 0.1; }
  open my $h, '<', "$d/srv.log"; my @l = <$h>; print "  the server does not answer:\n", @l > 30 ? @l[-30..-1] : @l; exit 1; }

sub show { my ($a) = @_; return join ' | ', map { /^(?:END|OPEN|TIMEOUT)/ ? $_ : length($_) . ':' . substr(unpack('H*', $_), 0, 400) } @$a; }
sub logs { my ($s, @f) = @_; my %l;
  for my $f (@f) { open my $h, '<', "$s->{dir}/log/$f.log" or next;
    for (<$h>) { s/#\d+/#P/g; s/\b$s->{port}\b/PORT/g; s/\Q$s->{dir}\E/DIR/g; s/\d+\.\d+ secs \(\d+ bytes\/sec\)/T/; s/\btook \d+ ms/took T/; s/0x[0-9a-f]+/PTR/g; s/^\S+ \S+ (?=client)//; $l{"$f: $_"}++; } }
  return \%l; }
sub counters { my ($s) = @_; my %c;
  for my $cmd (qw(stats ipcstats status)) { for (`$karictl -c $s->{dir}/ctl.conf $cmd 2>&1`) {
    next if /time|second|uptime|pid|memory|bytes_(?:used|resident)|rss|epoch|_ms\b|process|started|running since|last configured|high.?water|port|latency|loadavg|\bRCU\b|swap|fault|socket buffer|cpu/i;
    chomp; s/\Q$s->{dir}\E/DIR/g; $c{"$cmd: $_"}++; } }
  return \%c; }
sub same { my ($what, $x, $y) = @_; my @d = map { my $n = ($y->{$_} // 0) - ($x->{$_} // 0); $n ? sprintf('%+d %s', $n, $_) : () } sort keys %{{ %$x, %$y }};
  my $n = 0; $n += $_ for values %$x;
  ok(!@d && $n > 0, "$what: $n lines, " . @d . ' differ'); chomp, print "      $_\n" for @d[0..($#d < 14 ? $#d : 14)]; }

corpus();
# the groups of the second pass: up to 40 on a connection (the worker takes 16 in a turn), what ends the connection last
my (@group, @cur);
for my $i (0..$#msg) { push @cur, $i; if ($msg[$i]{last} || $msg[$i]{wild} || @cur >= 1 + int rand 40) { push @group, [@cur]; @cur = (); } }
push @group, [@cur] if @cur;
my @how = map { (qw(one cut end))[rand 3] } @group;
print "tcp_msg_compare: ", scalar(@msg), " messages, ", scalar(@group), " groups, seed $seed\n";
start_upstream();
for my $reuse (qw(yes no)) {
  print "== tcp-connection-reuse $reuse\n";
  my @srv = (start('new', $new, $port, $reuse)); push @srv, start('old', $old, $port + 1, $reuse) if defined $old;
  my (@alone, @together);
  for my $i (0..$#msg) { for my $k (0..$#srv) { my $st = $i + 7919 * $seed; srand $st; $alone[$k][$i] = talk($srv[$k]{port}, [$msg[$i]{m}], 'one'); }
    sleep 0.12 if defined $old && ($msg[$i]{own} || $msg[$i]{last}); }     # (the event log takes 10 lines a second of a kind)
  sleep 1.5 if defined $old;
  my @event = map { logs($_, 'e') } @srv;
  for my $g (0..$#group) { for my $k (0..$#srv) { srand $g + 104729 * $seed; $together[$k][$g] = talk($srv[$k]{port}, [map { $msg[$_]{m} } @{$group[$g]}], $how[$g]); } }
  my ($answers, $late) = (0, 0);
  for my $a (@{$alone[0]}, @{$together[0]}) { $answers += grep { !/^(?:END|OPEN|TIMEOUT)/ } @$a; $late += grep { $_ eq 'TIMEOUT' } @$a; }
  ok($answers > @msg && $late == 0, "$answers answers, $late connections with a missing one");
  my @least = grep { $msg[$_]{least} } 0..$#msg;
  ok(@least && !(grep { my $a = $alone[0][$_][0]; length($a) < $msg[$_]{least} || ord(substr($a, 2, 1)) & 2 } @least), 'a long refusal of a transfer is whole: ' . join(', ', map { length($alone[0][$_][0]) } @least) . ' octets');
  if ($reuse eq 'yes') {              # a message alone and in company
    my ($n, @d) = (0);
    for my $g (0..$#group) {
      my @want;
      for my $i (@{$group[$g]}) { my @a = @{$alone[0][$i]}; pop @a if $a[-1] =~ /^(?:END|OPEN)/; pop @a if @a && unpack('n', $a[-1]) == $LASTID; push @want, @a; }
      my @got = @{$together[0][$g]}; pop @got if $got[-1] =~ /^(?:END|OPEN)/; pop @got if @got && unpack('n', $got[-1]) == $LASTID;
      next if grep { $msg[$_]{own} } @{$group[$g]};
      $n++; push @d, "group $g ($how[$g], messages $group[$g][0]..$group[$g][-1])\n        alone    " . show(\@want) . "\n        together " . show(\@got) if join('|', @want) ne join('|', @got); }
    ok($n > 100 && !@d, "$n groups: each message has the answer it has alone, " . @d . ' differ'); print "      $_\n" for @d[0..($#d < 4 ? $#d : 4)];
  }
  if (defined $tls && $reuse eq 'yes') {
    my ($p, $n, $xfr, $upd, $pad, @d) = ($port + 2, 0, 0, 0, 0);
    my $zones = sub { return map { my $a = talk($port, [query($_, 252)], 'one'); pop @$a while @$a && ($a->[-1] =~ /^(?:END|OPEN)/); join '', map { substr($_, 2) } @$a; } qw(dyn.test keyed-dyn.test cmp.test) };
    # (the serial apart: every update that is done raises it)
    my $split = sub { my ($z) = @_; my $o = skip_name($z, 10) + 4; $o = skip_name($z, $o) + 10; $o = skip_name($z, skip_name($z, $o)); my $s = substr($z, $o, 4); $z =~ s/\Q$s\E/----/g; return ($z, unpack 'N', $s) };
    my @before = $zones->();
    for my $i (0..$#msg) {
      my $m = $msg[$i]{m}; my $bad = length $m < 12 || ord(substr($m, 2, 1)) & 0x80;
      my @tcp = @{$msg[$i]{own} && $bad == 0 && (ord(substr($m, 2, 1)) >> 3 & 15) != 5 ? talk($port, [$m], 'one') : $alone[0][$i]}; my $eof = pop @tcp; my $seen = grep { length $_ >= 2 && unpack('n', $_) == $LASTID } @tcp; @tcp = grep { !(length $_ >= 2 && unpack('n', $_) == $LASTID) } @tcp;
      # (a transfer that TCP starts: the zone's SOA comes, or SERVFAIL from its thread for a secondary without data)
      my $stream = @tcp > 0 && $m =~ /\0[\xFB\xFC]\0/ && ($tcp[0] =~ /\x00\x06\x00\x01/ && unpack('n', substr($tcp[0], 6, 2)) > 0 || (ord(substr($tcp[0], 3, 1)) & 15) == 2);
      my ($got, $end) = talk_tls($p, $m, $stream ? 1 : scalar @tcp);
      my (%c, %q); no_transport($m, \%q); $n++;
      my @a = map { no_transport(plain($_), \%c) } @$got; my @want = map { no_transport($_) } @tcp;
      my $why = '';
      if ($bad) { $why = 'not closed' if !$end || @a; }
      elsif ($end) { $why = 'closed'; }
      elsif (grep { $_ eq 'TIMEOUT' } @a) { $why = 'no answer'; }
      elsif ($stream) { $xfr++; $why = 'a transfer' if @a != 1 || (ord(substr($a[0], 3, 1)) & 15) != 5 || ($q{0} // 0) || (unpack('n', substr($m, 10, 2)) && $c{15} && unpack('n', $c{15}[0]) != 21); }
      elsif (join('|', @a) ne join('|', @want)) { $why = 'another answer'; }
      $upd++ if !$bad && (ord(substr($m, 2, 1)) >> 3 & 15) == 5 && @a == 1 && !(ord(substr($a[0], 3, 1)) & 15);
      my $asked = exists $q{12} && !$bad;
      for my $r (@$got) { next if $r eq 'TIMEOUT'; my %o; no_transport($r, \%o); if ($o{12}) { $pad++; $why ||= 'padding that nobody asked for' if !$asked; $why ||= 'a padded length of ' . length $r if length($r) % 468; } }
      push @d, "message $i: $why " . unpack('H*', substr($m, 0, 100)) . "\n        TCP " . show(\@want) . "\n        TLS " . show(\@a) if $why; }
    ok(!@d && $xfr >= 5 && $upd >= 10 && $pad >= 5, "over TLS as over TCP: $n messages, $xfr transfers refused, $upd updates done, $pad answers padded, " . @d . ' differ'); print "      $_\n" for @d[0..($#d < 9 ? $#d : 9)];
    my @after = $zones->();
    my (@x, @y); for (@before) { my ($z, $s) = $split->($_); push @x, [$z, $s]; } for (@after) { my ($z, $s) = $split->($_); push @y, [$z, $s]; }
    ok(!(grep { $x[$_][0] ne $y[$_][0] } 0..$#x) && $y[0][1] > $x[0][1] && $y[1][1] > $x[1][1] && $y[2][1] == $x[2][1], 'the updates over TLS leave the zones as those over TCP did; serials ' . join(', ', map { "$x[$_][1] -> $y[$_][1]" } 0..$#x));
  }
  if (defined $old) {
    my @d; for my $i (0..$#msg) { push @d, "message $i " . unpack('H*', substr($msg[$i]{m}, 0, 100)) . "\n        old " . show($alone[1][$i]) . "\n        new " . show($alone[0][$i]) if join('|', @{$alone[0][$i]}) ne join('|', @{$alone[1][$i]}); }
    ok(!@d, "old and new, each message alone: " . @msg . " compared, " . @d . ' differ'); print "      $_\n" for @d[0..($#d < 9 ? $#d : 9)];
    @d = (); for my $g (0..$#group) { push @d, "group $g ($how[$g])\n        old " . show($together[1][$g]) . "\n        new " . show($together[0][$g]) if join('|', @{$together[0][$g]}) ne join('|', @{$together[1][$g]}); }
    ok(!@d, "old and new, in groups: " . @group . " compared, " . @d . ' differ'); print "      $_\n" for @d[0..($#d < 9 ? $#d : 9)];
  }
  sleep 1.5;                          # (the query logger writes what is in the rings)
  my @c = map { counters($_) } @srv;
  my $up = delete $pid{upstream}; stop_all(); $pid{upstream} = $up;
  if (defined $old) { same('counters of karictl', $c[1], $c[0]); same('query and response log', map { logs($_, 'q', 'r') } @srv[1, 0]); same('events of updates and transfers, each message alone', @event[1, 0]); }
}
print "tcp_msg_compare: $checks checks, $fails failed\n";
exit($fails ? 1 : 0);
