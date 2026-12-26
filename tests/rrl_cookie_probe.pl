#!/usr/bin/perl
# rrl_cookie_probe.pl - the same query some times in a row over one UDP socket, and what became of each: for tests/run_rrl_cookie_test.sh.
#
#   rrl_cookie_probe.pl PORT NAME TYPE COOKIE N [SECRET]
#
# NAME: a %d in it is the number of the query.  TYPE: A, AAAA, ...; "none": no question at all (QDCOUNT 0, RFC 7873 5.4).  COOKIE: what the query carries:
#   ("notify", "update", "status": a message of that opcode for the zone NAME, its question or zone section SOA IN; the update has no records)
#   none     no EDNS cookie            client   a client cookie alone
#   valid    the client cookie and the server cookie that the server gave for it
#   wrong    a server cookie of 16 octets that nobody made          short    one of 8 octets
#   made     one made here with SECRET (32 hex digits, RFC 9018 4: SipHash-2-4) for 127.0.0.1, now;  made-N, made+N: N seconds ago, ahead
#   other    the same for another client address (192.0.2.1)
#   carried  the server's own cookie for 127.0.0.1, sent from 127.0.0.2 (an alias of lo0)
# One line: "full=2 tc=5 badcookie=0 rcode5=0 none=5 odd=0".  full: any answer that is not one of the others (RCODE 0 or 3, TC=0); rcodeN: an error; none: no answer
# within a second.  odd: a TC=1 or BADCOOKIE answer that is not what a slipped one is (AA or AD set, records other than the OPT, BADCOOKIE with TC=1 or without a server cookie).
use strict; use warnings; no warnings qw(portable redundant); use IO::Socket::INET; use IO::Select; use Time::HiRes qw(time sleep);
my ($port, $name, $type, $how, $n, $secret) = @ARGV;
my $ver = $ENV{EDNS_VERSION} // 0;                                   # (1: every answer is BADVERS, which the header alone does not show)
my %OP = (notify => 4, update => 5, status => 2);
my %T = (notify => 6, update => 6, status => 6, A => 1, NS => 2, SOA => 6, TXT => 16, AAAA => 28);
my ($s, $sel);
sub from { $s = IO::Socket::INET->new(Proto => 'udp', LocalAddr => $_[0], PeerAddr => '127.0.0.1', PeerPort => $port) or die "socket: $!"; $sel = IO::Select->new($s) }
from('127.0.0.1');
my $cc = pack 'C8', map { int rand 256 } 1 .. 8;

sub siphash24 {
    use integer;
    my ($k, $m) = @_;
    my ($k0, $k1) = unpack 'q<2', $k;
    my $rotl = sub { my ($x, $b) = @_; my $r = $x << $b; { no integer; $r |= ($x & 0xffffffffffffffff) >> (64 - $b) } $r };
    my @v = ($k0 ^ 0x736f6d6570736575, $k1 ^ 0x646f72616e646f6d, $k0 ^ 0x6c7967656e657261, $k1 ^ 0x7465646279746573);
    my $round = sub {
        $v[0] += $v[1]; $v[1] = $rotl->($v[1], 13) ^ $v[0]; $v[0] = $rotl->($v[0], 32);
        $v[2] += $v[3]; $v[3] = $rotl->($v[3], 16) ^ $v[2];
        $v[0] += $v[3]; $v[3] = $rotl->($v[3], 21) ^ $v[0];
        $v[2] += $v[1]; $v[1] = $rotl->($v[1], 17) ^ $v[2]; $v[2] = $rotl->($v[2], 32);
    };
    my $len = length $m;
    $m .= "\0" x (7 - $len % 8) . pack('C', $len & 255);
    for my $w (unpack 'q<*', $m) { $v[3] ^= $w; $round->() for 1 .. 2; $v[0] ^= $w }
    $v[2] ^= 0xff; $round->() for 1 .. 4;
    return pack 'q<', $v[0] ^ $v[1] ^ $v[2] ^ $v[3];
}
sub made { my ($ip, $when) = @_; my $h = $cc . pack('C4 N', 1, 0, 0, 0, $when); return pack('C4 N', 1, 0, 0, 0, $when) . siphash24(pack('H32', $secret), $h . pack('C4', split /\./, $ip)) }

sub query {
    my ($id, $qn, $cookie) = @_;
    my $q = '';
    $q = join('', map { chr(length) . $_ } split /\./, $qn) . "\0" . pack('n2', $T{$type}, 1) if $type ne 'none';
    my $o = defined $cookie ? pack('n2', 10, length $cookie) . $cookie : '';
    return pack('n6', $id, ($OP{$type} // 0) << 11, $q eq '' ? 0 : 1, 0, 0, 1) . $q . "\0" . pack('n n N n', 41, 1232, $ver << 16, length $o) . $o;
}
# (header flags, RCODE with its upper bits, the counts, the server cookie)
sub look {
    my $m = shift;
    my ($id, $fl, $qd, $an, $ns, $ar) = unpack 'n6', $m;
    my ($p, $x, $sc) = (12, 0, '');
    my $skip = sub { while (1) { my $l = ord substr $m, $p, 1; if ($l >= 192) { $p += 2; last } $p += 1 + $l; last if !$l } };
    for (1 .. $qd) { $skip->(); $p += 4 }
    for (1 .. $an + $ns + $ar) {
        $skip->();
        my ($t, $c, $ttl, $rl) = unpack 'n n N n', substr $m, $p, 10;
        $p += 10;
        if ($t == 41) {
            $x = $ttl >> 24;
            for (my $o = $p; $o + 4 <= $p + $rl;) { my ($code, $l) = unpack 'n2', substr $m, $o, 4; $sc = substr $m, $o + 12, $l - 8 if $code == 10 && $l > 8; $o += 4 + $l }
        }
        $p += $rl;
    }
    return { id => $id, tc => $fl >> 9 & 1, aa => $fl >> 10 & 1, ad => $fl >> 5 & 1, rcode => $x << 4 | $fl & 15, recs => $an + $ns + $ar - ($ar ? 1 : 0), sc => $sc };
}
my $cookie = $how eq 'none' ? undef : $cc;
if ($how eq 'valid' || $how eq 'carried') {
    # (a name of its own that uses up no budget of the others; the first answer has the server cookie)
    my $save = $type; $type = 'SOA';
    for (1 .. 5) {
        $s->send(query(1, 'example.test', $cc));
        next unless $sel->can_read(1);
        $s->recv(my $m, 4096); $cookie = $cc . look($m)->{sc};
        last if length $cookie > 8;
    }
    $type = $save;
    die "no server cookie\n" if length $cookie <= 8;
    from('127.0.0.2') if $how eq 'carried';
}
$cookie .= pack 'C4 N C8', 1, 0, 0, 0, time, map { int rand 256 } 1 .. 8 if $how eq 'wrong';
$cookie .= 'abcdefgh' if $how eq 'short';
$cookie .= made('127.0.0.1', time + ($1 // 0)) if $how =~ /^made([-+]\d+)?$/;
$cookie .= made('192.0.2.1', time) if $how eq 'other';
my %r = (full => 0, tc => 0, badcookie => 0, none => 0, odd => 0);
my %open;
my $take = sub {
    my $w = shift;
    while (%open && $sel->can_read($w)) {
        $s->recv(my $m, 4096);
        next if length $m < 12;
        my $a = look($m);
        next unless delete $open{$a->{id}};
        if ($a->{rcode} == 23) { $r{badcookie}++; $r{odd}++ if $a->{tc} || $a->{aa} || $a->{ad} || $a->{recs} || length $a->{sc} != 16 }
        elsif ($a->{tc}) { $r{tc}++; $r{odd}++ if $a->{recs} }
        elsif ($a->{rcode} == 0 || $a->{rcode} == 3) { $r{full}++ }
        else { $r{"rcode$a->{rcode}"}++ }
        $w = 0 if $w < 0.1;
    }
};
for my $i (1 .. $n) { $open{100 + $i} = 1; $s->send(query(100 + $i, sprintf($name, $i), $cookie)); $take->(0.003) }
$take->(1);
$take->(5) if keys %open == $n;                                      # (nothing at all: the host stood still)
$r{none} = keys %open;
print join(' ', map { "$_=$r{$_}" } 'full', 'tc', 'badcookie', (sort grep { /^rcode/ } keys %r), 'none', 'odd'), "\n";
