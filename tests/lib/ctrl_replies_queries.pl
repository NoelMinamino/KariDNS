#!/usr/bin/perl
# ==============================================================================
# tests/lib/ctrl_replies_queries.pl - queries of different kinds, so that every counter of karictl status and stats has a value of its own
# ==============================================================================
# Usage: ctrl_replies_queries.pl <port of 127.0.0.1> [transfers]
# With `transfers`: zone transfers and nothing else.  They are a run of their own, so that the caller can wait until the connections of the first one are gone.
# Each kind is sent as often as its line below says, one after the other, and each query waits for its answer.  Exit status 1 when one is not answered as it says.
use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;

my ($port, $transfers) = @ARGV;
die "usage: $0 <port> [transfers]\n" unless $port;
my %TYPE = (A => 1, SOA => 6, MX => 15, AXFR => 252);
my $id = 1000;
my $bad = 0;

sub query {      # name, type; options: do, ecs (with an OPT record), class, opcode, questions
    my ($name, $type, %o) = @_;
    my $q = join('', map { pack('C/a', $_) } split /\./, $name) . "\0" . pack('n2', $TYPE{$type}, $o{class} // 1);
    my $n = $o{questions} // 1;
    my $opt = '';
    if ($o{edns} || $o{do} || $o{ecs}) {
        my $data = $o{ecs} ? pack('n2 n C2 a3', 8, 7, 1, 24, 0, "\xc0\0\2") : '';
        $opt = "\0" . pack('n2 N n/a', 41, 1232, $o{do} ? 0x8000 : 0, $data);
    }
    return pack('n6', ++$id, ($o{opcode} // 0) << 11, $n, 0, 0, $opt ne '' ? 1 : 0) . $q x $n . $opt;
}
sub rcode { my ($m) = @_; return defined $m && length($m) >= 12 ? unpack('x2n', $m) & 15 : -1 }

if ($transfers) {
    # zone transfers: five that are given, four that are refused; each is one message
    for my $k ([ 'two.test', 0 ], [ 'one.test', 5 ], [ 'two.test', 0 ], [ 'one.test', 5 ], [ 'two.test', 0 ], [ 'one.test', 5 ], [ 'two.test', 0 ], [ 'one.test', 5 ], [ 'two.test', 0 ]) {
        my $c = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp') or die "tcp: $!\n";
        syswrite($c, pack('n/a', query($k->[0], 'AXFR')));
        my $r = '';
        while (length($r) < 2 || length($r) < 2 + unpack('n', $r)) {
            last unless IO::Select->new($c)->can_read(20) && sysread($c, $r, 4096, length $r);
        }
        next if rcode(substr($r, 2)) == $k->[1];
        print "AXFR of $k->[0]: RCODE ", rcode(substr($r, 2)), ", not $k->[1]\n";
        $bad = 1;
    }
    exit $bad;
}

# times, what the RCODE is, the query
my @UDP = (
    [ 41, 0, 'www.one.test',      'A' ],
    [ 7,  0, 'www.one.test',      'A',   edns => 1 ],
    [ 11, 0, 'www.one.test',      'A',   do => 1 ],
    [ 13, 0, 'www.two.test',      'A',   ecs => 1 ],
    [ 17, 0, 'www.one.test',      'MX' ],                         # no data
    [ 23, 3, 'nosuch.two.test',   'A' ],
    [ 5,  5, 'www.closed.test',   'A',   edns => 1 ],             # Extended DNS Error 18
    [ 10, 5, 'www.nozone.example', 'A',  edns => 1 ],             # 20
    [ 3,  4, 'www.one.test',      'A',   edns => 1, opcode => 2 ],      # 21
    [ 8,  1, 'www.one.test',      'A',   edns => 1, opcode => 4 ],      # 0: a NOTIFY has to ask for an SOA
    [ 6,  1, 'www.one.test',      'A',   questions => 2 ],
);
my $u = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'udp') or die "udp: $!\n";
for my $k (@UDP) {
    my ($times, $rcode, @q) = @$k;
    for (1 .. $times) {
        my $m = query(@q);
        $u->send($m);
        my $r;
        $u->recv($r, 4096) if IO::Select->new($u)->can_read(20);
        next if rcode($r) == $rcode && substr($r, 0, 2) eq substr($m, 0, 2);
        print "$q[0] $q[1]: RCODE ", rcode($r), ", not $rcode\n";
        $bad = 1;
        last;
    }
}
# a secondary that never had its zone: not answered
for (1 .. 12) { $u->send(query('www.sec.test', 'A')) }
# more than rate-limit allows: some are answered, of the others one in three with TC and two not at all
for (1 .. 90) { $u->send(query('www.limited.test', 'A')); select(undef, undef, undef, 0.002) }
my $r;
$u->recv($r, 4096) while IO::Select->new($u)->can_read(1);

# TCP: four connections at the same time, with six queries each
my @c = map { IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp') or die "tcp: $!\n" } 1 .. 4;
for my $c (@c, @c, @c, @c, @c, @c) {
    my $m = query('www.two.test', 'A');
    syswrite($c, pack('n/a', $m));
    my $r = '';
    while (length($r) < 2 || length($r) < 2 + unpack('n', $r)) {
        last unless IO::Select->new($c)->can_read(20) && sysread($c, $r, 4096, length $r);
    }
    next if rcode(substr($r, 2)) == 0;
    print "TCP: no answer\n";
    $bad = 1;
}
exit $bad;
