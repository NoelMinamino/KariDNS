#!/usr/bin/perl
# ==============================================================================
# tests/lib/udp_bad_path.pl - a bad network between a UDP client and a server on 127.0.0.1: loss, duplicates, reordering, delay
# ==============================================================================
# Usage: udp_bad_path.pl <listen port> <server port> loss=P dup=P late=P delay=MS seed=N      (P: percent, for each direction)
# "late": so many datagrams come 5 to 30 ms later than those behind them.  Prints "ready", and at SIGTERM what it did.  A client is a source port, with a socket of its own to the server.
use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw(time);

my ($listen, $server, @o) = @ARGV;
my %o = (loss => 0, dup => 0, late => 0, delay => 0, seed => 1, map { split /=/, $_, 2 } @o);
srand($o{seed});
$| = 1;
my $front = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $listen, Proto => 'udp') or die "port $listen: $!\n";
setsockopt($front, SOL_SOCKET, SO_RCVBUF, 1 << 20);
my (%to, %from, @q, %n);
my $sel = IO::Select->new($front);
my $end = 0;
$SIG{TERM} = $SIG{INT} = sub { $end = 1 };
print "ready\n";

sub later {      # one datagram for a socket, now or not
    my ($d, $sock, $peer) = @_;
    $n{datagrams}++;
    if (rand(100) < $o{loss}) { $n{lost}++; return }
    for (1 .. (rand(100) < $o{dup} ? 2 : 1)) {
        my $t = time() + $o{delay} / 1000;
        if (rand(100) < $o{late}) { $t += 0.005 + rand(0.025); $n{late}++ }
        push @q, [ $t, $d, $sock, $peer ];
    }
}

while (!$end) {
    my $now = time();
    @q = sort { $a->[0] <=> $b->[0] } @q if @q > 1;
    while (@q && $q[0][0] <= $now) { my $x = shift @q; defined $x->[3] ? send($x->[2], $x->[1], 0, $x->[3]) : send($x->[2], $x->[1], 0) }
    my $wait = @q ? $q[0][0] - $now : 0.2;
    for my $s ($sel->can_read($wait > 0 ? $wait : 0)) {
        for (1 .. 64) {
            my $peer = recv($s, my $d, 4096, MSG_DONTWAIT);
            last unless defined $peer;
            if ($s == $front) {
                if (!$to{$peer}) {
                    $to{$peer} = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $server, Proto => 'udp') or next;
                    setsockopt($to{$peer}, SOL_SOCKET, SO_RCVBUF, 1 << 20);
                    $from{ $to{$peer} } = $peer;
                    $sel->add($to{$peer});
                }
                later($d, $to{$peer}, undef);
            } else {
                later($d, $front, $from{$s});
            }
        }
    }
}
print join(' ', map { "$_=" . ($n{$_} // 0) } qw(datagrams lost late)), "\n";
