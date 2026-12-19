#!/usr/bin/perl
# guard_dns_client.pl - the queries of tests/run_program_zone_guarded_test.sh that dag cannot make (0.8 A2: program-max-waiting).
#
#   guard_dns_client.pl burst HOST PORT NAME N          N UDP queries for NAME (A) sent at once, no answer waited for; prints "sent N"
#   guard_dns_client.pl tcp   HOST PORT NAME SECONDS    one TCP query for NAME; prints "closed" (the server closed the connection without an
#                                                        answer), "answered" (a message came) or "waiting" (neither within SECONDS)
#   guard_dns_client.pl udp   HOST PORT NAME SECONDS    one UDP query; prints "answered <rcode>" or "none" after SECONDS
use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use Time::HiRes qw(time);

sub query {
    my ($name, $id) = @_;
    my $q = pack('nnnnnn', $id, 0x0100, 1, 0, 0, 0);
    $q .= join('', map { pack('C a*', length($_), $_) } split(/\./, $name)) . "\0" . pack('nn', 1, 1);
    return $q;
}

my ($mode, $host, $port, $name, $arg) = @ARGV;
die "usage: guard_dns_client.pl burst|tcp|udp HOST PORT NAME ARG\n" unless defined $arg;

if ($mode eq 'burst') {
    my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'udp') or die "udp: $!\n";
    $s->send(query($name, 1000 + $_)) for 1 .. $arg;
    print "sent $arg\n";
} elsif ($mode eq 'tcp') {
    my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'tcp', Timeout => 5) or die "tcp: $!\n";
    my $q = query($name, 77);
    $s->syswrite(pack('n', length $q) . $q);
    my $sel = IO::Select->new($s);
    my $end = time + $arg;
    my $res = 'waiting';
    while (time < $end) {
        my @r = $sel->can_read($end - time) or last;
        my $buf = '';
        my $n = $s->sysread($buf, 4096);
        if (!defined $n || $n == 0) { $res = 'closed'; last; }
        $res = 'answered';
        last;
    }
    print "$res\n";
} elsif ($mode eq 'udp') {
    my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'udp') or die "udp: $!\n";
    $s->send(query($name, 78));
    my $sel = IO::Select->new($s);
    if ($sel->can_read($arg)) {
        my $buf = '';
        $s->recv($buf, 4096);
        printf "answered %d\n", length($buf) >= 4 ? (ord(substr($buf, 3, 1)) & 0x0F) : -1;
    } else {
        print "none\n";
    }
} else {
    die "unknown mode $mode\n";
}
