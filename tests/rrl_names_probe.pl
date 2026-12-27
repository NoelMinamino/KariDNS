#!/usr/bin/perl
# rrl_names_probe.pl PORT COUNT NAME TYPE [do] [size=N] [tcp] - COUNT questions to 127.0.0.1, sent at once over UDP from one socket (without a cookie), and how many are answered.  "%d" in NAME is the
# number of the question, and "%c" makes the letters behind it upper or lower case by that number (0x20).  `do`: the DO bit, `size=N`: the EDNS buffer.  `tcp`: over TCP, a connection for each, one after the
# other (no limit there: it fills the response cache).  Prints "answered N tc N", TC the answers with TC=1.
use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;

my ($port, $count, $name, $type, @opt) = @ARGV;
die "usage: rrl_names_probe.pl PORT COUNT NAME TYPE [do] [size=N] [tcp]\n" unless defined $type;
my %type = (A => 1, NS => 2, TXT => 16, DNAME => 39, DS => 43, ANY => 255);
my %o = map { /^(\w+)=(.*)/ ? ($1, $2) : ($_, 1) } @opt;

sub question {
    my ($n) = @_;
    (my $q = $name) =~ s/%d/$n/g;
    $q =~ s/%c(\w+)/my ($k, $s) = ($n, ''); for my $c (split m{}, $1) { $s .= $k & 1 ? uc $c : lc $c; $k >>= 1 } $s/ge;
    return pack('n6', $n, 0, 1, 0, 0, 1) . join('', map { pack('C/a*', $_) } split /\./, $q) . pack('Cnn', 0, $type{$type}, 1) . pack('CnnNn', 0, 41, $o{size} || 1232, $o{do} ? 0x8000 : 0, 0);
}

my ($answered, $tc) = (0, 0);
if ($o{tcp}) {
    for my $n (1 .. $count) {
        my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => 'tcp', Timeout => 5) or die "connect: $!\n";
        print $s pack('n/a*', question($n));
        my ($l, $m);
        last unless (read($s, $l, 2) || 0) == 2 && (read($s, $m, unpack('n', $l)) || 0) == unpack('n', $l);
        $answered++;
    }
} else {
    my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => 'udp') or die "socket: $!\n";
    $s->send(question($_)) for 1 .. $count;
    my $sel = IO::Select->new($s);
    while ($answered < $count && $sel->can_read(0.4)) {
        my $m;
        last unless defined $s->recv($m, 65535) && length $m >= 12;
        $answered++;
        $tc++ if unpack('C', substr($m, 2, 1)) & 2;
    }
}
print "answered $answered tc $tc\n";
