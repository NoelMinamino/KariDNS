#!/usr/bin/perl
# notify_targets.pl DIR ZONES SECONDS NAME=KIND:ADDRESS:PORT... - targets of NOTIFY for run_notify_silent_target_test.sh.  KIND:
#   good  answers over UDP and TCP
#   slowMS     answers over TCP after MS milliseconds
#   slowMSfN   the same, but closes the connection without an answer for every Nth zone (z<number>.test), each time; those do not count
#   slowMSmN   the same, but keeps the connection for every Nth zone and says nothing
#   deaf       takes every datagram and never answers one; answers over TCP
#   nokey      answers over TCP, but says nothing to a signed message
#   mute  takes every datagram and every connection, and never says anything; from the moment DIR/back exists it is good
# DIR/ready is made when all of them listen.  Ends when every good one has heard of ZONES zones (not while DIR/hold exists; DIR/back: the mute one too, counted from then), or after SECONDS; prints a line for each of them:
# NAME, the zones it has heard of, the seconds from the first NOTIFY that any target got (DIR/back: from that moment) to the last new zone.
use strict;
use warnings;
use Socket qw(:all);
use IO::Handle;
use Time::HiRes qw(time);

my ($dir, $want, $max, @spec) = @ARGV;
my (@t, $t0, $back);
for (@spec) {
    my ($name, $kind, $addr, $port) = /^(\w+)=(\w+):(.*):(\d+)$/ or die "bad target $_";
    my $six = $addr =~ /:/;
    my $sa = $six ? pack_sockaddr_in6($port, inet_pton(AF_INET6, $addr)) : pack_sockaddr_in($port, inet_aton($addr));
    my $fam = $six ? AF_INET6 : AF_INET;
    socket(my $u, $fam, SOCK_DGRAM, 0) or die "socket: $!";
    setsockopt($u, SOL_SOCKET, SO_RCVBUF, 1 << 20);
    bind($u, $sa) or die "bind $_: $!";
    socket(my $l, $fam, SOCK_STREAM, 0) or die "socket: $!";
    setsockopt($l, SOL_SOCKET, SO_REUSEADDR, 1);
    bind($l, $sa) or die "bind $_: $!";
    listen($l, 512) or die "listen: $!";
    my ($ms, $nth) = $kind =~ /^slow(\d+)(?:[fm](\d+))?$/;
    push @t, { name => $name, kind => $kind, u => $u, l => $l, seen => {}, last => 0, late => ($ms || 0) / 1000, nth => $nth, hold => scalar($kind =~ /m\d+$/), want => $nth ? $want - int($want / $nth) : $want };
}
open(my $r, '>', "$dir/ready") or die; close $r;

# the zone of a NOTIFY, and its answer; undef: not one
sub notify {
    my ($m) = @_;
    return if length($m) < 17 || ((ord(substr($m, 2, 1)) >> 3) & 15) != 4;
    my ($o, $z) = (12, '');
    while ($o < length($m) && (my $k = ord(substr($m, $o, 1)))) { $z .= substr($m, $o + 1, $k) . '.'; $o += $k + 1 }
    substr($m, 2, 1) = chr(ord(substr($m, 2, 1)) | 0x80);
    return ($z, $m);
}
sub heard {
    my ($x, $z) = @_;
    return if $x->{seen}{$z}++;
    $x->{last} = time - $t0;
}

my %conn;       # fileno => [socket, target, octets]
my @late;       # [when, socket, answer]
my @kept;       # the connections that get no answer
my $end = time + $max;
while (time < $end) {
    if (!$back && -e "$dir/back") {
        $back = 1;
        $t0 = time;
        for (@t) { $_->{kind} = 'good' if $_->{kind} eq 'mute'; $_->{seen} = {} }
    }
    last if !-e "$dir/hold" && !grep { $_->{kind} ne 'mute' && keys(%{ $_->{seen} }) < $_->{want} } @t;
    my $rd = '';
    for (@t) { vec($rd, fileno($_->{u}), 1) = 1; vec($rd, fileno($_->{l}), 1) = 1 }
    vec($rd, $_, 1) = 1 for keys %conn;
    my $n = select($rd, undef, undef, @late ? 0.01 : 0.1);
    while (@late && $late[0][0] <= time) { my $l = shift @late; syswrite($l->[1], $l->[2]); close $l->[1] }
    next if $n <= 0;
    for my $x (@t) {
        if (vec($rd, fileno($x->{u}), 1)) {
            my $from = recv($x->{u}, my $m, 4096, 0);
            $t0 //= time;
            my ($z, $ans) = notify($m);
            if (defined $z && $x->{kind} eq 'good') { heard($x, $z); send($x->{u}, $ans, 0, $from) }
        }
        if (vec($rd, fileno($x->{l}), 1) && accept(my $c, $x->{l})) {
            $t0 //= time;
            $c->blocking(0);
            $conn{ fileno($c) } = [$c, $x, ''];
        }
    }
    for my $n (keys %conn) {
        next if !vec($rd, $n, 1);
        my ($c, $x) = @{ $conn{$n} };
        my $k = sysread($c, $conn{$n}[2], 4096, length $conn{$n}[2]);
        if (!$k) { delete $conn{$n}; close $c; next }
        next if $x->{kind} eq 'mute' || length($conn{$n}[2]) < 2 || length($conn{$n}[2]) < 2 + unpack('n', $conn{$n}[2]);
        my ($z, $ans) = notify(substr($conn{$n}[2], 2));
        delete $conn{$n};
        if ($x->{kind} eq 'nokey' && defined $z && substr($ans, 11, 1) ne "\0") { push @kept, $c; next }
        if (!defined $z || ($x->{nth} && $z =~ /^z(\d+)\./ && $1 % $x->{nth} == 0)) {
            if ($x->{hold}) { push @kept, $c } else { close $c }
            next;
        }
        heard($x, $z);
        push @late, [time + $x->{late}, $c, pack("n", length $ans) . $ans];
        @late = sort { $a->[0] <=> $b->[0] } @late;
    }
}
printf "%s %d %.1f\n", $_->{name}, scalar(keys %{ $_->{seen} }), $_->{last} for @t;
