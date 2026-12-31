#!/usr/bin/perl
# ==============================================================================
# tests/t3/t3_path.pl - the ways between the servers of the distribution test: each can be cut, slow and bad, and is told so while it runs (0.8 B3, T3)
# ==============================================================================
# Usage: t3_path.pl SEED NAME=LISTEN:TARGET ...        ports of 127.0.0.1; UDP and TCP both
# Standard input, a line each:   NAME open=0|1 loss=P dup=P late=P delay=MS     (P: percent, for each direction; what is not named is as it was)
# Prints "ready"; at the end of its input, or at SIGTERM, what each way has carried.
# UDP: "late" datagrams come 5 to 30 ms after those behind them.  A client is a source port, with a socket of its own to the server.  A cut way swallows everything, also what is under way.
# TCP: only open and delay count.  A cut way closes its connections and takes no new ones.
use strict;
use warnings;
use Errno qw(EINPROGRESS);
use IO::Select;
use IO::Socket::INET;
use Socket qw(SOL_SOCKET SO_RCVBUF SO_SNDBUF SOCK_STREAM MSG_DONTWAIT SHUT_WR);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);

my ($seed, @spec) = @ARGV;
srand($seed);
$| = 1;
$SIG{PIPE} = 'IGNORE';
my (%way, %on, @q, %tcp);
my $sel = IO::Select->new(\*STDIN);
my $end = 0;
$SIG{TERM} = $SIG{INT} = sub { $end = 1 };
sub now { clock_gettime(CLOCK_MONOTONIC) }
sub wide { setsockopt($_[0], SOL_SOCKET, $_, 1 << 20) for SO_RCVBUF, SO_SNDBUF; return $_[0] }

for (@spec) {
    my ($name, $listen, $target) = /^(\w+)=(\d+):(\d+)$/ or die "what is '$_'?\n";
    my $u = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $listen, Proto => 'udp') or die "UDP port $listen: $!\n";
    my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $listen, Proto => 'tcp', Listen => 64, ReuseAddr => 1) or die "TCP port $listen: $!\n";
    my $w = $way{$name} = { name => $name, target => $target, open => 1, loss => 0, dup => 0, late => 0, delay => 0, front => wide($u), peer => {}, n => { up => 0, down => 0, lost => 0 } };
    $on{ fileno $u } = [ $w, 'front', $u ];
    $on{ fileno $l } = [ $w, 'listen', $l ];
    $sel->add($u, $l);
}
print "ready\n";

sub drop { my ($s) = @_; $sel->remove($s); delete $on{ fileno $s }; close $s }
sub later {      # one datagram for a socket, now or not
    my ($w, $dir, $d, $sock, $to) = @_;
    $w->{n}{$dir}++;
    if (!$w->{open} || rand(100) < $w->{loss}) { $w->{n}{lost}++; return }
    for (1 .. (rand(100) < $w->{dup} ? 2 : 1)) {
        my $t = now() + $w->{delay} / 1000;
        $t += 0.005 + rand(0.025) if rand(100) < $w->{late};
        push @q, [ $t, $w, $d, $sock, $to ];
    }
}
sub order {
    my ($line) = @_;
    my ($name, @o) = split ' ', $line;
    my $w = defined $name ? $way{$name} : undef or return;
    for (@o) { my ($k, $v) = split /=/; $w->{$k} = $v if defined $v && $k =~ /^(open|loss|dup|late|delay)$/ }
    if (!$w->{open}) {
        @q = grep { $_->[1] != $w } @q;
        for my $c (values %tcp) { tcp_end($c) if $c->{way} == $w }
    }
}
# ---- TCP: two sockets, and for each direction what is to be written with the time from which on it may
sub tcp_end { my ($c) = @_; delete $tcp{ $c->{id} }; drop($_) for @{ $c->{s} } }
sub tcp_new {
    my ($w, $l) = @_;
    my $a = $l->accept or return;
    if (!$w->{open}) { close $a; return }
    my $b = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $w->{target}, Proto => 'tcp', Timeout => 2);
    if (!$b) { close $a; return }
    $_->blocking(0) for $a, $b;
    my $c = { id => fileno $a, way => $w, s => [ $a, $b ], buf => [ [], [] ], eof => [ 0, 0 ], shut => [ 0, 0 ] };
    $tcp{ $c->{id} } = $c;
    $on{ fileno $a } = [ $w, 'tcp', $a, $c, 0 ];
    $on{ fileno $b } = [ $w, 'tcp', $b, $c, 1 ];
    $sel->add($a, $b);
}
sub tcp_flush {
    my ($c, $now) = @_;
    for my $i (0, 1) {            # from side $i to the other one
        my ($b, $to) = ($c->{buf}[$i], $c->{s}[ 1 - $i ]);
        while (@$b && $b->[0][0] <= $now) {
            my $n = syswrite($to, $b->[0][1]);
            if (!defined $n) { last if $!{EAGAIN} || $!{EINTR}; return tcp_end($c) }
            if ($n < length $b->[0][1]) { substr($b->[0][1], 0, $n) = ''; last }
            shift @$b;
        }
        if ($c->{eof}[$i] && !@$b && !$c->{shut}[$i]) { shutdown($to, SHUT_WR); $c->{shut}[$i] = 1 }
    }
    tcp_end($c) if $c->{shut}[0] && $c->{shut}[1];
}

my ($in, $tidy) = ('', now());
while (!$end) {
    my $now = now();
    @q = sort { $a->[0] <=> $b->[0] } @q if @q > 1;
    while (@q && $q[0][0] <= $now) { my $x = shift @q; defined $x->[4] ? send($x->[3], $x->[2], 0, $x->[4]) : send($x->[3], $x->[2], 0) }
    tcp_flush($_, $now) for values %tcp;
    my $wait = @q ? $q[0][0] - $now : 0.2;
    for my $c (values %tcp) { for (@{ $c->{buf} }) { next unless @$_; my $d = $_->[0][0] - $now; $d = 0.002 if $d < 0.002; $wait = $d if $d < $wait } }
    if ($now - $tidy > 20) {       # clients that are gone
        $tidy = $now;
        for my $w (values %way) { for (keys %{ $w->{peer} }) { if ($now - $w->{peer}{$_}[1] > 300) { drop($w->{peer}{$_}[0]); delete $w->{peer}{$_} } } }
    }
    for my $s ($sel->can_read($wait > 0 ? $wait : 0)) {
        if ($s == \*STDIN) {
            my $n = sysread(STDIN, $in, 4096, length $in);
            if (!$n) { $end = 1; last }
            order($1) while $in =~ s/^([^\n]*)\n//;
            next;
        }
        my $o = defined fileno $s ? $on{ fileno $s } : undef or next;
        my ($w, $what) = @$o;
        if ($what eq 'listen') { tcp_new($w, $s); next }
        if ($what eq 'tcp') {
            my ($c, $i) = @$o[3, 4];
            my $n = sysread($s, my $d, 65536);
            if (!defined $n) { tcp_end($c) unless $!{EAGAIN} || $!{EINTR}; next }
            if ($n) { push @{ $c->{buf}[$i] }, [ now() + $w->{delay} / 1000, $d ] } else { $c->{eof}[$i] = 1; $sel->remove($s) }
            next;
        }
        for (1 .. 64) {
            my $from = recv($s, my $d, 65535, MSG_DONTWAIT);
            last unless defined $from;
            if ($what eq 'front') {
                my $p = $w->{peer}{$from};
                if (!$p) {
                    my $u = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $w->{target}, Proto => 'udp') or next;
                    $p = $w->{peer}{$from} = [ wide($u), 0 ];
                    $on{ fileno $u } = [ $w, 'back', $u, $from ];
                    $sel->add($u);
                }
                $p->[1] = $now;
                later($w, 'up', $d, $p->[0], undef);
            } else {
                later($w, 'down', $d, $w->{front}, $o->[3]);
            }
        }
    }
}
for (sort keys %way) { my $n = $way{$_}{n}; print "$_: $n->{up} datagrams up, $n->{down} down, $n->{lost} of them lost\n" }
