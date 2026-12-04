#!/usr/bin/perl
# reply_admission_client.pl - the load of tests/run_reply_admission_test.sh: RATE queries a second for SECS seconds to 127.0.0.1#PORT (q<i>.ZONE. A, ZONE
# example.test unless given,
# DNS id = i & 0xffff, so RATE * SECS <= 65536), each sent once, as a client with a time-out of 1 s sees them: an answer within 1 s of its query is
# in time, a later one is late.  After the last query it waits WAIT_S seconds more for the late ones.
# Usage: perl reply_admission_client.pl PORT RATE SECS [WAIT_S [ZONE]]
# Output (one line): "sent=S intime=I late=L unanswered=U sendfail=F"
use strict;
use warnings;
use Socket;
use Fcntl;
use Time::HiRes qw(time sleep);

my ($port, $rate, $secs, $wait_s, $zone) = @ARGV;
$zone //= "example.test";
die "usage: reply_admission_client.pl PORT RATE SECS [WAIT_S]\n" unless $port && $rate && $secs;
$wait_s //= 3;
my $n = int($rate * $secs);
die "RATE * SECS is at most 65536 (the DNS id is the number of the query)\n" if $n > 65536;

socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
setsockopt($s, SOL_SOCKET, SO_RCVBUF, 4 * 1024 * 1024);      # (the client must not be the one that loses the answers)
setsockopt($s, SOL_SOCKET, SO_SNDBUF, 1024 * 1024);
my $dest = sockaddr_in($port, inet_aton("127.0.0.1"));
fcntl($s, F_SETFL, fcntl($s, F_GETFL, 0) | O_NONBLOCK);

sub pkt {
    my ($i) = @_;
    my $q = join('', map { chr(length($_)) . $_ } ("q$i", split(/\./, $zone))) . "\0";
    return pack("nnnnnn", $i & 0xffff, 0x0100, 1, 0, 0, 0) . $q . pack("nn", 1, 1);
}

my %sent_at;                                   # id => the time it was sent
my ($sent, $intime, $late, $sendfail) = (0, 0, 0, 0);
my $buf;
sub drain {
    while (defined(my $from = recv($s, $buf, 4096, 0))) {
        next if (sockaddr_in($from))[0] != $port || length($buf) < 12;
        my ($id, $fl) = unpack("nn", $buf);
        next unless $fl & 0x8000;
        my $t = delete $sent_at{$id};
        next unless defined $t;
        if (time - $t <= 1.0) { $intime++; } else { $late++; }
    }
}

my $t0 = time;
my $next = 0;
while ($next < $n) {
    my $due = int((time - $t0) * $rate) + 1;   # (the queries due by now: paced, not in bursts of a second)
    $due = $n if $due > $n;
    while ($next < $due) {
        my $i = $next++;
        if (defined(send($s, pkt($i), 0, $dest))) { $sent++; $sent_at{$i & 0xffff} = time; } else { $sendfail++; }
    }
    drain();
    sleep(0.001);
}
for (my $q0 = time; time - $q0 < $wait_s; ) { drain(); sleep(0.005); }
printf("sent=%d intime=%d late=%d unanswered=%d sendfail=%d\n", $sent, $intime, $late, $sent - $intime - $late, $sendfail);
exit(0);
