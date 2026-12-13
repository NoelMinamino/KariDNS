#!/usr/bin/perl
# worker_kq_client.pl - the client of tests/run_worker_kqueue_test.sh (q<i>.example.test A to 127.0.0.1#PORT).
#   udp PORT N WAIT_S            N queries, each from a socket of its own (N client flows: the kernel spreads them over the workers' sockets by the
#                                address and port), answers awaited WAIT_S seconds.  Prints "sent=S answered=A"
#   tcp PORT N                   N queries, each on a new TCP connection (2 s each).  Prints "tcp=N answered=A"
#   tcphold PORT LOG PATTERN S   one TCP connection: a query, then (on the same connection) a second query once LOG holds PATTERN (at most S
#                                seconds).  Prints "first=0|1 before=0|1 seen=0|1 second=0|1" (before: PATTERN was not in LOG yet when the first
#                                answer came)
#   tcpunread PORT LOG PATTERN S one TCP connection with a small receive buffer: a query for big.example.test TXT (about 50 KB), whose answer is not read
#                                before LOG holds PATTERN (at most S seconds).  Prints "before=0|1 seen=0|1 octets=N of=N" (N: of the answer, read of and told by its length)
use strict;
use warnings;
use Socket;
use IO::Select;
use Time::HiRes qw(time sleep);

my $mode = shift @ARGV // '';
my $port = shift @ARGV;
die "usage: worker_kq_client.pl udp|tcp|tcphold|tcpunread PORT ...\n" unless $port;
my $dest = sockaddr_in($port, inet_aton("127.0.0.1"));

sub pkt {
    my ($i) = @_;
    return pack("nnnnnn", $i & 0xffff, 0x0100, 1, 0, 0, 0) . chr(length("q$i")) . "q$i" . "\7example\4test\0" . pack("nn", 1, 1);
}

sub log_has {
    my ($file, $pat) = @_;
    open(my $fh, '<', $file) or return 0;
    while (my $l = <$fh>) { return 1 if index($l, $pat) >= 0; }
    return 0;
}

# a TCP answer to id on $s within $t seconds: 1 or 0
sub tcp_answer {
    my ($s, $id, $t) = @_;
    my $sel = IO::Select->new($s);
    my $buf = '';
    my $end = time + $t;
    while (time < $end) {
        last unless $sel->can_read($end - time);
        my $n = sysread($s, my $chunk, 65536);
        return 0 unless $n;
        $buf .= $chunk;
        while (length($buf) >= 2) {
            my $len = unpack("n", $buf);
            last if length($buf) < 2 + $len;
            my $m = substr($buf, 2, $len);
            $buf = substr($buf, 2 + $len);
            return 1 if $len >= 12 && unpack("n", $m) == ($id & 0xffff) && (unpack("x2n", $m) & 0x8000);
        }
    }
    return 0;
}

sub tcp_open {
    socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!";
    connect($s, $dest) or return undef;
    return $s;
}

sub tcp_query {
    my ($s, $id) = @_;
    my $p = pkt($id);
    return 0 unless defined(send($s, pack("n", length($p)) . $p, 0));
    return tcp_answer($s, $id, 2);
}

if ($mode eq 'udp') {
    my ($n, $wait) = @ARGV;
    my (@socks, %by_fd);
    my $sel = IO::Select->new;
    my $sent = 0;
    for my $i (1 .. $n) {
        socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
        bind($s, sockaddr_in(0, inet_aton("127.0.0.1"))) or die "bind: $!";
        push @socks, $s;
        $by_fd{fileno($s)} = $i;
        $sel->add($s);
        $sent++ if defined(send($s, pkt($i), 0, $dest));
    }
    my %got;
    my $end = time + $wait;
    while (keys(%got) < $n && time < $end) {
        for my $s ($sel->can_read(0.05)) {
            my $from = recv($s, my $buf, 4096, 0);
            next unless defined $from && length($buf) >= 12;
            my ($id, $fl) = unpack("nn", $buf);
            $got{$id} = 1 if ($fl & 0x8000) && $id == $by_fd{fileno($s)};
        }
    }
    printf("sent=%d answered=%d\n", $sent, scalar(keys %got));
} elsif ($mode eq 'tcp') {
    my ($n) = @ARGV;
    my $ok = 0;
    for my $i (1 .. $n) {
        my $s = tcp_open() or next;
        $ok += tcp_query($s, 0x7000 + $i);
        close($s);
    }
    printf("tcp=%d answered=%d\n", $n, $ok);
} elsif ($mode eq 'tcphold') {
    my ($logf, $pat, $secs) = @ARGV;
    my $s = tcp_open();
    my ($first, $before, $seen, $second) = (0, 0, 0, 0);
    if ($s) {
        $first = tcp_query($s, 0x6001);
        $before = log_has($logf, $pat) ? 0 : 1;
        my $end = time + $secs;
        until ($seen = log_has($logf, $pat)) { last if time >= $end; sleep(0.1); }
        $second = tcp_query($s, 0x6002) if $first;
        close($s);
    }
    printf("first=%d before=%d seen=%d second=%d\n", $first, $before, $seen, $second);
} elsif ($mode eq 'tcpunread') {
    my ($logf, $pat, $secs) = @ARGV;
    socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!";
    setsockopt($s, SOL_SOCKET, SO_RCVBUF, pack('i', 2048)) or die "SO_RCVBUF: $!";
    connect($s, $dest) or die "connect: $!";
    my $p = pack("nnnnnn", 0x6003, 0, 1, 0, 0, 0) . "\3big\7example\4test\0" . pack("nn", 16, 1);
    syswrite($s, pack("n", length($p)) . $p);
    my $sel = IO::Select->new($s);
    my $before = $sel->can_read(5) && !log_has($logf, $pat) ? 1 : 0;
    my ($seen, $end, $buf) = (0, time + $secs, '');
    until ($seen = log_has($logf, $pat)) { last if time >= $end; sleep(0.1); }
    while ((length($buf) < 2 || length($buf) < 2 + unpack("n", $buf)) && $sel->can_read(5)) { sysread($s, $buf, 65536, length($buf)) or last; }
    printf("before=%d seen=%d octets=%d of=%d\n", $before, $seen, length($buf) - 2, length($buf) >= 2 ? unpack("n", $buf) : 0);
} else {
    die "usage: worker_kq_client.pl udp|tcp|tcphold|tcpunread PORT ...\n";
}
