#!/usr/bin/perl
# mock_first_read.pl - how a DNS client writes its query to TCP (RFC 7766 section 8), for run_dag_tcp_one_write_test.sh
#
#   --port N               a server for DNS over TCP and plain HTTP (RFC 8484): each query is logged as "first <octets of the first read> of <octets of the query>
#                          <dns|http>".  A query written in one piece is there in full at the first read, whatever the load of the host; one written as length and
#                          message leaves the client as two segments, the second only after the (delayed) ACK of the first.  AXFR gets SOA, A, SOA; anything else an A
#   --port N --relay P     passes connections on to 127.0.0.1 port P and logs at the end of each "records <n>": the TLS records of type 23 (application data) the client
#                          sent.  For a TLS 1.2 server: there the handshake and close_notify have types of their own, so that n is the number of writes
# "ready" once it listens.  One connection at a time.
use strict;
use warnings;
use Getopt::Long;
use IO::Select;
use IO::Socket::INET;

my ($port, $relay) = (0, 0);
GetOptions('port=i' => \$port, 'relay=i' => \$relay) or die "usage: $0 --port N [--relay P]\n";
my $ls = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'tcp', Listen => 16, ReuseAddr => 1) or die "port $port: $!\n";
$| = 1;
$SIG{PIPE} = 'IGNORE';
$SIG{INT} = $SIG{TERM} = sub { exit 0 };
print "ready\n";

sub answer {
    my ($m) = @_;
    my $e = 12;
    $e += 1 + ord substr $m, $e, 1 while $e < length($m) && ord substr $m, $e, 1;
    my $q = substr $m, 12, $e + 5 - 12;
    my $rr = sub { my ($t, $d) = @_; pack('nnnNn', 0xC00C, $t, 1, 300, length $d) . $d };
    my $soa = $rr->(6, "\0\0" . pack 'N5', 1, 3600, 600, 86400, 60);
    my $a = $rr->(1, pack 'C4', 192, 0, 2, 1);
    my @an = unpack('n', substr $q, -4, 2) == 252 ? ($soa, $a, $soa) : ($a);
    return substr($m, 0, 2) . pack('nnnnn', 0x8400, 1, scalar @an, 0, 0) . $q . join '', @an;
}

# the octets of the query that starts $b, or 0 when that is not known yet
sub query_size {
    my ($b) = @_;
    if ($b =~ /^(?:POST|GET) /) { return $b =~ /^(.*?\r\n\r\n)/s ? length($1) + ($1 =~ /^Content-Length: (\d+)/mi ? $1 : 0) : 0 }
    return length $b < 2 ? 0 : 2 + unpack 'n', $b;
}

sub serve {
    my ($c) = @_;
    while (1) {
        my ($b, $first, $size) = ('', 0, 0);
        while (!$size || length $b < $size) {
            sysread($c, $b, 65536, length $b) or return;
            $first ||= length $b;
            $size = query_size($b);
        }
        my $http = $b =~ /^(POST|GET) /;
        print "first $first of $size ", $http ? 'http' : 'dns', "\n";
        my $m = !$http ? substr $b, 2 : substr $b, 4 + index $b, "\r\n\r\n";
        return if length $m < 17;                            # (a GET: the query is in the path; the first read is all that is asked here)
        my $r = answer($m);
        syswrite $c, $http ? "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: " . length($r) . "\r\n\r\n$r" : pack('n', length $r) . $r;
    }
}

sub pass_on {
    my ($c) = @_;
    my $u = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $relay, Proto => 'tcp') or die "connect $relay: $!\n";
    my ($sel, $in, $n) = (IO::Select->new($c, $u), '', 0);
    RELAY: while (1) {
        for my $fh ($sel->can_read) {
            sysread($fh, my $b, 65536) or last RELAY;
            my ($to, $off) = ($fh == $c ? $u : $c, 0);
            while ($off < length $b) { $off += syswrite($to, $b, length($b) - $off, $off) // last RELAY }
            next if $fh != $c;
            $in .= $b;
            while (length $in >= 5) {                        # RFC 5246 6.2.1: type, version, length
                my ($type, $len) = unpack 'Cx2n', $in;
                last if length $in < 5 + $len;
                $n++ if $type == 23;
                substr($in, 0, 5 + $len) = '';
            }
        }
    }
    print "records $n\n";
}

while (1) {
    my $c = $ls->accept or next;
    $relay ? pass_on($c) : serve($c);
    close $c;
}
