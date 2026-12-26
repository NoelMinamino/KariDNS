#!/usr/bin/env perl
# mock_dns_log.pl PORT1 PORT2 BINDPORT - a server that says what reaches it (tests/run_dag_run_options_test.sh): UDP on 127.0.0.1 and ::1 (where there is
# one) at both ports, TCP on 127.0.0.1 at PORT1 (one query a connection).  "ready" on stdout when it listens, then a line a query: NAME:p1|p2:tTYPE, with
# :cCLASS when it is not IN, :v6 over IPv6, :src when it comes from BINDPORT, :key=NAME when it is signed (TSIG) and :tcp over TCP.  Every query gets an
# empty NOERROR answer (NXDOMAIN for a name that starts with "nx"), but a name that starts with "mute4" none over IPv4.  A TCP connection that opens
# with a TLS handshake (+tls, +https) is the line "tls" and is closed.  "ready 6" says that it listens on ::1 too.
use strict;
use warnings;
use Socket qw(PF_INET PF_INET6 AF_INET6 SOCK_DGRAM SOCK_STREAM SOL_SOCKET SO_REUSEADDR sockaddr_in sockaddr_in6 unpack_sockaddr_in unpack_sockaddr_in6 inet_aton inet_pton);
$| = 1;
my ($p1, $p2, $bound) = @ARGV;
my @s;
for my $p ($p1, $p2) {
    socket(my $u4, PF_INET, SOCK_DGRAM, 0) or die "socket: $!\n";
    bind($u4, sockaddr_in($p, inet_aton('127.0.0.1'))) or die "port $p: $!\n";
    push @s, [$u4, $p, 4];
    my $u6;
    push @s, [$u6, $p, 6] if socket($u6, PF_INET6, SOCK_DGRAM, 0) && bind($u6, sockaddr_in6($p, inet_pton(AF_INET6, '::1')));
}
socket(my $listener, PF_INET, SOCK_STREAM, 0) or die "socket: $!\n";
setsockopt($listener, SOL_SOCKET, SO_REUSEADDR, 1);
bind($listener, sockaddr_in($p1, inet_aton('127.0.0.1'))) && listen($listener, 8) or die "tcp port $p1: $!\n";
print grep({ $_->[2] == 6 } @s) == 2 ? "ready 6\n" : "ready\n";

# The line about query $q, and its answer
sub query {
    my ($q, $port, $family, $from_port) = @_;
    my ($id, undef, undef, undef, undef, $additional) = unpack 'n6', $q;
    my $at = 12;
    my $name = sub {
        my @labels;
        while ($at < length $q) {
            my $n = ord substr($q, $at, 1);
            last if $n == 0 || $n >= 192;
            push @labels, substr($q, $at + 1, $n);
            $at += 1 + $n;
        }
        $at++;
        return @labels ? join('.', @labels) : '.';
    };
    my $qname = $name->();
    my ($type, $class) = unpack 'n2', substr($q, $at, 4);
    $at += 4;
    my $end = $at;
    my $key = '';
    for (1 .. $additional) {
        my $owner = $name->();
        my ($t, undef, undef, $len) = unpack 'nnNn', substr($q, $at, 10);
        $at += 10 + $len;
        $key = ":key=$owner" if $t == 250;
    }
    my $line = join('', $qname, ':', ($port == $p1 ? 'p1' : 'p2'), ':t', $type, ($class == 1 ? '' : ":c$class"), ($family == 6 ? ':v6' : ''),
                    ($from_port == $bound ? ':src' : ''), $key);
    return ($line, $qname, pack('n6', $id, $qname =~ /^nx/ ? 0x8403 : 0x8400, 1, 0, 0, 0) . substr($q, 12, $end - 12));
}

my $in = '';
vec($in, fileno($_), 1) = 1 for $listener, map { $_->[0] } @s;
while (1) {
    select(my $r = $in, undef, undef, 300) > 0 or exit 0;
    if (vec($r, fileno($listener), 1) && (my $from = accept(my $c, $listener))) {
        my $data = '';
        my $readable = '';
        vec($readable, fileno($c), 1) = 1;
        while (length $data < 2 || length $data < 2 + unpack('n', $data)) {
            last unless select(my $ready = $readable, undef, undef, 5) > 0 && sysread($c, $data, 4096, length $data);
            last if ord($data) == 0x16;    # a TLS record: no query to read
        }
        if (length $data && ord($data) == 0x16) {
            print "tls\n";
        } elsif (length $data >= 14) {
            my ($line, undef, $answer) = query(substr($data, 2), $p1, 4, (unpack_sockaddr_in($from))[0]);
            print "$line:tcp\n";
            syswrite($c, pack('n', length $answer) . $answer);
        }
        close $c;
    }
    for (@s) {
        my ($s, $port, $family) = @$_;
        next unless vec($r, fileno($s), 1);
        my $from = recv($s, my $q, 4096, 0);
        next unless defined $from && length $q >= 12;
        my ($from_port) = $family == 4 ? unpack_sockaddr_in($from) : unpack_sockaddr_in6($from);
        my ($line, $qname, $answer) = query($q, $port, $family, $from_port);
        print "$line\n";
        next if $family == 4 && $qname =~ /^mute4/;
        send($s, $answer, 0, $from);
    }
}
