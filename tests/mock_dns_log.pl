#!/usr/bin/env perl
# mock_dns_log.pl PORT1 PORT2 BINDPORT - a server that says what reaches it (tests/run_dag_run_options_test.sh): UDP on 127.0.0.1 and ::1 (where there is
# one) at both ports.  "ready" on stdout when it listens, then a line a query: NAME:p1|p2:tTYPE, with :cCLASS when it is not IN, :v6 over IPv6, :src when it
# comes from BINDPORT and :key=NAME when it is signed (TSIG).  Every query gets an empty NOERROR answer, but a name that starts with "mute4" none over IPv4.
# "ready 6" says that it listens on ::1 too.
use strict;
use warnings;
use Socket qw(PF_INET PF_INET6 AF_INET6 SOCK_DGRAM sockaddr_in sockaddr_in6 unpack_sockaddr_in unpack_sockaddr_in6 inet_aton inet_pton);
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
print grep({ $_->[2] == 6 } @s) == 2 ? "ready 6\n" : "ready\n";
my $in = '';
vec($in, fileno($_->[0]), 1) = 1 for @s;
while (1) {
    select(my $r = $in, undef, undef, 300) > 0 or exit 0;
    for (@s) {
        my ($s, $port, $family) = @$_;
        next unless vec($r, fileno($s), 1);
        my $from = recv($s, my $q, 4096, 0);
        next unless defined $from && length $q >= 12;
        my ($source) = $family == 4 ? unpack_sockaddr_in($from) : unpack_sockaddr_in6($from);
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
        print join('', $qname, ':', ($port == $p1 ? 'p1' : 'p2'), ':t', $type, ($class == 1 ? '' : ":c$class"), ($family == 6 ? ':v6' : ''),
                   ($source == $bound ? ':src' : ''), $key), "\n";
        next if $family == 4 && $qname =~ /^mute4/;
        send($s, pack('n6', $id, 0x8400, 1, 0, 0, 0) . substr($q, 12, $end - 12), 0, $from);
    }
}
