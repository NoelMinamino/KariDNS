#!/usr/bin/env perl
# mock_tls_pieces.pl PORT WHAT [PAUSE] - a relay in front of a TLS server on 127.0.0.1:PORT that sends ONE TLS record of the server to the client one octet in PAUSE seconds (0.4)
# and everything else at once (tests/run_dag_axfr_cut_test.sh): with WHAT "handshake" the first handshake record (ServerHello), with "answer" the first record of application data.
# The server speaks TLS 1.2 (MOCK_XFR_TLS12=1 of mock_xfr_cut.pl), where the type of a record says what is in it.  "port N" on stdout when it listens.  One process a connection.
use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use Socket;
$| = 1;
my ($to, $what, $pause) = @ARGV;
my $type = { handshake => 22, answer => 23 }->{$what // ''} or die "usage: $0 PORT handshake|answer [PAUSE]\n";
$pause //= 0.4;
my $l = IO::Socket::INET->new(Listen => 8, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp') or die "listen: $!\n";
print 'port ', $l->sockport, "\n";
$SIG{CHLD} = 'IGNORE';
$SIG{PIPE} = 'IGNORE';
while (1) {
    my $c = $l->accept or next;
    if (fork) { close $c; next }
    close $l;
    my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$to", Proto => 'tcp') or exit 1;
    setsockopt $c, Socket::IPPROTO_TCP(), Socket::TCP_NODELAY(), 1;
    my $sel = IO::Select->new($c, $s);
    my ($in, $done) = ('', 0);
    while (1) {
        for my $h ($sel->can_read) {
            sysread($h, my $b, 16384) or exit 0;
            if ($h == $c) { syswrite $s, $b; next }
            $in .= $b;
            while (length $in >= 5 && length $in >= 5 + unpack('x3 n', $in)) {
                my $record = substr $in, 0, 5 + unpack('x3 n', $in), '';
                if (!$done && ord($record) == $type) {
                    $done = 1;
                    for (split //, $record) { syswrite $c, $_ or exit 0; select undef, undef, undef, $pause }
                } else {
                    syswrite $c, $record or exit 0;
                }
            }
        }
    }
}
