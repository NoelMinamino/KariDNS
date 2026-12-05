#!/usr/bin/perl
# A DNS-over-TLS (RFC 7858) server that answers every query with the query itself, QR set (NOERROR, no records), and keeps the connection open.
# Used by run_dag_review_test.sh for the +keepopen cases (a connection that is answered is the one that is cached).
# Usage: mock_dot_echo_server.pl <port> <cert.pem> <key.pem>     Needs IO::Socket::SSL.
use strict;
use warnings;
use IO::Socket::SSL;

my ($port, $cert, $key) = @ARGV;
die "usage: $0 port cert key\n" unless $port && $cert && $key;
my $srv = IO::Socket::SSL->new(LocalAddr => '127.0.0.1', LocalPort => $port, Listen => 5, ReuseAddr => 1,
                               SSL_cert_file => $cert, SSL_key_file => $key) or die "listen: $!, $SSL_ERROR\n";
$| = 1;
print "ready\n";
while (1) {
    my $c = $srv->accept;                           # (undef also when a client fails the handshake: the next one is waited for)
    unless ($c) { select(undef, undef, undef, 0.05); next; }
    print "conn\n";
    while (1) {
        my $hdr = '';
        last unless ($c->read($hdr, 2) // 0) == 2;
        my $len = unpack('n', $hdr);
        my $q = '';
        last unless ($c->read($q, $len) // 0) == $len;
        substr($q, 2, 1) = chr(ord(substr($q, 2, 1)) | 0x80);
        $c->print(pack('n', length $q) . $q);
    }
    close $c;
}
