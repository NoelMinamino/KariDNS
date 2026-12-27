#!/usr/bin/env perl
# mock_xfr_cut.pl PORT [CERT KEY | http] - a server whose zone transfers go wrong in one way each: the first label of the zone says which (tests/run_dag_axfr_cut_test.sh).
#
# A transfer has three messages: SOA a / b / c SOA.  With CERT and KEY it is DNS over TLS (IO::Socket::SSL), with "http" DNS over HTTP/1.1 without TLS, where the first message is the whole answer.  A request with a TSIG (key k.test, hmac-sha256, "secretsecretsecret")
# gets signed messages.  "port N" on stdout when it listens, "connection" for each one.  One process a connection.
# PORT can be ADDRESS:PORT.  With MOCK_XFR_OK=1 every zone is "ok"; with CERT and KEY, MOCK_XFR_HTTP=1 speaks HTTP/1.1 over TLS (+https), MOCK_XFR_TLS12=1 no more than TLS 1.2.
#   ok        whole                                      one       whole, in one message
#   eof0      the connection ends before a message       eof1      ... after the first message          eof2  ... after the second: only the last SOA is missing
#   rst1      a reset after the first message            len1      ... after one octet of the length of the second
#   half1     ... in the middle of the second message    stall0, stall1   silence before, after the first message
#   hrst1     a reset there                              hstall1   silence there
#   ref0      REFUSED                                    ref1      REFUSED in the second message        sfd1  SERVFAIL with a record in the second message
#   nosoa     the first record is no SOA                 none0, none1     no record in the first, second message
#   id1       another ID in the second message           bad1      a second message that cannot be read  quest1  another question in the second message
#   nosig1    (TSIG) no TSIG in the second message       nosig2    ... in the last                      nosig0  ... in none
#   badsig1   ... a wrong MAC in the second message      badsig0, badsig2  ... in the first, last
#   incr      (IXFR=1) SOA3 SOA1 a SOA3 b SOA3, a record group a message           incrcut   ... ends before the last SOA
#   uptodate  one SOA                                    junk1     a second message that dig calls a bad packet
#   slow0, slow1  the first (the only one, with the whole zone), the second message comes one octet in 0.4 s    pace   three messages, 4 s between two
#   sf0       SERVFAIL for every query                        open        answered, and over HTTP the connection stays open for the next request
#   behind    two records behind the last SOA                                  many      100,050 messages of one record
#   endless   records without an end                   drip      one octet every 10 ms (TCP_NODELAY), without an end
#   short1    a second message of 5 octets               opcode1   a NOTIFY between the first and the second message
# Any other query gets the SOA, but with eof0, rst0, half0 and stall0.
use strict;
use warnings;
use IO::Socket::INET;
use Socket;
use Digest::SHA qw(hmac_sha256);
$| = 1;
my ($port, $cert, $key) = @ARGV;
my $http = ($cert // '') eq 'http' && !($cert = '');
$http ||= $ENV{MOCK_XFR_HTTP};
my $addr = $port =~ s/^(.*):// ? $1 : '127.0.0.1';
my $l = IO::Socket::INET->new(Listen => 32, LocalAddr => $addr, LocalPort => $port, Proto => 'tcp', ReuseAddr => 1) or die "port $port: $!\n";
if ($cert) { require IO::Socket::SSL; IO::Socket::SSL->import() }
print 'port ', $l->sockport, "\n";
$SIG{CHLD} = 'IGNORE';
$SIG{PIPE} = 'IGNORE';
my $KEYNAME = "\1k\4test\0";
my $ALG = "\x0bhmac-sha256\0";

sub name { join('', map { chr(length $_) . $_ } split /\./, $_[0]) . "\0" }
sub rr { my ($owner, $type, $rd) = @_; $owner . pack('nnNn', $type, 1, 300, length $rd) . $rd }
sub soa { my $s = shift; rr("\xC0\x0C", 6, "\2ns\xC0\x0C\1h\xC0\x0C" . pack('NNNNN', $s, 1, 2, 3, 4)) }
sub a { my ($n, $i) = @_; rr(chr(length $n) . $n . "\xC0\x0C", 1, pack 'C4', 192, 0, 2, $i) }

sub serve {
    my $c = shift;
    my $get = sub { my $n = shift; my $b = ''; while (length $b < $n) { my $r = sysread $c, $b, $n - length $b, length $b; return undef unless $r } $b };
    while (1) {
        my $q;
        if ($http) {
            my $h = '';
            while ($h !~ /\r\n\r\n\z/) { $h .= $get->(1) // return }
            $q = $get->($h =~ /^content-length: *(\d+)/im ? $1 : return) // return;
        } else { $q = $get->(unpack 'n', $get->(2) // return) // return }
        my ($p, @l) = (12);
        while (my $n = ord substr $q, $p, 1) { push @l, substr $q, $p + 1, $n; $p += 1 + $n }
        my $qd = substr $q, 12, $p + 5 - 12;
        my $type = unpack 'n', substr $q, $p + 1, 2;
        my $how = $ENV{MOCK_XFR_OK} ? 'ok' : lc $l[0];
        my $signed = $q =~ /\Q$KEYNAME\E\x00\xfa/;
        my $mac = '';
        if ($signed) { my $t = substr $q, $+[0] - 2; my $rd = substr $t, 10; $mac = substr $rd, length($ALG) + 10, unpack 'n', substr $rd, length($ALG) + 8, 2 }
        my $k = -1;
        my $plain = '';
        # a message: RCODE, records; what is done with it: id, sig ('' a good one, none, bad), question
        my $msg = sub {
            my ($rcode, $rrs, %o) = @_;
            $k++;
            my $qs = $o{question} // ($k ? '' : $qd);
            $qs = $qd if $k;   # (the owners point to the question of their own message)
            $qs = $o{question} if $o{question};
            my $m = pack('n', unpack('n', $q) ^ ($o{id} // 0)) . pack('nnnnn', 0x8400 | $rcode, 1, $o{count} // scalar @$rrs, 0, 0) . $qs . join '', @$rrs;
            my $sig = $o{sig} // '';
            if ($signed && $sig ne 'none') {
                my $time = pack 'nNn', 0, time, 300;
                my $vars = $k ? $time : $KEYNAME . pack('nN', 255, 0) . $ALG . $time . pack('nn', 0, 0);
                $mac = hmac_sha256(pack('n', length $mac) . $mac . $plain . $m . $vars, 'secretsecretsecret');
                $plain = '';
                my $sent = $sig eq 'bad' ? $mac ^ ("\1" . "\0" x 31) : $mac;
                my $rd = $ALG . $time . pack('n', 32) . $sent . substr($m, 0, 2) . pack 'nn', 0, 0;
                substr($m, 10, 2) = pack 'n', 1;
                $m .= $KEYNAME . pack('nnNn', 250, 255, 0, length $rd) . $rd;
            } elsif ($signed) { $plain .= $m }
            return pack('n', length $m) . $m;
        };
        my $put = sub { my $b = shift; $b = sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n", length($b) - 2) . substr $b, 2 if $http; while (length $b) { my $r = syswrite $c, $b; return unless $r; substr $b, 0, $r, '' } exit 0 if $http && $how !~ /^open/ };
        my $end = sub { select undef, undef, undef, 0.05; if ($_[0]) { my $raw = $c; setsockopt $raw, SOL_SOCKET, SO_LINGER, pack 'ii', 1, 0; } close $c; exit 0 };
        my ($s, $x, $y, $z) = (soa(3), a('a', 1), a('b', 2), a('c', 3));
        my $slow = sub {
            my $b = shift;
            setsockopt $c, Socket::IPPROTO_TCP(), Socket::TCP_NODELAY(), 1;
            if ($http) { syswrite $c, sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n", length($b) - 2); substr $b, 0, 2, '' }
            for (split //, $b) { syswrite $c, $_ or last; select undef, undef, undef, 0.4 }
        };
        if ($how =~ /^slow0/) { $slow->($msg->(0, [$s, $x, $y, $z, $s])); next }
        $how =~ /^eof0/ and $end->();
        $how =~ /^rst0/ and $end->(1);
        $how =~ /^half0/ and do { $put->(substr $msg->(0, [$s]), 0, 20); $end->() };
        $how =~ /^stall0/ and sleep 60;
        if ($how =~ /^sf0/) { $put->($msg->(2, [])); next }
        if ($type != 252 && $type != 251) { $put->($msg->(0, [$s])); next }
        if ($how =~ /^one/) { $put->($msg->(0, [$s, $x, $y, $z, $s])); next }
        if ($how =~ /^uptodate/) { $put->($msg->(0, [$s])); next }
        if ($how =~ /^pace/) { $put->($msg->(0, [$s, $x])); sleep 4; $put->($msg->(0, [$y])); sleep 4; $put->($msg->(0, [$z, $s])); next }
        if ($how =~ /^ref0/) { $put->($msg->(5, [])); next }
        if ($how =~ /^nosoa/) { $put->($msg->(0, [$x, $y])); $put->($msg->(0, [$s])); next }
        if ($how =~ /^none0/) { $put->($msg->(0, [])); $put->($msg->(0, [$s, $x, $s])); next }
        if ($how =~ /^behind/) { $put->($msg->(0, [$s, $x])); $put->($msg->(0, [$y, $s, $z, $s])); next }
        if ($how =~ /^(many|endless|drip)/) {
            $put->($msg->(0, [$s, $x]));
            my $block = $msg->(0, [$y]) x 50;
            if ($how =~ /^drip/) {
                # TCP_NODELAY: with Nagle an octet waits for the ACK of the one before; on a busy arm64 host octets written 50 ms apart came up to 200 ms apart, past a client's limit per read
                setsockopt $c, Socket::IPPROTO_TCP(), Socket::TCP_NODELAY(), 1 or die "TCP_NODELAY: $!\n";
                $SIG{PIPE} = 'DEFAULT';
                while (1) { $put->($_), select undef, undef, undef, 0.01 for split //, $block }
            }
            if ($how =~ /^endless/) { $SIG{PIPE} = 'DEFAULT'; $put->($block) while 1 }
            $put->($block) for 1 .. 2001;
            $put->($msg->(0, [$s])); next;
        }
        if ($how =~ /^incr/) {
            $put->($msg->(0, [$s, soa(1), $x])); $put->($msg->(0, [$s, $y]));
            $end->() if $how =~ /^incrcut/;
            $put->($msg->(0, [$s])); next;
        }
        my %sig = map { $_ => $how =~ /^nosig(\d)/ && ($1 == $_ || $1 == 0) ? 'none' : $how =~ /^badsig(\d)/ && $1 == $_ ? 'bad' : '' } 0 .. 2;
        $put->($msg->(0, [$s, $x], sig => $sig{0}));
        $how =~ /^eof1/ and $end->();
        $how =~ /^rst1/ and $end->(1);
        $how =~ /^stall1/ and sleep 60;
        $how =~ /^short1/ and $put->(pack('n', 5) . 'short');
        $how =~ /^opcode1/ and $put->(do { my $n = $msg->(0, [$y]); substr($n, 4, 1) = chr(ord(substr $n, 4, 1) | 0x20); $n });
        my $two = $how =~ /^ref1/ ? $msg->(5, []) : $how =~ /^sfd1/ ? $msg->(2, [$y]) : $how =~ /^none1/ ? $msg->(0, []) : $how =~ /^id1/ ? $msg->(0, [$y], id => 1) :
            $how =~ /^junk1/ ? $msg->(0, ["\xC0\xFF" . substr $y, 4]) : $how =~ /^bad1/ ? $msg->(0, [$y], count => 9) : $how =~ /^quest1/ ? $msg->(0, [$y], question => name('other.test') . pack 'nn', $type, 1) : $msg->(0, [$y], sig => $sig{1});
        $how =~ /^len1/ and do { $put->(substr $two, 0, 1); $end->() };
        $how =~ /^half1/ and do { $put->(substr $two, 0, length($two) >> 1); $end->() };
        $how =~ /^h(rst|stall)1/ and do { $put->(substr $two, 0, length($two) >> 1); $1 eq 'rst' and $end->(1); sleep 60 };
        $how =~ /^slow1/ and do { $slow->($two); $two = '' };
        $put->($two);
        $how =~ /^eof2/ and do { $put->($msg->(0, [$z])); $end->() };
        $put->($msg->(0, [$z, $s], sig => $sig{2}));
    }
}

while (1) {
    my $c = $l->accept or next;
    print "connection\n";
    my $pid = fork;
    if (!$pid) {
        close $l;
        if ($cert) { IO::Socket::SSL->start_SSL($c, SSL_server => 1, SSL_cert_file => $cert, SSL_key_file => $key, SSL_alpn_protocols => ['dot'], ($ENV{MOCK_XFR_TLS12} ? (SSL_version => 'TLSv1_2') : ())) or exit 1 }
        serve($c);
        exit 0;
    }
    close $c;
}
