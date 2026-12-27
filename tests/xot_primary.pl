#!/usr/bin/env perl
# xot_primary.pl - primaries that do what no real one does, for transfers in over TLS (tests/run_xot_in_test.sh; RFC 9103).  One program, one port of 127.0.0.1, one mode, a process for each connection.
#
#   xot_primary.pl MODE PORT LOG [CERT KEY]        LOG gets a line for each event; "ready" when it listens
#
#   spy       speaks no TLS and keeps every octet that comes, over TCP and UDP.  When the client leaves (or after 5 s): "tcp ClientHello N" when it sent one record of a TLS handshake that begins with a
#             ClientHello and nothing else, "tcp nothing", or "tcp CLEAR <hex>"; for a datagram "udp CLEAR <hex>".  Its answer to the first octets: an alert of no TLS ("HTTP/1.0 400")
# The others need IO::Socket::SSL (and CERT, KEY).  Before the handshake:
#   silent    takes the connection and says nothing        drip      sends the octets of a TLS record one a second
#   noalpn    does not choose a protocol (ALPN)            tls12     TLS 1.2 only
# After it, for an AXFR (an IXFR and a SOA query too, but where it says so) of any zone, with SERIAL 1, N = 200 TXT records; "asked ZONE TYPE" in the log:
#   good      the zone                                     mute      reads the question and says nothing
#   cut       half of the zone, and closes without close_notify     alert     half of the zone and a fatal alert (the process of the connection ends the TLS in the middle)
#   short     a message with the length 5                  empty     between the messages of the zone 300 with an OPT and no record (RFC 9103 7.9.1)
#   slow      the zone, 1000 octets a second               noixfr    an IXFR: FORMERR; else the zone
#   late      the zone, and stays connected for a minute without a word
#   notify    answers a NOTIFY: "heard ZONE" in the log
use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use Time::HiRes qw(time sleep);

my ($mode, $port, $log, $cert, $key) = @ARGV;
die "usage: xot_primary.pl MODE PORT LOG [CERT KEY]\n" unless defined $log;
$| = 1;
sub note { open(my $f, '>>', $log) or die "$log: $!"; syswrite($f, join(' ', @_) . "\n"); close $f; }

my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Listen => 64, ReuseAddr => 1, Proto => 'tcp') or die "port $port: $!";
$SIG{CHLD} = 'IGNORE';

if ($mode eq 'spy') {
    my $u = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'udp') or die "udp port $port: $!";
    note('ready');
    my $sel = IO::Select->new($l, $u);
    while (1) {
        for my $s ($sel->can_read) {
            if ($s == $u) {
                recv($u, my $b, 65535, 0);
                note('udp', 'CLEAR', unpack('H*', $b));
                next;
            }
            my $c = $l->accept or next;
            next if fork;
            my ($all, $end, $said) = ('', time + 5, 0);
            my $one = IO::Select->new($c);
            while ((my $left = $end - time) > 0) {
                $one->can_read($left) or last;
                sysread($c, my $b, 65536) or last;
                $all .= $b;
                next if $said++;
                syswrite($c, "HTTP/1.0 400 Bad Request\r\n\r\n");
            }
            # one record of the type handshake (22), whose first message is a ClientHello (1); behind it at most an alert (21), which a client sends before it leaves
            my $rest = $all;
            my $hello = $rest =~ s/^\x16\x03[\x01-\x03](..)//s ? unpack('n', $1) : 0;
            my $is = $hello && ord($rest) == 1 && length($rest) >= $hello;
            $rest = substr($rest, $hello) if $is;
            $rest =~ s/^\x15\x03[\x01-\x03]\x00\x02..//s if $is;
            note('tcp', $all eq '' ? 'nothing' : $is && $rest eq '' ? "ClientHello $hello" : 'CLEAR ' . unpack('H*', $all));
            exit 0;
        }
    }
}

require IO::Socket::SSL;
note('ready');

# ---------------------------------------------------------------- the messages of a zone
sub name { join('', map { pack('C/a', $_) } split(/\./, $_[0])) . "\0" }
sub rr { my ($n, $type, $data) = @_; $n . pack('nnNn/a', $type, 1, 300, $data) }
sub messages { # ID QUESTION(wire: name, type, class) ZONE(wire) RECORDS
    my ($id, $q, $z, $n) = @_;
    my $soa = rr($z, 6, "\3ns1$z" . "\1h$z" . pack('N5', 1, 3600, 2, 86400, 60));
    my @rr = ($soa, rr($z, 2, "\3ns1$z"), rr("\3ns1$z", 1, pack('C4', 192, 0, 2, 1)), rr("\3www$z", 1, pack('C4', 192, 0, 2, 80)));
    push @rr, rr(pack('C/a', "t$_") . $z, 16, pack('C/a', sprintf('%0200d', $_))) for 0 .. $n - 1;
    push @rr, $soa;
    my @m;
    while (my @part = splice(@rr, 0, 20)) {
        push @m, pack('n6', $id, 0x8400, @m ? 0 : 1, scalar @part, 0, 0) . (@m ? '' : $q) . join('', @part);
    }
    return @m;
}
sub get { # OCTETS from the TLS connection, or undef
    my ($s, $n) = @_;
    my $b = '';
    while (length $b < $n) { sysread($s, $b, $n - length $b, length $b) or return undef }
    return $b;
}
sub put { my ($s, $b) = @_; while (length $b) { my $n = syswrite($s, $b) or exit 0; substr($b, 0, $n) = '' } }

sub serve {
    my $c = shift;
    if ($mode eq 'silent') { note('taken'); sleep 60; exit 0 }
    if ($mode eq 'drip') {
        note('taken');
        for (map { chr } 0x16, 3, 3, 0, 90, 2, 0, 0, 86, 3, 3, (7) x 85) { syswrite($c, $_) or last; sleep 1 }
        exit 0;
    }
    my $s = IO::Socket::SSL->start_SSL($c, SSL_server => 1, SSL_cert_file => $cert, SSL_key_file => $key, SSL_version => $mode eq 'tls12' ? 'TLSv1_2' : 'TLSv1_3',
        $mode eq 'noalpn' ? () : (SSL_alpn_protocols => ['dot'])) or do { note('no handshake', IO::Socket::SSL::errstr() // ''); exit 0 };
    $SIG{PIPE} = 'IGNORE';
    while (defined(my $len = get($s, 2))) {
        my $m = get($s, unpack('n', $len)) // last;
        my ($id) = unpack('n', $m);
        my $at = 12;
        $at += 1 + ord(substr($m, $at, 1)) while ord(substr($m, $at, 1));
        my $z = substr($m, 12, $at + 1 - 12);
        my $q = substr($m, 12, $at + 5 - 12);
        my $type = unpack('n', substr($m, $at + 1, 2));
        my ($shown, $o) = ('', 0);
        while (my $k = ord(substr($z, $o, 1))) { $shown .= ($o ? '.' : '') . substr($z, $o + 1, $k); $o += $k + 1 }
        note('asked', $shown, $type) if $mode ne 'notify';
        if ($mode eq 'notify') { note('heard', $shown); substr($m, 2, 1) = chr(ord(substr($m, 2, 1)) | 0x80); put($s, pack('n/a', $m)); next }
        if ($mode eq 'mute') { sleep 90; exit 0 }
        if ($mode eq 'short') { put($s, pack('n/a', "\0" x 5)); sleep 5; exit 0 }
        if ($type == 6) { put($s, pack('n/a', pack('n6', $id, 0x8400, 1, 1, 0, 0) . $q . rr($z, 6, "\3ns1$z" . "\1h$z" . pack('N5', 1, 3600, 2, 86400, 60)))); next }
        if ($mode eq 'noixfr' && $type == 251) { put($s, pack('n/a', pack('n6', $id, 0x8001, 1, 0, 0, 0) . $q)); next }
        my @m = messages($id, $q, $z, 200);
        if ($mode eq 'cut' || $mode eq 'alert') {
            put($s, pack('n/a', $_)) for @m[0 .. @m / 2];
            sleep 0.5;
            if ($mode eq 'cut') { close($c); $s->close(SSL_no_shutdown => 1); exit 0 }
            # (a record that is none: the client answers with an alert and leaves; so the stream ends in the middle of the zone with an error of TLS)
            my $fd = fileno($s); open(my $raw, '>&=', $fd); syswrite($raw, "\x17\x03\x03\x00\x20" . "\xaa" x 32); sleep 2; exit 0;
        }
        if ($mode eq 'empty') {
            my $opt = pack('n6', $id, 0x8400, 0, 0, 0, 1) . "\0" . pack('nnNn/a', 41, 1232, 0, pack('nn/a', 12, "\0" x 400));
            for my $i (0 .. $#m) { put($s, pack('n/a', $m[$i])); if ($i < $#m) { put($s, pack('n/a', $opt)) for 1 .. 30 } }
            next;
        }
        if ($mode eq 'slow') {
            my $all = join('', map { pack('n/a', $_) } @m);
            while (length $all) { put($s, substr($all, 0, 1000, '')); sleep 1 }
            next;
        }
        put($s, pack('n/a', $_)) for @m;
        if ($mode eq 'late') { sleep 60; exit 0 }
    }
    $s->close;
    exit 0;
}

while (1) {
    my $c = $l->accept or next;
    if (!fork) { close $l; serve($c); exit 0 }
    close $c;
}
