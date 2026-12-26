#!/usr/bin/perl
# xot_client.pl - a client for zone transfers over TLS (RFC 9103) that does what dag and dig do not do: several transfers and queries on one connection, one that stops reading, one that leaves in the
# middle, one without ALPN or with TLS 1.2 (tests/run_xot_test.sh).  Needs IO::Socket::SSL.  The server's certificate is not verified.
#
#   xot_client.pl PORT ask    ZONE [nodot] [tls12]        one AXFR: "rcode=N ede=N records=N"
#   xot_client.pl PORT stay   ZONE NAME FILE [PEM]        a query for NAME A, then makes FILE and waits for FILE.go, and then the AXFR on the same connection: as with ask, or "closed".  PEM: the
#                                                         client's certificate and key
#   xot_client.pl PORT mix    ZONE NAME T Q               T transfers of ZONE and Q queries for NAME A, all asked at once on one connection: "whole=T answers=Q early=N": N of the answers came
#                                                         before the end of the last transfer
#   xot_client.pl PORT many   ZONE N                      N transfers on one connection, and nothing is read before the last one is asked: "whole=N refused=N" (refused: SERVFAIL)
#   xot_client.pl PORT turns  ZONE N K                    N transfers on one connection, K open at a time: the next one is asked for as soon as one has its end: "whole=N refused=N"
#   xot_client.pl PORT rounds ZONE N C                    N transfers, one after the other, each on the next one of C connections: the client's kernel says some 40 ms later (or with the next request on
#                                                         that connection) that it has a transfer, as nothing else is sent there: "whole=N refused=N"
#   xot_client.pl PORT hoard  ZONE N FILE [ixfr NAME]    asks for ZONE N times (ixfr: with a serial that is up to date, behind two queries for NAME TXT), reads nothing at all, makes FILE and stays until
#                                                         FILE.go is there: "cut", or "open" when nobody has ended the connection
#   xot_client.pl PORT leave  ZONE N                      N clients one after the other, which ask and close at once, every second one after the first octets: "left=N".  They leave as
#                                                         one does whose process ends: a FIN, two of three with a close_notify before it, and then a reset.  The reset is their own (SO_LINGER).  Else
#                                                         the kernel here sends it, when the next octets of the zone come for the closed socket, and that one sends 200 a second at most for the
#                                                         whole host (net.inet.icmp.icmplim): a program beside the test that connects to a closed port again and again uses them up, and the server
#                                                         has half open connections, and transfers that run, until its kernel gives them up, some minutes later
#   xot_client.pl PORT stall  ZONE FILE                   asks, reads nothing, makes FILE when the answer has begun, and goes on when FILE.go is there (a client that is to be cut while it waits):
#                                                         "whole", or "cut close_notify=0|1"
#   xot_client.pl PORT slow   ZONE OCTETS SECONDS         reads up to the last OCTETS, and then 800 of them a second for SECONDS: "whole seconds=N"
#   xot_client.pl PORT late   ZONE OCTETS SECONDS FILE    reads up to the last OCTETS, makes FILE and takes nothing for SECONDS; then the rest: "whole", or "cut N octets short"
# Exit status 1 when a connection cannot be made.  A message that is none, or not of this client, ends it with a line "BAD ...".
use strict;
use warnings;
use Socket qw(SOL_SOCKET SO_RCVBUF SO_LINGER);
use Time::HiRes qw(sleep time);
BEGIN { eval { require IO::Socket::SSL; IO::Socket::SSL->import(); 1 } or do { print "SKIP: no IO::Socket::SSL\n"; exit 0 } }

my ($port, $mode, @arg) = @ARGV;
die "usage: xot_client.pl PORT MODE ...\n" unless defined $mode;
$| = 1;
$SIG{PIPE} = 'IGNORE';
$SIG{ALRM} = sub { print "BAD nothing for a long time\n"; exit 1 };

sub dial {
    my (%o) = @_;
    alarm 60;
    my $tcp = IO::Socket::INET->new(Proto => 'tcp') or die "socket: $!\n";
    setsockopt $tcp, SOL_SOCKET, SO_RCVBUF, pack('l', $o{rcvbuf}) if $o{rcvbuf};
    connect($tcp, Socket::sockaddr_in($port, Socket::inet_aton('127.0.0.1'))) or do { print "connect: $!\n"; exit 1 };
    my $s = IO::Socket::SSL->start_SSL($tcp, SSL_verify_mode => 0, ($o{nodot} ? () : (SSL_alpn_protocols => ['dot'])), SSL_version => $o{tls12} ? 'TLSv12' : 'TLSv13',
                                              ($o{pem} ? (SSL_use_cert => 1, SSL_cert_file => $o{pem}, SSL_key_file => $o{pem}) : ()))
        or do { print "handshake: ", IO::Socket::SSL::errstr(), "\n"; exit 1 };
    return $s;
}
sub wire { my $n = shift; $n =~ s/\.$//; return join('', map { chr(length $_) . $_ } split /\./, $n) . "\0" }
sub query { my ($id, $name, $type) = @_; my $m = pack('nnnnnn', $id, 0, 1, 0, 0, 1) . wire($name) . pack('nn', $type, 1) . "\0" . pack('nnNn', 41, 1232, 0, 0); return pack('n', length $m) . $m }
sub put { my ($s, $b) = @_; while (length $b) { my $n = syswrite $s, $b; return 0 unless $n; substr($b, 0, $n) = '' } return 1 }
my $got = 0;                             # octets of all messages
sub take { my ($s, $n, $step) = @_; my $b = ''; while (length $b < $n) { my $r = sysread $s, my $c, $step && $step < $n - length $b ? $step : $n - length $b; return undef unless $r; $b .= $c; $got += $r } return $b }
sub message { my ($s, $step) = @_; alarm 60; my $l = take($s, 2, $step); return undef unless defined $l; return take($s, unpack('n', $l), $step) }
sub skip { my ($m, $o) = @_; while (1) { my $c = ord substr $m, $o, 1; return $o + 2 if $c >= 0xc0; return $o + 1 if $c == 0; $o += 1 + $c; die "BAD name\n" if $o >= length $m } }
# id, rcode, records of the answer section, type of the last one, the code of an EDE (-1: none)
sub look {
    my $m = shift;
    die "BAD message\n" if length $m < 12;
    my ($id, $f, $qd, $an, $ns, $ar) = unpack 'n6', $m;
    my ($o, $last, $ede) = (12, 0, -1);
    $o = skip($m, $o) + 4 for 1 .. $qd;
    for my $i (1 .. $an + $ns + $ar) {
        $o = skip($m, $o);
        my ($t, undef, undef, $n) = unpack 'nnNn', substr $m, $o, 10;
        $last = $t if $i <= $an;
        if ($t == 41) { my $d = substr $m, $o + 10, $n; while (length $d >= 4) { my ($c, $l) = unpack 'nn', $d; $ede = unpack 'n', substr $d, 4, 2 if $c == 15; substr($d, 0, 4 + $l) = '' } }
        $o += 10 + $n;
    }
    die "BAD length\n" if $o != length $m;
    return ($id, $f & 15, $an, $last, $ede);
}
# reads until everything that was asked has its end.  @$want: id => 'x' (a transfer) or 'a'.  A transfer ends with the second SOA
sub reads {
    my ($s, $want) = @_;
    my (%n, %r);
    my $after = 0;                       # answers since the last transfer ended
    my %left = %$want;
    @r{qw(whole answers refused)} = (0, 0, 0);
    while (%left) {
        my $m = message($s);
        last unless defined $m;
        my ($id, $rc, $an, $last) = look($m);
        die "BAD id $id\n" unless $left{$id};
        if ($left{$id} eq 'a') { $r{answers}++ if $rc == 0 && $an == 1; $after++; delete $left{$id}; next }
        if ($rc) { $r{refused}++ if $rc == 2; delete $left{$id}; next }
        $n{$id} += $an;
        next unless $last == 6 && $n{$id} > 1;
        $r{whole}++;
        $after = 0;
        $r{records} = $n{$id};
        delete $left{$id};
    }
    $r{early} = $r{answers} - $after;
    return \%r;
}

eval {
    if ($mode eq 'ask') {
        my ($zone, %o) = (shift @arg, map { $_ => 1 } @arg);
        my $s = dial(%o);
        put($s, query(7, $zone, 252));
        my $m = message($s) // do { print "closed\n"; exit 0 };
        my (undef, $rc, $an, undef, $ede) = look($m);
        print "rcode=$rc ede=$ede records=$an\n";
    } elsif ($mode eq 'stay') {
        my ($zone, $name, $file, $pem) = @arg;
        my $s = dial(pem => $pem);
        put($s, query(5, $name, 1));
        my $a = message($s) // do { print "no answer\n"; exit 0 };
        (look($a))[1] == 0 or die "BAD first answer\n";
        open my $f, '>', $file or die "BAD $file: $!\n";
        close $f;
        alarm 0;
        sleep 0.05 until -e "$file.go";
        put($s, query(7, $zone, 252));
        my $m = message($s) // do { print "closed\n"; exit 0 };
        my (undef, $rc, $an, undef, $ede) = look($m);
        print "rcode=$rc ede=$ede records=$an\n";
    } elsif ($mode eq 'mix') {
        my ($zone, $name, $t, $q) = @arg;
        my $s = dial();
        my (%want, $b);
        my ($i, $j) = (0, 0);
        while ($i < $t || $j < $q) {
            if ($i < $t) { $want{1000 + $i} = 'x'; $b .= query(1000 + $i++, $zone, 252) }
            for (1 .. int($q / $t)) { last if $j >= $q; $want{1 + $j} = 'a'; $b .= query(1 + $j++, $name, 1) }
        }
        put($s, $b) or print "BAD write\n";
        my $r = reads($s, \%want);
        print "whole=$r->{whole} answers=$r->{answers} early=$r->{early}\n";
    } elsif ($mode eq 'many') {
        my ($zone, $n) = @arg;
        my $s = dial(rcvbuf => 8192);
        put($s, join '', map { query(1000 + $_, $zone, 252) } 1 .. $n) or print "BAD write\n";
        sleep 1;                         # (nothing is read: those that run stay)
        my $r = reads($s, { map { 1000 + $_ => 'x' } 1 .. $n });
        print "whole=$r->{whole} refused=$r->{refused}\n";
    } elsif ($mode eq 'turns') {
        my ($zone, $n, $k) = @arg;
        my $s = dial();
        my ($asked, $whole, $refused, %an) = (0, 0, 0);
        my $ask = sub { my $b = ''; while ($asked < $n && keys %an < $k) { my $id = 1 + $asked++ % 60000; $an{$id} = 0; $b .= query($id, $zone, 252) } return $b eq '' || put($s, $b) };
        $ask->() or print "BAD write\n";
        while (%an) {
            my ($id, $rc, $an, $last) = look(message($s) // last);
            die "BAD id $id\n" unless exists $an{$id};
            $an{$id} += $an;
            next unless $rc || ($last == 6 && $an{$id} > 1);
            $rc ? $refused++ : $whole++;
            delete $an{$id};
            $ask->() or last;
        }
        print "whole=$whole refused=$refused\n";
    } elsif ($mode eq 'rounds') {
        my ($zone, $n, $c) = @arg;
        my @s = map { dial() } 1 .. $c;
        my ($whole, $refused) = (0, 0);
        for my $i (0 .. $n - 1) {
            my $s = $s[$i % $c];
            put($s, query(1 + $i, $zone, 252)) or last;
            my $r = reads($s, { 1 + $i => 'x' });
            $whole += $r->{whole};
            $refused += $r->{refused};
        }
        print "whole=$whole refused=$refused\n";
    } elsif ($mode eq 'hoard') {
        my ($zone, $n, $file, $ixfr, $name) = @arg;
        my $s = dial(rcvbuf => 8192);
        my $soa = "\0" . pack('nnNn', 6, 1, 0, 22) . "\0\0" . pack('N5', 4000000, 0, 0, 0, 0);      # (serial 4000000: newer than any here)
        my $up = sub { my $m = pack('nnnnnn', shift, 0, 1, 0, 1, 0) . wire($zone) . pack('nn', 251, 1) . $soa; return pack('n', length $m) . $m };
        put($s, join '', map { query($_, $name, 16) } 1, 2) or print "BAD write\n" if $ixfr;
        for (1 .. $n) {
            put($s, $ixfr ? $up->(100 + $_) : query(100 + $_, $zone, 252)) or last;
            sleep 0.05;                  # (a transfer needs a place in transfers-out for a moment: all at once, most would be refused)
        }
        open my $f, '>', $file or die "BAD $file: $!\n";
        close $f;
        alarm 0;
        sleep 0.05 until -e "$file.go";
        # (what lies in the kernel comes first, and then the end, or nothing)
        my $r = 1;
        eval { local $SIG{ALRM} = sub { die "open\n" }; alarm 3; while ($r) { $r = sysread $s, my $c, 16384 } alarm 0; 1 } or do { print 'open'; print "\n"; exit 0 };
        print "cut\n";
    } elsif ($mode eq 'leave') {
        my ($zone, $n) = @arg;
        my $done = 0;
        for my $i (1 .. $n) {
            my $s = dial(rcvbuf => 8192);
            put($s, query(7, $zone, 252));
            sysread $s, my $some, 100 if $i % 2;      # (as many as come: a refusal is shorter)
            setsockopt $s, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0) or die "BAD SO_LINGER: $!\n";
            Net::SSLeay::shutdown($s->_get_ssl_object) if $i % 3;
            shutdown $s, 1;                           # (the server's kernel acknowledges a FIN at once, and only then the reset behind it is the one it expects: RFC 5961 3.2)
            $s->close(SSL_no_shutdown => 1);
            $done++;
        }
        print "left=$done\n";
    } elsif ($mode eq 'stall') {
        my ($zone, $file) = @arg;
        my $s = dial(rcvbuf => 8192);
        put($s, query(7, $zone, 252));
        my $first = take($s, 100) // do { print "no answer\n"; exit 1 };
        open my $f, '>', $file or die "BAD $file: $!\n";
        close $f;
        alarm 0;
        sleep 0.05 until -e "$file.go";
        # the rest of the first message, then the others
        my ($l, $n, $whole) = (unpack('n', $first), 0, 0);
        my $more = take($s, $l - 98);
        my $m = defined $more ? substr($first, 2) . $more : undef;
        while (defined $m) {
            my (undef, $rc, $an, $last) = look($m);
            $n += $an;
            if ($rc == 0 && $last == 6 && $n > 1) { $whole = 1; last }
            $m = message($s);
        }
        my $clean = 0;
        $clean = 1 if !$whole && defined $s->_get_ssl_object && (Net::SSLeay::get_shutdown($s->_get_ssl_object) & 2);
        print $whole ? "whole\n" : "cut close_notify=$clean\n";
    } elsif ($mode eq 'slow') {
        my ($zone, $octets, $secs) = @arg;
        my $s = dial();
        put($s, query(7, $zone, 252));
        reads($s, { 7 => 'x' })->{whole} == 1 or die "BAD first transfer\n";
        my $size = $got;
        $got = 0;
        $s = dial(rcvbuf => 8192);
        put($s, query(7, $zone, 252));
        my ($n, $whole) = (0, 0);
        while ($got < $size - $octets) { my $m = message($s) // last; (look($m))[1] == 0 or die "BAD rcode\n" }
        my $t0 = time;
        my $rest = '';
        while ($got < $size && time - $t0 < $secs) { alarm 60; my $c = take($s, $size - $got < 200 ? $size - $got : 200) // last; $rest .= $c; sleep 0.25 }
        while ($got < $size) { alarm 60; $rest .= take($s, $size - $got < 4000 ? $size - $got : 4000) // last }
        my $last = 0;
        while (length $rest >= 2) { my $l = unpack 'n', $rest; last if length $rest < 2 + $l; $last = (look(substr $rest, 2, $l))[3]; substr($rest, 0, 2 + $l) = '' }
        print $got == $size && $last == 6 && $rest eq '' ? 'whole' : "BAD $got of $size octets", ' seconds=', int(time - $t0), "\n";
    } elsif ($mode eq 'late') {
        my ($zone, $octets, $secs, $file) = @arg;
        my $s = dial();
        put($s, query(7, $zone, 252));
        reads($s, { 7 => 'x' })->{whole} == 1 or die "BAD first transfer\n";
        my $size = $got;
        $got = 0;
        $s = dial(rcvbuf => 8192);
        put($s, query(7, $zone, 252));
        take($s, $size - $octets) // die "BAD second transfer\n";
        open my $f, '>', $file or die "BAD $file: $!\n";
        close $f;
        alarm 0;
        sleep $secs;
        alarm 60;
        while ($got < $size && sysread $s, my $c, 16384) { $got += length $c }
        print $got == $size ? "whole\n" : 'cut ' . ($size - $got) . " octets short\n";
    } else {
        die "usage: xot_client.pl PORT MODE ...\n";
    }
    1;
} or do { print $@; exit 1 };
