#!/usr/bin/perl
# ==============================================================================
# mock_dag_review3_server.pl - answers KariDNS does not send, for run_dag_review3_test.sh (dag findings of review 3: dag#1, dag#4, dag#5)
#
#   --mode cookie   UDP and TCP: A 192.0.2.1 with an OPT that echoes the query's client cookie and adds the server cookie a1..a8
#                   (RFC 7873 section 5.2); a query without a COOKIE gets an OPT without one, a query without an OPT none.  A name
#                   starting with "bc" is answered BADCOOKIE (RCODE 23) with the echoed client cookie and a server cookie (dag#1)
#   --mode xfr      TCP: an AXFR of --count messages, the first with the SOA and an A, one A in each, the last with the SOA again (dag#4)
#   --mode trace    UDP: ". NS" is answered with ns1.example.test (RA set, no glue), ns1 / ns2 A with 127.0.0.1, the first ck.example.test A with a referral
#                   to ns2.example.test without glue, any other query with A 192.0.2.1 (+trace --hex: the NS address lookups of a hop)
#   --mode bigudp   UDP: every answer has 24 TXT records of 201 octets, about 5000 octets in one datagram (dag#5)
# Every query is logged on stdout as "Q <qname> <qtype> <udp|tcp> <client cookie hex or ->"; "ready" once it listens.  No real names.
# ==============================================================================
use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use Getopt::Long;

my ($port, $mode, $host, $count) = (15353, 'cookie', '127.0.0.1', 2000);
GetOptions('port=i' => \$port, 'mode=s' => \$mode, 'host=s' => \$host, 'count=i' => \$count) or die "usage: $0 --port N --mode M\n";
my $udp = IO::Socket::INET->new(LocalAddr => $host, LocalPort => $port, Proto => 'udp', ReuseAddr => 1) or die "udp $port: $!\n";
my $tcp = IO::Socket::INET->new(LocalAddr => $host, LocalPort => $port, Proto => 'tcp', Listen => 8, ReuseAddr => 1) or die "tcp $port: $!\n";
$| = 1;
$SIG{INT} = $SIG{TERM} = sub { exit 0 };
print "ready\n";

sub name { my $b = ''; for my $l (split /\./, $_[0]) { $b .= chr(length $l) . $l if length $l } return $b . "\0" }
sub rr { my ($n, $t, $rd) = @_; return name($n) . pack('nnNn', $t, 1, 300, length $rd) . $rd }
my $hop_seen = 0;
my $soa = rr('example.test', 6, name('ns1.example.test') . name('hostmaster.example.test') . pack('NNNNN', 1, 7200, 3600, 1209600, 300));

# the question, and the OPT of the query: (id, qname, qtype, question, has_opt, client cookie or undef)
sub parse {
    my ($m) = @_;
    return () if length($m) < 17;
    my ($off, @l) = (12);
    while ($off < length $m) {
        my $len = ord(substr($m, $off, 1));
        $off++;
        last if $len == 0;
        push @l, substr($m, $off, $len);
        $off += $len;
    }
    return () if $off + 4 > length $m;
    my $qn = @l ? join('.', @l) . '.' : '.';
    my $q = substr($m, 12, $off + 4 - 12);
    my $qt = unpack('n', substr($m, $off, 2));
    $off += 4;
    my ($has_opt, $cc) = (0, undef);
    # (the queries dag sends: the OPT is the only additional record, owner the root)
    if (unpack('n', substr($m, 10, 2)) == 1 && $off + 11 <= length $m && substr($m, $off, 3) eq "\0\0\x29") {
        $has_opt = 1;
        my $rdlen = unpack('n', substr($m, $off + 9, 2));
        my ($p, $end) = ($off + 11, $off + 11 + $rdlen);
        while ($p + 4 <= $end && $end <= length $m) {
            my ($code, $len) = unpack('nn', substr($m, $p, 4));
            $cc = substr($m, $p + 4, 8) if $code == 10 && $len >= 8;
            $p += 4 + $len;
        }
    }
    return (substr($m, 0, 2), $qn, $qt, $q, $has_opt, $cc);
}

sub opt {
    my ($rcode_hi, $cc) = @_;
    my $o = defined $cc ? pack('nn', 10, 16) . $cc . "\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8" : '';
    return "\x00" . pack('nnNn', 41, 1232, $rcode_hi << 24, length $o) . $o;
}

sub answers {
    my ($m, $proto) = @_;
    my ($id, $qn, $qt, $q, $has_opt, $cc) = parse($m);
    return () unless defined $id;
    print "Q $qn $qt $proto " . (defined $cc ? unpack('H*', $cc) : '-') . "\n";
    if ($mode eq 'xfr') {
        my @msgs;
        for my $i (1 .. $count) {
            my @an = (rr("h$i.example.test", 1, pack('C4', 192, 0, 2, $i % 250 + 1)));
            unshift @an, $soa if $i == 1;
            push @an, $soa if $i == $count;
            push @msgs, $id . pack('nnnnn', 0x8400, $i == 1 ? 1 : 0, scalar @an, 0, 0) . ($i == 1 ? $q : '') . join('', @an);
        }
        return @msgs;
    }
    if ($mode eq 'trace') {
        my (@an, @ns);
        if ($qn eq '.' && $qt == 2) { @an = (rr('.', 2, name('ns1.example.test'))) }
        elsif ($qt == 1 && $qn =~ /^ns[12]\./i) { @an = (rr($qn, 1, pack('C4', 127, 0, 0, 1))) }
        elsif ($qt == 1 && lc($qn) eq 'ck.example.test.' && !$hop_seen++) { @ns = (rr('example.test', 2, name('ns2.example.test'))) }   # the first hop: a referral without glue
        else { @an = (rr($qn, 1, pack('C4', 192, 0, 2, 1))) }
        return ($id . pack('nnnnn', 0x8180, 1, scalar @an, scalar @ns, $has_opt ? 1 : 0) . $q . join('', @an, @ns) . ($has_opt ? opt(0, $cc) : ''));
    }
    my @an = (rr($qn, 1, pack('C4', 192, 0, 2, 1)));
    if ($mode eq 'bigudp') {
        @an = ();
        push @an, rr($qn, 16, chr(200) . ('x' x 200)) for 1 .. 24;
    }
    my ($flags, $hi) = (0x8400, 0);
    if ($mode eq 'cookie' && $qn =~ /^bc/i && $has_opt) {   # BADCOOKIE = 23: extended RCODE 1, header RCODE 7
        ($flags, $hi, @an) = (0x8407, 1);
    }
    return ($id . pack('nnnnn', $flags, 1, scalar @an, 0, $has_opt ? 1 : 0) . $q . join('', @an) . ($has_opt ? opt($hi, $cc) : ''));
}

sub read_n {
    my ($s, $n) = @_;
    my $buf = '';
    while (length($buf) < $n) {
        my $r = sysread($s, my $c, $n - length $buf);
        return undef unless $r;
        $buf .= $c;
    }
    return $buf;
}

my $sel = IO::Select->new($udp, $tcp);
while (1) {
    for my $fh ($sel->can_read()) {
        if ($fh == $udp) {
            my $peer = $udp->recv(my $buf, 65535) or next;
            $udp->send($_, 0, $peer) for answers($buf, 'udp');
        } else {
            my $c = $tcp->accept() or next;
            my $sc = IO::Select->new($c);
            while ($sc->can_read(2)) {
                my $lb = read_n($c, 2);
                last unless defined $lb;
                my $m = read_n($c, unpack('n', $lb));
                last unless defined $m;
                my @r = answers($m, 'tcp');
                last unless @r;
                syswrite($c, pack('n', length $_) . $_) for @r;
            }
            close $c;
        }
    }
}
