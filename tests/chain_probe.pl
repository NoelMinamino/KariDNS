#!/usr/bin/perl
# chain_probe.pl PORT QUESTIONS RD DO [SIZE] - ask 127.0.0.1 each "name type" line of QUESTIONS (EDNS with a buffer of SIZE octets, 4096, over UDP; ANY, and with SIZE "tcp" all of them, over TCP) and print the answers in a form that two servers can be compared in:
# "== name type rdN doN", the RCODE and the flags, then the RRs, "section owner TTL type data" with names in lower case.  The RRs of a section are sorted, but for the order in which the
# owners come in the Answer section, which is the order of the chain.  An RRSIG is its type covered and the end of its signature.  The OPT RR is not printed.
use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;

my ($port, $file, $rd, $do, $size) = @ARGV;
my $tcp = defined $size && $size eq 'tcp';
$size = 4096 if $tcp || !$size;
die "usage: chain_probe.pl PORT QUESTIONS RD DO [SIZE]\n" unless defined $do;
my %type = (A => 1, NS => 2, CNAME => 5, SOA => 6, MX => 15, TXT => 16, AAAA => 28, SRV => 33, DNAME => 39, DS => 43, RRSIG => 46, NSEC => 47, ANY => 255);
my %text = reverse %type;

sub name_at {        # (message, offset): the name in lower case, the offset after it
    my ($m, $o) = @_;
    my ($n, $end, $jumps) = ('', undef, 0);
    while (1) {
        my $l = unpack('C', substr($m, $o, 1));
        if ($l >= 192) {
            $end = $o + 2 unless defined $end;
            die "a loop of pointers\n" if ++$jumps > 100;
            $o = unpack('n', substr($m, $o, 2)) & 0x3fff;
            next;
        }
        $o++;
        last if $l == 0;
        $n .= lc(substr($m, $o, $l)) . '.';
        $o += $l;
    }
    return ($n eq '' ? '.' : $n, defined $end ? $end : $o);
}

sub rdata {
    my ($m, $t, $o, $len) = @_;
    return (name_at($m, $o))[0] if $t == 2 || $t == 5 || $t == 39;
    return unpack('n', substr($m, $o, 2)) . ' ' . (name_at($m, $o + 2))[0] if $t == 15;
    return join(' ', unpack('nnn', substr($m, $o, 6))) . ' ' . (name_at($m, $o + 6))[0] if $t == 33;
    if ($t == 6) {
        my ($mname, $p) = name_at($m, $o);
        (my $rname, $p) = name_at($m, $p);
        return "$mname $rname " . join(' ', unpack('N5', substr($m, $p, 20)));
    }
    return 'covers ' . unpack('n', substr($m, $o, 2)) . ' ' . unpack('H*', substr($m, $o + $len - 6, 6)) if $t == 46;
    return unpack('H*', substr($m, $o, $len));
}

sub ask {
    my ($s, $id, $q, $tcp) = @_;
    if ($tcp) {
        my $c = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => 'tcp', Timeout => 5) or return undef;
        print $c pack('n/a*', $q);
        my ($l, $m);
        return undef unless (read($c, $l, 2) || 0) == 2;
        return (read($c, $m, unpack('n', $l)) || 0) == unpack('n', $l) ? $m : undef;
    }
    for (1 .. 3) {
        $s->send($q);
        while (IO::Select->new($s)->can_read(3)) {
            my $m;
            $s->recv($m, 65535);
            return $m if length($m) >= 12 && unpack('n', $m) == $id;
        }
    }
    return undef;
}

my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Proto => 'udp') or die "socket: $!\n";
open my $f, '<', $file or die "$file: $!\n";
my $id = 0;
while (<$f>) {
    my ($qn, $qt) = split;
    $id++;
    my $q = pack('n6', $id, $rd ? 0x100 : 0, 1, 0, 0, 1) . join('', map { pack('C/a*', $_) } split /\./, $qn) . pack('Cnn', 0, $type{$qt}, 1) . pack('CnnNn', 0, 41, $size, $do ? 0x8000 : 0, 0);
    print "== $qn $qt rd$rd do$do\n";
    my $m = ask($s, $id, $q, $tcp || $qt eq 'ANY');
    if (!defined $m) { print "  no answer\n"; next; }
    my (undef, $fl, $qd, @count) = unpack('n6', $m);
    printf "  rcode %d aa %d tc %d rd %d ra %d ad %d\n", $fl & 15, $fl >> 10 & 1, $fl >> 9 & 1, $fl >> 8 & 1, $fl >> 7 & 1, $fl >> 5 & 1;
    my $o = 12;
    for (1 .. $qd) { (undef, $o) = name_at($m, $o); $o += 4; }
    for my $sec (0 .. 2) {
        my (%rank, @rr);
        for (1 .. $count[$sec]) {
            (my $n, $o) = name_at($m, $o);
            my ($t, undef, $ttl, $len) = unpack('nnNn', substr($m, $o, 10));
            $o += 10;
            $rank{$n} = $sec ? 0 : scalar keys %rank unless exists $rank{$n};
            push @rr, [$rank{$n}, "  $sec $n $ttl " . ($text{$t} || $t) . ' ' . rdata($m, $t, $o, $len) . "\n"] if $t != 41;
            $o += $len;
        }
        print map { $_->[1] } sort { $a->[0] <=> $b->[0] || $a->[1] cmp $b->[1] } @rr;
    }
}
