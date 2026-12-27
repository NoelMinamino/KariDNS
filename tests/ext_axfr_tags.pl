#!/usr/bin/perl
# ext_axfr_tags.pl - random tag definitions for tests/run_ext_axfr_tag_answers_test.sh, and the comparison of the answers of a primary and its secondary.
#
#   gen DIR ZONES SEED        DIR/zN.zone (records with $LOCATION / $ECS-SUBNET tags, no definitions) and, on stdout, a line `N <location-tags block> <ecs-tags
#                             block>` for each zone, for its zone {} statement
#   compare PORT-P PORT-S ZONES SEED SOURCE...
#                             asks both servers for www.zN.test, from every SOURCE address (location tags) and for many ECS addresses (from the first SOURCE); the
#                             records must be the same.  For an ECS answer of the secondary, other addresses inside the SCOPE that it gives must get the same
#                             records from the primary (RFC 7871 section 7.2.1).  Prints the differences and a last line `N answers compared, N differ, ...`;
#                             exit status 1 when there is a difference, or when nothing was compared
#   ask PORT SOURCE NAME [ECS-ADDRESS]      the addresses of NAME, sorted, on one line
# Core Perl only.
use strict;
use warnings;
use IO::Socket::INET;
use Socket qw(inet_aton inet_ntoa inet_pton AF_INET6);

my $cmd = shift @ARGV // '';
my @TAGS = qw(red green blue black);

sub ip4 { return unpack 'N', inet_aton($_[0]); }
sub text4 { return inet_ntoa(pack 'N', $_[0]); }

# prefixes that contain each other often: a few addresses, and prefix lengths over the whole range
sub range4 {
    my @near = @_;
    my $a = ip4($near[int rand @near]) ^ (rand() < 0.4 ? int(rand 256) : 0);
    my $bits = (8, 12, 16, 20, 22, 24, 25, 26, 28, 30, 31, 32)[int rand 12];
    return text4($a & (0xFFFFFFFF << (32 - $bits) & 0xFFFFFFFF)) . "/$bits";
}
sub range6 { return sprintf '2001:db8:%x::/%d', int(rand 4) << 8, (32, 38, 40, 48)[int rand 4]; }

sub block {
    my ($what, @near) = @_;
    my $s = "$what {";
    for (1 .. 1 + int rand 7) {
        $s .= ' tag "' . $TAGS[int rand @TAGS] . '" {' . join('', map { ' ' . ($what eq 'ecs-tags' && rand() < 0.2 ? range6() : range4(@near)) . ';' } 1 .. 1 + int rand 4) . ' };';
    }
    return "$s };";
}

if ($cmd eq 'gen') {
    my ($dir, $zones, $seed) = @ARGV;
    srand $seed;
    for my $n (1 .. $zones) {
        open my $f, '>', "$dir/z$n.zone" or die "$dir/z$n.zone: $!\n";
        print $f "\$TTL 300\n@ IN SOA ns1 host 1 3600 900 604800 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
        print $f "www IN A 192.0.2.10\n" if rand() < 0.8;
        my $h = 20;
        for my $kind ('$LOCATION', '$ECS-SUBNET') {
            for my $t (@TAGS) { print $f "$kind $t\nwww IN A 192.0.2." . $h++ . "\n" if rand() < 0.4; }
            print $f "$kind none\n";
        }
        close $f;
        print "$n ", block('location-tags', '127.0.0.1', '127.0.0.2', '127.0.3.4', '127.9.9.9'), ' ', block('ecs-tags', '198.51.100.9', '198.51.103.77', '198.18.5.5'), "\n";
    }
    exit 0;
}

my %sock;
my $id = 0;
sub query {      # [records as text, sorted], scope (undef: no ECS option in the answer)
    my ($port, $src, $name, $fam, $addr) = @_;      # $addr: packed address or undef
    my $s = $sock{"$port $src"} //= IO::Socket::INET->new(Proto => 'udp', LocalAddr => $src, PeerAddr => '127.0.0.1', PeerPort => $port) or die "socket $src: $!\n";
    my $q = join('', map { pack 'C/a*', $_ } split /\./, $name) . "\0" . pack('n n', 1, 1);
    my $ecs = defined $addr ? pack('n n C C', $fam, 0, 8 * length $addr, 0) . $addr : '';
    substr($ecs, 2, 2) = '' if length $ecs;
    my $opt = length $ecs ? pack('n n', 8, length $ecs) . $ecs : '';
    for my $try (1 .. 8) {
        $id = ($id + 1) & 0xFFFF;
        $s->send(pack('n6', $id, 0, 1, 0, 0, 1) . $q . "\0" . pack('n n N n', 41, 1232, 0, length $opt) . $opt);
        my ($r, $in) = ('', '');
        vec($in, fileno($s), 1) = 1;
        while (select(my $ready = $in, undef, undef, 1) > 0) {
            defined $s->recv($r, 4096) or last;
            next if length $r < 12 || unpack('n', $r) != $id;
            my (undef, $fl, $qd, $an, $ns, $ar) = unpack 'n6', $r;
            my ($p, @rr, $scope) = (12);
            my $skip = sub { while ((my $l = ord substr $r, $p, 1)) { if ($l >= 192) { $p += 2; return; } $p += 1 + $l; } $p++; };
            $skip->(), $p += 4 for 1 .. $qd;
            for my $k (1 .. $an + $ns + $ar) {
                $skip->();
                my ($t, undef, $ttl, $len) = unpack 'n n N n', substr $r, $p, 10;
                my $rd = substr $r, $p + 10, $len;
                $p += 10 + $len;
                push @rr, join('.', unpack 'C4', $rd) if $k <= $an && $t == 1;
                if ($t == 41) { while (length $rd >= 4) { my ($c, $l) = unpack 'n n', $rd; $scope = unpack 'x7 C', $rd if $c == 8; $rd = substr $rd, 4 + $l; } }
            }
            return ([($fl & 15) . ':', sort @rr], $scope);
        }
    }
    die "no answer from port $port for $name\n";
}

if ($cmd eq 'ask') {
    my ($port, $src, $name, $ecs) = @ARGV;
    my ($r) = query($port, $src, $name, 1, defined $ecs ? inet_aton($ecs) : undef);
    print join(' ', @$r), "\n";
    exit 0;
}
$cmd eq 'compare' or die "usage: $0 gen|compare|ask ...\n";
my ($pp, $ps, $zones, $seed, @src) = @ARGV;
srand $seed;
my ($n, $bad, $tagged, $inside, $shorter) = (0, 0, 0, 0, 0);
sub cmp_one {
    my ($zone, $src, $fam, $addr, $what) = @_;
    my ($p, $scp) = query($pp, $src, "www.z$zone.test", $fam, $addr);
    my ($s, $scs) = query($ps, $src, "www.z$zone.test", $fam, $addr);
    $n++;
    $tagged++ if grep { /^192\.0\.2\.[2-9]\d$/ } @$p;
    if ("@$p" ne "@$s") { $bad++; print "  www.z$zone.test for $what: primary '@$p', secondary '@$s'\n" if $bad <= 10; }
    return unless defined $addr && defined $scs;
    $shorter++ if defined $scp && $scs < $scp;
    return if @$s < 2;      # a negative answer has scope 0 by rule (RFC 7871 section 7.4), at the primary too
    for (1 .. 3) {      # somebody else inside the scope of the secondary's answer
        my $b = unpack 'B*', $addr;
        substr($b, $_, 1) = int rand 2 for $scs .. length($b) - 1;
        my ($o) = query($pp, $src, "www.z$zone.test", $fam, pack 'B*', $b);
        $inside++;
        if ("@$o" ne "@$s") { $bad++; print "  www.z$zone.test for $what: '@$s' with scope /$scs, but the primary has '@$o' for " . unpack('H*', pack 'B*', $b) . "\n" if $bad <= 10; }
    }
}
for my $z (1 .. $zones) {
    cmp_one($z, $_, 0, undef, "client $_") for @src;
    for (1 .. 25) {
        my $a = (ip4((qw(198.51.100.9 198.51.103.77 198.18.5.5))[int rand 3]) ^ int(rand(1 << (int rand 12)))) & 0xFFFFFFFF;
        cmp_one($z, $src[0], 1, pack('N', $a), 'ECS ' . text4($a));
    }
    for (1 .. 5) {
        my $t = sprintf '2001:db8:%x::%x', int(rand 0x500), int(rand 9);
        cmp_one($z, $src[0], 2, inet_pton(AF_INET6, $t), "ECS $t");
    }
}
print "$n answers compared, $bad differ, $tagged with tagged records, $inside other addresses inside a scope, $shorter scopes shorter than the primary's\n";
exit($bad || !$tagged ? 1 : 0);
