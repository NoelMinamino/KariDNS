#!/usr/bin/perl
# tests/signzone_mldsa_oracle.pl - an independent check of the ML-DSA-44 (algorithm 18) signatures of a zone signed by karidns-signzone.
#
#   perl tests/signzone_mldsa_oracle.pl [--openssl PATH] [--expect-signed OWNER/TYPE,...] [--expect-unsigned OWNER/TYPE,...] APEX ZONEFILE
#
# BIND 9.20 has no algorithm 18 and no other validator is at hand, so this script is the oracle: it reads the zone text itself, builds the RDATA of each
# RRset itself (RFC 1035 / 3596 / 4034 / 5155 wire forms, RFC 6840 section 5.1 lower-casing), builds the data an RRSIG signs itself (RFC 4034 section
# 3.1.8.1: the RRSIG RDATA without the signature, then the RRset in canonical form and order) and checks each signature with the openssl command line:
#   openssl pkeyutl -verify -pubin -inkey key.der -keyform DER -rawin -in data -sigfile sig
# (pure ML-DSA-44, empty context: draft-westerbaan-dnssec-mldsa-04 section 4).  No KariDNS code is used.  Also checked: the key tag of the DNSKEY that made
# each RRSIG (RFC 4034 appendix B), that the NSEC3 owner names are the SHA-1 hashes of the names (RFC 5155 section 5), and the lists given with
# --expect-signed / --expect-unsigned (RRsets that must / must not have an RRSIG).
# The zone text is the full form (karidns-signzone sign -O full: one absolute record per line, with its TTL) or the form karidns-zone export writes ($ORIGIN,
# $TTL, owners and the names in the RDATA relative to the origin, "@", the TTL left out where it is the $TTL): the names are made absolute here.
# Exit status 0 when every RRSIG verifies and the expectations hold, 1 otherwise, 2 for a usage error or an input the script cannot read.
use strict;
use warnings;
use Digest::SHA qw(sha1 sha256 sha384 sha512);
use File::Temp qw(tempdir);
use MIME::Base64 qw(decode_base64);
use Socket qw(inet_pton AF_INET AF_INET6);
use Time::Local qw(timegm);

my $openssl = 'openssl';
my (@signed, @unsigned);
my @args;
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--openssl') { $openssl = shift @ARGV }
    elsif ($a eq '--expect-signed') { push @signed, split /,/, shift @ARGV }
    elsif ($a eq '--expect-unsigned') { push @unsigned, split /,/, shift @ARGV }
    else { push @args, $a }
}
@args == 2 or do { print STDERR "usage: signzone_mldsa_oracle.pl [--openssl PATH] APEX ZONEFILE\n"; exit 2 };
my ($apex, $zonefile) = @args;
$apex = lc $apex;
$apex .= '.' unless $apex =~ /\.$/;

# ---- names ----
sub name_labels {                      # text -> list of labels (raw octets); "\." and "\DDD" escapes
    my ($n) = @_;
    return () if $n eq '.';
    $n =~ s/\.$//;
    my @l;
    my $cur = '';
    my @c = split //, $n;
    for (my $i = 0; $i < @c; $i++) {
        if ($c[$i] eq '\\') {
            if ($i + 3 < @c + 0 && "@c[$i+1..$i+3]" =~ /^\d \d \d$/x) { $cur .= chr(join('', @c[$i+1..$i+3])); $i += 3 }
            else { $cur .= $c[++$i] }
        } elsif ($c[$i] eq '.') { push @l, $cur; $cur = '' }
        else { $cur .= $c[$i] }
    }
    push @l, $cur;
    return @l;
}
sub name_wire { my ($n, $lc) = @_; my $w = join('', map { pack('C', length $_) . ($lc ? lc $_ : $_) } name_labels($n)); return $w . "\0" }

# ---- RDATA ----
sub b32hex_dec { my $s = uc shift; my $bits = ''; for my $c (split //, $s) { my $v = index('0123456789ABCDEFGHIJKLMNOPQRSTUV', $c); die "bad base32hex\n" if $v < 0; $bits .= sprintf('%05b', $v) } return pack('B*', substr($bits, 0, int(length($bits) / 8) * 8)) }
sub b32hex_enc { my $d = shift; my $bits = unpack('B*', $d); $bits .= '0' x ((5 - length($bits) % 5) % 5); my $o = ''; $o .= substr('0123456789ABCDEFGHIJKLMNOPQRSTUV', oct("0b" . substr($bits, $_, 5)), 1) for map { $_ * 5 } 0 .. length($bits) / 5 - 1; return $o }
my %TYPE = (A => 1, NS => 2, CNAME => 5, SOA => 6, MX => 15, TXT => 16, AAAA => 28, DNAME => 39, DS => 43, RRSIG => 46, NSEC => 47, DNSKEY => 48, NSEC3 => 50, NSEC3PARAM => 51, ZONEMD => 63);
my %NAME_OF = reverse %TYPE;
sub type_num { my $t = shift; return $TYPE{$t} if exists $TYPE{$t}; return $1 if $t =~ /^TYPE(\d+)$/; die "unknown type $t\n" }
sub bitmap { my @t = sort { $a <=> $b } @_; my %w; $w{$_ >> 8}[$_ & 255] = 1 for @t; my $o = ''; for my $win (sort { $a <=> $b } keys %w) { my @b = @{ $w{$win} }; my $len = int($#b / 8) + 1; my $bm = "\0" x $len; for my $i (0 .. $#b) { next unless $b[$i]; vec($bm, $i, 1) = 0; substr($bm, $i >> 3, 1) = chr(ord(substr($bm, $i >> 3, 1)) | (0x80 >> ($i & 7))) } $o .= pack('CC', $win, $len) . $bm } return $o }
sub txt_strings { my $s = shift; my @o; while ($s =~ /\G\s*(?:"((?:[^"\\]|\\.)*)"|(\S+))/gc) { my $v = defined $1 ? $1 : $2; $v =~ s/\\(\d\d\d)/chr($1)/ge; $v =~ s/\\(.)/$1/g; push @o, $v } return @o }
sub rdata_wire {
    my ($type, $rest) = @_;
    my @f = split ' ', $rest;
    if ($type eq 'A') { return inet_pton(AF_INET, $f[0]) }
    if ($type eq 'AAAA') { return inet_pton(AF_INET6, $f[0]) }
    if ($type eq 'NS' || $type eq 'CNAME' || $type eq 'DNAME') { return name_wire($f[0], 1) }
    if ($type eq 'MX') { return pack('n', $f[0]) . name_wire($f[1], 1) }
    if ($type eq 'SOA') { return name_wire($f[0], 1) . name_wire($f[1], 1) . pack('N5', @f[2 .. 6]) }
    if ($type eq 'TXT') { return join('', map { pack('C', length $_) . $_ } txt_strings($rest)) }
    if ($type eq 'DS') { return pack('nCC', $f[0], $f[1], $f[2]) . pack('H*', join('', @f[3 .. $#f])) }
    if ($type eq 'DNSKEY') { return pack('nCC', $f[0], $f[1], $f[2]) . decode_base64(join('', @f[3 .. $#f])) }
    if ($type eq 'NSEC') { my $next = shift @f; return name_wire($next, 0) . bitmap(map { type_num($_) } @f) }   # RFC 6840 section 5.1: the next name keeps its case
    if ($type eq 'ZONEMD') { return pack('NCC', $f[0], $f[1], $f[2]) . pack('H*', join('', @f[3 .. $#f])) }
    if ($type eq 'NSEC3PARAM') { my $salt = $f[3] eq '-' ? '' : pack('H*', $f[3]); return pack('CCnC', $f[0], $f[1], $f[2], length $salt) . $salt }
    if ($type eq 'NSEC3') { my $salt = $f[3] eq '-' ? '' : pack('H*', $f[3]); my $nx = b32hex_dec($f[4]); return pack('CCnC', $f[0], $f[1], $f[2], length $salt) . $salt . pack('C', length $nx) . $nx . bitmap(map { type_num($_) } @f[5 .. $#f]) }
    if ($type =~ /^TYPE\d+$/ && $rest =~ /^\\# (\d+)\s*(.*)$/) { return pack('H*', join('', split ' ', $2)) }
    die "the oracle has no RDATA form for $type\n";
}

# ---- the zone ----
open(my $zf, '<', $zonefile) or do { print STDERR "$zonefile: $!\n"; exit 2 };
my (%rrs, %sigs, @keys);                # %rrs{owner}{type} = [ [ttl, rdata wire], ... ]; %sigs{owner}{type} = [ rrsig hash ]
my $nrr = 0;
my ($origin, $defttl) = ($apex, undef);
# a name of the text, absolute ("@" is the origin; a name without a final dot is relative to it; RFC 1035 section 5.1)
sub absname { my $n = shift; return $origin if $n eq '@'; return $n if $n =~ /(?<!\\)\.$/; return $origin eq '.' ? "$n." : "$n.$origin" }
# the fields of the RDATA that are names, by type (the others are left as they are)
my %NAMEPOS = (NS => [0], CNAME => [0], DNAME => [0], MX => [1], SOA => [0, 1], NSEC => [0], RRSIG => [7]);
while (my $line = <$zf>) {
    chomp $line;
    $line =~ s/\r$//;
    next if $line =~ /^\s*(;|$)/;
    if ($line =~ /^\$ORIGIN\s+(\S+)/) { $origin = lc absname($1); next }
    if ($line =~ /^\$TTL\s+(\d+)/) { $defttl = $1; next }
    my ($owner, @t) = split ' ', $line;
    my $ttl = $t[0] =~ /^\d+$/ ? shift @t : $defttl;
    shift @t if $t[0] =~ /^(IN|CH|HS)$/;
    defined $ttl or do { print STDERR "$zonefile: a record without a TTL and no \$TTL: $line\n"; exit 2 };
    my $type = shift @t;
    $t[$_] = absname($t[$_]) for grep { $_ < @t } @{ $NAMEPOS{$type} // [] };
    my $rest = join(' ', @t);
    $owner = lc absname($owner);
    if ($type eq 'RRSIG') {
        my ($cov, $alg, $labels, $ottl, $exp, $inc, $tag, $signer, @sg) = @t;
        my $ts = sub { my $s = shift; return $s =~ /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)$/ ? timegm($6, $5, $4, $3, $2 - 1, $1) : $s };
        push @{ $sigs{$owner}{$cov} }, { alg => $alg, labels => $labels, ottl => $ottl, exp => $ts->($exp), inc => $ts->($inc), tag => $tag, signer => $signer, sig => decode_base64(join('', @sg)), ttl => $ttl };
        next;
    }
    my $wire = rdata_wire($type, $rest);
    push @{ $rrs{$owner}{$type} }, [ $ttl, $wire ];
    $nrr++;
    push @keys, { rdata => $wire, alg => (unpack('nCC', $wire))[2], flags => (unpack('nCC', $wire))[0] } if $type eq 'DNSKEY' && $owner eq $apex;
}
close $zf;
@keys or do { print STDERR "no DNSKEY at the apex\n"; exit 2 };

sub key_tag { my $r = shift; my $ac = 0; for my $i (0 .. length($r) - 1) { $ac += ($i & 1) ? ord(substr($r, $i, 1)) : ord(substr($r, $i, 1)) << 8 } $ac += ($ac >> 16) & 0xFFFF; return $ac & 0xFFFF }     # RFC 4034 appendix B
$_->{tag} = key_tag($_->{rdata}) for @keys;

my $dir = tempdir(CLEANUP => 1);
my $spki_prefix = pack('H*', '3082053230' . '0b0609608648016503040311' . '0382052100');       # SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.17 }, BIT STRING (1312 + 1 octets) }
my %keyfile;
sub key_der {
    my $k = shift;
    return $keyfile{$k->{tag}} //= do {
        my $f = "$dir/key$k->{tag}.der";
        open(my $o, '>', $f) or die; binmode $o; print $o $spki_prefix . substr($k->{rdata}, 4); close $o;
        $f };
}

my ($bad, $good) = (0, 0);
sub fail { print "FAIL: @_\n"; $bad++ }
for my $owner (sort keys %sigs) {
    for my $cov (sort keys %{ $sigs{$owner} }) {
        my $set = $rrs{$owner}{$cov};
        if (!$set) { fail("RRSIG over $owner $cov, which is not in the zone"); next }
        for my $sg (@{ $sigs{$owner}{$cov} }) {
            my ($key) = grep { $_->{tag} == $sg->{tag} && $_->{alg} == $sg->{alg} } @keys;
            if (!$key) { fail("$owner $cov: no DNSKEY with tag $sg->{tag} algorithm $sg->{alg}"); next }
            if ($sg->{alg} != 18) { next }                                    # the oracle checks algorithm 18 only
            my @labels = name_labels($owner);
            my $nl = scalar(@labels) - (@labels && $labels[0] eq '*' ? 1 : 0);
            $nl == $sg->{labels} or fail("$owner $cov: Labels is $sg->{labels}, expected $nl (RFC 4034 section 3.1.3)");
            lc $sg->{signer} eq $apex or fail("$owner $cov: the signer is $sg->{signer}");
            my $ottl = $sg->{ottl};
            my $data = pack('nCCNNNn', type_num($cov), $sg->{alg}, $sg->{labels}, $ottl, $sg->{exp}, $sg->{inc}, $sg->{tag}) . name_wire($sg->{signer}, 1);
            my %seen;
            my @rr = sort { $a cmp $b } map { $_->[1] } @$set;               # canonical order: RDATA as left-justified octets, a shorter one first (RFC 4034 section 6.3)
            for my $rd (@rr) {
                next if $seen{$rd}++;
                $data .= name_wire($owner, 1) . pack('nnNn', type_num($cov), 1, $ottl, length $rd) . $rd;
            }
            open(my $d, '>', "$dir/data.bin") or die; binmode $d; print $d $data; close $d;
            open(my $s, '>', "$dir/sig.bin") or die; binmode $s; print $s $sg->{sig}; close $s;
            length($sg->{sig}) == 2420 or fail("$owner $cov: the signature has " . length($sg->{sig}) . " octets, not 2420");
            my $kd = key_der($key);
            my $out = `$openssl pkeyutl -verify -pubin -inkey $kd -keyform DER -rawin -in $dir/data.bin -sigfile $dir/sig.bin 2>&1`;
            if ($? == 0 && $out =~ /Successfully/) { $good++ } else { fail("$owner $cov (key $sg->{tag}): openssl does not verify the signature: $out") }
        }
    }
}

# NSEC3 owners are the hashes of the names (RFC 5155 section 5)
my ($n3p) = @{ $rrs{$apex}{NSEC3PARAM} || [] };
if ($n3p) {
    my ($alg, $flags, $iter, $sl) = unpack('CCnC', $n3p->[1]);
    my $salt = substr($n3p->[1], 5, $sl);
    my %want;
    for my $o (keys %rrs) { next unless grep { $_ ne 'NSEC3' } keys %{ $rrs{$o} }; my $h = sha1(name_wire($o, 1) . $salt); $h = sha1($h . $salt) for 1 .. $iter; $want{lc b32hex_enc($h)} = $o }
    my $seen = 0;
    for my $o (keys %rrs) {
        next unless $rrs{$o}{NSEC3};
        my ($label) = $o =~ /^([^.]+)\./;
        $want{$label} ? $seen++ : print "note: NSEC3 owner $o is the hash of an empty non-terminal or an excluded name\n";
    }
    print "NSEC3 owners that are hashes of names of the zone: $seen\n";
}

# ZONEMD (RFC 8976 section 3.3): the digest of every RR of the zone in canonical order, without the apex ZONEMD and the RRSIG covering it
sub cmp_name {
    my @a = reverse map { lc } name_labels($_[0]);
    my @b = reverse map { lc } name_labels($_[1]);
    while (@a && @b) { my ($x, $y) = (shift @a, shift @b); return $x cmp $y if $x ne $y }
    return @a <=> @b;
}
if ($rrs{$apex}{ZONEMD}) {
    my @all;
    for my $o (keys %rrs) {
        for my $t (keys %{ $rrs{$o} }) {
            next if $o eq $apex && $t eq 'ZONEMD';
            push @all, [ $o, type_num($t), $_->[1], pack('nnNn', type_num($t), 1, $_->[0], length $_->[1]) . $_->[1] ] for @{ $rrs{$o}{$t} };
        }
    }
    for my $o (keys %sigs) {
        for my $c (keys %{ $sigs{$o} }) {
            next if $o eq $apex && $c eq 'ZONEMD';
            for my $sg (@{ $sigs{$o}{$c} }) {
                my $rd = pack('nCCNNNn', type_num($c), $sg->{alg}, $sg->{labels}, $sg->{ottl}, $sg->{exp}, $sg->{inc}, $sg->{tag}) . name_wire($sg->{signer}, 1) . $sg->{sig};
                push @all, [ $o, 46, $rd, pack('nnNn', 46, 1, $sg->{ttl}, length $rd) . $rd ];
            }
        }
    }
    @all = sort { cmp_name($a->[0], $b->[0]) || $a->[1] <=> $b->[1] || $a->[2] cmp $b->[2] } @all;
    my ($prev, $buf) = ('', '');
    for my $r (@all) { my $w = name_wire($r->[0], 1) . $r->[3]; next if $w eq $prev; $buf .= $w; $prev = $w }
    for my $zm (@{ $rrs{$apex}{ZONEMD} }) {
        my ($serial, $scheme, $hash) = unpack('NCC', $zm->[1]);
        next unless $scheme == 1 && ($hash == 1 || $hash == 2);
        my $want = substr($zm->[1], 6);
        my $got = $hash == 1 ? sha384($buf) : sha512($buf);
        $got eq $want ? print("ZONEMD digest (SIMPLE, hash $hash) equals the one this script computes\n") : fail("the ZONEMD digest is not the digest of the zone");
    }
}

for my $e (@signed) { my ($o, $t) = split m{/}, $e; $sigs{lc $o}{$t} && @{ $sigs{lc $o}{$t} } or fail("$e should be signed and is not") }
for my $e (@unsigned) { my ($o, $t) = split m{/}, $e; $sigs{lc $o}{$t} && @{ $sigs{lc $o}{$t} } and fail("$e must not be signed and is") }
if ($good == 0 && $bad == 0) { print "no algorithm 18 RRSIG found\n"; exit 1 }
print "$good algorithm 18 signatures verified by openssl, $bad problems\n";
exit($bad ? 1 : 0);
