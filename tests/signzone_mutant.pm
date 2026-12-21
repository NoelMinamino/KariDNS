package signzone_mutant;
# tests/signzone_mutant.pm - mutants of a signed zone that carry valid signatures (the library of tests/signzone_verify_mutants.pl).
#
# The zone text is the one BIND's dnssec-signzone wrote with -O full (one record per line).  A test changes records, then signs the RRsets it
# changed again with an Ed25519 key (algorithm 15) of the zone: the signed data is built here (RFC 4034 sections 3.1.8.1, 6.2, 6.3) and signed with
# the openssl command line, so no KariDNS code and no BIND code is involved and the mutant can be given to both verifiers.
use strict;
use warnings;
use MIME::Base64;
use Time::Local qw(timegm);
use Exporter 'import';
our @EXPORT_OK = qw(read_zone write_zone load_key variant resign drop_sigs find);

our %TYPE = (A => 1, NS => 2, CNAME => 5, SOA => 6, HINFO => 13, MX => 15, TXT => 16, AAAA => 28, SRV => 33, DNAME => 39, DS => 43, RRSIG => 46, NSEC => 47,
             DNSKEY => 48, NSEC3 => 50, NSEC3PARAM => 51, CDS => 59, CDNSKEY => 60, ZONEMD => 63);

sub read_zone {
    my ($f) = @_;
    open my $h, '<', $f or die "$f: $!";
    my @l;
    while (<$h>) {
        chomp;
        next if /^;/ || /^\s*$/;
        my @f = split /\s+/, $_, 5;
        push @l, { o => lc $f[0], ttl => $f[1], t => $f[3], d => $f[4] };
    }
    close $h;
    return \@l;
}

sub write_zone {
    my ($f, $l) = @_;
    open my $h, '>', $f or die "$f: $!";
    print $h "$_->{o}\t$_->{ttl}\tIN\t$_->{t}\t$_->{d}\n" for @$l;
    close $h;
}

sub find { my ($l, $o, $t) = @_; return grep { $_->{o} eq $o && $_->{t} eq $t } @$l }

sub nm {
    my $n = lc shift;
    $n =~ s/\.$//;
    return "\0" if $n eq '';
    return join('', map { pack('C/a*', $_) } split /\./, $n) . "\0";
}

sub labels {
    my $n = lc shift;
    $n =~ s/\.$//;
    my @p = split /\./, $n;
    shift @p if @p && $p[0] eq '*';
    return scalar @p;
}

# the type bitmap of RFC 4034 section 4.1.2
sub bitmap {
    my @t = sort { $a <=> $b } map { $TYPE{$_} // ($_ =~ /^TYPE(\d+)$/ ? $1 : die "type $_") } @_;
    my %w;
    $w{ $_ >> 8 }{ $_ & 255 } = 1 for @t;
    my $o = '';
    for my $w (sort { $a <=> $b } keys %w) {
        my @b = ("\0") x 32;
        my $max = 0;
        for my $lo (keys %{ $w{$w} }) {
            my $i = $lo >> 3;
            vec($b[$i], 7 - ($lo & 7), 1) = 1;
            $max = $i if $i > $max;
        }
        $o .= pack('CC', $w, $max + 1) . join('', @b[0 .. $max]);
    }
    return $o;
}

sub b32hex {
    my $bits = '';
    $bits .= sprintf('%05b', index('0123456789ABCDEFGHIJKLMNOPQRSTUV', $_)) for split //, uc shift;
    return pack('B*', $bits);
}

sub salt { my $s = shift; return $s eq '-' ? '' : pack('H*', $s) }

# the RDATA of the types the tests change, from the text BIND writes
sub rdata {
    my ($t, $d) = @_;
    return pack('C4', split /\./, $d) if $t eq 'A';
    return nm($d) if $t eq 'NS' || $t eq 'CNAME';
    if ($t eq 'MX') { my ($p, $n) = split / /, $d; return pack('n', $p) . nm($n) }
    if ($t eq 'NSEC') { my ($n, @ty) = split / /, $d; return nm($n) . bitmap(@ty) }
    if ($t eq 'NSEC3') {
        my ($a, $f, $i, $s, $nx, @ty) = split / /, $d;
        return pack('CCn', $a, $f, $i) . pack('C/a*', salt($s)) . pack('C/a*', b32hex($nx)) . bitmap(@ty);
    }
    if ($t eq 'NSEC3PARAM') { my ($a, $f, $i, $s) = split / /, $d; return pack('CCn', $a, $f, $i) . pack('C/a*', salt($s)) }
    if ($t eq 'ZONEMD') { my ($s, $sc, $h, @x) = split / /, $d; return pack('NCC', $s, $sc, $h) . pack('H*', join '', @x) }
    if ($t eq 'DNSKEY') { my ($f, $p, $a, @k) = split / /, $d; return pack('nCC', $f, $p, $a) . decode_base64(join '', @k) }
    if ($t eq 'CDS' || $t eq 'DS') { my ($tag, $a, $dt, @x) = split / /, $d; return pack('nCC', $tag, $a, $dt) . pack('H*', join '', @x) }
    die "no RDATA writer for $t";
}

sub epoch {
    my $s = shift;
    my @p = $s =~ /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)$/ or return $s;
    return timegm($6, $5, $4, $3, $2 - 1, $1);
}

sub keytag {
    my @by = unpack('C*', shift);
    my $s = 0;
    $s += ($_ & 1) ? $by[$_] : ($by[$_] << 8) for 0 .. $#by;      # RFC 4034 appendix B
    $s += ($s >> 16) & 0xFFFF;
    return $s & 0xFFFF;
}

# a key of BIND's files: stem of K<zone>+015+<tag>; the seed becomes a PKCS#8 file for openssl in $tmp
sub load_key {
    my ($stem, $tmp) = @_;
    open my $h, '<', "$stem.private" or die "$stem.private: $!";
    my $seed;
    while (<$h>) { $seed = decode_base64($1) if /^PrivateKey:\s*(\S+)/ }
    close $h;
    open my $k, '<', "$stem.key" or die "$stem.key: $!";
    my ($line) = grep { !/^;/ } <$k>;
    close $k;
    my @f = split ' ', $line;
    my $pub = decode_base64(join '', @f[6 .. $#f]);
    my $tag = keytag(pack('nCC', $f[3], 3, $f[5]) . $pub);
    my $der = "$tmp/" . ($stem =~ s{.*/}{}r) . '.der';
    open my $o, '>:raw', $der or die;
    print $o pack('H*', '302e020100300506032b657004220420') . $seed;
    close $o;
    return { tag => $tag, der => $der, flags => $f[3], pub => $pub };
}

# the same key material with other flags (a key without the Zone Key bit, a revoked key): { tag, der, flags, d = the DNSKEY RDATA text }
sub variant {
    my ($k, $flags) = @_;
    return { %$k, flags => $flags, tag => keytag(pack('nCC', $flags, 3, 15) . $k->{pub}), d => "$flags 3 15 " . encode_base64($k->{pub}, '') };
}

sub sign_raw {
    my ($key, $data, $tmp) = @_;
    my $f = "$tmp/signed_data.bin";
    open my $o, '>:raw', $f or die;
    print $o $data;
    close $o;
    my $s = `openssl pkeyutl -sign -rawin -inkey $key->{der} -keyform DER -in $f`;
    die "openssl pkeyutl -sign failed" unless length($s) == 64;
    return $s;
}

# the RRSIG record of the RRset (o, t) of the zone $l, made by $key.  $ov changes what an RRSIG says: labels, signer, origttl, inc, exp, and data_owner (the owner in the
# signed data: a wildcard's expansion is signed as the wildcard)
sub rrsig_line {
    my ($l, $o, $t, $key, $inc, $exp, $tmp, $apex, $ov) = @_;
    $ov //= {};
    my @rr = grep { $_->{o} eq $o && $_->{t} eq $t } @$l;
    die "no RRset $o $t" unless @rr;
    my $ttl = $rr[0]{ttl};
    my $lab = $ov->{labels} // labels($o);
    my $signer = $ov->{signer} // $apex;
    my $dow = $ov->{data_owner} // $o;
    my $otl = $ov->{origttl} // $ttl;
    my ($i, $e) = ($ov->{inc} // $inc, $ov->{exp} // $exp);
    my $data = pack('nCCNNNn', $TYPE{$t}, 15, $lab, $otl, epoch($e), epoch($i), $key->{tag}) . nm($signer);
    my @w = sort map { rdata($t, $_->{d}) } @rr;                                 # RFC 4034 section 6.3: by RDATA
    $data .= nm($dow) . pack('nnNn', $TYPE{$t}, 1, $otl, length $_) . $_ for @w;
    my $sig = sign_raw($key, $data, $tmp);
    return { o => $o, ttl => $ttl, t => 'RRSIG', d => join(' ', $t, 15, $lab, $otl, $e, $i, $key->{tag}, $signer, encode_base64($sig, '')) };
}

sub drop_sigs {
    my ($l, $o, $t) = @_;
    @$l = grep { !($_->{t} eq 'RRSIG' && $_->{o} eq $o && $_->{d} =~ /^$t /) } @$l;
}

sub resign {
    my ($l, $o, $t, $keys, $inc, $exp, $tmp, $apex, $ov) = @_;
    drop_sigs($l, $o, $t);
    push @$l, rrsig_line($l, $o, $t, $_, $inc, $exp, $tmp, $apex, $ov) for @$keys;
}

1;
