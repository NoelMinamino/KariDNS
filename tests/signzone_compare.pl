#!/usr/bin/perl
# tests/signzone_compare.pl - compare two signed zone files record by record (the oracle step of tests/run_signzone_bind_oracle_test.sh).
#
#   perl tests/signzone_compare.pl [--sigbytes] [--no-sig] BIND.zone OURS.zone
#
# Both files are read as zone text that has one record per line, absolute names and no $directives (what dnssec-signzone -O full and
# karidns-signzone write).  A record is normalised to "owner TTL TYPE RDATA" (owner and names lower case, the class dropped, the words of a
# base64 or hex blob joined).  What is compared:
#   - the records that are not RRSIGs: the same set (owner, TTL, type, RDATA)
#   - the RRSIGs: the same set of headers (type covered, algorithm, labels, original TTL, expiration, inception, key tag, signer, and the
#     TTL of the record); with --sigbytes the signature octets too (for the algorithms whose signatures are deterministic)
# Exit status 0 when equal, 1 with the differences printed (the first 40), 2 on a usage error.
use strict;
use warnings;

my ($sigbytes, $nosig) = (0, 0);
my @files;
for my $a (@ARGV) {
    if ($a eq '--sigbytes') { $sigbytes = 1 }
    elsif ($a eq '--no-sig') { $nosig = 1 }
    else { push @files, $a }
}
@files == 2 or do { print STDERR "usage: signzone_compare.pl [--sigbytes] [--no-sig] BIND.zone OURS.zone\n"; exit 2 };

sub load {
    my ($path) = @_;
    open(my $fh, '<', $path) or die "$path: $!\n";
    my (%plain, %sig);
    while (my $line = <$fh>) {
        $line =~ s/\r?\n\z//;
        $line =~ s/;.*\z// unless $line =~ /"/;      # a comment (the zones of the tests have no ";" inside a string)
        next if $line =~ /^\s*$/ || $line =~ /^\s*\$/;
        my @t = split ' ', $line;
        my $owner = lc shift @t;
        my $ttl = shift @t;
        shift @t if $t[0] =~ /^(IN|CH|HS)$/i;
        my $type = uc shift @t;
        $ttl =~ /^\d+$/ or die "$path: no TTL in: $line\n";
        my $rd;
        if ($type eq 'RRSIG') {
            my @h = @t[0 .. 7];
            $h[0] = uc $h[0];
            $h[7] = lc $h[7];
            my $sg = join('', @t[8 .. $#t]);
            my $key = join(' ', $owner, $ttl, @h);
            $sig{$key} = $sigbytes ? $sg : '';
            next;
        } elsif ($type eq 'DNSKEY' || $type eq 'CDNSKEY') {
            $rd = join(' ', @t[0 .. 2]) . ' ' . join('', @t[3 .. $#t]);
        } elsif ($type eq 'DS' || $type eq 'CDS') {
            $rd = join(' ', @t[0 .. 2]) . ' ' . uc join('', @t[3 .. $#t]);
        } elsif ($type eq 'NSEC3' || $type eq 'NSEC3PARAM') {
            $rd = lc join(' ', @t);
        } else {
            $rd = lc join(' ', @t);
            $rd = join(' ', @t) if $type eq 'TXT' || $type eq 'SPF';
        }
        $plain{join(' ', $owner, $ttl, $type, $rd)}++;
    }
    close $fh;
    return (\%plain, \%sig);
}

my ($pa, $sa) = load($files[0]);
my ($pb, $sb) = load($files[1]);
my @diff;
for my $k (sort keys %$pa) { push @diff, "only in $files[0]: $k" unless exists $pb->{$k} }
for my $k (sort keys %$pb) { push @diff, "only in $files[1]: $k" unless exists $pa->{$k} }
unless ($nosig) {
    for my $k (sort keys %$sa) {
        if (!exists $sb->{$k}) { push @diff, "RRSIG only in $files[0]: $k" }
        elsif ($sigbytes && $sa->{$k} ne $sb->{$k}) { push @diff, "RRSIG bytes differ: $k" }
    }
    for my $k (sort keys %$sb) { push @diff, "RRSIG only in $files[1]: $k" unless exists $sa->{$k} }
}
if (@diff) {
    print "$_\n" for @diff[0 .. ($#diff > 39 ? 39 : $#diff)];
    printf "%d differences\n", scalar @diff;
    exit 1;
}
printf "equal: %d records, %d signatures\n", scalar(keys %$pa), scalar(keys %$sa);
exit 0;
