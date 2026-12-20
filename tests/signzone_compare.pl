#!/usr/bin/perl
# tests/signzone_compare.pl - compare two signed zone files record by record (the oracle step of tests/run_signzone_bind_oracle_test.sh).
#
#   perl tests/signzone_compare.pl [--sigbytes] [--no-sig] BIND.zone OURS.zone
#
# Both files are read as zone text that has one record per line, absolute names and no $directives (what dnssec-signzone -O full and
# karidns-signzone write).  A record is normalised to "owner TTL TYPE RDATA": the class is dropped (both write IN), white space is one blank, and the words of a
# base64 or hex blob are joined (the layout of a blob over lines or words is a thing of the text format, which tests/run_signzone_bind_oracle_test.sh compares byte for
# byte).  Nothing else is changed: the case of an owner, of a name in the RDATA, of the type covered, of a hex digest is the case BIND writes, and a record that is
# in a zone twice is twice.  What is compared:
#   - the records that are not RRSIGs: the same multiset (owner, TTL, type, RDATA)
#   - the RRSIGs: the same multiset of headers (type covered, algorithm, labels, original TTL, expiration, inception, key tag, signer, and the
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

use FindBin ();
require "$FindBin::Bin/signzone_flat.pl";

# a record is counted by its text; an RRSIG by its header, and its signature octets are kept to be compared
sub load {
    my ($path) = @_;
    open(my $fh, '<', $path) or die "$path: $!\n";
    my (%plain, %sig);
    my $text = do { local $/; <$fh> };
    for my $line (flatten($text, 1)) {
        my @t = split ' ', $line;
        my $owner = shift @t;
        my $ttl = shift @t;
        shift @t if $t[0] =~ /^(IN|CH|HS)$/i;
        my $type = shift @t;
        $ttl =~ /^\d+$/ or die "$path: no TTL in: $line\n";
        if ($type eq 'RRSIG') {
            my @h = @t[0 .. 7];
            my $sg = join('', @t[8 .. $#t]);
            my $key = join(' ', $owner, $ttl, @h);
            $sig{$key}{n}++;
            push @{ $sig{$key}{bytes} }, $sg;
            next;
        }
        my $rd = ($type eq 'DNSKEY' || $type eq 'CDNSKEY' || $type eq 'DS' || $type eq 'CDS') ? join(' ', @t[0 .. 2]) . ' ' . join('', @t[3 .. $#t]) : join(' ', @t);
        $plain{join(' ', $owner, $ttl, $type, $rd)}++;
    }
    close $fh;
    return (\%plain, \%sig);
}

my ($pa, $sa) = load($files[0]);
my ($pb, $sb) = load($files[1]);
my @diff;
for my $k (sort keys %$pa) {
    if (!exists $pb->{$k}) { push @diff, "only in $files[0]: $k" }
    elsif ($pa->{$k} != $pb->{$k}) { push @diff, "$pa->{$k} times in $files[0], $pb->{$k} in $files[1]: $k" }
}
for my $k (sort keys %$pb) { push @diff, "only in $files[1]: $k" unless exists $pa->{$k} }
unless ($nosig) {
    for my $k (sort keys %$sa) {
        if (!exists $sb->{$k}) { push @diff, "RRSIG only in $files[0]: $k" }
        elsif ($sa->{$k}{n} != $sb->{$k}{n}) { push @diff, "RRSIG $sa->{$k}{n} times in $files[0], $sb->{$k}{n} in $files[1]: $k" }
        elsif ($sigbytes && join(' ', sort @{ $sa->{$k}{bytes} }) ne join(' ', sort @{ $sb->{$k}{bytes} })) { push @diff, "RRSIG bytes differ: $k" }
    }
    for my $k (sort keys %$sb) { push @diff, "RRSIG only in $files[1]: $k" unless exists $sa->{$k} }
}
if (@diff) {
    print "$_\n" for @diff[0 .. ($#diff > 39 ? 39 : $#diff)];
    printf "%d differences\n", scalar @diff;
    exit 1;
}
my ($np, $ns) = (0, 0);
$np += $_ for values %$pa;
$ns += $_->{n} for values %$sa;
printf "equal: %d records, %d signatures\n", $np, $ns;
exit 0;
