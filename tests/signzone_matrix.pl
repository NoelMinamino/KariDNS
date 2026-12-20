#!/usr/bin/perl
# tests/signzone_matrix.pl - which keys signed which RRsets of a signed zone file (one record per line, absolute names: what dnssec-signzone -O full and
# karidns-signzone -O full write): prints "owner TYPE: tag tag ..." (the key tags of the RRSIGs, sorted), one line per RRset that has signatures.
# Used by tests/run_signzone_bind_oracle_test.sh to compare the signing roles of BIND and karidns-signzone.
use strict;
use warnings;
my %m;
for my $path (@ARGV) {
    open(my $fh, '<', $path) or die "$path: $!\n";
    while (my $l = <$fh>) {
        next if $l =~ /^\s*;/;
        my @t = split ' ', $l;
        my ($i) = grep { uc($t[$_]) eq 'RRSIG' } 0 .. $#t;
        next unless defined $i && $i >= 1 && $#t >= $i + 7;
        push @{ $m{ lc($t[0]) . ' ' . uc($t[$i + 1]) } }, $t[$i + 7];       # RRSIG covered alg labels ttl exp inc tag signer sig
    }
    close $fh;
}
print "$_: ", join(' ', sort { $a <=> $b } @{ $m{$_} }), "\n" for sort keys %m;
