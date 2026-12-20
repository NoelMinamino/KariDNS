#!/usr/bin/perl
# tests/signzone_matrix.pl - which keys signed which RRsets of a signed zone file (what dnssec-signzone and karidns-signzone write, in any of their styles):
# prints "owner TYPE: tag tag ..." (the key tags of the RRSIGs, sorted), one line per RRset that has signatures.
# Used by tests/run_signzone_bind_oracle_test.sh to compare the signing roles of BIND and karidns-signzone.
use strict;
use warnings;
use FindBin ();
require "$FindBin::Bin/signzone_flat.pl";
my %m;
for my $path (@ARGV) {
    open(my $fh, '<', $path) or die "$path: $!\n";
    my $text = do { local $/; <$fh> };
    close $fh;
    for my $l (flatten($text)) {
        my @t = split ' ', $l;                                                  # owner ttl IN RRSIG covered alg labels ttl exp inc tag signer sig
        next unless $t[3] eq 'RRSIG' && $#t >= 11;
        push @{ $m{ $t[0] . ' ' . uc($t[4]) } }, $t[10];
    }
}
print "$_: ", join(' ', sort { $a <=> $b } @{ $m{$_} }), "\n" for sort keys %m;
