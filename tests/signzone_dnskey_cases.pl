#!/usr/bin/perl
# tests/signzone_dnskey_cases.pl - the DNSKEYs of tests/run_signzone_dnskey_bind_test.sh: keys that BIND 9.20 cannot read, keys at the edges of what it reads, keys it skips.
#
#   perl tests/signzone_dnskey_cases.pl cases                  lines "NAME FLAGS PROTOCOL ALGORITHM BASE64 [NAME2 FLAGS2 PROTOCOL2 ALGORITHM2 BASE64-2]"
#   perl tests/signzone_dnskey_cases.pl mutants DIR CASEFILE   DIR has two Ed25519 keys (Kexample.com.+015+*) and base.out (the zone dnssec-signzone -O full signed with them);
#                                                              writes DIR/v.NAME: base.out with the DNSKEY(s) of the case added and the DNSKEY RRset signed again with both
#                                                              keys (tests/signzone_mutant.pm: openssl, no BIND and no KariDNS code)
#
# The key fields (RFC 4034 section 2.1): RSA as RFC 3110 section 2 (exponent length, exponent, modulus), ECDSA x | y (RFC 6605 section 4), EdDSA the raw key (RFC 8080 section 3).
# What BIND does with each (lib/dns/opensslrsa_link.c and the others: "out of range", "public key is invalid", "crypto failure") is measured, not written here.
use strict;
use warnings;
use FindBin;
use MIME::Base64 qw(encode_base64);
use lib $FindBin::Bin;

sub rsa { my ($e, $mlen, $first) = @_; my $m = "\xC5" x $mlen; substr($m, 0, 1) = $first if $mlen; return $e . $m }
my $E = "\x03\x01\x00\x01";
my @C = (
    # RSA (RFC 3110 section 2) that BIND does not read
    [rsa3000          => 256, 3, 8,  rsa($E, 2996, "\xC5")],                     # 3000 octets: a modulus field of more than 512 octets
    [rsa4097          => 256, 3, 8,  rsa($E, 513, "\x01")],                      # 4097 bits
    [rsa_e0           => 256, 3, 8,  "\x00"],                                    # the 3-octet length form, cut short
    [rsa_elong_nomod  => 256, 3, 8,  "\x00\x00\x03\x01\x00\x01"],                # no modulus
    [rsa_elen_over    => 256, 3, 8,  "\x10\x01\x00\x01"],                        # an exponent longer than the field
    [rsa_1oct         => 256, 3, 8,  "\x01"],
    [rsa_e6           => 256, 3, 8,  rsa("\x06\x01\x00\x00\x00\x00\x01", 64, "\xC1")],     # an exponent of 6 octets
    [rsa_e_even       => 256, 3, 8,  rsa("\x01\x02", 64, "\xC1")],
    [rsa_e1           => 256, 3, 8,  rsa("\x01\x01", 64, "\xC1")],
    [rsa511           => 256, 3, 8,  rsa($E, 64, "\x7F")],
    [rsasha1_big      => 256, 3, 5,  rsa($E, 600, "\xC1")],
    [nsec3rsa_nomod   => 256, 3, 7,  $E],
    [rsasha512_nomod  => 256, 3, 10, $E],
    # RSA that BIND reads: 512 and 4096 bits, an exponent of 2^32 + 1, leading zero octets
    [rsa4096          => 256, 3, 8,  rsa($E, 512, "\xC5")],
    [rsa512           => 256, 3, 8,  rsa($E, 64, "\x80")],
    [rsa_e5max        => 256, 3, 8,  rsa("\x05\x01\x00\x00\x00\x01", 64, "\xC1")],
    [rsa_lead0        => 256, 3, 8,  rsa("\x04\x00\x01\x00\x01", 65, "\x00") ],
    # ECDSA (RFC 6605 section 4) and EdDSA (RFC 8080 section 3)
    [ecdsa256_63      => 256, 3, 13, "\x07" x 63],
    [ecdsa256_off     => 256, 3, 13, "\x01" x 64],                               # not a point of P-256
    [ecdsa384_97      => 256, 3, 14, "\x07" x 97],
    [ed25519_33       => 256, 3, 15, "\x07" x 33],
    [ed448_56         => 256, 3, 16, "\x07" x 56],
    # algorithms BIND does not read (skipped), and those without an NSEC3 form (RFC 5155 section 2)
    [mldsa_10         => 256, 3, 18, "\x07" x 10],
    [unk200           => 256, 3, 200, "\x07" x 20],
    # the private algorithms (RFC 4034 appendix A.1.1): the comment of -O text names the algorithm by the name / the OID at the start of the key
    [priv253          => 256, 3, 253, "\x07example\x00\x01\x02"],
    [priv253_esc      => 257, 3, 253, "\x03a.b\x02\x01\xff\x00\x01\x02"],
    [priv254          => 256, 3, 254, "\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x01\x02"],
    [priv254_num      => 256, 3, 254, "\x0b\x06\x09\x2b\x06\x01\x04\x01\x86\x8d\x1f\x01\x01\x02"],
    [rsamd5           => 256, 3, 1,  rsa($E, 64, "\xC1")],
    [dsa              => 256, 3, 3,  "\x07" x 41],
    [rsasha1_ok       => 256, 3, 5,  rsa($E, 64, "\xC1")],
    # the flags and the protocol do not matter; a revoked or SEP key comes after the others in the RRset (the warnings of the keys before it)
    [rsa3000_f0       => 0,   3, 8,  rsa($E, 2996, "\xC5")],
    [rsa3000_p2       => 256, 2, 8,  rsa($E, 2996, "\xC5")],
    [rsa3000_ksk      => 257, 3, 8,  rsa($E, 2996, "\xC5")],
    [rsa3000_rev      => 385, 3, 8,  rsa($E, 2996, "\xC5")],
    [ecdsa_65_f0      => 0,   3, 13, "\x07" x 65],
);
# two keys that BIND cannot read: the first of the canonical order (RFC 4034 section 6.3) is the one reported, not the first of the zone text
my @TWO = ([two_order => [256, 3, 13, "\x07" x 63], [256, 3, 8, $E]]);

my $cmd = shift // '';
if ($cmd eq 'cases') {
    print join(' ', $_->[0], @$_[1 .. 3], encode_base64($_->[4], '')), "\n" for @C;
    for my $t (@TWO) { print join(' ', $t->[0], map { (@$_[0 .. 2], encode_base64($_->[3], '')) } @$t[1, 2]), "\n" }
    exit 0;
}
die "usage: $0 cases | mutants DIR CASEFILE\n" unless $cmd eq 'mutants' && @ARGV == 2;
require signzone_mutant;
signzone_mutant->import(qw(read_zone write_zone load_key resign));
my ($dir, $cases) = @ARGV;
my @keys = map { signzone_mutant::load_key(s/\.key$//r, $dir) } sort glob("$dir/Kexample.com.+015+*.key");
die "no keys in $dir\n" unless @keys == 2;
my $l0 = signzone_mutant::read_zone("$dir/base.out");
my ($sig) = grep { $_->{t} eq 'RRSIG' && $_->{d} =~ /^SOA / } @$l0;
my ($exp, $inc) = (split / /, $sig->{d})[4, 5];
open my $c, '<', $cases or die "$cases: $!";
while (<$c>) {
    chomp;
    my ($n, @f) = split / /;
    my $l = signzone_mutant::read_zone("$dir/base.out");
    my ($dk) = grep { $_->{t} eq 'DNSKEY' } @$l;
    while (@f >= 4) { my ($fl, $p, $a, $b) = splice @f, 0, 4; push @$l, { o => 'example.com.', ttl => $dk->{ttl}, t => 'DNSKEY', d => "$fl $p $a $b" } }
    signzone_mutant::resign($l, 'example.com.', 'DNSKEY', \@keys, $inc, $exp, $dir, 'example.com.');
    signzone_mutant::write_zone("$dir/v.$n", $l);
}
