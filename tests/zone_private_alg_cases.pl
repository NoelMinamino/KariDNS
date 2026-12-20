#!/usr/bin/perl
# zone_private_alg_cases.pl DIR: one zone file per case in DIR and DIR/MANIFEST ("<case> OK|ERR" per line).
#
# The key area of KEY / DNSKEY / CDNSKEY / RKEY and the signature area of RRSIG / SIG for the private algorithms (RFC 4034
# appendix A.1.1: 253 starts with an uncompressed domain name, 254 with a length octet and a BER encoded OID of that length),
# in the text form (_t) and as RFC 3597 "\#" (_g), and the other rules of BIND 9.20's decoders (key_25.c, rrsig_46.c, sig_24.c,
# rdata.c check_private()).  The verdicts are those of named-checkzone 9.20.31 (BIND 9.20.30 rdata code) for the same zones:
# the areas in %OK are taken, every other one is refused.  Used by run_zone_private_alg_test.sh.
use strict;
use warnings;
use MIME::Base64;

my $dir = shift or die "usage: $0 DIR\n";
-d $dir or mkdir $dir or die "$dir: $!\n";
my $G = chr(92) . '#';

my @dns = (
    [d_root     => "00"],
    [d_name_dat => "076578616d706c65000102"],
    [d_unterm   => "076578616d706c65"],
    [d_ptr      => "c00c"],
    [d_ptr0     => "c000"],
    [d_badlbl   => "40"],
    [d_lbl80    => "80"],
    [d_toolong  => ("3f" . ("61" x 63)) x 4 . "00"],
    [d_max255   => ("3f" . ("61" x 63)) x 3 . "3d" . ("61" x 61) . "00" . "01"],
    [d_overrun  => "05616263"],
);
my @oid = (
    [o_len0      => "00"],
    [o_ok        => "0506032a8648"],
    [o_ok_key    => "0506032a8648abcd"],
    [o_lenbig    => "0606032a864800"],
    [o_msb       => "0506032a8680"],
    [o_lead80    => "040602802a"],
    [o_tag5      => "03050100"],
    [o_constr    => "0526032a8648"],
    [o_appcls    => "0546032a8648"],
    [o_hightag   => "061f06032a8648"],
    [o_hightag80 => "071f8006032a8648"],
    [o_longlen   => "060681032a8648"],
    [o_longlen0  => "07068200032a8648"],
    [o_indef     => "0506802a8648"],
    [o_indefc    => "0726802a86480000"],
    [o_short     => "0906032a8648"],
    [o_empty     => "020600"],
    [o_lenonly   => "01"],
    [o_tagonly   => "0106"],
    [o_inner80   => "050603818048"],
    [o_inner80b  => "0506032a8000"],
);
my %OK = map { $_ => 1 } qw(d_root d_name_dat d_max255 o_ok o_ok_key o_constr o_appcls o_hightag o_hightag80 o_longlen o_longlen0 o_inner80);

my $head = "\$ORIGIN example.\n\@ 3600 IN SOA ns.example. h.example. 1 3600 600 86400 300\n\@ 3600 IN NS ns.example.\nns 3600 IN A 192.0.2.1\n";
open my $man, '>', "$dir/MANIFEST" or die "$dir/MANIFEST: $!\n";
sub zone {
    my ($name, $ok, $rr) = @_;
    open my $f, '>', "$dir/$name.zone" or die "$dir/$name.zone: $!\n";
    print $f $head, $rr, "\n";
    close $f;
    print $man "$name ", ($ok ? "OK" : "ERR"), "\n";
}
my $SIGF = "TXT %d 2 3600 20300101000000 20200101000000 1 example.";
my $sigwire = sub { my ($alg, $hex) = @_; sprintf("0010%02x0200000e107259f0005e0be1000001076578616d706c6500%s", $alg, $hex) };
for my $set ([253, \@dns], [254, \@oid]) {
    my ($alg, $list) = @$set;
    for my $c (@$list) {
        my ($n, $hex) = @$c;
        my $bin = pack('H*', $hex);
        my $b64 = encode_base64($bin, '');
        my $len = length $bin;
        my $ok = $OK{$n};
        zone("dnskey_${n}_t", $ok, "\@ 3600 IN DNSKEY 256 3 $alg $b64");
        zone("dnskey_${n}_g", $ok, sprintf("\@ 3600 IN DNSKEY %s %d 010003%02x %s", $G, $len + 4, $alg, $hex));
        # (with the DNSKEY it stands for: named-checkzone checks the CDNSKEY RRset against the DNSKEY RRset)
        zone("cdnskey_${n}_t", $ok, "\@ 3600 IN DNSKEY 256 3 $alg $b64\n\@ 3600 IN CDNSKEY 256 3 $alg $b64");
        zone("key_${n}_t", $ok, "x 3600 IN KEY 256 3 $alg $b64");
        zone("rkey_${n}_t", $ok, "x 3600 IN RKEY 0 3 $alg $b64");
        zone("rrsig_${n}_t", $ok, "x 3600 IN TXT \"a\"\nx 3600 IN RRSIG " . sprintf($SIGF, $alg) . " $b64");
        zone("rrsig_${n}_g", $ok, sprintf("x 3600 IN TXT \"a\"\nx 3600 IN RRSIG %s %d %s", $G, 27 + $len, $sigwire->($alg, $hex)));
        zone("sig_${n}_t", $ok, "x 3600 IN SIG " . sprintf($SIGF, $alg) . " $b64");
    }
}
# KEY of the no-key flags (RFC 2535 3.1.2): no key area, so no private check; a key after it is extra data
zone("key_nokey_253", 1, "x 3600 IN KEY 49408 3 253");
zone("key_nokey_253_data_g", 0, "x 3600 IN KEY $G 6 c10003fd0102");
zone("key_nokey_253_data_t", 0, "x 3600 IN KEY 49408 3 253 AQI=");
# no key / no signature: unexpected end of input (KEY, DNSKEY, CDNSKEY, SIG), FORMERR (RRSIG)
zone("dnskey_empty_g", 0, "\@ 3600 IN DNSKEY $G 4 0100030d");
zone("dnskey_empty253_g", 0, "\@ 3600 IN DNSKEY $G 4 010003fd");
zone("dnskey_nokey_t", 0, "\@ 3600 IN DNSKEY 256 3 13");
zone("key_empty_g", 0, "x 3600 IN KEY $G 4 0100030d");
zone("rrsig_empty_g", 0, "x 3600 IN TXT \"a\"\nx 3600 IN RRSIG $G 27 " . $sigwire->(13, ""));
zone("sig_empty_g", 0, "x 3600 IN SIG $G 27 " . $sigwire->(13, ""));
# RKEY: the flags field is 0 (FORMERR)
zone("rkey_flags_t", 0, "x 3600 IN RKEY 256 3 8 AQI=");
zone("rkey_ok_t", 1, "x 3600 IN RKEY 0 3 8 AQI=");
# the digest of a DS is no key: BIND checks no private algorithm there (ds_43.c)
zone("ds_253", 1, "x 3600 IN NS ns.example.\nx 3600 IN DS 1 253 2 " . ("ab" x 32));
zone("ds_254", 1, "x 3600 IN NS ns.example.\nx 3600 IN DS 1 254 2 " . ("ab" x 32));
close $man;
