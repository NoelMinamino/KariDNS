#!/usr/bin/env perl
# ctl_vectors_check.pl - computes tests/vectors/kdctl1.txt and kdctl1_objects.txt (13.5) again from docs/kdctl1-spec.md, without any code of src/ctl/ and src/ctrld/.
#
#   perl tests/ctl_vectors_check.pl [vector file [vector file of the objects]]
#
# Transcripts, HKDF, datagram tags, AES-256-GCM, P-384 (with the leading zero of K_ec, 3.4), the enrollment code and the bulk hashes are computed
# here (Digest::SHA and Math::BigInt from the Perl distribution).  When the openssl command knows ML-KEM-1024 and ML-DSA-87 (3.5 or later) it checks the
# public keys, K_pq and the four signatures; else this part is skipped, and KARIDNS_REQUIRE_MLDSA=1 makes the skip a failure.
# The answers inside src/ctl/ctl_selftest_vec.h are compared as well.
use strict;
use warnings;
use Compress::Zlib ();
use Digest::SHA qw(sha384 hmac_sha384);
use File::Temp qw(tempdir);
use Math::BigInt try => 'GMP';

my $file = shift // 'tests/vectors/kdctl1.txt';
my $objects = shift // 'tests/vectors/kdctl1_objects.txt';
my ($checks, $failed) = (0, 0);
sub is_hex {
    my ($what, $got, $want) = @_;
    $checks++;
    return if unpack('H*', $got) eq unpack('H*', $want);
    $failed++;
    print "FAIL $what\n  computed ", unpack('H*', $got), "\n  file     ", unpack('H*', $want), "\n";
}
sub ok { my ($what, $ok) = @_; $checks++; return if $ok; $failed++; print "FAIL $what\n"; }

# --- the file -----------------------------------------------------------------------------------------------------------------------------------
my (@sections, $cur, $key);
open my $fh, '<', $file or die "$file: $!\n";
while (<$fh>) {
    s/\r?\n\z//;
    next if /^#/ || !length;
    if (/^\[(\S+)\]$/) { push @sections, $cur = { section => $1 }; next }
    if (/^(\w+) =\s*(.*)$/) { $key = $1; $cur->{$key} = $2; next }
    if (/^  ([0-9a-f]+)$/) { $cur->{$key} .= $1; next }
    die "$file:$.: cannot be read\n";
}
close $fh;
for my $s (@sections) { for my $k (keys %$s) { $s->{$k} = pack 'H*', $s->{$k} unless $k =~ /^(section|code_text|name_[ir])$/ } }

# --- HKDF-SHA-384 and KL (3.2) --------------------------------------------------------------------------------------------------------------------
sub extract { my ($salt, $ikm) = @_; return hmac_sha384($ikm, $salt) }
sub expand {
    my ($prk, $info, $len) = @_;
    my ($t, $out) = ('', '');
    for (my $i = 1; length($out) < $len; $i++) { $t = hmac_sha384($t . $info . chr($i), $prk); $out .= $t }
    return substr $out, 0, $len;
}
sub kl { my ($secret, $label, $ctx, $len) = @_; return expand($secret, pack('n C/a* C/a*', $len, "kdctl1 $label", $ctx), $len) }

# --- AES-256-GCM (FIPS 197, SP 800-38D) ---------------------------------------------------------------------------------------------------------------
my @S;
{
    my ($p, $q) = (1, 1);
    do {                                         # q is the inverse of p in GF(2^8)
        $p = ($p ^ ($p << 1) ^ ($p & 0x80 ? 0x11b : 0)) & 0xff;
        $q ^= $q << 1; $q ^= $q << 2; $q ^= $q << 4; $q &= 0xff;
        $q ^= 0x09 if $q & 0x80;
        my $x = $q;
        $x ^= (($q << $_) | ($q >> (8 - $_))) & 0xff for 1 .. 4;
        $S[$p] = $x ^ 0x63;
    } while $p != 1;
    $S[0] = 0x63;
}
sub xt { my $a = shift; return (($a << 1) ^ ($a & 0x80 ? 0x1b : 0)) & 0xff }
sub aes_keys {
    my @w = map { [ unpack 'C4', $_ ] } unpack '(a4)8', shift;
    my $rcon = 1;
    for my $i (8 .. 59) {
        my @t = @{ $w[$i - 1] };
        if ($i % 8 == 0) { @t = map { $S[$_] } @t[1, 2, 3, 0]; $t[0] ^= $rcon; $rcon = xt($rcon) }
        elsif ($i % 8 == 4) { @t = map { $S[$_] } @t }
        push @w, [ map { $w[$i - 8][$_] ^ $t[$_] } 0 .. 3 ];
    }
    return [ map { [ map { @$_ } @w[4 * $_ .. 4 * $_ + 3] ] } 0 .. 14 ];
}
sub aes_block {
    my ($rk, $in) = @_;
    my @s = unpack 'C16', $in;
    $s[$_] ^= $rk->[0][$_] for 0 .. 15;
    for my $r (1 .. 14) {
        @s = map { $S[$s[($_ + 4 * ($_ % 4)) % 16]] } 0 .. 15;      # SubBytes and ShiftRows
        if ($r < 14) {
            for my $c (0, 4, 8, 12) {
                my @a = @s[$c .. $c + 3];
                my $x = $a[0] ^ $a[1] ^ $a[2] ^ $a[3];
                $s[$c + $_] = $a[$_] ^ $x ^ xt($a[$_] ^ $a[($_ + 1) % 4]) for 0 .. 3;
            }
        }
        $s[$_] ^= $rk->[$r][$_] for 0 .. 15;
    }
    return pack 'C16', @s;
}
sub ghash {
    my ($h, $data) = @_;
    my ($h1, $h0) = unpack 'Q>2', $h;
    my ($y1, $y0) = (0, 0);
    for my $b (unpack '(a16)*', $data) {
        my ($x1, $x0) = unpack 'Q>2', $b;
        ($x1, $x0) = ($x1 ^ $y1, $x0 ^ $y0);
        my ($v1, $v0) = ($h1, $h0);
        ($y1, $y0) = (0, 0);
        for my $x ($x1, $x0) {
            for (my $bit = 63; $bit >= 0; $bit--) {
                if (($x >> $bit) & 1) { $y1 ^= $v1; $y0 ^= $v0 }
                my $lsb = $v0 & 1;
                $v0 = ($v0 >> 1) | (($v1 & 1) << 63);
                $v1 >>= 1;
                $v1 ^= 0xe1 << 56 if $lsb;
            }
        }
    }
    return pack 'Q>2', $y1, $y0;
}
sub gcm {                                        # (output, tag of the ciphertext); $c_in: the input is the ciphertext
    my ($key, $iv, $aad, $in, $c_in) = @_;
    my $rk = aes_keys($key);
    my ($out, $ctr) = ('', 1);
    for my $b (unpack '(a16)*', $in) { $out .= $b ^ substr(aes_block($rk, $iv . pack('N', ++$ctr)), 0, length $b) }
    my $c = $c_in ? $in : $out;
    my $pad = sub { my $n = length($_[0]) % 16; return $_[0] . "\0" x ($n ? 16 - $n : 0) };
    my $s = ghash(aes_block($rk, "\0" x 16), $pad->($aad) . $pad->($c) . pack('Q>2', 8 * length $aad, 8 * length $c));
    return ($out, $s ^ aes_block($rk, $iv . pack 'N', 1));
}
sub gcm_open { my ($what, $key, $iv, $aad, $sealed) = @_; my ($p, $t) = gcm($key, $iv, $aad, substr($sealed, 0, -16), 1); is_hex("$what: AEAD tag", $t, substr $sealed, -16); return $p }

# --- P-384 (SP 800-186 3.2.1.4), affine coordinates --------------------------------------------------------------------------------------------------------
my $P = Math::BigInt->from_hex('fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff');
my $B = Math::BigInt->from_hex('b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef');
my $G = "\x04" . pack 'H*', 'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7'
                          . '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f';
sub big { return Math::BigInt->from_hex(unpack 'H*', shift) }
sub fix48 { my $h = shift->to_hex; return pack 'H*', ('0' x (96 - length $h)) . $h }
sub point { my $x = shift; die "not an uncompressed point\n" unless length($x) == 97 && $x =~ /^\x04/; return [ big(substr $x, 1, 48), big(substr $x, 49) ] }
sub on_curve { my ($x, $y) = @{ $_[0] }; return (($y * $y - $x * $x * $x + 3 * $x - $B) % $P)->is_zero }
sub add {
    my ($a, $b) = @_;
    return $b unless $a;
    return $a unless $b;
    my $l;
    if ($a->[0] == $b->[0]) {
        return undef unless $a->[1] == $b->[1];
        $l = (3 * $a->[0] * $a->[0] - 3) * (2 * $a->[1])->bmodinv($P) % $P;
    } else {
        $l = ($b->[1] - $a->[1]) * (($b->[0] - $a->[0]) % $P)->bmodinv($P) % $P;
    }
    my $x = ($l * $l - $a->[0] - $b->[0]) % $P;
    return [ $x, ($l * ($a->[0] - $x) - $a->[1]) % $P ];
}
sub mul { my ($k, $p) = @_; my $r; for my $bit (split //, unpack 'B*', $k) { $r = add($r, $r); $r = add($r, $p) if $bit } return $r }
sub pub { my $p = mul($_[0], point($G)); return "\x04" . fix48($p->[0]) . fix48($p->[1]) }

# --- openssl, for ML-KEM and ML-DSA -----------------------------------------------------------------------------------------------------------------------
my $ossl = $ENV{OPENSSL} // 'openssl';
my $algs = `$ossl list -signature-algorithms 2>&1` . `$ossl list -kem-algorithms 2>&1`;
my $pq = $algs =~ /ML-DSA-87/i && $algs =~ /ML-KEM-1024/i;
my $dir = tempdir(CLEANUP => 1);
sub spew { my ($n, $d) = @_; open my $o, '>:raw', "$dir/$n" or die $!; print $o $d; close $o or die $!; return "$dir/$n" }
sub slurp { my $n = shift; open my $i, '<:raw', "$dir/$n" or return ''; local $/; return scalar <$i> }
sub run_ossl { return system("$ossl @_ > $dir/out 2>&1") == 0 }
sub seed_key {                                   # the raw public key that belongs to a seed
    my ($alg, $seed, $name, $len) = @_;
    ok("$alg from its seed", run_ossl('genpkey', '-algorithm', $alg, '-pkeyopt', 'hexseed:' . unpack('H*', $seed), '-out', "$dir/$name.pem")
        && run_ossl('pkey', '-in', "$dir/$name.pem", '-pubout', '-outform', 'DER', '-out', "$dir/$name.der"));
    return substr slurp("$name.der"), -$len;
}
sub sig_ok {
    my ($what, $key, $m, $ctx, $sig) = @_;
    spew('m', $m);
    spew('s', $sig);
    my @v = ('pkeyutl', '-verify', '-rawin', '-inkey', "$dir/$key.pem", '-in', "$dir/m", '-sigfile', "$dir/s");
    ok("$what: signature", run_ossl(@v, '-pkeyopt', "'context-string:$ctx'"));
    ok("$what: signature with another context", !run_ossl(@v, '-pkeyopt', "'context-string:${ctx}x'"));
}

# --- one handshake or enrollment ------------------------------------------------------------------------------------------------------------------------------
my %exp;
sub b32 { my %a; my @c = ('A' .. 'Z', 2 .. 7); return join '', map { $c[oct "0b$_"] } unpack '(a5)*', unpack 'B*', shift }
sub hdr { my ($type, $s, $loc) = @_; return pack('C4 n', $type, 1, 1, ($type > 3 ? 8 : 6), length $s->{$type == 1 || $type == 4 ? 'msg1_body' : 'msg2_body'}) . $s->{timestamp} . $loc . $s->{hs_id} }
sub tags {
    my ($what, $s, $m, $type, $loc, $ftk) = @_;
    my @frag = unpack '(a1136)*', $s->{"${m}_body"};
    for my $i (0 .. $#frag) {
        my $d = pack('C6 n', $type, 1, 1, $i, scalar(@frag), 0, length $s->{"${m}_body"}) . $s->{timestamp} . $loc . $s->{hs_id} . $frag[$i];
        is_hex("$what: tag of $m fragment $i", substr(hmac_sha384($d, $ftk), 0, 16), $s->{"${m}_tag$i"});
    }
}
sub vector {
    my ($s, $en) = @_;
    my $w = $s->{section};
    my ($t1, $t2) = $en ? (4, 5) : (1, 2);
    my $proto = sha384('KariDNS-CTRL/1 ' . ($en ? 'EN' : 'HS') . ' ML-KEM-1024+P-384 ML-DSA-87 AES-256-GCM SHA-384');
    my ($b1, $b2) = @$s{qw(msg1_body msg2_body)};
    ok("$w: lengths", length($b1) == ($en ? 9088 : 6816) && length($b2) == ($en ? 9012 : 6340));
    my ($hi, $hr) = (sha384($s->{pk_i}), sha384($s->{pk_r}));
    my ($loc, $salt, $prk_e) = ($s->{locator}, $proto);
    my ($sig_i, $th1, $ft);
    if ($en) {
        $prk_e = extract($proto, $s->{code_secret});
        is_hex("$w: PRK_E", $prk_e, $s->{prk_e});
        is_hex("$w: eid", $loc = kl($prk_e, 'enroll id', '', 16), $s->{eid});
        is_hex("$w: en_salt", $salt = kl($prk_e, 'en salt', '', 48), $s->{en_salt});
        my $raw = "\x01" . $s->{code_secret} . substr($hr, 0, 16);
        ok("$w: code", join(' ', unpack '(a8)*', b32($raw . substr(sha384($raw), 0, 3))) eq $s->{code_text});
        my $h = hdr($t1, $s, $loc);
        my $ctx = sha384($h . substr $b1, 0, 1665);
        is_hex("$w: en1_key", my $k = kl($prk_e, 'en1 key', $ctx, 32), $s->{key1});
        is_hex("$w: en1_iv", my $iv = kl($prk_e, 'en1 iv', $ctx, 12), $s->{iv1});
        my $p = gcm_open("$w: sealed_E1", $k, $iv, $h, substr $b1, 1665, 7331);
        is_hex("$w: pk_I in EN1", substr($p, 32, 2592), $s->{pk_i});
        is_hex("$w: name_I in EN1", substr($p, 2624, 64), $s->{name_i} . "\0" x (64 - length $s->{name_i}));
        ok("$w: padding", substr($b1, 8996) eq "\0" x 92);
        $th1 = sha384($proto . $h . substr($hr, 0, 16) . substr($b1, 0, 1665) . substr($p, 0, 2688));
        $sig_i = substr $p, 2688;
        $ft = $prk_e;
    } else {
        ok("$w: padding", substr($b1, 6324) eq "\0" x 492);
        $th1 = sha384($proto . hdr($t1, $s, $loc) . $hi . $hr . substr $b1, 0, 1697);
        $sig_i = substr $b1, 1697, 4627;
        $ft = extract('KDCTL-v1 frag', $hr . $hi);
    }
    my $e = $en ? 'e' : 'th';
    is_hex("$w: ${e}1", $th1, $s->{"${e}1"});
    tags($w, $s, 'msg1', $t1, $loc, kl($ft, 'frag i2r', $loc, 48));
    tags($w, $s, 'msg2', $t2, $loc, kl($ft, 'frag r2i', $loc, 48));
    is_hex("$w: x_I", pub($s->{ec_i}), substr $b1, 1568, 97);
    my $xr = point(substr $b2, 1568, 97);
    ok("$w: x_R is on the curve", on_curve($xr));
    is_hex("$w: K_ec", fix48(mul($s->{ec_i}, $xr)->[0]), $s->{k_ec});
    my $h2 = hdr($t2, $s, $loc);
    my $th2 = sha384($th1 . $sig_i . $h2 . substr $b2, 0, 1665);
    is_hex("$w: ${e}2", $th2, $s->{"${e}2"});
    my $prk = extract($salt, $s->{k_pq} . $s->{k_ec});
    is_hex("$w: PRK", $prk, $s->{prk});
    my $l = $en ? 'en2' : 'hs2';
    is_hex("$w: ${l}_key", my $k2 = kl($prk, "$l key", $th2, 32), $s->{key2});
    is_hex("$w: ${l}_iv", my $iv2 = kl($prk, "$l iv", $th2, 12), $s->{iv2});
    my $p = gcm_open("$w: sealed answer", $k2, $iv2, $h2, substr $b2, 1665);
    my $sig_r = substr $p, -4627;
    if ($en) {
        is_hex("$w: locator in EN2", substr($p, 32, 16), $s->{locator});
        is_hex("$w: pk_R in EN2", substr($p, 48, 2592), $s->{pk_r});
        is_hex("$w: name_R in EN2", substr($p, 2640, 64), $s->{name_r} . "\0" x (64 - length $s->{name_r}));
    }
    my $th3 = sha384($th2 . substr $p, 0, -4627);
    is_hex("$w: ${e}3", $th3, $s->{"${e}3"});
    my $th4 = sha384($th2 . substr $b2, 1665);
    is_hex("$w: ${e}4", $th4, $s->{"${e}4"});
    for my $d (qw(i2r r2i)) {
        my $x = kl($prk, $d, $th4, 48);
        is_hex("$w: $d key", kl($x, 'key', '', 32), $s->{"${d}_key"});
        is_hex("$w: $d iv", kl($x, 'iv', '', 12), $s->{"${d}_iv"});
    }
    is_hex("$w: EXP", $exp{$w} = kl($prk, 'export', $th4, 48), $s->{exp});
    my $d = $s->{data};
    is_hex("$w: DATA header", substr($d, 0, 16), "\x03\x01\0\0" . substr($p, 0, 4) . pack 'Q>', 0x010203);       # the receiver's index from params_R
    my $nonce = $s->{i2r_iv} ^ ("\0" x 4 . substr $d, 8, 8);
    is_hex("$w: DATA is a PING", gcm_open("$w: DATA", $s->{i2r_key}, $nonce, substr($d, 0, 16), substr $d, 16), "\x01\0\0\0");
    unless ($en) {
        is_hex("$w: rotation of a peer key", sha384($s->{exp} . "\x01" . $hi . $hr . $hr), $s->{rot_m_peer});
        is_hex("$w: rotation of a server key", sha384($s->{exp} . "\x02" . $hr . $hi . $hi), $s->{rot_m_server});
    }
    return unless $pq;
    is_hex("$w: pk_I", seed_key('ML-DSA-87', $s->{sig_seed_i}, 'i', 2592), $s->{pk_i});
    is_hex("$w: pk_R", seed_key('ML-DSA-87', $s->{sig_seed_r}, 'r', 2592), $s->{pk_r});
    is_hex("$w: ek_I", seed_key('ML-KEM-1024', $s->{kem_seed}, 'k', 1568), substr $b1, 0, 1568);
    spew('ct', substr $b2, 0, 1568);
    ok("$w: decapsulation", run_ossl('pkeyutl', '-decap', '-inkey', "$dir/k.pem", '-in', "$dir/ct", '-secret', "$dir/ss"));
    is_hex("$w: K_pq", slurp('ss'), $s->{k_pq});
    sig_ok("$w: sig_I", 'i', $th1, $en ? 'KDCTL-v1 EN1' : 'KDCTL-v1 HS1', $sig_i);
    sig_ok("$w: sig_R", 'r', $th3, $en ? 'KDCTL-v1 EN2' : 'KDCTL-v1 HS2', $sig_r);
}

my %n;
for my $s (@sections) {
    my $w = $s->{section};
    $n{$w}++;
    if ($w eq 'handshake' || $w eq 'enrollment') {
        vector($s, $w eq 'enrollment');
    } elsif ($w eq 'p384') {
        is_hex('p384: pub', pub($s->{priv}), $s->{pub});
        is_hex('p384: peer_pub', pub($s->{peer_priv}), $s->{peer_pub});
        is_hex('p384: K_ec', fix48(mul($s->{priv}, point($s->{peer_pub}))->[0]), $s->{k_ec});
        is_hex('p384: PRK', extract(sha384('KariDNS-CTRL/1 HS ML-KEM-1024+P-384 ML-DSA-87 AES-256-GCM SHA-384'), $s->{k_pq} . $s->{k_ec}), $s->{prk});
        $n{zero}++ if $s->{k_ec} =~ /^\0/;
    } elsif ($w eq 'bulk') {
        my $o = join '', map { chr((7 * $_ + int($_ / 256)) % 256) } 0 .. 39999;
        my @h = map { sha384('KDCTL-v1 chunk' . pack('Q>', $_) . substr $o, 16384 * $_, 16384) } 0 .. 2;
        is_hex('bulk: chunk 2', $h[2], $s->{chunk2_hash});
        is_hex('bulk: object', sha384($o), $s->{object_hash});
        is_hex('bulk: root', sha384('KDCTL-v1 root' . join '', @h), $s->{chunk_root});
    } else { die "unknown section $w\n" }
}
ok('every section is there', $n{handshake} && $n{enrollment} && $n{p384} && $n{zero} && $n{bulk});

# the objects of a feed (13.5)
{
    open my $o, '<', $objects or die "$objects: $!\n";
    my ($in, $made, %v, %seen) = ('', '');
    my $zone_end = '';
    while (<$o>) {
        s/\r?\n$//;
        next if /^#/ || $_ eq '';
        if (/^\[(\w+)\]$/) { $in = $1; %v = (); $made = $zone_end = ''; next; }
        my ($k, @f) = split / (?:= )?/;
        if ($k eq 'zone') {
            $made .= $zone_end . pack('H*', $f[0]) . "\0" x 4;
            $v{size} = 0;
            $v{of} = $f[1];
        } elsif ($k eq 'piece') {
            my $p = pack 'H*', $f[0];
            $made .= pack('N', length $p) . $p;
            $v{size} += length $p;
            $zone_end = pack('N', 0) . ($v{of} eq 'broken' ? "\1\0\0\0" . "\0" x 56 : "\0" x 4 . pack('Q>', $v{size}) . pack('H*', $v{of}));
        } elsif ($k eq 'content') {
            $v{content} = pack 'H*', $f[0];
            is_hex("objects: the content of the $in", $made . $zone_end, $v{content}) if $in eq 'batch';
        } elsif ($k eq 'id') {
            is_hex("objects: the id of the $in", sha384(($in eq 'bucket' ? 'KRM1 bucket' : '') . $v{content}), pack 'H*', $f[0]);
        } elsif ($k eq 'object') {
            my $x = pack 'H*', $f[0];
            is_hex("objects: the head of the $in", substr($x, 0, 8), 'KRO1' . ($in eq 'batch' ? "\0\3\1\0" : "\0\2\0\0"));
            is_hex("objects: what is in the $in", ($in eq 'batch' ? Compress::Zlib::uncompress(substr $x, 8) : substr $x, 8) // '', $v{content});
            $seen{$in} = 1;
        } else { die "$objects:$.: not understood\n" }
    }
    ok('objects: a batch and a bucket', $seen{batch} && $seen{bucket});
}

# the self-test of the program (14.8) uses the same two handshakes
(my $vec = $0) =~ s{[^/\\]*$}{../src/ctl/ctl_selftest_vec.h};
if (open my $v, '<', $vec) {
    local $/;
    my $t = <$v>;
    my %k;
    while ($t =~ /const uint8_t (\w+)\[\d+\] = \{(.*?)\}/gs) { my ($name, $h) = ($1, $2); $k{$name} = pack 'C*', map { hex } $h =~ /0x([0-9a-f]{2})/g }
    is_hex('self-test: EXP of the handshake', $exp{handshake}, $k{KAT_VEC1_HS_EXP});
    is_hex('self-test: EXP of the enrollment', $exp{enrollment}, $k{KAT_VEC1_EN_EXP});
    is_hex('self-test: HKDF', kl(extract('KDCTL-v1 frag', 'abc'), 'i2r', 'abc', 48), $k{KAT_HKDF384});
    is_hex('self-test: SHA-384', sha384('abc'), $k{KAT_SHA384_ABC});
    is_hex('self-test: HMAC', hmac_sha384('Hi There', "\x0b" x 20), $k{KAT_HMAC384});
    is_hex('self-test: GCM', join('', gcm("\0" x 32, "\0" x 12, '', "\0" x 16)), $k{KAT_GCM});
    is_hex('self-test: P-384', fix48(mul($k{KAT_P384_I}, point($k{KAT_P384_GR}))->[0]), $k{KAT_P384_SHARED});
    is_hex('self-test: P-384, leading zero', fix48(mul($k{KAT_P384_Z_I}, point($k{KAT_P384_Z_GR}))->[0]), $k{KAT_P384_Z_SHARED});
    my ($x, $y) = @{ point($k{KAT_P384_OVER_P}) };
    ok('self-test: a coordinate above p, of a point on the curve', $x >= $P && on_curve([ $x - $P, $y ]));
} else { ok("$vec can be read", 0) }

unless ($pq) {
    print "SKIP (part): the openssl command has no ML-KEM-1024 / ML-DSA-87; keys, K_pq and signatures were not checked\n";
    $failed++ if $ENV{KARIDNS_REQUIRE_MLDSA};
}
print $failed ? "FAIL: $failed of $checks checks\n" : "PASS: ctl_vectors_check ($checks checks" . ($pq ? '' : ', without ML-KEM and ML-DSA') . ")\n";
exit($failed ? 1 : 0);
