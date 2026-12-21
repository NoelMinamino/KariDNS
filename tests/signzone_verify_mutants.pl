#!/usr/bin/perl
# tests/signzone_verify_mutants.pl - the verifier of karidns-signzone against BIND's dnssec-verify on mutants of a signed zone
# (the oracle step of tests/run_signzone_verify_bind_test.sh).
#
#   perl tests/signzone_verify_mutants.pl DIR KARIDNS-SIGNZONE INCEPTION EXPIRATION NOW
#
# DIR has the zone's two keys (Kexample.com.+015+*: a key-signing key and a zone-signing key) and the zone signed by BIND three ways: base.nsec.out,
# base.nsec3.out, base.optout.out.  Each mutant changes records of one of them and signs again what it changed (tests/signzone_mutant.pm), so the
# signatures are good and the one thing that is wrong is the one the mutant is about.  The verdict of `dnssec-verify` (exit status) is the verdict of
# `karidns-signzone verify` without options: the default of the tool is BIND's.  A mutant marked `strict` is accepted by BIND; `verify --strict` (the checks
# of the RFCs that BIND does not make) must refuse it, and it must not refuse the others.
use strict;
use warnings;
use FindBin;
use MIME::Base64 qw(encode_base64);
use lib $FindBin::Bin;
use signzone_mutant qw(read_zone write_zone load_key variant resign find);

my ($dir, $sz, $inc, $exp, $now) = @ARGV;
die "usage: $0 DIR KARIDNS-SIGNZONE INCEPTION EXPIRATION NOW\n" unless defined $now;
my $A = 'example.com.';
my @keys = map { s/\.key$//r } sort glob("$dir/Kexample.com.+015+*.key");
@keys = map { load_key($_, $dir) } @keys;
my ($ksk) = grep { $_->{flags} == 257 } @keys;
my ($zsk) = grep { $_->{flags} == 256 } @keys;
die "the keys of $dir are not a KSK and a ZSK\n" unless $ksk && $zsk;

my @M;
sub mut { my ($name, $base, $strict, $code) = @_; push @M, { name => $name, base => $base, strict => $strict, code => $code } }
sub nsec3s { my ($l) = @_; return grep { $_->{t} eq 'NSEC3' } @$l }
sub apex3 { my ($l) = @_; my ($n) = grep { $_->{t} eq 'NSEC3' && $_->{d} =~ /NSEC3PARAM/ } @$l; return $n }
sub setflag { my ($n, $v) = @_; my @f = split / /, $n->{d}; $f[1] = $v; $n->{d} = join ' ', @f; return [$n->{o}, 'NSEC3'] }
sub sigcopy {
    my ($l, $from, $ft, $o, $cov, $lab) = @_;
    my ($s) = grep { $_->{o} eq $from && $_->{t} eq 'RRSIG' && $_->{d} =~ /^$ft / } @$l;
    my %n = %$s;
    $n{o} = $o;
    my @f = split / /, $n{d};
    $f[0] = $cov;
    $f[2] = $lab;
    $n{d} = join ' ', @f;
    return \%n;
}
sub soa_serial { my ($l) = @_; my ($s) = find($l, $A, 'SOA'); my ($ser) = $s->{d} =~ /(\d+) \d+ \d+ \d+ \d+$/; return $ser }
# a type the apex gets: the apex NSEC says so
sub apex_type { my ($l, $t) = @_; for my $n (grep { $_->{t} eq 'NSEC' && $_->{o} eq $A } @$l) { $n->{d} =~ s/ RRSIG NSEC/ RRSIG NSEC $t/ unless $n->{d} =~ / $t(?: |$)/ } return [$A, 'NSEC'] }

# --- agreement with BIND on what is wrong with the chain (strict 0: both refuse, or both accept)
mut('sanity-nsec', 'nsec', 0, sub { [] });
mut('sanity-nsec3', 'nsec3', 0, sub { [] });
mut('sanity-optout', 'optout', 0, sub { [] });
mut('nsec-duplicate-rr', 'nsec', 0, sub { my $l = shift; my ($n) = find($l, 'mail.example.com.', 'NSEC'); push @$l, { %$n, d => 'zzz.example.com. A AAAA RRSIG NSEC' }; [['mail.example.com.', 'NSEC']] });
mut('nsec-next-wrong', 'nsec', 0, sub { my $l = shift; my ($n) = find($l, 'mail.example.com.', 'NSEC'); $n->{d} =~ s/^(\S+)/zzz.example.com./; [['mail.example.com.', 'NSEC']] });
mut('nsec-bitmap-extra', 'nsec', 0, sub { my $l = shift; my ($n) = find($l, 'mail.example.com.', 'NSEC'); $n->{d} =~ s/ A / A TXT /; [['mail.example.com.', 'NSEC']] });
mut('nsec-bitmap-no-rrsig', 'nsec', 0, sub { my $l = shift; my ($n) = find($l, 'mail.example.com.', 'NSEC'); $n->{d} =~ s/ RRSIG//; [['mail.example.com.', 'NSEC']] });
mut('nsec-at-ent', 'nsec', 0, sub { my $l = shift; push @$l, { o => 'b.c.example.com.', ttl => 300, t => 'NSEC', d => 'a.b.c.example.com. RRSIG NSEC' }; [['b.c.example.com.', 'NSEC']] });
mut('nsec-at-glue', 'nsec', 0, sub { my $l = shift; push @$l, { o => 'ns.insec.example.com.', ttl => 300, t => 'NSEC', d => 'deep.insec.example.com. A RRSIG NSEC' }; [['ns.insec.example.com.', 'NSEC']] });
mut('nsec-deleg-bitmap-extra', 'nsec', 0, sub { my $l = shift; my ($n) = find($l, 'sec.example.com.', 'NSEC'); $n->{d} =~ s/ NS / NS A /; [['sec.example.com.', 'NSEC']] });
mut('nsec-last-not-wrapping', 'nsec', 0, sub { my $l = shift; my ($last) = grep { $_->{t} eq 'NSEC' && $_->{d} =~ /^example\.com\./ } @$l; $last->{d} =~ s/^example\.com\./zzz.example.com./; [[$last->{o}, 'NSEC']] });
mut('nsec3-param-iter-differs', 'nsec3', 0, sub { my $l = shift; my @n = nsec3s($l); my @f = split / /, $n[1]{d}; $f[2] = 1; $n[1]{d} = join ' ', @f; [[$n[1]{o}, 'NSEC3']] });
mut('nsec3-salt-differs', 'nsec3', 0, sub { my $l = shift; my @n = nsec3s($l); my @f = split / /, $n[1]{d}; $f[3] = 'AB'; $n[1]{d} = join ' ', @f; [[$n[1]{o}, 'NSEC3']] });
mut('nsec3-hashalg-2', 'nsec3', 0, sub { my $l = shift; my @n = nsec3s($l); my @f = split / /, $n[1]{d}; $f[0] = 2; $n[1]{d} = join ' ', @f; [[$n[1]{o}, 'NSEC3']] });
mut('nsec3-next-wrong', 'nsec3', 0, sub { my $l = shift; my @n = nsec3s($l); my @f = split / /, $n[1]{d}; $f[4] = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; $n[1]{d} = join ' ', @f; [[$n[1]{o}, 'NSEC3']] });
mut('nsec3-bitmap-extra', 'nsec3', 0, sub { my $l = shift; my @n = nsec3s($l); $n[2]{d} .= ' HINFO'; [[$n[2]{o}, 'NSEC3']] });
mut('nsec3-missing', 'nsec3', 0, sub { my $l = shift; my @n = nsec3s($l); my $o = $n[2]{o}; @$l = grep { $_->{o} ne $o } @$l; [] });
mut('nsec3-extra-hash', 'nsec3', 0, sub { my $l = shift; push @$l, { o => '0123456789abcdefghijklmnopqrstuv.example.com.', ttl => 300, t => 'NSEC3', d => '1 0 0 - 0123456789abcdefghijklmnopqrstuv A' }; [['0123456789abcdefghijklmnopqrstuv.example.com.', 'NSEC3']] });
mut('nsec3-duplicate-same-params', 'nsec3', 0, sub { my $l = shift; my @n = nsec3s($l); my %c = %{ $n[2] }; my @f = split / /, $c{d}; $f[4] = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; $c{d} = join ' ', @f; push @$l, \%c; [[$n[2]{o}, 'NSEC3']] });
mut('nsec3param-flags1', 'nsec3', 0, sub { my $l = shift; my ($p) = find($l, $A, 'NSEC3PARAM'); $p->{d} =~ s/^1 0/1 1/; [[$A, 'NSEC3PARAM']] });
mut('nsec3param-alg2', 'nsec3', 0, sub { my $l = shift; my ($p) = find($l, $A, 'NSEC3PARAM'); $p->{d} =~ s/^1 0/2 0/; [[$A, 'NSEC3PARAM']] });
mut('nsec3param-two', 'nsec3', 0, sub { my $l = shift; my ($p) = find($l, $A, 'NSEC3PARAM'); push @$l, { %$p, d => '1 0 5 -' }; [[$A, 'NSEC3PARAM']] });
mut('nsec3param-iter-60', 'nsec3', 0, sub { my $l = shift; my ($p) = find($l, $A, 'NSEC3PARAM'); $p->{d} =~ s/^1 0 0/1 0 60/; [[$A, 'NSEC3PARAM']] });
mut('nsec3param-missing', 'nsec3', 0, sub { my $l = shift; @$l = grep { !($_->{o} eq $A && ($_->{t} eq 'NSEC3PARAM' || ($_->{t} eq 'RRSIG' && $_->{d} =~ /^NSEC3PARAM /))) } @$l; [] });
mut('nsec-chain-and-nsec3param', 'nsec', 0, sub { my $l = shift; push @$l, { o => $A, ttl => 0, t => 'NSEC3PARAM', d => '1 0 0 -' }; [[$A, 'NSEC3PARAM']] });
mut('nsec3-chain-and-nsec-rr', 'nsec3', 0, sub { my $l = shift; push @$l, { o => 'www.example.com.', ttl => 300, t => 'NSEC', d => 'example.com. A RRSIG NSEC' }; [['www.example.com.', 'NSEC']] });
mut('optout-clear-apex', 'optout', 0, sub { my $l = shift; [setflag(apex3($l), 0)] });
mut('rrsig-labels-large', 'nsec', 0, sub { [['www.example.com.', 'A', { labels => 4 }]] });
mut('rrsig-signer-subdomain', 'nsec', 0, sub { [['www.example.com.', 'A', { signer => 'www.example.com.' }]] });
mut('rrsig-origttl-wrong', 'nsec', 0, sub { [['mail.example.com.', 'A', { origttl => 77 }]] });
mut('rrsig-expired', 'nsec', 0, sub { [['mail.example.com.', 'A', { inc => '20190101000000', exp => '20200101000000' }]] });
mut('rrsig-future', 'nsec', 0, sub { [['mail.example.com.', 'A', { inc => '20400101000000', exp => '20410101000000' }]] });
mut('rrsig-exp-before-inc', 'nsec', 0, sub { [['mail.example.com.', 'A', { inc => '20400101000000', exp => '20200101000000' }]] });
mut('ttl-both-differ-signed', 'nsec', 0, sub { my $l = shift; my @a = find($l, 'www.example.com.', 'A'); $a[1]{ttl} = 999; $a[0]{ttl} = 999; [] });
mut('revoked-ksk-not-selfsigned', 'nsec', 0, sub { my $l = shift; my $v = variant($ksk, 385); push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => $v->{d} }; [[$A, 'DNSKEY', undef, [$ksk, $zsk]]] });
mut('revoked-ksk-selfsigned', 'nsec', 0, sub { my $l = shift; my $v = variant($ksk, 385); push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => $v->{d} }; [[$A, 'DNSKEY', undef, [$ksk, $zsk, $v]]] });
mut('revoked-ksk-big-not-selfsigned', 'nsec', 0, sub { my $l = shift; my $k = ''; $k .= pack('N', 0x9e3779b9 * $_ & 0xffffffff) for 1 .. 750; my $b = encode_base64($k, ''); push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => "385 3 8 $b" }; [[$A, 'DNSKEY', undef, [$ksk, $zsk]]] });
mut('revoked-key-signs-A-and-normal', 'nsec', 0, sub { my $l = shift; my $v = variant($zsk, 384); push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => $v->{d} }; [[$A, 'DNSKEY', undef, [$ksk, $zsk, $v]], ['www.example.com.', 'A', undef, [$zsk, $v]]] });
mut('zonemd-unknown-scheme', 'nsec', 0, sub { my $l = shift; push @$l, { o => $A, ttl => 3600, t => 'ZONEMD', d => soa_serial($l) . ' 9 1 ' . ('AB' x 48) }; [[$A, 'ZONEMD'], apex_type($l, 'ZONEMD')] });

# --- what BIND accepts and the RFCs do not (strict 1)
mut('ttl-2nd-rr-differs', 'nsec', 1, sub { my $l = shift; my @a = find($l, 'www.example.com.', 'A'); $a[1]{ttl} = 999; [] });
mut('ttl-dnskey-differs', 'nsec', 1, sub { my $l = shift; my @k = find($l, $A, 'DNSKEY'); $k[1]{ttl} = 77; [] });
mut('rrsig-over-delegation-NS', 'nsec', 1, sub { my $l = shift; push @$l, sigcopy($l, 'www.example.com.', 'A', 'sec.example.com.', 'NS', 3); [] });
mut('rrsig-over-glue', 'nsec', 1, sub { my $l = shift; push @$l, sigcopy($l, 'www.example.com.', 'A', 'ns.insec.example.com.', 'A', 4); [] });
mut('rrsig-over-occluded', 'nsec', 1, sub { my $l = shift; push @$l, sigcopy($l, 'www.example.com.', 'A', 'under.dn.example.com.', 'A', 4); [] });
mut('rrsig-orphan-type', 'nsec', 1, sub { my $l = shift; push @$l, sigcopy($l, 'www.example.com.', 'A', 'www.example.com.', 'HINFO', 3); [] });
mut('rrsig-over-rrsig', 'nsec', 1, sub { my $l = shift; push @$l, sigcopy($l, 'www.example.com.', 'A', 'www.example.com.', 'RRSIG', 3); [] });
mut('rrsig-orphan-name-in-chain', 'nsec', 1, sub {
    my $l = shift;
    push @$l, sigcopy($l, 'www.example.com.', 'A', 'nothere.example.com.', 'A', 3);          # a name that has only an RRSIG, with the NSEC of a name
    my ($m) = find($l, 'mail.example.com.', 'NSEC');
    $m->{d} =~ s/^(\S+)/nothere.example.com./;
    push @$l, { o => 'nothere.example.com.', ttl => 300, t => 'NSEC', d => 'ns1.example.com. RRSIG NSEC' };
    [['mail.example.com.', 'NSEC'], ['nothere.example.com.', 'NSEC']];
});
mut('rrsig-labels-wildcard-expansion', 'nsec', 1, sub { [['www.example.com.', 'A', { labels => 2, data_owner => '*.example.com.' }]] });
mut('dnskey-unknown-algorithm', 'nsec', 1, sub { my $l = shift; push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => '256 3 200 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }; [[$A, 'DNSKEY']] });
mut('dnskey-ed25519-bad-length', 'nsec', 1, sub { my $l = shift; push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => '256 3 15 AAAAAAAAAAAAAAAAAAAA' }; [[$A, 'DNSKEY']] });
mut('key-without-zone-bit-signs-A', 'nsec', 1, sub { my $l = shift; my $v = variant($zsk, 0); push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => $v->{d} }; [[$A, 'DNSKEY'], ['www.example.com.', 'A', undef, [$v]]] });
mut('revoked-key-signs-A', 'nsec', 1, sub { my $l = shift; my $v = variant($zsk, 384); push @$l, { o => $A, ttl => 3600, t => 'DNSKEY', d => $v->{d} }; [[$A, 'DNSKEY', undef, [$ksk, $zsk, $v]], ['www.example.com.', 'A', undef, [$v]]] });
mut('cds-signed-by-zsk-only', 'nsec', 1, sub {
    my $l = shift;
    push @$l, { o => $A, ttl => 3600, t => 'CDS', d => '12345 15 2 ' . ('AB' x 32) };
    [[$A, 'CDS', undef, [$zsk]], apex_type($l, 'CDS')];
});
mut('nsec3-flags-optout-one', 'nsec3', 1, sub { my $l = shift; my @n = nsec3s($l); [setflag($n[1], 1)] });
mut('nsec3-flags-unknown-bit', 'nsec3', 1, sub { my $l = shift; my @n = nsec3s($l); [setflag($n[1], 2)] });
mut('nsec3-optout-flag-apex-only', 'nsec3', 1, sub { my $l = shift; [setflag(apex3($l), 1)] });
mut('optout-clear-one-nonapex', 'optout', 1, sub { my $l = shift; my ($n) = grep { $_->{t} eq 'NSEC3' && $_->{d} !~ /NSEC3PARAM/ } @$l; [setflag($n, 0)] });
mut('optout-clear-all-but-apex', 'optout', 1, sub { my $l = shift; [map { setflag($_, 0) } grep { $_->{t} eq 'NSEC3' && $_->{d} !~ /NSEC3PARAM/ } @$l] });
mut('nsec3-owner-not-a-hash', 'nsec3', 1, sub { my $l = shift; push @$l, { o => 'foo.example.com.', ttl => 300, t => 'NSEC3', d => '1 0 0 - 0123456789abcdefghijklmnopqrstuv A' }; [['foo.example.com.', 'NSEC3']] });
mut('nsec3-two-rr-other-params', 'nsec3', 1, sub { my $l = shift; my @n = nsec3s($l); my %c = %{ $n[2] }; my @f = split / /, $c{d}; $f[2] = 1; $c{d} = join ' ', @f; push @$l, \%c; [[$n[2]{o}, 'NSEC3']] });
mut('zonemd-bad-serial', 'nsec', 1, sub { my $l = shift; push @$l, { o => $A, ttl => 3600, t => 'ZONEMD', d => '7 1 1 ' . ('AB' x 48) }; [[$A, 'ZONEMD'], apex_type($l, 'ZONEMD')] });
mut('zonemd-bad-digest', 'nsec', 1, sub { my $l = shift; push @$l, { o => $A, ttl => 3600, t => 'ZONEMD', d => soa_serial($l) . ' 1 1 ' . ('AB' x 48) }; [[$A, 'ZONEMD'], apex_type($l, 'ZONEMD')] });
mut('zonemd-two-same-combination', 'nsec', 1, sub {
    my $l = shift;
    my $s = soa_serial($l);
    push @$l, { o => $A, ttl => 3600, t => 'ZONEMD', d => "$s 1 1 " . ('AB' x 48) }, { o => $A, ttl => 3600, t => 'ZONEMD', d => "$s 1 1 " . ('CD' x 48) };
    [[$A, 'ZONEMD'], apex_type($l, 'ZONEMD')];
});

my $fails = 0;
my $only = $ENV{MUTANT};
for my $m (@M) {
    next if defined $only && $m->{name} ne $only;
    my $l = read_zone("$dir/base.$m->{base}.out");
    my $todo = $m->{code}->($l);
    my @pairs = !@$todo ? () : (ref $todo->[0] ? @$todo : ($todo));
    my %seen;
    for my $p (@pairs) {
        next if $seen{"$p->[0] $p->[1]"}++;
        my @kk = $p->[3] ? @{ $p->[3] } : ($p->[1] eq 'DNSKEY') ? ($ksk, $zsk) : ($zsk);
        resign($l, $p->[0], $p->[1], \@kk, $inc, $exp, $dir, $A, $p->[2]);
    }
    my $f = "$dir/m.$m->{name}.out";
    write_zone($f, $l);
    my $bo = `dnssec-verify -o example.com $f 2>&1`;
    my $br = $? >> 8;
    my $ko = `$sz verify --now $now -o example.com $f 2>&1`;
    my $kr = $? >> 8;
    my $so = `$sz verify --strict --now $now -o example.com $f 2>&1`;
    my $sr = $? >> 8;
    my @why;
    push @why, "karidns-signzone verify did not end as a verdict (exit status $kr, or a sanitizer report)" if $kr > 1 || $so =~ /Sanitizer|runtime error/ || $ko =~ /Sanitizer|runtime error/ || $sr > 1;
    push @why, "BIND " . ($br ? 'refuses' : 'accepts') . ", the default of karidns-signzone " . ($kr ? 'refuses' : 'accepts') if ($br != 0) != ($kr != 0);
    push @why, "BIND accepts and verify --strict accepts: the mutant is not what it says" if $m->{strict} && $br == 0 && $sr == 0;
    push @why, "verify --strict " . ($sr ? 'refuses' : 'accepts') . " what BIND " . ($br ? 'refuses' : 'accepts') . " and is not marked strict" if !$m->{strict} && ($br != 0) != ($sr != 0);
    push @why, "a mutant marked strict that BIND refuses" if $m->{strict} && $br != 0;
    if (@why) {
        $fails++;
        print "  FAIL: $m->{name}: ", join('; ', @why), "\n";
        my @b = grep { !/^(Loading|Verifying|- |Zone fully|Algorithm|\s+ZSKs|The zone is not|DNSSEC compl|\s*\w+\.?$|\.$|$)/ } split /\n/, $bo;
        my @k = grep { !/^(Loading|Verifying|- |Zone fully|Algorithm|\s+ZSKs|$)/ } split /\n/, $ko;
        my @s = grep { !/^(Loading|Verifying|- |Zone fully|Algorithm|\s+ZSKs|$)/ } split /\n/, $so;
        print "        BIND:   $_\n" for @b[0 .. ($#b < 3 ? $#b : 3)];
        print "        ours:   $_\n" for @k[0 .. ($#k < 3 ? $#k : 3)];
        print "        strict: $_\n" for @s[0 .. ($#s < 3 ? $#s : 3)];
    } else {
        printf "  PASS: %-36s BIND %s, karidns-signzone %s%s\n", $m->{name}, $br ? 'refuses' : 'accepts', $kr ? 'refuses' : 'accepts', $m->{strict} ? ', --strict refuses' : '';
    }
}
print "  ", scalar(@M), " mutants, $fails failed\n";
exit($fails ? 1 : 0);
