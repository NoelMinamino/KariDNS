#!/usr/bin/perl
# krs1_vectors_check.pl - tests/vectors/krs1.txt computed again from docs/krs1-spec.md, by code that shares nothing with src/.
#
# The file holds, for each zone, what the zone is (settings, tables, records in the order of the zone) and what the C code made of it (the KRS1
# stream, the content id); then the difference between two of the zones (KRD1) and a manifest (KRM1).  This script reads only the first part and
# must arrive at the same octets: the order of section 4.7, repeated records, places (4.8), attributes, the merge of section 7, buckets and root.
#
# Usage: perl tests/krs1_vectors_check.pl [FILE]     exit status 0: all the same, 1: a difference
# Portable: perl 5 only (Digest::SHA is a core module).
use strict;
use warnings;
use File::Basename qw(dirname);
use Digest::SHA qw(sha384);

my $file = shift @ARGV // dirname($0) . '/vectors/krs1.txt';
open my $in, '<', $file or die "$file: $!\n";
my ($bad, $good, @sect, %zone) = (0, 0);

sub same {
    my ($what, $got, $want) = @_;
    if ($got eq $want) { $good++; return; }
    $bad++;
    my $i = 0;
    $i++ while $i < length($got) && $i < length($want) && substr($got, $i, 1) eq substr($want, $i, 1);
    printf "%s differs from octet %d on:\n  here %s\n  file %s\n", $what, $i, substr(unpack('H*', $got), 2 * $i, 80), substr(unpack('H*', $want), 2 * $i, 80);
}

# ---- items and records ----
sub item { my ($kind, $body) = @_; return pack('N C', 1 + length($body), $kind) . $body; }
sub lower { my ($s) = @_; $s =~ tr/A-Z/a-z/; return $s; }
sub labels {      # of a name in wire form, the last one first, in lower case
    my ($w) = @_;
    my @l;
    while ((my $n = ord(substr($w, 0, 1))) > 0) {
        unshift @l, lower(substr($w, 1, $n));
        $w = substr($w, 1 + $n);
    }
    return @l;
}
# perl compares strings of octets left-justified, a shorter one first: RFC 4034 6.1 and 6.3
sub name_cmp {
    my @a = labels($_[0]);
    my @b = labels($_[1]);
    while (@a && @b) {
        my $c = shift(@a) cmp shift(@b);
        return $c if $c;
    }
    return @a <=> @b;
}
# RFC 4034 6.2: the names in the RDATA of these types without letter case; type => [octets in front of the first name, names]
my %names = ((map { $_ => [0, 1] } 2, 3, 4, 5, 7, 8, 9, 12, 30, 39), (map { $_ => [0, 2] } 6, 14, 17), (map { $_ => [2, 1] } 15, 18, 21, 36), 26 => [2, 2], 33 => [6, 1], 24 => [18, 1], 46 => [18, 1]);
sub folded {
    my ($type, $rd) = @_;
    my ($at, $n) = @{ $names{$type} // [0, 0] };
    if ($type == 35) {      # NAPTR: order, preference, three character-strings
        ($at, $n) = (4, 1);
        $at += 1 + ord(substr($rd, $at, 1)) for 1 .. 3;
    }
    elsif ($type == 38 && ord($rd) > 0) { ($at, $n) = (1 + int((128 - ord($rd) + 7) / 8), 1); }      # A6
    while ($n-- > 0) {
        while ((my $l = ord(substr($rd, $at, 1))) > 0) {
            substr($rd, $at + 1, $l) = lower(substr($rd, $at + 1, $l));
            $at += 1 + $l;
        }
        $at++;
    }
    return $rd;
}
sub unplaced {      # the attributes without the place
    my ($a) = @_;
    return ord($a) & 0x20 ? chr(ord($a) & ~0x20) . substr($a, 1, length($a) - 3) : $a;
}
sub rec_cmp {      # the key of section 4.7: 0 for a record that is there twice, or that a difference replaces
    my ($x, $y) = @_;
    return name_cmp($x->{owner}, $y->{owner}) || $x->{type} <=> $y->{type} || folded($x->{type}, $x->{rdata}) cmp folded($y->{type}, $y->{rdata}) || unplaced($x->{attrs}) cmp unplaced($y->{attrs});
}
sub rec_body {
    my ($r) = @_;
    return $r->{owner} . pack('n n N n', $r->{type}, 1, $r->{ttl}, length $r->{rdata}) . $r->{rdata} . $r->{attrs};
}

sub canonical {      # the records of a zone: sorted, each once, with places
    my @r = @_;
    my (%owner, @out);
    push @{ $owner{ join "\0", map { length($_) . $_ } labels($_->{owner}) } }, $_ for @r;
    for my $k (keys %owner) {
        my (%seen, %n, @v);
        for my $r (@{ $owner{$k} }) { push @v, $r unless $seen{ join "\0", $r->{type}, unpack("H*", folded($r->{type}, $r->{rdata})), $r->{attrs} }++; }
        $n{ $_->{type} }++ for @v;
        my $beside = grep { $_ != 5 && $_ != 46 && $_ != 47 } keys %n;
        if ((grep { ($n{$_} // 0) > 1 } 5, 6, 39, 51) || ($n{5} && $beside)) {
            my $place = 0;
            @v = map { { %$_, attrs => chr(ord($_->{attrs}) | 0x20) . substr($_->{attrs}, 1) . pack('n', $place++) } } @v;
        }
        push @out, @v;
    }
    return sort { rec_cmp($a, $b) } @out;
}

sub mask {
    my ($addr, $bits) = @_;
    my $v = unpack 'B*', $addr;
    substr($v, $bits) = '0' x (length($v) - $bits) if $bits < length $v;
    return pack 'B*', $v;
}

my $APEX = pack 'H*', '076578616d706c65047465737400';
sub zone_item { return item(1, pack('n', 1) . $APEX); }

sub head {
    my ($z) = @_;
    my $s = '';
    $s .= item(2, $z->{settings}) if length $z->{settings};
    my %net;
    for my $l (@{ $z->{location} }) {
        my $key = chr($l->{bits}) . mask($l->{addr}, $l->{bits});
        $net{$key} = $l->{code} unless exists $net{$key};
    }
    $s .= item(3, $net{$_} . $_) for sort keys %net;
    for my $kind (4, 5) {
        for my $t (@{ $z->{"tag$kind"} }) {
            my $body = chr(length $t->{tag}) . lower($t->{tag});
            if (!defined $t->{addr}) { $body .= "\0"; }
            else { $body .= (length($t->{addr}) == 4 ? "\1" : "\2") . chr($t->{bits}) . mask($t->{addr}, $t->{bits}); }
            $s .= item($kind, $body);
        }
    }
    return $s;
}

# ---- the sections of the file ----
sub finish_zone {
    my ($name, $z) = @_;
    $z->{canon} = [canonical(@{ $z->{rr} })];
    my $s = 'KRS1' . zone_item() . head($z) . join('', map { item(6, rec_body($_)) } @{ $z->{canon} }) . item(7, pack('Q>', scalar @{ $z->{canon} }));
    same("zone $name: stream", $s, $z->{stream});
    $z->{id} = sha384('KRS1 content' . $s);
    same("zone $name: content id", $z->{id}, $z->{file_id});
    $zone{$name} = $z;
}

sub check_diff {
    my ($from, $to, $want) = @_;
    my ($old, $new) = @zone{ $from, $to };
    my $new_head = head($old) ne head($new);
    my %old = map { rec_body($_) => 1 } @{ $old->{canon} };
    my %new = map { rec_body($_) => 1 } @{ $new->{canon} };
    my @del = map { { %$_, kind => 17 } } grep { !$new{ rec_body($_) } } @{ $old->{canon} };
    my @add = map { { %$_, kind => 6 } } grep { !$old{ rec_body($_) } } @{ $new->{canon} };
    my $d = 'KRD1' . zone_item() . item(16, $old->{id} . $new->{id} . chr($new_head ? 1 : 0)) . ($new_head ? head($new) : '');
    $d .= item($_->{kind}, rec_body($_)) for sort { rec_cmp($a, $b) || $b->{kind} <=> $a->{kind} } @del, @add;
    $d .= item(7, pack('Q> Q>', scalar @del, scalar @add));
    same("difference $from to $to", $d, $want);
}

my (@entries, @buckets, $root, $manifest);
sub check_manifest {
    my %bucket;
    for my $e (@entries) { push @{ $bucket{ unpack('n', sha384('KRM1 name' . $e->{name})) >> 6 } }, $e; }
    my ($bits, $ids) = ('0' x 1024, '');
    my $n = 0;
    for my $no (sort { $a <=> $b } keys %bucket) {
        my @e = sort { $a->{name} cmp $b->{name} } @{ $bucket{$no} };
        my $text = 'KRB1' . pack('n N', $no, scalar @e) . join('', map { $_->{name} . ($_->{unavailable} ? "\1" : "\0" . pack('N Q>', $_->{serial}, $_->{size}) . $_->{id}) } @e);
        same("bucket $no", $text, $buckets[$n++] // '');
        substr($bits, $no, 1) = '1';
        $ids .= sha384('KRM1 bucket' . $text);
    }
    my $r = 'KRM1' . pack('B*', $bits) . $ids;
    same('root', $r, $root);
    same('manifest id', sha384('KRM1 root' . $r), $manifest);
}

my ($cur, $end);
while (my $line = <$in>) {
    $line =~ s/\r?\n$//;
    next if $line =~ /^#/ || $line eq '';
    if ($line =~ /^\[(.*)\]$/) {
        $end->() if $end;
        my @w = split ' ', $1;
        push @sect, $w[0];
        $cur = { settings => '', location => [], tag4 => [], tag5 => [], rr => [], stream => '', file_id => '', diff => '' };
        my $c = $cur;
        $end = $w[0] eq 'zone' ? sub { finish_zone($w[1], $c) } : $w[0] eq 'diff' ? sub { check_diff($w[1], $w[2], $c->{diff}) } : \&check_manifest;
        next;
    }
    $line =~ /^(\S+) = ?(.*)$/ or die "$file:$.: not understood\n";
    my ($k, $v) = ($1, $2);
    if ($k eq 'settings' || $k eq 'stream' || $k eq 'diff') { $cur->{$k} = pack 'H*', $v; }
    elsif ($k eq 'id') { $cur->{file_id} = pack 'H*', $v; }
    elsif ($k eq 'location') {
        $v =~ m{^(\S{4}) (\d+)\.(\d+)\.(\d+)\.(\d+)/(\d+)$} or die "$file:$.: location\n";
        push @{ $cur->{location} }, { code => pack('H*', $1), addr => pack('C4', $2, $3, $4, $5), bits => $6 };
    }
    elsif ($k eq 'location-tag' || $k eq 'ecs-tag') {
        $v =~ m{^(\S+) (?:any|([0-9a-f]+)/(\d+))$} or die "$file:$.: tag\n";
        push @{ $cur->{ $k eq 'ecs-tag' ? 'tag5' : 'tag4' } }, { tag => $1, addr => defined $2 ? pack('H*', $2) : undef, bits => $3 };
    }
    elsif ($k eq 'rr') {
        my ($owner, $type, $ttl, @w) = split / /, $v;
        my $rdata = @w && $w[0] !~ /=/ ? shift @w : '';
        my %a = map { /^(\w+)=(.*)$/ ? ($1, $2) : () } @w;
        my ($f, $t) = (0, '');
        if (defined $a{loc}) { $f |= 1; $t .= chr(length $a{loc}) . lower($a{loc}); }
        if (defined $a{ecs}) { $f |= 2; $t .= chr(length $a{ecs}) . lower($a{ecs}); }
        if (defined $a{code}) { $f |= 4; $t .= pack 'H*', $a{code}; }
        my $time = $a{from} // $a{until};
        if (defined $time) { $f |= 8 | (defined $a{until} ? 16 : 0); $t .= pack 'q>', $time; }
        push @{ $cur->{rr} }, { owner => pack('H*', $owner), type => $type, ttl => $ttl, rdata => pack('H*', $rdata), attrs => chr($f) . $t };
    }
    elsif ($k eq 'entry') {
        my ($name, $serial, $size, $id) = split / /, $v;
        push @entries, { name => pack('H*', $name), unavailable => $serial eq 'unavailable', serial => $serial, size => $size, id => pack('H*', $id // '') };
    }
    elsif ($k eq 'bucket') { push @buckets, pack 'H*', $v; }
    elsif ($k eq 'root') { $root = pack 'H*', $v; }
    elsif ($k eq 'manifest-id') { $manifest = pack 'H*', $v; }
    else { die "$file:$.: unknown key $k\n"; }
}
close $in;
$end->() if $end;
my %n;
$n{$_}++ for @sect;
if (($n{zone} // 0) < 5 || !$n{diff} || !$n{manifest}) { print "sections are missing in $file\n"; $bad++; }
print "krs1_vectors_check: $good values computed again, $bad differ\n";
exit($bad ? 1 : 0);
