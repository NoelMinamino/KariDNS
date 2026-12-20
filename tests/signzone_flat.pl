#!/usr/bin/perl
# tests/signzone_flat.pl - a zone file as dnssec-signzone writes it (-O text: the owner and the class only where the style has them, RDATA over several lines
# with parentheses and comments; -O full: one record per line) as one record per line: "owner ttl IN TYPE rdata" with single blanks, the words of a base64 or hex
# blob joined, no comments, no header.  The tests of tests/run_signzone_*.sh read signed zones through it.
#
#   perl tests/signzone_flat.pl FILE...        the flat zone on standard output
#   require "tests/signzone_flat.pl"; flatten($text)   the lines
use strict;
use warnings;

my $BS = chr(92);
my $DQ = chr(34);

# the tokens of a record: white space separates them, a quoted string is one token, "(" and ")" outside quotes are not tokens, a ";" outside quotes starts a comment
sub rr_tokens {
    my ($s) = @_;
    my @t;
    my $i = 0;
    my $n = length $s;
    while ($i < $n) {
        my $c = substr($s, $i, 1);
        if ($c =~ /\s/ || $c eq '(' || $c eq ')') { $i++; next }
        last if $c eq ';';
        my $tok = '';
        while ($i < $n) {
            $c = substr($s, $i, 1);
            if ($c eq $DQ) {
                $tok .= $c;
                $i++;
                while ($i < $n) {
                    $c = substr($s, $i, 1);
                    $tok .= $c;
                    $i++;
                    if ($c eq $BS && $i < $n) { $tok .= substr($s, $i, 1); $i++; next }
                    last if $c eq $DQ;
                }
                next;
            }
            last if $c =~ /\s/ || $c eq '(' || $c eq ')' || $c eq ';';
            if ($c eq $BS && $i + 1 < $n) { $tok .= $c . substr($s, $i + 1, 1); $i += 2; next }
            $tok .= $c;
            $i++;
        }
        push @t, $tok;
    }
    return @t;
}

# the change of the depth of parentheses by a line (outside quotes and comments)
sub paren_delta {
    my ($s) = @_;
    my $d = 0;
    my $i = 0;
    my $n = length $s;
    while ($i < $n) {
        my $c = substr($s, $i, 1);
        if ($c eq $DQ) {
            $i++;
            while ($i < $n && substr($s, $i, 1) ne $DQ) { $i += substr($s, $i, 1) eq $BS ? 2 : 1 }
            $i++;
            next;
        }
        last if $c eq ';';
        $d++ if $c eq '(';
        $d-- if $c eq ')';
        $i++;
    }
    return $d;
}

# the line without its comment (a ";" outside quotes up to the end of the line)
sub strip_comment {
    my ($s) = @_;
    my $i = 0;
    my $n = length $s;
    while ($i < $n) {
        my $c = substr($s, $i, 1);
        if ($c eq $DQ) {
            $i++;
            while ($i < $n && substr($s, $i, 1) ne $DQ) { $i += substr($s, $i, 1) eq $BS ? 2 : 1 }
            $i++;
            next;
        }
        return substr($s, 0, $i) if $c eq ';';
        $i++;
    }
    return $s;
}

sub flatten {
    my ($text, $keep_case) = @_;     # $keep_case: the case of the owners as written (the comparison with BIND), else lower case
    my @out;
    my ($owner, $logical, $depth, $first_blank) = ('', '', 0, 0);
    for my $line (split /\r?\n/, $text) {
        if ($depth == 0) {
            next if $line =~ /^\s*(;.*)?$/ || $line =~ /^\s*\$/;       # blank, a comment, a directive
            $first_blank = $line =~ /^\s/ ? 1 : 0;
            $logical = '';
        }
        $line = strip_comment($line);
        $logical .= ' ' . $line;
        $depth += paren_delta($line);
        next if $depth > 0;
        $depth = 0;
        my @t = rr_tokens($logical);
        next unless @t;
        if (!$first_blank) { $owner = shift @t; $owner = lc $owner unless $keep_case }
        my ($ttl, $type);
        while (@t) {
            my $x = shift @t;
            if ($x =~ /^\d+$/ && !defined $ttl) { $ttl = $x; next }
            if ($x =~ /^(IN|CH|HS)$/i) { next }
            $type = uc $x;
            last;
        }
        die "no TTL or no type in: $logical\n" unless defined $ttl && defined $type;
        my $rd;
        if ($type eq 'DNSKEY' || $type eq 'CDNSKEY') { $rd = join(' ', @t[0 .. 2]) . ' ' . join('', @t[3 .. $#t]) }
        elsif ($type eq 'RRSIG') { $rd = join(' ', @t[0 .. 7]) . ' ' . join('', @t[8 .. $#t]) }
        elsif ($type eq 'DS' || $type eq 'CDS' || $type eq 'TLSA' || $type eq 'SMIMEA' || $type eq 'ZONEMD') { $rd = join(' ', @t[0 .. 2]) . ' ' . join('', @t[3 .. $#t]) }
        elsif ($type eq 'SSHFP') { $rd = join(' ', @t[0 .. 1]) . ' ' . join('', @t[2 .. $#t]) }
        else { $rd = join(' ', @t) }
        push @out, join(' ', $owner, $ttl, 'IN', $type, $rd);
    }
    return @out;
}

unless (caller) {
    for my $f (@ARGV) {
        open(my $fh, '<', $f) or die "$f: $!\n";
        local $/;
        my $text = <$fh>;
        close $fh;
        print "$_\n" for flatten($text);
    }
}
1;
