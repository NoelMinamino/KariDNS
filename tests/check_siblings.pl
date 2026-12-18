#!/usr/bin/perl
# check_siblings.pl - reads src/SIBLINGS (the sibling map: a fix in one member of a family must reach the others) and
#   --check-paths        verifies that every listed path exists; exit 1 if one is stale (renamed or deleted without the map)
#   --diff [BASE]        names the families that the change since BASE touches (default: origin/main, else main) and the other
#                        members of each to look at; advisory: always exits 0
#   FILE...              the same as --diff, for the files named (repo-relative)
#   --root DIR           the top of a checkout (default: the one this script is in)
#
# Format of src/SIBLINGS: `[family]`, `note: text`, one repo-relative path per line (a trailing `/` is a directory), `#` comments.
# Portable: perl 5 core only; --diff needs git.
use strict;
use warnings;
use File::Basename qw(dirname);
use File::Spec;
use Cwd qw(abs_path);

my ($root, $check, $diff, $base, @files);
while (@ARGV) {
    my $a = shift @ARGV;
    if    ($a eq '--root')        { $root = shift @ARGV; defined $root or die "--root needs a directory\n"; }
    elsif ($a eq '--check-paths') { $check = 1; }
    elsif ($a eq '--diff')        { $diff = 1; $base = shift @ARGV if @ARGV && $ARGV[0] !~ /^-/ && !-e $ARGV[0]; }
    elsif ($a eq '-h' || $a eq '--help') { print "Usage: $0 --check-paths | --diff [BASE] | FILE...   [--root DIR]\n"; exit 0; }
    elsif ($a =~ /^-/)            { die "unknown argument: $a\n"; }
    else                          { push @files, $a; }
}
$root = abs_path(File::Spec->catdir(dirname($0), File::Spec->updir)) unless defined $root;
my $map = "$root/src/SIBLINGS";
open(my $fh, '<', $map) or die "$map: $!\n";

my (@order, %note, %member);   # family order, notes, family -> [paths]
my $cur;
while (my $l = <$fh>) {
    $l =~ s/\r?\n\z//;
    next if $l =~ /^\s*(#.*)?$/;
    if ($l =~ /^\[([A-Za-z0-9._-]+)\]\s*$/) { $cur = $1; push @order, $cur; $member{$cur} = []; next; }
    die "$map:$.: text before the first [family]\n" unless defined $cur;
    if ($l =~ /^note:\s*(.*)$/) { $note{$cur} = $1; next; }
    $l =~ s/^\s+|\s+$//g;
    push @{ $member{$cur} }, $l;
}
close $fh;

if ($check) {
    my @stale;
    for my $f (@order) {
        $note{$f} or push @stale, "[$f]: no note";
        @{ $member{$f} } or push @stale, "[$f]: no member";
        for my $p (@{ $member{$f} }) {
            my $ok = $p =~ m{/\z} ? -d "$root/$p" : -f "$root/$p";
            push @stale, "[$f]: $p: no such " . ($p =~ m{/\z} ? 'directory' : 'file') unless $ok;
        }
    }
    if (@stale) { print "check_siblings: FAIL (", scalar(@stale), ")\n"; print "  $_\n" for @stale; exit 1; }
    my $n = 0; $n += @{ $member{$_} } for @order;
    print "check_siblings: OK (", scalar(@order), " families, $n paths)\n";
    exit 0;
}

if ($diff || !@files) {
    my $b = defined $base ? $base : 'origin/main';
    my @cmd_bases = ($b);
    push @cmd_bases, 'main' unless defined $base;
    my $got = 0;
    for my $cand (@cmd_bases) {
        my $mb = `git -C "$root" merge-base "$cand" HEAD 2>/dev/null`;
        chomp $mb;
        next unless length $mb;
        my $out = `git -C "$root" diff --name-only "$mb" 2>/dev/null`;
        push @files, grep { length } split /\r?\n/, $out;
        $out = `git -C "$root" ls-files --others --exclude-standard 2>/dev/null`;
        push @files, grep { length } split /\r?\n/, $out;
        $got = 1;
        last;
    }
    print "check_siblings: no base to compare with ($b); name the files instead\n" unless $got;
}

sub is_member { my ($p, $f) = @_; return $p =~ m{/\z} ? index($f, $p) == 0 : $p eq $f; }

my %seen; @files = grep { !$seen{$_}++ } map { my $x = $_; $x =~ s{\\}{/}g; $x =~ s{^\./}{}; $x } @files;
my $hit = 0;
for my $f (@order) {
    my @touched = grep { my $file = $_; grep { is_member($_, $file) } @{ $member{$f} } } @files;
    next unless @touched;
    $hit++;
    my %t = map { $_ => 1 } @touched;
    my @others = grep { my $p = $_; !grep { is_member($p, $_) } @touched } @{ $member{$f} };
    print "[$f] touched: ", join(', ', @touched), "\n";
    print "    $note{$f}\n" if $note{$f};
    print "    look at the siblings: ", join(', ', @others), "\n" if @others;
}
print "check_siblings: ", ($hit ? "$hit family(ies) touched; state in the PR body how each was checked (Siblings-checked:)" : "no sibling family touched"), "\n";
exit 0;
