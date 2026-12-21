#!/usr/bin/perl
# check_layer_includes.pl - the layer rule of the C sources (0.8 R3): an include goes to the same layer or a lower one, never up.
#
#   rank 0  src/lib/       portable core: wire format, utils, zone text parser, CIDR, diagnostics (dag and dnsqps link only this)
#   rank 1  src/config/    named.conf parser, TSIG / ACL
#   rank 2  src/zone/      compiled zone image, zone lint
#   rank 3  src/db/        database loader, drivers, KDB1 stream, PowerDNS reader
#   rank 4  src/zoneio/    zone text / rows / render / changes / import / export (karidns-zone)
#   rank 5  src/server/*/  the server (core, query, xfr, store, dbsync: one layer, split only to find files)
#
# Checks (every failure is printed as file:line, the exit status is 1 if there is any):
#   1. a `#include "x.h"` (or `<x.h>`) under src/ whose x.h lives in a higher rank, or any include of a tools/ header from src/;
#   2. two headers of src/ and tools/ with the same base name (the sources include by base name, with one -I for each directory);
#   3. a .c or .h file directly in the top directory (sources go to src/<layer>/, tools/ or tests/);
#   4. the ceilings of tools/: dag*, dnsqps*, dnstap_decode, tapstat*, karidns_tapstat, karictl reach rank 0 only; karicheck rank 3;
#      karidns_zone and karidns_signzone rank 4; any other file of tools/ stays below rank 5.  No tool includes a server header.  A tools/ header gets the lowest
#      ceiling of the tools/ files that include it (transitively), so dag -> tools/x.h -> a config header is reported.
#
# The files checked are the tracked ones (git ls-files) when DIR is a git work tree, so untracked scratch files do not count; in a tree
# without git (a tarball, a git archive export) every .c / .h on disk is checked.  --all-files forces the second way.
#
# Usage: perl tests/check_layer_includes.pl [--all-files] [--root DIR]     (DIR: the top of a checkout; default: the one this script is in)
# Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use File::Find;
use File::Basename qw(basename dirname);
use File::Spec;
use Cwd qw(abs_path);

my ($root, $all_files);
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root') { $root = shift @ARGV; defined $root or die "--root needs a directory\n"; }
    elsif ($a eq '--all-files') { $all_files = 1; }
    elsif ($a eq '-h' || $a eq '--help') { print "Usage: $0 [--all-files] [--root DIR]\n"; exit 0; }
    else { die "unknown argument: $a\n"; }
}
$root = abs_path(File::Spec->catdir(dirname($0), File::Spec->updir)) unless defined $root;
-d "$root/src" or die "$root/src: no such directory\n";

my @src_layers = (['src/lib', 0], ['src/config', 1], ['src/zone', 2], ['src/db', 3], ['src/zoneio', 4], ['src/server', 5]);
my %layer_name = (0 => 'lib', 1 => 'config', 2 => 'zone', 3 => 'db', 4 => 'zoneio', 5 => 'server');

# tools/ ceilings: first match wins (a regexp over the base name)
my @tool_ceiling = (
    [qr/^(?:dag|dnsqps|tapstat)/,                0],
    [qr/^(?:dnstap_decode|karidns_tapstat|karictl)\./, 0],
    [qr/^karicheck\./,                           3],
    [qr/^karidns_zone\./,                        4],
    [qr/^karidns_signzone\./,                    4],
);
my $tool_default_ceiling = 4;   # any other file in tools/: nothing of the server

my @fail;
sub fail { push @fail, join('', @_); }

# repo-relative path (forward slashes) of every .c / .h under src/ and tools/, and the .c / .h files of the top directory
my (@files, @top);
my $tracked;
if (!$all_files && -e "$root/.git") {
    # the tracked files only; a failure of git (not a work tree, no git) falls back to the disk
    no warnings 'exec';
    open(my $saved_err, '>&', \*STDERR);
    open(\*STDERR, '>', File::Spec->devnull());
    my $ok_open = open(my $g, '-|', 'git', '-C', $root, 'ls-files', '-z', '--', '*.c', '*.h');
    if ($saved_err) { open(\*STDERR, '>&', $saved_err); close($saved_err); }
    if ($ok_open) {
        local $/ = "\0";
        my @l;
        while (my $p = <$g>) { chomp $p; push @l, $p if length $p; }
        $tracked = \@l if close($g) && @l;
    }
}
if ($tracked) {
    for my $p (@$tracked) {
        next unless -f "$root/$p";                  # deleted in the work tree but still in the index
        if ($p =~ m{^(?:src|tools)/}) { push @files, $p; }
        elsif ($p !~ m{/}) { push @top, $p; }
    }
} else {
    for my $d ('src', 'tools') {
        next unless -d "$root/$d";
        find({ no_chdir => 1, wanted => sub {
            return unless -f $_ && /\.[ch]$/;
            my $rel = File::Spec->abs2rel($File::Find::name, $root);
            $rel =~ s{\\}{/}g;
            push @files, $rel;
        } }, "$root/$d");
    }
    opendir(my $dh, $root) or die "$root: $!\n";
    for my $e (readdir $dh) { push @top, $e if $e =~ /\.[ch]$/ && -f "$root/$e"; }
    closedir $dh;
}
@files = sort @files;

sub rank_of_src {
    my ($rel) = @_;
    for my $l (@src_layers) {
        return $l->[1] if index($rel, "$l->[0]/") == 0;
    }
    return undef;
}

# 3. nothing but the layers under src/, and no source in the top directory
fail("$_: a .c / .h file in the top directory (put it in src/<layer>/, tools/ or tests/)") for sort @top;

# the header table: base name -> [path, rank or undef (tools/)]
my (%hdr, %rank_of);
for my $rel (@files) {
    my $r = rank_of_src($rel);
    if ($rel =~ m{^src/} && !defined $r) { fail("$rel: not in a known layer directory (", join(', ', map { $_->[0] } @src_layers), ")"); next; }
    $rank_of{$rel} = $r;
    next unless $rel =~ /\.h$/;
    my $b = basename($rel);
    if (exists $hdr{$b}) { fail("$rel: header base name collides with $hdr{$b}[0]"); next; }
    $hdr{$b} = [$rel, $r];
}

# 1. and 4. the includes: read every file once (the project headers it includes), then check
my %edges;      # file => [[line, base name of an included project header], ...]
for my $rel (@files) {
    open(my $fh, '<', "$root/$rel") or die "$rel: $!\n";
    while (my $line = <$fh>) {
        next unless $line =~ /^\s*#\s*include\s*([<"])([^">]+)[">]/;   # "x.h" and <x.h> (the sources are built with -I src/<layer>)
        my $target = basename($2);
        next unless $hdr{$target};          # a system header or a generated file
        push @{ $edges{$rel} }, [$., $target];
    }
    close $fh;
}

# the ceiling of every file of tools/: by name; a tools/ header also takes the lowest ceiling of the tools/ files that include it
# (a fixed point over the include edges of tools/); one nobody includes and no name rule covers gets the default
my %ceil;
for my $rel (grep { m{^tools/} } @files) {
    my $b = basename($rel);
    for my $c (@tool_ceiling) { if ($b =~ $c->[0]) { $ceil{$rel} = $c->[1]; last; } }
}
for (my $changed = 1; $changed;) {
    $changed = 0;
    for my $rel (grep { m{^tools/} } @files) {
        my $c = $ceil{$rel} // $tool_default_ceiling;
        for my $e (@{ $edges{$rel} || [] }) {
            my $to = $hdr{$e->[1]}[0];
            next unless $to =~ m{^tools/};
            if (!defined $ceil{$to} || $c < $ceil{$to}) { $ceil{$to} = $c; $changed = 1; }
        }
    }
}

for my $rel (@files) {
    my $from = $rank_of{$rel};
    my $ceil = $rel =~ m{^tools/} ? ($ceil{$rel} // $tool_default_ceiling) : undef;
    my $ceil_why = defined $ceil ? "tools/ file, ceiling rank $ceil ($layer_name{$ceil})" : '';
    for my $e (@{ $edges{$rel} || [] }) {
        my ($ln, $target) = @$e;
        my ($path, $to) = @{ $hdr{$target} };
        if (!defined $to) {                 # a header of tools/
            fail("$rel:$ln: includes $target ($path): src/ does not include a header of tools/") if defined $from;
            next;
        }
        if (defined $from && $to > $from) {
            fail("$rel:$ln: includes $target (src/$layer_name{$to}, rank $to) from rank $from ($layer_name{$from}): an upward include");
        } elsif (defined $ceil && $to > $ceil) {
            fail("$rel:$ln: includes $target (src/$layer_name{$to}, rank $to): over the $ceil_why");
        }
    }
}

if (@fail) {
    print "check_layer_includes: FAIL (", scalar(@fail), ")\n";
    print "  $_\n" for @fail;
    exit 1;
}
print "check_layer_includes: OK (", scalar(@files), " files, ", scalar(keys %hdr), " headers, no upward include)\n";
exit 0;
