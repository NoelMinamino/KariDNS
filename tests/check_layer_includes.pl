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
#   1. a `#include "x.h"` under src/ whose x.h lives in a higher rank;
#   2. two headers of src/ and tools/ with the same base name (the sources include by base name, with one -I for each directory);
#   3. a .c or .h file directly in the top directory (sources go to src/<layer>/, tools/ or tests/);
#   4. the ceilings of tools/: dag*, dnsqps*, dnstap_decode, tapstat*, karidns_tapstat, karictl reach rank 0 only; karicheck rank 3;
#      karidns_zone rank 4; any other file of tools/ stays below rank 5.  No tool includes a server header.
#
# Usage: perl tests/check_layer_includes.pl [--root DIR]     (DIR: the top of a checkout; default: the one this script is in)
# Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use File::Find;
use File::Basename qw(basename dirname);
use File::Spec;
use Cwd qw(abs_path);

my $root;
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root') { $root = shift @ARGV; defined $root or die "--root needs a directory\n"; }
    elsif ($a eq '-h' || $a eq '--help') { print "Usage: $0 [--root DIR]\n"; exit 0; }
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
);
my $tool_default_ceiling = 4;   # any other file in tools/: nothing of the server

my @fail;
sub fail { push @fail, join('', @_); }

# repo-relative path (forward slashes) of every .c / .h under src/ and tools/
my @files;
for my $d ('src', 'tools') {
    next unless -d "$root/$d";
    find({ no_chdir => 1, wanted => sub {
        return unless -f $_ && /\.[ch]$/;
        my $rel = File::Spec->abs2rel($File::Find::name, $root);
        $rel =~ s{\\}{/}g;
        push @files, $rel;
    } }, "$root/$d");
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
opendir(my $dh, $root) or die "$root: $!\n";
for my $e (sort readdir $dh) {
    fail("$e: a .c / .h file in the top directory (put it in src/<layer>/, tools/ or tests/)") if $e =~ /\.[ch]$/ && -f "$root/$e";
}
closedir $dh;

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

# 1. and 4. the includes
for my $rel (@files) {
    my $from = $rank_of{$rel};
    my ($ceil, $ceil_why);
    if ($rel =~ m{^tools/}) {
        my $b = basename($rel);
        $ceil = $tool_default_ceiling;
        for my $c (@tool_ceiling) { if ($b =~ $c->[0]) { $ceil = $c->[1]; last; } }
        $ceil_why = "tools/ file, ceiling rank $ceil ($layer_name{$ceil})";
    }
    open(my $fh, '<', "$root/$rel") or die "$rel: $!\n";
    while (my $line = <$fh>) {
        next unless $line =~ /^\s*#\s*include\s+"([^"]+)"/;
        my $target = basename($1);
        my $t = $hdr{$target} or next;      # system header or generated file
        my $to = $t->[1];
        next unless defined $to;            # a header of tools/
        if (defined $from && $to > $from) {
            fail("$rel:$.: includes $target (src/$layer_name{$to}, rank $to) from rank $from ($layer_name{$from}): an upward include");
        } elsif (defined $ceil && $to > $ceil) {
            fail("$rel:$.: includes $target (src/$layer_name{$to}, rank $to): over the $ceil_why");
        }
    }
    close $fh;
}

if (@fail) {
    print "check_layer_includes: FAIL (", scalar(@fail), ")\n";
    print "  $_\n" for @fail;
    exit 1;
}
print "check_layer_includes: OK (", scalar(@files), " files, ", scalar(keys %hdr), " headers, no upward include)\n";
exit 0;
