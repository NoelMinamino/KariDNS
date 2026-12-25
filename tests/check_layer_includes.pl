#!/usr/bin/perl
# check_layer_includes.pl - the layer rule of the C sources (0.8 R3): an include goes to the same layer or a lower one, never up.
#
#   rank 0  src/lib/       portable core: wire format, utils, zone text parser, CIDR, diagnostics (dag, dnsqps and dnsswarm link only this)
#   rank 1  src/config/    named.conf parser, TSIG / ACL
#   rank 1  src/ctl/       the KDCTL/1 protocol library of the control channel: an island, see 6.
#   rank 1  src/tls/       karidns-tls, the TLS end of the server: an island too (it is a program of its own), see 6.
#   rank 2  src/ctrld/     karidns-ctrl and karidns-ctrl-tx, the programs of the control channel: an island that nobody includes, see 6.
#   rank 2  src/zone/      compiled zone image, zone lint
#   rank 3  src/db/        database loader, drivers, KDB1 stream, PowerDNS reader
#   rank 4  src/zoneio/    zone text / rows / render / changes / import / export (karidns-zone)
#   rank 5  src/server/*/  the server (core, query, xfr, store, dbsync: one layer, split only to find files)
#
# Checks (every failure is printed as file:line, the exit status is 1 if there is any):
#   1. a `#include "x.h"` (or `<x.h>`) under src/ whose x.h lives in a higher rank, or any include of a tools/ header from src/;
#   2. two headers of src/ and tools/ with the same base name (the sources include by base name, with one -I for each directory);
#   3. a .c or .h file directly in the top directory (sources go to src/<layer>/, tools/<dir>/ or tests/), directly in tools/, or in a
#      directory of tools/ that is not one of tools/{dag,dnsqps,dnsswarm,tapstat,admin,common}/;
#   4. no include across tools: a file of tools/X/ includes headers (and .c files) of tools/X/ and tools/common/ only; tools/common/ includes
#      only itself;
#   5. the ceilings of tools/, per directory: dag, dnsqps, dnsswarm, tapstat and common reach rank 0 only; admin rank 4, and in it karictl rank 0
#      and karicheck rank 3.  No tool includes a server header.  A tools/ header gets the lowest ceiling of the tools/ files that include
#      it (transitively), so dag -> tools/common/x.h -> a config header is reported;
#   6. src/ctl/ stands beside the other layers: it includes only src/ctl/ and src/lib/ (never the server or the configuration), and under src/ only
#      src/server/ and src/ctrld/ include it.  The server and the control client link the same protocol code, and neither drags the other in.
#      src/ctrld/ includes src/ctrld/, src/ctl/ and src/lib/, and nobody includes it: the server only starts these programs.
#      src/tls/ has the same rule: karidns-tls holds neither zones nor TSIG keys, and the server takes only the message format from it.  tools/admin/karicheck.c includes it too: it makes the
#      SSL_CTX of karidns-tls to find out whether the files and settings are good (tls_ctx.c needs nothing of the server).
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

my @src_layers = (['src/lib', 0], ['src/config', 1], ['src/ctl', 1], ['src/tls', 1], ['src/ctrld', 2], ['src/zone', 2], ['src/db', 3], ['src/zoneio', 4], ['src/server', 5]);
my %layer_name = (0 => 'lib', 1 => 'config', 2 => 'zone', 3 => 'db', 4 => 'zoneio', 5 => 'server');     # of a ceiling
sub layer_of { return $_[0] =~ m{^src/([^/]+)/} ? $1 : ''; }

# the directories of tools/ and their ceilings; tools/common/ is what the tools share
my %tool_dir_ceiling = (dag => 0, dnsqps => 0, dnsswarm => 0, tapstat => 0, common => 0, admin => 4);
# a file of tools/admin/ with a ceiling under that of the directory (a regexp over the base name)
my @tool_ceiling = (
    [qr/^karictl[._]/, 0],
    [qr/^karicheck\./, 3],
);
sub tool_dir { return $_[0] =~ m{^tools/([^/]+)/} ? $1 : ''; }
sub tool_default_ceiling { return $tool_dir_ceiling{ tool_dir($_[0]) } // 0; }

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
fail("$_: a .c / .h file in the top directory (put it in src/<layer>/, tools/<dir>/ or tests/)") for sort @top;

for my $rel (grep { m{^tools/} } @files) {
    my @part = split m{/}, $rel;
    my $dirs = join(', ', map { "tools/$_" } sort keys %tool_dir_ceiling);
    if (@part == 2) { fail("$rel: a .c / .h file directly in tools/ (put it in one of $dirs)"); }
    elsif (@part != 3 || !exists $tool_dir_ceiling{ $part[1] }) { fail("$rel: not in a known tool directory ($dirs)"); }
}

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
my %tool_c;     # base name of a .c file of tools/ -> its paths
push @{ $tool_c{ basename($_) } }, $_ for grep { m{^tools/.*\.c$} } @files;
my @c_edges;    # [file, line, included .c file of tools/]
for my $rel (@files) {
    open(my $fh, '<', "$root/$rel") or die "$rel: $!\n";
    while (my $line = <$fh>) {
        next unless $line =~ /^\s*#\s*include\s*([<"])([^">]+)[">]/;   # "x.h" and <x.h> (the sources are built with -I src/<layer>)
        my $target = basename($2);
        if (my $c = $tool_c{$target}) { push @c_edges, [$rel, $., $c->[0]]; next; }
        next unless $hdr{$target};          # a system header or a generated file
        push @{ $edges{$rel} }, [$., $target];
    }
    close $fh;
}

# 4. no include across tools
sub cross_tool {
    my ($from, $ln, $path) = @_;
    my ($x, $y) = (tool_dir($from), tool_dir($path));
    return 0 if $x eq '' || $y eq '' || $x eq $y || $y eq 'common';
    fail("$from:$ln: includes $path: tools/$x/ includes only its own directory, tools/common/ and src/ (no include across tools)");
    return 1;
}
for my $e (@c_edges) {
    my ($rel, $ln, $path) = @$e;
    if ($rel =~ m{^src/}) { fail("$rel:$ln: includes $path: src/ does not include a file of tools/"); }
    else { cross_tool($rel, $ln, $path); }
}

# 5. the ceiling of every file of tools/: by directory and name; a tools/ file also takes the lowest ceiling of the tools/ files that
# include it (a fixed point over both header and .c include edges of tools/)
my %ceil;
for my $rel (grep { m{^tools/} } @files) {
    my $b = basename($rel);
    $ceil{$rel} = tool_default_ceiling($rel);
    for my $c (@tool_ceiling) { if ($b =~ $c->[0]) { $ceil{$rel} = $c->[1]; last; } }
}
for (my $changed = 1; $changed;) {
    $changed = 0;
    for my $rel (grep { m{^tools/} } @files) {
        for my $e (@{ $edges{$rel} || [] }) {
            my $to = $hdr{$e->[1]}[0];
            next unless $to =~ m{^tools/} && defined $ceil{$to};
            if ($ceil{$rel} < $ceil{$to}) { $ceil{$to} = $ceil{$rel}; $changed = 1; }
        }
    }
    for my $e (@c_edges) {
        my ($rel, undef, $to) = @$e;
        next unless defined $ceil{$rel} && defined $ceil{$to};
        if ($ceil{$rel} < $ceil{$to}) { $ceil{$to} = $ceil{$rel}; $changed = 1; }
    }
}

for my $rel (@files) {
    my $from = $rank_of{$rel};
    my $ceil = $ceil{$rel};
    my $ceil_why = defined $ceil ? "tools/ file, ceiling rank $ceil ($layer_name{$ceil})" : '';
    for my $e (@{ $edges{$rel} || [] }) {
        my ($ln, $target) = @$e;
        my ($path, $to) = @{ $hdr{$target} };
        if (!defined $to) {                 # a header of tools/
            if (defined $from) { fail("$rel:$ln: includes $target ($path): src/ does not include a header of tools/"); }
            else { cross_tool($rel, $ln, $path); }
            next;
        }
        my ($from_layer, $to_layer) = (layer_of($rel), layer_of($path));
        if (defined $from && $to > $from) {
            fail("$rel:$ln: includes $target (src/$to_layer, rank $to) from rank $from ($from_layer): an upward include");
        } elsif ($from_layer =~ /^(?:ctl|tls)$/ && $to_layer ne $from_layer && $to_layer ne 'lib') {
            fail("$rel:$ln: includes $target (src/$to_layer): src/$from_layer/ includes only src/$from_layer/ and src/lib/");
        } elsif ($from_layer eq 'ctrld' && $to_layer !~ /^(?:ctrld|ctl|lib)$/) {
            fail("$rel:$ln: includes $target (src/$to_layer): src/ctrld/ includes only src/ctrld/, src/ctl/ and src/lib/");
        } elsif ($to_layer eq 'ctrld' && $from_layer ne 'ctrld') {
            fail("$rel:$ln: includes $target (src/ctrld): nobody includes src/ctrld/, the programs of the control channel");
        } elsif ($to_layer =~ /^(?:ctl|tls)$/ && defined $from && $from_layer ne $to_layer && $from_layer ne 'server' && !($from_layer eq 'ctrld' && $to_layer eq 'ctl')) {
            fail("$rel:$ln: includes $target (src/$to_layer): under src/ only src/server/ includes src/$to_layer/", $to_layer eq 'ctl' ? ' (and src/ctrld/)' : '');
        } elsif (defined $ceil && $to > $ceil) {
            fail("$rel:$ln: includes $target (src/$to_layer, rank $to): over the $ceil_why");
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
