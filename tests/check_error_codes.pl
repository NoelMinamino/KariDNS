#!/usr/bin/perl
# check_error_codes.pl - the error codes of the server's log, "[Prefix] (code) text": the table (src/lib/dns_error_codes.h), the calls in src/
# and docs/errors.md say the same.
#
#   check_error_codes.pl [--root DIR]            all checks; exit 0 = they agree, 1 = every difference is on stderr
#   check_error_codes.pl [--root DIR] --list     the codes, one per line
#
# The table: one entry per line, ID = the name in capitals ('.' and '-' as '_'), names unique, in a known area and not one of karicheck's
# (dns_diag_codes.h), severities of C E W D, a description.
# The calls: every code in a format string is in the table, every code of the table is used, and the prefixes and severities of the calls of a
# code are exactly those of its entry.  Recognized: syslog() / kdns_logc() / logev_post() with "[Prefix] (code) ...", st_log() of the store
# with "(code) store: ..." (dns_db_store.c puts "[Store] " in front) and server_code("(code) ") of karidns-dbloader (its lines get "[DB] ").
# LOG_NOTICE and below next to a code are the other half of a ?: (the same message about a normal end has no code), never the only severity.
# The docs: one table row per code in the order of the table, with its severities and prefixes and its description, a likely cause and an
# action; and every "[Prefix] (code)" that README.md or a file of docs/ quotes is a code of the table.
use strict;
use warnings;
use File::Find ();

my $root = $0;
$root =~ s{/[^/]*$}{} or $root = '.';
$root .= '/..';
my $list = 0;
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root' && @ARGV) { $root = shift @ARGV; }
    elsif ($a eq '--list') { $list = 1; }
    else { print STDERR "usage: check_error_codes.pl [--root DIR] [--list]\n"; exit 2; }
}
my $AREAS = join '|', qw(start conf log proc zone db store xfr notify ctl program alert);
my @SEV = ([ C => 'critical', 'LOG_CRIT' ], [ E => 'error', 'LOG_ERR' ], [ W => 'warning', 'LOG_WARNING' ], [ D => 'debug 1', '' ]);
my $CODE = qr/[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+/;
my @err;

sub slurp {
    my ($f) = @_;
    open my $in, '<:raw', $f or die "cannot read $f: $!\n";
    local $/;
    my $t = <$in>;
    close $in;
    $t =~ s/\r\n/\n/g;
    return $t;
}

# ---- the table
my (@codes, %code, %id);
my $n = 0;
for (split /\n/, slurp("$root/src/lib/dns_error_codes.h")) {
    $n++;
    next unless /^\s*X\s*\(/;
    if (!/^X \((\w+), "([^"]+)", "([A-Z]+)", "([A-Za-z]+(?: [A-Za-z]+)*)", "([^"]+)"\)$/) {
        push @err, "dns_error_codes.h:$n: not in the form X (ID, \"code\", \"levels\", \"Prefix ...\", \"description\")";
        next;
    }
    my $c = { id => $1, name => $2, sev => $3, prefix => [ split / /, $4 ], desc => $5 };
    my $at = "dns_error_codes.h:$n ($c->{name})";
    (my $want = uc $c->{name}) =~ tr/.-/__/;
    push @err, "$at: the ID is $c->{id}, it must be $want" if $c->{id} ne $want;
    push @err, "$at: ID used twice" if $id{ $c->{id} }++;
    push @err, "$at: code used twice" if $code{ $c->{name} };
    push @err, "$at: not '<area>.<subject>[.<detail>]' in lowercase, with area $AREAS" unless $c->{name} =~ /^(?:$AREAS)\./ && $c->{name} =~ /^$CODE$/;
    push @err, "$at: the severities are not some of C E W D in this order" unless $c->{sev} =~ /^C?E?W?D?$/;
    push @err, "$at: the description is longer than 160 characters" if length $c->{desc} > 160;
    push @codes, $c;
    $code{ $c->{name} } = $c;
}
push @err, "no codes found in dns_error_codes.h" unless @codes;
if ($list) { print "$_->{name}\n" for @codes; exit(@err ? 1 : 0); }
for (split /\n/, slurp("$root/src/lib/dns_diag_codes.h")) {
    push @err, "$1 is a code of karicheck too (dns_diag_codes.h)" if /^\s*XR?\s*\(\w+, "([^"]+)"/ && $code{$1};
}

# ---- the calls
my @src;
File::Find::find({ no_chdir => 1, wanted => sub { push @src, $File::Find::name if /\.[ch]$/ && !/dns_(?:error|diag)_codes\.h$/ } }, "$root/src");
my (%sev, %prefix, $calls);
for my $f (sort @src) {
    my $t = slurp($f);
    (my $name = $f) =~ s{^\Q$root\E/}{};
    # comments become blanks (the line numbers stay); strings and character constants are kept
    $t =~ s{("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(/\*.*?\*/|//[^\n]*)}{ my ($s, $c) = ($1, $2); defined $s ? $s : do { $c =~ s/[^\n]/ /g; $c } }gse;
    while ($t =~ /"(?:\[([A-Za-z]+)(?: %d)?\] )?\(($CODE)\) /g) {
        my ($p, $c, $pos) = ($1, $2, $-[0]);
        my $at = "$name:" . (1 + (substr($t, 0, $pos) =~ tr/\n//));
        # the statement so far, from the last call that writes a line
        my $before = substr($t, $pos > 600 ? $pos - 600 : 0, $pos > 600 ? 600 : $pos);
        my ($fn, $args) = $before =~ /.*\b(syslog|kdns_logc|logev_post|st_log|server_code)\s*\(([^;]*)$/s;
        if (!defined $fn) { push @err, "$at: ($c) is not in a call that writes a log line"; next; }
        $calls++;
        my @s;
        if ($fn eq 'server_code') { ($p, @s) = ('DB', 'E') unless defined $p; }
        elsif ($fn eq 'st_log') {
            push @err, "$at: ($c) is not followed by \"store: \"" unless substr($t, $pos) =~ /^"\($CODE\) store: /;
            $p = 'Store' unless defined $p;
            @s = $args =~ /,\s*3\s*,/ ? 'E' : $args =~ /,\s*4\s*,/ ? 'W' : ();
        }
        elsif ($fn eq 'logev_post') { @s = $args =~ /,\s*1\s*,/ ? 'D' : (); }
        else { @s = map { $_->[2] && $args =~ /\b$_->[2]\b/ ? $_->[0] : () } @SEV; }
        push @err, "$at: ($c) has no \"[Prefix] \" in front" unless defined $p;
        push @err, "$at: ($c) is not in a line of severity critical, error, warning or debug 1" unless @s;
        if (!$code{$c}) { push @err, "$at: ($c) is not in dns_error_codes.h"; next; }
        $sev{$c}{$_} = $at for @s;
        $prefix{$c}{$p} = $at if defined $p;
    }
}
for my $c (@codes) {
    my $name = $c->{name};
    if (!$sev{$name}) { push @err, "$name: no call in src/ writes it"; next; }
    my %s = map { $_ => 1 } split //, $c->{sev};
    my %p = map { $_ => 1 } @{ $c->{prefix} };
    push @err, "$name: a line of severity $_ ($sev{$name}{$_}) is not in the table" for grep { !$s{$_} } sort keys %{ $sev{$name} };
    push @err, "$name: the table has severity $_, no call has it" for grep { !$sev{$name}{$_} } sort keys %s;
    push @err, "$name: the prefix [$_] ($prefix{$name}{$_}) is not in the table" for grep { !$p{$_} } sort keys %{ $prefix{$name} };
    push @err, "$name: the table has the prefix [$_], no call has it" for grep { !$prefix{$name}{$_} } sort keys %p;
}

# ---- the docs
my (@rows, %row);
$n = 0;
for (split /\n/, slurp("$root/docs/errors.md")) {
    $n++;
    next unless /^\|\s*`([^`]+)`\s*\|/;
    my $name = $1;
    my @c = map { s/^\s+|\s+$//gr } split /(?<!\\)\|/;
    my $at = "docs/errors.md:$n ($name)";
    push @err, "$at: two rows" if $row{$name}++;
    my $c = $code{$name};
    if (!$c) { push @err, "$at: not a code of dns_error_codes.h"; next; }
    push @rows, $name;
    if (@c != 6) { push @err, "$at: not 5 cells"; next; }
    my $lines = join(', ', map { $c->{sev} =~ /$_->[0]/ ? $_->[1] : () } @SEV) . '; ' . join(', ', map { "`[$_]`" } @{ $c->{prefix} });
    push @err, "$at: the second cell must be: $lines" if $c[2] ne $lines;
    push @err, "$at: the third cell must be: $c->{desc}" if $c[3] ne $c->{desc};
    push @err, "$at: no likely cause" unless length $c[4];
    push @err, "$at: no action" unless length $c[5];
}
push @err, "docs/errors.md: no row for $_" for grep { !$row{$_} } map { $_->{name} } @codes;
push @err, 'docs/errors.md: the rows are not in the order of dns_error_codes.h'
    if !@err && join(' ', @rows) ne join(' ', map { $_->{name} } @codes);
for my $f ("$root/README.md", sort glob("$root/docs/*.md")) {
    next unless -f $f;
    my $t = slurp($f);
    (my $name = $f) =~ s{^\Q$root\E/}{};
    while ($t =~ /\[[A-Z][A-Za-z]*(?: N| \d+)?\] \(($CODE)\)/g) { push @err, "$name: quotes ($1), which is not a code of dns_error_codes.h" unless $code{$1}; }
}

if (@err) { print STDERR "$_\n" for @err; exit 1; }
printf "%d error codes, %d calls: the table, src/ and docs/errors.md agree\n", scalar @codes, $calls;
