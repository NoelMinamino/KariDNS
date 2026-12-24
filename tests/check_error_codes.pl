#!/usr/bin/perl
# check_error_codes.pl - the error codes of the server's log, "[Prefix] (code) text": the table (src/lib/dns_error_codes.h), the calls in src/
# and docs/errors.md say the same.
#
#   check_error_codes.pl [--root DIR]            all checks; exit 0 = they agree, 1 = every difference is on stderr
#   check_error_codes.pl [--root DIR] --list     the codes, one per line
#   check_error_codes.pl [--root DIR] --counts   the codes with the number of calls found in src/
#
# The table: one entry per line, ID = the name in capitals ('.' and '-' as '_'), names unique, in a known area and not one of karicheck's
# (dns_diag_codes.h), severities of C E W, the number of its calls, a description.
# The calls: a string that starts with "[Prefix] (" (any blanks) has a code there, in its exact form and with one blank on each side; every code
# is in the table, and the number, the prefixes and the severities of the calls of a code are exactly those of its entry, so a code that is
# lost or mistyped at one of several calls is found.  A new or removed call changes the number in the table (--counts prints the real ones).
# Recognized: syslog() / kdns_logc() / logev_post() with "[Prefix] (code) ...", st_log() of the store with "(code) store: ..." (dns_db_store.c
# puts "[Store] " in front) and server_code("(code) ") of karidns-dbloader (its lines get "[DB] ").
# A helper program of the manager (dns_child_sup.h) has its codes in a constant, `codes = { .stopped = "tls.proxy.stopped", ... }`, and dns_child_sup.c
# writes them with "[Manager] (%s) ...", g->codes.stopped: such a call counts once for the code of that field of every helper.
# LOG_NOTICE and below next to a code are the other half of a ?: (the same message about a normal end has no code), never the only severity.
# The docs: one table row per code in the order of the table, with its severities and prefixes and its description, a likely cause and an
# action; every "[Prefix] (code)" that README.md or a file of docs/ quotes is a code of the table, and a quoted line that a call writes with a
# code has the code there too.
use strict;
use warnings;
use File::Find ();

my $root = $0;
$root =~ s{/[^/]*$}{} or $root = '.';
$root .= '/..';
my ($list, $counts) = (0, 0);
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root' && @ARGV) { $root = shift @ARGV; }
    elsif ($a eq '--list') { $list = 1; }
    elsif ($a eq '--counts') { $counts = 1; }
    else { print STDERR "usage: check_error_codes.pl [--root DIR] [--list|--counts]\n"; exit 2; }
}
my $AREAS = join '|', qw(start conf log proc zone db store catalog xfr notify tls ctl ctrl program alert);
my @SEV = ([ C => 'critical', 'LOG_CRIT' ], [ E => 'error', 'LOG_ERR' ], [ W => 'warning', 'LOG_WARNING' ]);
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
    if (!/^X \((\w+), "([^"]+)", "([A-Z]+)", (\d+), "([A-Za-z]+(?: [A-Za-z]+)*)", "([^"]+)"\)$/) {
        push @err, "dns_error_codes.h:$n: not in the form X (ID, \"code\", \"levels\", calls, \"Prefix ...\", \"description\")";
        next;
    }
    my $c = { id => $1, name => $2, sev => $3, calls => $4, prefix => [ split / /, $5 ], desc => $6 };
    my $at = "dns_error_codes.h:$n ($c->{name})";
    (my $want = uc $c->{name}) =~ tr/.-/__/;
    push @err, "$at: the ID is $c->{id}, it must be $want" if $c->{id} ne $want;
    push @err, "$at: ID used twice" if $id{ $c->{id} }++;
    push @err, "$at: code used twice" if $code{ $c->{name} };
    push @err, "$at: not '<area>.<subject>[.<detail>]' in lowercase, with area $AREAS" unless $c->{name} =~ /^(?:$AREAS)\./ && $c->{name} =~ /^$CODE$/;
    push @err, "$at: the severities are not some of C E W in this order" unless $c->{sev} =~ /^C?E?W?$/;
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
my (%sev, %prefix, %n, @quote);
my (@helper, @field_call);        # [ file:line, field, code ] of the helpers; [ file:line, field, prefix, severities, text ] of the calls that take a code from there
my $calls = 0;
for my $f (sort @src) {
    my $t = slurp($f);
    (my $name = $f) =~ s{^\Q$root\E/}{};
    # comments become blanks (the line numbers stay); strings and character constants are kept
    $t =~ s{("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(/\*.*?\*/|//[^\n]*)}{ my ($s, $c) = ($1, $2); defined $s ? $s : do { $c =~ s/[^\n]/ /g; $c } }gse;
    while ($t =~ /("\[[A-Za-z]+(?: %d)?\]\s*\(|\b(?:st|tls|ctrl)_log\s*\([^";]*"\s*\(|\bserver_code\s*\(\s*")([^"]{0,60})/g) {
        my ($head, $rest, $pos) = ($1, $2, $-[0]);
        if ($rest =~ /^%s\) \S/ && $head =~ /^"\[(\w+)\] \($/) {
            my $p = $1;
            my $at = "$name:" . (1 + (substr($t, 0, $pos) =~ tr/\n//));
            my ($text, $field) = substr($t, $pos) =~ /^"\[\w+\] \(%s\) ([^"\\]*)[^"]*"\s*,\s*[\w.>-]*\bcodes\.(\w+)\s*,/;
            if (!defined $field) { push @err, "$at: a code that is not written here must be a field of `codes` (dns_child_sup.h)"; next; }
            my ($args) = substr($t, $pos > 200 ? $pos - 200 : 0, $pos > 200 ? 200 : $pos) =~ /.*\bsyslog\s*\(([^;]*)$/s;
            my @s = map { ($args // '') =~ /\b$_->[2]\b/ ? $_->[0] : () } @SEV;
            push @err, "$at: the code of `codes.$field` is not in a syslog() of severity critical, error or warning" unless @s;
            push @field_call, [ $at, $field, $p, \@s, $text ];
            next;
        }
        my $ok = $head =~ /^"/ ? $head =~ /\] \($/ && $rest =~ /^$CODE\) \S/ : $head =~ /^(?:st|tls|ctrl)_log/ ? $head =~ /"\($/ && $rest =~ /^$CODE\) \S/ : $rest =~ /^\($CODE\) $/;
        push @err, "$name:" . (1 + (substr($t, 0, $pos) =~ tr/\n//)) . ": a malformed code, not \"[Prefix] (area.subject) text\": " . ($head =~ s/.*(?=")//sr) . $rest unless $ok;
    }
    while ($t =~ /\bcodes\s*=\s*(?:\(child_codes_t\)\s*)?\{([^{}]*)\}/g) {
        my ($in, $pos) = ($1, $-[0]);
        my $at = "$name:" . (1 + (substr($t, 0, $pos) =~ tr/\n//));
        my %f = $in =~ /\.(\w+)\s*=\s*"([^"]*)"/g;
        push @err, "$at: `codes` of a helper needs .stopped and .unusable, and nothing else" if join(' ', sort keys %f) ne 'stopped unusable';
        push @helper, [ $at, $_, $f{$_} ] for sort keys %f;
    }
    while ($t =~ /"(?:\[([A-Za-z]+)(?: %d)?\] )?\(($CODE)\) /g) {
        my ($p, $c, $pos) = ($1, $2, $-[0]);
        my $at = "$name:" . (1 + (substr($t, 0, $pos) =~ tr/\n//));
        # the statement so far, from the last call that writes a line
        my $before = substr($t, $pos > 600 ? $pos - 600 : 0, $pos > 600 ? 600 : $pos);
        my ($fn, $args) = $before =~ /.*\b(syslog|kdns_logc|logev_post|st_log|tls_log|ctrl_log|server_code)\s*\(([^;]*)$/s;
        if (!defined $fn) { push @err, "$at: ($c) is not in a call that writes a log line"; next; }
        $calls++;
        $n{$c}++;
        my @s;
        if ($fn eq 'server_code') {     # (the severity is the one of the lg() call around it; the errors of a read are put together before it)
            $p = 'DB' unless defined $p;
            (my $code_only = substr($t, 0, $pos)) =~ s/^.*\n(?=(?:[^\n]*\n){8})//s;
            $code_only =~ s/"(?:\\.|[^"\\\n])*"/""/g;
            my ($lg) = $code_only =~ /.*\blg\s*\(\s*(LOG_\w+)\s*,[^;]*$/s;
            @s = map { ($lg // 'LOG_ERR') eq $_->[2] ? $_->[0] : () } @SEV;
        }
        elsif ($fn eq 'st_log') {
            push @err, "$at: ($c) is not followed by \"store: \"" unless substr($t, $pos) =~ /^"\($CODE\) store: /;
            $p = 'Store' unless defined $p;
            @s = $args =~ /,\s*3\s*,/ ? 'E' : $args =~ /,\s*4\s*,/ ? 'W' : ();
        }
        elsif ($fn eq 'tls_log') {      # (karidns-tls: tls_log() writes "[TLS] " in front, and the manager logs the line as it comes)
            $p = 'TLS' unless defined $p;
            @s = map { $args =~ /\b$_->[2]\b/ ? $_->[0] : () } @SEV;
        }
        elsif ($fn eq 'ctrl_log') {     # (the same for karidns-ctrl: "[CTRL] ")
            $p = 'CTRL' unless defined $p;
            @s = map { $args =~ /\b$_->[2]\b/ ? $_->[0] : () } @SEV;
        }
        elsif ($fn eq 'logev_post') { @s = $args =~ /\bLOG_LVL_ERROR\b/ ? 'E' : $args =~ /\bLOG_LVL_WARNING\b/ ? 'W' : (); }
        else { @s = map { $args =~ /\b$_->[2]\b/ ? $_->[0] : () } @SEV; }
        push @err, "$at: ($c) has no \"[Prefix] \" in front" unless defined $p;
        push @err, "$at: ($c) is not in a line of severity critical, error or warning" unless @s;
        if (!$code{$c}) { push @err, "$at: ($c) is not in dns_error_codes.h"; next; }
        $sev{$c}{$_} = $at for @s;
        $prefix{$c}{$p} = $at if defined $p;
        # the start of the text, for the lines the docs quote
        my ($text) = substr($t, $pos) =~ /^"[^"]*?\($CODE\) ([^"\\]*)/;
        push @quote, [ $c, $p, $text ] if defined $p && defined $text;
    }
}
# the codes of the helpers, once for each of those calls
for my $h (@helper) {
    my ($at, $field, $c) = @$h;
    my @on = grep { $_->[1] eq $field } @field_call;
    if (!$code{$c}) { push @err, "$at: ($c) is not in dns_error_codes.h"; next; }
    push @err, "$at: no call writes `codes.$field`" unless @on;
    for my $k (@on) {
        $calls++;
        $n{$c}++;
        $sev{$c}{$_} = $k->[0] for @{ $k->[3] };
        $prefix{$c}{ $k->[2] } = $k->[0];
        push @quote, [ $c, $k->[2], $k->[4] ];
    }
}
if ($counts) { print "$_->{name} ", $n{ $_->{name} } || 0, "\n" for @codes; exit 0; }
for my $c (@codes) {
    my $name = $c->{name};
    if (!$sev{$name}) { push @err, "$name: no call in src/ writes it"; next; }
    push @err, "$name: $n{$name} calls in src/, the table says $c->{calls} (a code lost or added at a call?  When the calls are right: write this number into src/lib/dns_error_codes.h; tests/check_error_codes.pl --counts lists all)" if $n{$name} != $c->{calls};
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
my %said;
# a quoted line without its code: the first words of a call's text (32 characters or more of them fixed), a conversion is any word
my @bare;
for my $q (@quote) {
    my ($c, $p, $text) = @$q;
    my ($re, $fixed) = ('', 0);
    for my $w (split / /, $text) {
        last if $fixed >= 32;
        if ($w =~ /%/) { $re .= '\S+ '; } else { $re .= quotemeta($w) . ' '; $fixed += length $w; }
    }
    push @bare, [ $c, qr/\[$p(?: N| \d+| <n>)?\] $re/ ] if $fixed >= 16;
}
for my $f ("$root/README.md", sort glob("$root/docs/*.md")) {
    next unless -f $f;
    my $t = slurp($f);
    (my $name = $f) =~ s{^\Q$root\E/}{};
    while ($t =~ /\[[A-Za-z]+(?: N| \d+| <n>)?\]\s+\(([\w.-]+)\)/g) { push @err, "$name: quotes ($1), which is not a code of dns_error_codes.h" unless $code{$1} || $1 eq 'code'; }
    $t =~ s/\n[ \t]*/ /g;
    for my $b (@bare) { push @err, "$name: quotes \"$1\" without its code ($b->[0])" if "$t " =~ /($b->[1])/ && !$said{"$name $b->[0]"}++; }
}

if (@err) { print STDERR "$_\n" for @err; exit 1; }
printf "%d error codes, %d calls: the table, src/ and docs/errors.md agree\n", scalar @codes, $calls;
