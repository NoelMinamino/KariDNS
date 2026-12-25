#!/usr/bin/perl
# check_monitoring.pl [--root DIR] - docs/monitoring.md and contrib/monitoring/ agree with src/lib/dns_error_codes.h.
#
#  - the tables of docs/monitoring.md list every code once, with the severities of the header;
#  - the class of each code is the one karidns-alert.sh gives it (the script is run with one line per code);
#  - fluent-bit.conf leaves out exactly the codes of class `none';
#  - the expressions of karidns-syslog.conf and fluent-bit-parsers.conf take a real line, and not a code that stands later in one;
#  - every karidns_ metric of karidns-rules.yml is a name of the sources.
use strict;
use warnings;
use File::Basename;
use File::Temp qw(tempdir);

my $root = dirname(__FILE__) . '/..';
$root = $ARGV[1] if @ARGV == 2 && $ARGV[0] eq '--root';
my @err;
sub slurp { open(my $h, '<', $_[0]) or die "$_[0]: $!\n"; local $/; my $s = <$h>; $s =~ s/\r//g; return $s }
my $mon = "$root/contrib/monitoring";

# the codes of the header, with their severities
my (@codes, %sev);
for (split /\n/, slurp("$root/src/lib/dns_error_codes.h")) {
    next unless /^X \(\w+, "([^"]+)", "([CEW]+)"/;
    push @codes, $1;
    $sev{$1} = join ' ', split //, $2;
}
die "no codes in the header\n" unless @codes;

my (%class, %rows);
for (split /\n/, slurp("$root/docs/monitoring.md")) {
    next unless /^\| `([a-z]+(?:\.[a-z-]+)+)` \| ([CEW ]+) \| (now|today|repeat|none) \| ([^|]+?) \| ([^|]+?) \|$/;
    my ($c, $s, $k) = ($1, $2, $3);
    $rows{$c}++;
    $class{$c} = $k;
    push @err, "docs/monitoring.md: $c: severity '$s', the header has '$sev{$c}'" if exists $sev{$c} && $s ne $sev{$c};
}
for my $c (@codes) {
    push @err, "docs/monitoring.md: " . ($rows{$c} ? "two rows" : "no row") . " for $c" unless ($rows{$c} || 0) == 1;
}
push @err, "docs/monitoring.md: $_ is not a code" for grep { !$sev{$_} } sort keys %rows;

# karidns-alert.sh: one line per code, -n 1 so that a `repeat' code is sent at once
my $tmp = tempdir(CLEANUP => 1);
open(my $h, '>', "$tmp/hook.sh") or die;
print $h "#!/bin/sh\ncat > /dev/null\nprintf '%s %s\\n' \"\$1\" \"\$2\" >> $tmp/sent\n";
close $h;
chmod 0755, "$tmp/hook.sh";
open($h, '>', "$tmp/lines") or die;
print $h "Jan  1 00:00:00 ns1 KariDNS[100]: [Zone] ($_) text\n" for @codes, 'new.code';
close $h;
system("sh '$mon/karidns-alert.sh' -n 1 -x '$tmp/hook.sh' < '$tmp/lines'") == 0 or push @err, 'karidns-alert.sh failed';
my %got = map { reverse split } split /\n/, -e "$tmp/sent" ? slurp("$tmp/sent") : '';
for my $c (@codes) {
    my $g = $got{$c} || 'none';
    push @err, "$c: class '" . ($class{$c} // '-') . "' in docs/monitoring.md, '$g' in karidns-alert.sh" unless $g eq ($class{$c} // '-');
}
push @err, "karidns-alert.sh: a code it does not know must be 'today'" unless ($got{'new.code'} || '') eq 'today';

# Fluent Bit leaves out the class none
my $fb = slurp("$mon/fluent-bit.conf");
if ($fb =~ /^\s*exclude\s+code\s+\^\((.*)\)\$\s*$/m) {
    my @out = sort map { s/\\\././gr } split /\|/, $1;
    my @none = sort grep { ($class{$_} // '') eq 'none' } @codes;
    push @err, "fluent-bit.conf leaves out (@out), the class none is (@none)" unless "@out" eq "@none";
} else {
    push @err, 'fluent-bit.conf: no "exclude code ^(...)$" line';
}

# the expressions of syslogd and Fluent Bit
my $line = "Jan  1 00:00:00 ns1 KariDNS[100]: [Frontend 0] (notify.failed) text";
my $forged = "Jan  1 00:00:00 ns1 KariDNS[100]: [Zone] zone '[x] (zone.expired) y' not found";
if (slurp("$mon/karidns-syslog.conf") =~ /^:msg, regex, "(.*)"$/m) {
    my $re = $1 =~ s/\\(.)/$1/gr =~ s/([()])/\\$1/gr;      # (a basic expression: its parentheses are plain characters)
    push @err, 'karidns-syslog.conf: the expression misses a coded line' unless '[Frontend 0] (notify.failed) text' =~ /$re/ && '[DB] (db.memory) t' =~ /$re/;
    push @err, 'karidns-syslog.conf: the expression takes a code that stands later' if "[Zone] zone '[x] (zone.expired) y' not found" =~ /$re/;
} else {
    push @err, 'karidns-syslog.conf: no ":msg, regex" line (ereregex is inverted in FreeBSD 15.1)';
}
if (slurp("$mon/fluent-bit-parsers.conf") =~ /^\s*Regex\s+(.*)$/m) {
    my $re = qr/$1/;
    push @err, 'fluent-bit-parsers.conf: a coded line is not split' unless $line =~ $re && ($+{code} // '') eq 'notify.failed' && $+{component} eq 'Frontend 0';
    push @err, 'fluent-bit-parsers.conf: a code that stands later is taken' unless $forged =~ $re && !defined $+{code};
} else {
    push @err, 'fluent-bit-parsers.conf: no Regex';
}

# the metrics of the rules
my $src = join '', map { slurp($_) } glob("$root/src/server/*/*.c"), glob("$root/tools/admin/karictl*.c");
my %seen;
for my $m (slurp("$mon/karidns-rules.yml") =~ /\b(karidns_[a-z_]+)/g) {
    next if $seen{$m}++ || $m eq 'karidns_up';
    push @err, "karidns-rules.yml: $m is not a metric of the sources" unless $src =~ /\Q$m\E\b/;
}

if (@err) {
    print "$_\n" for @err;
    exit 1;
}
printf "%d codes: docs/monitoring.md, karidns-alert.sh and fluent-bit.conf agree\n", scalar @codes;
