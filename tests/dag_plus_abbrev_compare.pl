#!/usr/bin/perl
# dag_plus_abbrev_compare.pl DAG DIG [FULL]
#
# Does dag accept the same +options as dig 9.20 (tools/dag/dag_plus_opts.c)?  Every prefix of every dig keyword is tried, each as +x, +nox,
# +x=1 and +nox=1, then +NOx and the keyword with each letter in upper case, then every name of one or two characters ([a-z0-9-]); with
# FULL (or DAG_PLUS_FULL=1) every name of three characters too.  Both programs run the option followed by -f /dev/null: the options are
# parsed, no query is sent.  An option is rejected when dig says "Invalid option:" (or that it is no longer supported, or wants a
# code point), when dag does.  Exit status 0: no difference except the known ones below; 1: differences (listed); 2: dig is not 9.20.
use strict;
use warnings;

my ($dag, $dig, $full) = @ARGV;
die "usage: $0 DAG DIG [FULL]\n" unless defined $dag && defined $dig;
$full = 1 if $ENV{DAG_PLUS_FULL};

my $ver = `"$dig" -v 2>&1`;
if ($ver !~ /DiG 9\.20\./) { print "dig is not 9.20 ($ver)\n"; exit 2; }

# dig 9.20's keywords (plus_option() of dig.c), the options it refuses as obsolete, and what only dag has
my @kw = qw(aaflag aaonly additional adflag all answer authority badcookie besteffort bufsize cdflag class cmd coflag comments cookie crypto
  defname dnssec do domain dns64prefix edns ednsflags ednsnegotiation ednsopt expandaaaa expire fail fuzztime header-only http http-plain
  http-plain-get http-plain-post https https-get https-post identify idn idnin idnout ignore keepalive keepopen multiline ndots nsid nssearch
  onesoa opcode padding proxy proxy-plain qid qr question raflag rdflag recurse retry retries rrcomments search short showbadcookie showbadvers
  showsearch split stats subnet tcflag tcp time timeout tls tls-ca tls-certfile tls-hostname tls-keyfile trace tries ttl ttlid ttlunits
  unknownformat vc yaml zflag mapped sigchase topdown trusted-key unexpected cookies);
# what only dag has (docs/dag.md): dig refuses them
my @dag_only = qw(allcompare ldnsz glue qmin roothints trace2 trace2-maxqueries mqtype tcp-mss tcp-window tsig sig0 sig0-pkey sig0-name sig0-alg
  sig0-keytag hexdump hexdump-query hexdump-response udp http-get http-post);
my %dag_only = map { $_ => 1 } @dag_only;
push @kw, @dag_only;

my %seen;
my @cand;
sub add { my $s = shift; push @cand, $s unless $seen{$s}++; }
for my $k (@kw) {
    for my $l (1 .. length $k) {
        my $p = substr($k, 0, $l);
        add("+$p"); add("+no$p"); add("+$p=1"); add("+no$p=1"); add("+NO$p");
    }
    for my $i (0 .. length($k) - 1) {
        my $u = $k;
        substr($u, $i, 1) = uc substr($u, $i, 1);
        next if $u eq $k;
        add("+$u"); add("+$u=1"); add("+no$u");
    }
}
my @al = ('a' .. 'z', '0' .. '9', '-');
for my $a (@al) {
    add("+$a");
    for my $b (@al) {
        add("+$a$b");
        if ($full) { add("+$a$b$_") for @al; }
    }
}

sub rejected {
    my ($prog, $opt) = @_;
    pipe(my $r, my $w) or die "pipe: $!";
    my $pid = fork();
    die "fork: $!" unless defined $pid;
    if (!$pid) {
        close $r;
        open STDOUT, '>&', $w or exit 127;
        open STDERR, '>&', $w or exit 127;
        open STDIN, '<', '/dev/null';
        alarm 10;
        exec $prog, '-r', $opt, '-f', '/dev/null' or exit 127;
    }
    close $w;
    local $/;
    my $out = <$r>;
    close $r;
    waitpid($pid, 0);
    $out = '' unless defined $out;
    return $out =~ /^Invalid option: |no longer supported|no code point specified/m ? 1 : 0;
}

# The differences that are on purpose (docs/dag.md, "+ option spelling"):
sub allowed {
    my ($opt, $dig_rej, $dag_rej) = @_;
    (my $b = $opt) =~ s/^\+//;
    my $has_val = $b =~ s/=.*//s;
    $b =~ s/^no//i;
    my $b0 = $b;   # dig's switch reads the first letters as written: +uNexpected is not +unexpected, it falls into the no-op of 'u'
    $b = lc $b;
    return 1 if $b0 =~ /^u/ && $b0 !~ /^un/;                       # dig ignores +u... silently (a fallthrough of its switch); dag: +udp only
    # Only the exact prefixes where dig 9.20 reads past its keyword table (or skips full spelling on http-plain*):
    # do NOT broaden to https-g / https-p / proxy-p, which dag accepts and must keep matching dig on.
    my %dig_ub_prefix = map { $_ => 1 } qw(
        ht htt http- http-p http-pl http-pla http-plai
        http-plain- http-plain-g http-plain-ge http-plain-p http-plain-po http-plain-pos
        https- pr pro proxy-
    );
    return 1 if !$dig_rej && $dag_rej && $dig_ub_prefix{$b};
    # dig rejects "=1" on DoH / proxy options as a bad endpoint path (must start with '/') or bad proxy address syntax, whereas dag accepts any string there
    return 1 if $has_val && $dig_rej && !$dag_rej && !$dig_ub_prefix{$b}
        && $b =~ /^(https?|https-g(?:e|et)?|https-p(?:o|os|ost)?|http-plain(?:-(?:get|post))?|prox(?:y|y-p(?:l|la|lai|lain)?)?)$/;
    return 1 if $dig_rej && !$dag_rej && $dag_only{$b};         # an option dig does not have
    return 1 if $dig_rej && !$dag_rej && $b =~ /^pa(d|dd|ddi|ddin|dding)?$/;   # +padding and +nopadding without a value: dag extension
    return 0;
}

my ($n, $bad) = (0, 0);
for my $opt (@cand) {
    my $dig_rej = rejected($dig, $opt);
    my $dag_rej = rejected($dag, $opt);
    $n++;
    next if $dig_rej == $dag_rej;
    next if allowed($opt, $dig_rej, $dag_rej);
    $bad++;
    printf "DIFF %s: dig %s, dag %s\n", $opt, $dig_rej ? 'rejects' : 'accepts', $dag_rej ? 'rejects' : 'accepts';
}
print "compared $n options, $bad differences\n";
exit($bad ? 1 : 0);
