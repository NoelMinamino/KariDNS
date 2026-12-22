#!/usr/bin/perl
# check_makefile_lists.pl - the hand-written lists of the Makefile agree with each other (0.8).  A unit test is registered in many places,
# and a list that is left behind shows up late or never (a binary that no run builds, coverage that leaves a test out).
#
# A unit test is a Makefile target test_NAME (not a -asan / -tsan / -codelog variant).  Each one must be
#   in UT_BINS, run by a prerequisite of unit-tests, in UT_ASAN_BINS as test_NAME-asan (with a rule), in COV_BIN_OBJS, built by
#   coverage-build, removed by clean, and registered in tests/run_all_suite.sh as a "unit" "bin" test
# unless %exempt below says why not.  Also:
#   - tests/test_*.c that no rule or list of the Makefile names (%helper: sources that are no test of their own);
#   - COV_BIN_OBJS against coverage-build (everything listed is built) and clean (everything listed is removed);
#   - COV_FUZZ_BINS against COV_FUZZ_OBJS and the rules under $(COV_FUZZ_DIR);
#   - UT_PORTABLE_ASAN_BINS is part of UT_ASAN_BINS (UT_PORTABLE_TESTS is not checked here); every FUZZ_*_TARGET and TSAN_TEST_BINS entry is removed by clean or clean-fuzz;
#   - a name twice in one list, and a .c file that a list or prerequisite names but that does not exist.
#
# Usage: perl tests/check_makefile_lists.pl [--root DIR]     (DIR: the top of a checkout; default: the one this script is in)
# The Makefile is read as text: =, +=, ?= and $(NAME), $(NAME:old=new) are expanded; a != line has no value here.
# Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use File::Basename qw(dirname);
use File::Spec;
use Cwd qw(abs_path);

# test => { check => reason }.  The checks: ut (UT_BINS and unit-tests), asan, suite.
my %exempt;
my $sweep = 'a long coverage sweep: make sweep-tests and make coverage run it, not unit-tests';
my $nowrap = 'fault injection: built with -Wl,--wrap of malloc and friends, which the sanitizers intercept themselves';
$exempt{$_}{ut} = $sweep for qw(test_coverage_sweep test_coverage_sweep_dag test_coverage_sweep_net test_coverage_sweep_tools);
# test_coverage_sweep_net has an -asan build (it forks its fake servers before any thread); the other sweeps have none
$exempt{$_}{asan} = $sweep for qw(test_coverage_sweep test_coverage_sweep_dag test_coverage_sweep_tools);
$exempt{$_}{asan} = $nowrap for qw(test_fi_parsers test_fi_wire test_fi_snapshot test_fi_xfr test_fi_misc test_fi_dag);
my %helper = map { $_ => 1 } qw(tests/test_syslog_quiet.c tests/test_coverage_sweep_karictl_main.c);

my $root;
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root') { $root = shift @ARGV; defined $root or die "--root needs a directory\n"; }
    elsif ($a eq '-h' || $a eq '--help') { print "Usage: $0 [--root DIR]\n"; exit 0; }
    else { die "unknown argument: $a\n"; }
}
$root = abs_path(File::Spec->catdir(dirname($0), File::Spec->updir)) unless defined $root;

sub slurp {
    my ($f) = @_;
    open my $h, '<', "$root/$f" or die "$root/$f: $!\n";
    local $/;
    my $t = <$h>;
    close $h;
    $t =~ s/\r//g;
    return $t;
}

my @fail;
sub fail { push @fail, join('', @_); }

# --- read the Makefile --------------------------------------------------------------------------------------------------------------------
my (%var, @rules);    # rules: { targets => [..], deps => 'text', recipe => [..] }
{
    my $text = slurp('Makefile');
    $text =~ s/\\\n[ \t]*/ /g;
    my $rule;
    for my $line (split /\n/, $text) {
        if ($line =~ /^\t/) { push @{ $rule->{recipe} }, $line if $rule; next; }
        next if $line =~ /^\s*(?:#|$)/;
        undef $rule;
        if ($line =~ /^([A-Za-z_][A-Za-z0-9_]*)\s*(\+=|\?=|!=|:=|=)\s*(.*)$/) {
            my ($n, $op, $v) = ($1, $2, $3);
            if    ($op eq '+=') { $var{$n} = defined $var{$n} ? "$var{$n} $v" : $v; }
            elsif ($op eq '?=') { $var{$n} = $v unless defined $var{$n}; }
            elsif ($op eq '!=') { $var{$n} = ''; }
            else                { $var{$n} = $v; }
        }
        elsif ($line =~ /^([^\s#=:][^#=]*?):(?!=)\s*(.*)$/) {
            $rule = { head => $1, deps => $2, recipe => [] };
            push @rules, $rule;
        }
    }
}

$var{MAKE} = 'make';

sub expand {
    my ($s, $depth) = @_;
    $depth ||= 0;
    die "variable recursion\n" if $depth > 30;
    1 while $s =~ s{\$\(([A-Za-z_][A-Za-z0-9_]*)(?::([^()=]*)=([^()]*))?\)}{
        my ($n, $old, $new) = ($1, $2, $3);
        my $v = expand(defined $var{$n} ? $var{$n} : '', $depth + 1);
        if (defined $old) { $v = join ' ', map { my $w = $_; $w =~ s/\Q$old\E$/$new/; $w } split ' ', $v; }
        $v;
    }ge;
    return $s;
}
sub words { return split ' ', expand(defined $_[0] ? $_[0] : ''); }
sub list  { my ($n) = @_; fail("Makefile: no variable $n") unless defined $var{$n}; return words($var{$n}); }

my %rule;    # target -> { deps => [..], recipe => 'text' }
for my $r (@rules) {
    for my $t (words($r->{head})) {
        push @{ $rule{$t}{deps} }, words($r->{deps});
        $rule{$t}{recipe} .= join '', map { "$_\n" } @{ $r->{recipe} };
    }
}
sub deps   { my ($t) = @_; fail("Makefile: no rule $t") unless $rule{$t}; return @{ $rule{$t}{deps} || [] }; }
sub recipe { my ($t) = @_; return expand($rule{$t} ? $rule{$t}{recipe} : ''); }

# --- duplicates and dangling sources ------------------------------------------------------------------------------------------------------
sub twice {
    my ($what, @w) = @_;
    my %n;
    $n{$_}++ for @w;
    fail("$what: $_ is listed $n{$_} times") for sort grep { $n{$_} > 1 } keys %n;
}
my %named;    # every .c the Makefile names
for my $n (sort keys %var) {
    my @w = words($var{$n});
    my @c = grep { m{^(?:src|tools|tests)/[^\$%*?]*\.c$} } @w;
    $named{$_} ||= $n for @c;
    twice($n, @w) if $n =~ /(?:_SRCS|_DEPS|_BASE|_BINS|_TESTS|_BIN_OBJS|_FUZZ_OBJS)$/;
}
for my $t (sort keys %rule) {
    my @d = @{ $rule{$t}{deps} || [] };
    twice("the prerequisites of $t", @d) if $t eq 'unit-tests' || $t eq 'unit-tests-portable';
    $named{$_} ||= "the rule $t" for grep { m{^(?:src|tools|tests)/[^\$%*?]*\.c$} } @d;
}
for my $f (sort keys %named) { fail("$named{$f}: $f does not exist") unless -f "$root/$f"; }

# --- the lists -----------------------------------------------------------------------------------------------------------------------------
my @tests = grep { /^test_[A-Za-z0-9_]+$/ } sort keys %rule;
my %test = map { $_ => 1 } @tests;
fail('Makefile: no test_* rule found') unless @tests;

my @ut_bins   = list('UT_BINS');
my @asan_bins = list('UT_ASAN_BINS');
my @cov_objs  = list('COV_BIN_OBJS');
push @cov_objs, '-object=test_db_pgsql' if defined $var{COV_BIN_OBJS} && $var{COV_BIN_OBJS} =~ /\$\(COV_PG_OBJ\)/;    # COV_PG_OBJ (a != line): there when libpq is
my %ut   = map { $_ => 1 } @ut_bins;
my %asan = map { $_ => 1 } @asan_bins;
my %cov  = map { /^-object=(.*)/ ? ($1 => 1) : () } @cov_objs;

# the binaries unit-tests runs: the recipes of its prerequisites
my %run;
for my $p (deps('unit-tests')) {
    $run{$_} = 1 for recipe($p) =~ m{\./(test_[A-Za-z0-9_]+)}g;
}

# what coverage-build builds: the words of its make lines, `all` with its prerequisites
my %built;
for my $line (split /\n/, recipe('coverage-build')) {
    next unless $line =~ /^\s*make\s/;
    $line =~ s/"[^"]*"//g;
    for my $w (split ' ', $line) {
        $built{$w} = 1;
        if ($w eq 'all') { $built{$_} = 1 for deps('all'); }
    }
}

my %removed;
for my $t ('clean', 'clean-fuzz') {
    for my $line (split /\n/, recipe($t)) {
        next unless $line =~ /^\s*rm\s+-\S+\s+(.*)/;
        $removed{$_} = 1 for split ' ', $1;
    }
}

my %suite;
if (-f "$root/tests/run_all_suite.sh") {
    my $sh = slurp('tests/run_all_suite.sh');
    $suite{$1} = 1 while $sh =~ /^register_test\s+"unit"\s+"bin"\s+"(test_[A-Za-z0-9_]+)"/mg;
}

for my $t (@tests) {
    my $e = $exempt{$t} || {};
    unless ($e->{ut}) {
        fail("$t: not in UT_BINS")            unless $ut{$t};
        fail("$t: unit-tests does not run it") unless $run{$t};
    }
    unless ($e->{asan}) {
        fail("$t: $t-asan is not in UT_ASAN_BINS") unless $asan{"$t-asan"};
    }
    fail("$t: not in COV_BIN_OBJS")           unless $cov{$t};
    fail("$t: coverage-build does not build it") unless $built{$t};
    fail("$t: clean does not remove it")      unless $removed{$t};
    fail("$t: not a \"unit\" \"bin\" test of tests/run_all_suite.sh") unless $e->{suite} || $suite{$t};
}
for my $t (sort keys %exempt) {
    fail("$0: exemption for $t, which is no test of the Makefile") unless $test{$t};
    fail("$t: exempt from unit-tests but in UT_BINS") if $exempt{$t}{ut} && $ut{$t};
    fail("$t: exempt from the ASan lists but in UT_ASAN_BINS") if $exempt{$t}{asan} && $asan{"$t-asan"};
}

for my $b (@ut_bins) { fail("UT_BINS: $b has no rule") unless $rule{$b}; }
for my $b (@asan_bins) {
    fail("UT_ASAN_BINS: $b has no rule") unless $rule{$b};
    fail("UT_ASAN_BINS: clean does not remove $b") unless $removed{$b};
}
for my $b (list('UT_PORTABLE_ASAN_BINS')) { fail("UT_PORTABLE_ASAN_BINS: $b is not in UT_ASAN_BINS") unless $asan{$b}; }

opendir my $dh, "$root/tests" or die "$root/tests: $!\n";
for my $f (sort grep { /^test_.*\.c$/ } readdir $dh) {
    fail("tests/$f: no rule or list of the Makefile names it") unless $named{"tests/$f"} || $helper{"tests/$f"};
}
closedir $dh;

# coverage: the report objects, the build and clean
my %fuzz_bin = map { $_ => 1 } list('COV_FUZZ_BINS');
my %fuzz_obj = map { /^-object=(.*)/ ? ($1 => 1) : () } list('COV_FUZZ_OBJS');
for my $b (sort keys %fuzz_bin) {
    fail("COV_FUZZ_BINS: $b is not in COV_FUZZ_OBJS") unless $fuzz_obj{$b};
    fail("COV_FUZZ_BINS: $b has no rule")             unless $rule{$b};
}
for my $b (sort keys %fuzz_obj) { fail("COV_FUZZ_OBJS: $b is not in COV_FUZZ_BINS") unless $fuzz_bin{$b}; }
for my $o (sort keys %cov) {
    next if $fuzz_obj{$o};    # built by coverage-fuzz-build, removed with $(COV_FUZZ_DIR)
    fail("COV_BIN_OBJS: coverage-build does not build $o") unless $built{$o};
    fail("COV_BIN_OBJS: clean does not remove $o")         unless $removed{$o};
}

for my $n (sort grep { /^FUZZ_\w*TARGET$/ } keys %var) {
    for my $b (words($var{$n})) { fail("$n: neither clean nor clean-fuzz removes $b") unless $removed{$b}; }
}
for my $b (list('TSAN_TEST_BINS')) { fail("TSAN_TEST_BINS: clean does not remove $b") unless $removed{$b}; }

if (@fail) {
    print STDERR "check_makefile_lists: $_\n" for @fail;
    printf STDERR "check_makefile_lists: %d error(s)\n", scalar @fail;
    exit 1;
}
printf "check_makefile_lists: OK (%d unit tests)\n", scalar @tests;
exit 0;
