#!/usr/bin/env perl
# ci_result.pl - the one check that says whether a run of .github/workflows/ci.yml is good (job "CI result", which needs every other job).
# Environment: NEEDS = toJSON(needs), EVENT, SCHEDULE (the cron line of a schedule event), REF, REPO; GITHUB_STEP_SUMMARY (optional).
# A job passes only with "success".  "skipped" passes only where this file says the event does not have the job; "cancelled", "failure",
# a job that is missing and a job this file does not know fail.  Exit 0 = good.  tests/run_ci_result_test.sh.
use strict;
use warnings;
use JSON::PP;

my @jobs = qw(changes freebsd unit-tests-portable signer-node webadmin-node webadmin-deb build-dag-unix build-dag-windows macos
              coverage-build coverage-shard coverage-gate coverage-pages);
my %known = map { $_ => 1 } @jobs;
my $coverage_cron = '17 18 * * *';
my %mac_cron = map { $_ => 1 } '17 20 * * *', '47 22 * * *';   # (the lines of ci.yml: tests/run_ci_result_test.sh)

my $needs = eval { decode_json($ENV{NEEDS} // '') };
if (ref $needs ne 'HASH') {
    print "CI result: FAILED (NEEDS is not the JSON of the jobs)\n";
    exit 1;
}
my $event = $ENV{EVENT} // '';
my $schedule = $ENV{SCHEDULE} // '';

sub out { my ($job, $key) = @_; return $needs->{$job}{outputs}{$key} // ''; }

# the jobs this event must run
my %due = %known;
if ($event eq 'schedule') {
    if ($schedule eq $coverage_cron) { %due = map { $_ => 1 } qw(coverage-build coverage-shard coverage-gate) }
    elsif ($mac_cron{$schedule}) { %due = map { $_ => 1 } qw(changes macos) }
    # else: a cron line this file does not know: every job is due, and the skipped ones fail the check
} else {
    # coverage-pages: only a push to main whose gate made a site
    delete $due{'coverage-pages'}
        unless $event eq 'push' && ($ENV{REF} // '') eq 'refs/heads/main' && ($ENV{REPO} // '') eq 'NoelMinamino/KariDNS'
            && out('coverage-gate', 'pages') eq 'true';
}

my (@passed, @not_needed, @not_of_event, @failed);
for my $job (@jobs, grep { !$known{$_} } sort keys %$needs) {
    my $result = ref $needs->{$job} eq 'HASH' ? ($needs->{$job}{result} // 'no result') : 'missing from needs';
    if (!$known{$job}) {
        push @failed, "$job: $result (a job ci_result.pl does not know: add it there)";
    } elsif ($result eq 'skipped' && !$due{$job}) {
        push @not_of_event, $job;
    } elsif ($result ne 'success') {
        push @failed, "$job: $result";
    } elsif ($job =~ /^(?:signer-node|webadmin-node|webadmin-deb)$/ && out($job, 'run') eq 'false') {
        push @not_needed, "$job (nothing it tests has changed)";
    } elsif ($job =~ /^(?:signer-node|webadmin-node|webadmin-deb)$/ && out($job, 'run') ne 'true') {
        push @failed, "$job: success, but it did not say whether it ran";
    } elsif ($job eq 'freebsd' && (out($job, 'gui') ne 'true' && out($job, 'gui') ne 'false')) {
        push @failed, "freebsd: success, but it did not say whether the browser tests ran";
    } elsif ($job eq 'macos' && out('changes', 'mac') eq 'false') {
        push @not_needed, "macos (" . (out('changes', 'why') || 'not needed') . ")";
    } elsif ($job eq 'macos' && out('macos', 'tested') ne 'true') {
        push @failed, "macos: success, but its last step did not say that the tests ran";
    } else {
        push @passed, $job eq 'macos' ? "macos (" . out('changes', 'label') . ")" : $job;
        push @not_needed, "freebsd: the WebAdmin browser tests (nothing they test has changed)" if $job eq 'freebsd' && out($job, 'gui') eq 'false';
    }
}

my @text = ("event: $event" . ($event eq 'schedule' ? " ($schedule)" : ''));
for (['ran and passed', \@passed], ['not needed for this change', \@not_needed], ['not part of this event', \@not_of_event], ['FAILED', \@failed]) {
    my ($title, $list) = @$_;
    push @text, "$title:" . (@$list ? '' : ' none'), map { "  - $_" } @$list;
}
if (grep { /^macos:/ } @failed) {
    my $shared = out('changes', 'shared');
    push @text, $shared eq 'false'
        ? 'note: macOS has no good result; this change touches neither dag, dnsqps, dnsswarm nor code they build.  If the job got no runner (flake row 116) three times, the merge rule lets it pass; any other failure does not.'
        : 'note: macOS has no good result and this change touches dag, dnsqps, dnsswarm or code they build (or that is unknown): run the job again.';
}
push @text, @failed ? 'CI result: FAILED - do not merge' : 'CI result: OK - every job this change needs has passed';

my $report = join("\n", @text) . "\n";
print $report;
if (my $summary = $ENV{GITHUB_STEP_SUMMARY}) {
    if (open my $fh, '>>', $summary) {
        print $fh "```\n$report```\n";
        close $fh;
    }
}
exit(@failed ? 1 : 0);
