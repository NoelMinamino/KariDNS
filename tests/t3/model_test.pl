#!/usr/bin/perl
# ==============================================================================
# tests/t3/model_test.pl - the model of the distribution test sees every fault that it is there for, and none where there is none (0.8 B3, T3)
# ==============================================================================
# Usage: model_test.pl [ROUNDS [SEED]]      (60 and 1: the same histories each time)
# 1. Written cases: for each rule of T3Model.pm answers that may be and the first one that may not.
# 2. ROUNDS histories at random, for each set-up: a small simulation of servers that work as the plan says answers, and the model has to be content with all of it.  Then the same with one fault
#    in the simulation, for each kind of fault; the model has to find it, under the right name, in nearly all histories in which the fault could be seen.
use strict;
use warnings;
use File::Basename;
use lib dirname(__FILE__);
use T3Model;

my ($rounds, $seed) = @ARGV;
$rounds ||= 60;
$seed //= 1;
srand($seed);
print "seed $seed\n";
my ($checks, $fails) = (0, 0);
sub ok { my ($ok, $what) = @_; $checks++; $fails++ unless $ok; print $ok ? "PASS" : "FAIL", ": $what\n" }
sub is_kind { my ($is, $kind, $what) = @_; my $k = defined $is ? (split /:/, $is)[0] : 'right'; ok($k eq $kind, "$what: $k" . ($k eq $kind ? "" : ", not $kind (" . ($is // '') . ")")) }

# ---- 1. written cases.  O gives, L takes
{   # an origin with a database: what it may leave without an answer until its first load is over
    my $m = T3Model->new(servers => [ ['O'] ]);
    $m->wiped('O');
    $m->alive('O', 0);
    ok(!$m->unread('O', 'z', 1), "an empty store, and the server has not said that it loads: a silence is a fault");
    $m->loading('O', 1, 2);
    my $a = put($m, 'z', 'data', 3);
    ok($m->unread('O', 'z', 4), "an empty store, and it loads: a zone that it has not given may be left without an answer");
    is_kind($m->see('O', 'z', 5, 5.1, 'data', $a), 'right', "... then it gives it");
    ok($m->unread('O', 'z', 5), "... the questions from before that are as they were");
    ok(!$m->unread('O', 'z', 6), "... and falls silent, while it still loads: that is a fault");
    is_kind($m->see('O', 'y', 6, 6.1, 'gone'), 'right', "a name that it has looked up and does not know");
    ok($m->unread('O', 'y', 7), "... can be left without an answer later: it is looked up each time");
    $m->loading('O', 0, 10);
    ok($m->unread('O', 'y', 9) && !$m->unread('O', 'y', 11), "the load is over: a question of before, and one of after that");
    $m->ended('O', 20, 'kill -9');
    $m->alive('O', 21);
    $m->loading('O', 1, 22);
    ok(!$m->unread('O', 'y', 23), "a start with a complete store that says that it loads: a silence is a fault, however long it says so");
    $m->ended('O', 30, 'kill -9');
    $m->wiped('O');
    $m->alive('O', 31);
    $m->loading('O', 1, 32);
    $m->ended('O', 33, 'kill -9');
    $m->alive('O', 34);
    $m->loading('O', 1, 35);
    ok($m->unread('O', 'z', 36), "a load that was not over at the end goes on with the next start, and nothing that was given before it counts");
}
sub two { my $m = T3Model->new(servers => [ ['O'], [ 'L', 'O' ] ]); $m->alive('O', 0); $m->alive('L', 0); return $m }
sub put { my ($m, $z, $what, $t, $e, @o) = @_; my $n = $m->edit($z, $what, $e // 86400); $m->begun($_, $z, $n, $t) for @o ? @o : 'O'; return $n }
sub run_to { my ($m, $from, $to) = @_; for (my $t = $from; $t <= $to; $t += 0.5) { $m->tick($t) } }

{
    my $m = two();
    my $a = put($m, 'z', 'data', 10);
    run_to($m, 0, 20);
    is_kind($m->see('L', 'z', 9, 9.1, 'data', $a), 'future', "a version before it was made");
    is_kind($m->see('L', 'z', 9, 9.1, 'gone'), 'right', "not there before it was made");
    is_kind($m->see('L', 'z', 11, 11.1, 'gone'), 'right', "not there yet");
    is_kind($m->see('L', 'z', 12, 12.1, 'data', $a), 'right', "there");
    is_kind($m->see('L', 'z', 13, 13.1, 'gone'), 'missing', "not there any more, and nobody took it out");
    is_kind($m->see('L', 'q', 13, 13.1, 'data', $a), 'future', "a zone that was never made");
    is_kind($m->see('L', 'q', 13, 13.1, 'gone'), 'right', "... is not there");
    is_kind($m->see('L', 'z', 13, 13.1, 'data', 99), 'bad', "a number that nobody gave");
    is_kind($m->see('L', 'z', 13, 13.1, 'bad', 'NXDOMAIN'), 'bad', "a name of the zone that is not there");
    ok(!$m->coming('L', 'z', 13, 17), "no answer for a zone that is there: that is a fault");
    put($m, 'y', 'data', 15);
    ok($m->coming('L', 'y', 14, 18), "no answer for one that is on its way: that is none");
    ok(!$m->coming('L', 'y', 10, 14), "... but it is before it was made");
    my $b = put($m, 'z', 'data', 20);
    is_kind($m->see('L', 'z', 21, 21.1, 'data', $a), 'right', "the old one, a second after the new one was made");
    is_kind($m->see('L', 'z', 21, 22, 'data', $b), 'right', "the new one");
    is_kind($m->see('L', 'z', 21.5, 22.2, 'data', $a), 'right', "the old one, asked before the answer with the new one had come");
    is_kind($m->see('L', 'z', 22.5, 22.6, 'data', $a), 'back', "the old one after the new one");
    my $c = put($m, 'z', 'gone', 30);
    is_kind($m->see('L', 'z', 31, 31.1, 'gone'), 'right', "taken out");
    is_kind($m->see('L', 'z', 32, 32.1, 'data', $b), 'back', "taken out, and there again");
    my $d = put($m, 'z', 'data', 33);
    is_kind($m->see('L', 'z', 34, 34.1, 'gone'), 'right', "it comes back, and is not there yet");
    ok($m->coming('L', 'z', 34.5, 38), "... and no answer meanwhile");
    is_kind($m->see('L', 'z', 35, 35.1, 'data', $d), 'right', "it is back");
    is_kind($m->see('L', 'z', 36, 36.1, 'gone'), 'missing', "... and gone again: nobody did that");
    ok(scalar($m->explain('L', 'z', 36)) =~ /edit  O: n$d data.*saw   L: gone/s, "the history says what was made and what was seen");
    ok((grep { "@$_[0, 1, 2]" eq 'L z gone' } $m->behind(36)) == 1, "behind() names the zone");
}
{
    my $m = two();
    my $a = put($m, 'x', 'data', 1, 45);
    my $s = put($m, 's', 'data', 1);
    run_to($m, 0, 200);
    $m->see('L', $_, 2, 2.1, 'data', $_ eq 'x' ? $a : $s) for qw(x s);
    $m->ended('O', 200, 'kill -9');
    run_to($m, 200, 300);
    is_kind($m->see('L', 'x', 200, 200.1, 'expired'), 'early', "expired while the origin runs (EXPIRE 45)");
    is_kind($m->see('L', 'x', 240, 240.1, 'data', $a), 'right', "there after 40 s");
    is_kind($m->see('L', 'x', 240, 240.1, 'expired'), 'right', "expired after 40 s, when it may have been heard of 35 s before the end");
    is_kind($m->see('L', 'x', 250, 250.1, 'data', $a), 'right', "there after 50 s");
    is_kind($m->see('L', 'x', 260, 260.1, 'data', $a), 'late', "there after 60 s");
    is_kind($m->see('L', 's', 260, 260.1, 'data', $s), 'right', "one with an EXPIRE of a day is there");
    is_kind($m->see('L', 's', 260, 260.1, 'expired'), 'early', "... and must not have expired");
    is_kind($m->see('O', 'x', 260, 260.1, 'expired'), 'early', "an origin never expires");
    $m->alive('O', 300); run_to($m, 300, 302);
    is_kind($m->see('L', 'x', 301, 301.1, 'data', $a), 'right', "the origin is back, and so is the zone");
}
# the clock of the wall counts at a start alone: what was written when it was behind is older then, and nothing else is
for ([ 'the clock was 4 hours behind until just before the start', 'right', sub { $_[0]->clock('L', 190, -14400) }, sub { $_[0]->clock('L', 208, 0) } ],
     [ 'the clock is 4 hours ahead at the start', 'right', sub { }, sub { $_[0]->clock('L', 208, 14400) } ],
     [ 'the clock was behind for a while, long before', 'early', sub { $_[0]->clock('L', 20, -14400); $_[0]->clock('L', 40, 0) }, sub { } ],
     [ 'the clock was ahead until just before the start', 'early', sub { $_[0]->clock('L', 190, 14400) }, sub { $_[0]->clock('L', 208, 0) } ],
     [ 'the clock is behind at the start', 'early', sub { }, sub { $_[0]->clock('L', 208, -14400) } ],
     [ 'the clock was behind by 20 s', 'early', sub { $_[0]->clock('L', 190, -20) }, sub { $_[0]->clock('L', 208, 0) } ],
     [ 'the clock was behind, and the server runs on', 'early', sub { $_[0]->clock('L', 190, -14400); $_[0]->clock('L', 208, 0) }, undef ]) {
    my ($text, $kind, $before, $after) = @$_;
    my $m = two();
    my $a = put($m, 'x', 'data', 1, 170);
    run_to($m, 0, 10);
    $m->see('L', 'x', 9, 9.1, 'data', $a);
    $before->($m);
    run_to($m, 10, 200);
    if ($after) { $m->ended('L', 200, 'kill -9'); $after->($m); $m->alive('L', 210) }
    is_kind($m->see('L', 'x', 211, 211.1, 'expired'), $kind, "expired (EXPIRE 170), and $text");
    run_to($m, 211, 400);
    is_kind($m->see('L', 'x', 400, 400.1, 'expired'), 'early', "... and when it has heard of the origin again");
}
# ... and with a clock that is behind at the start they are younger: by so much, and not younger than the start; for the servers behind this one too, and not for the others
for ([ 'the clock is 4 hours behind at the start', 258, sub { }, sub { $_[0]->clock('L', 208, -14400) } ],
     [ 'the clock is 4 hours behind at the start, and right 10 s later', 258, sub { }, sub { $_[0]->clock('L', 208, -14400) }, sub { $_[0]->clock('L', 220, 0) } ],
     [ 'the clock was 4 hours ahead until just before the start', 258, sub { $_[0]->clock('L', 150, 14400) }, sub { $_[0]->clock('L', 208, 0) } ],
     [ 'the clock is behind by 20 s at the start', 230, sub { }, sub { $_[0]->clock('L', 208, -20) } ],
     [ 'the clock is right at the start', 210, sub { $_[0]->clock('L', 20, 14400); $_[0]->clock('L', 40, 0) }, sub { } ],
     [ 'the clock is ahead at the start', 210, sub { }, sub { $_[0]->clock('L', 208, 14400) } ],
     [ 'the clock is set back after the start', 210, sub { }, sub { }, sub { $_[0]->clock('L', 212, -14400) } ]) {
    my ($text, $until, $before, $at, $after) = @$_;        # (the origin ends at 165: 165 + 45, and what the clock makes of it: at most the start at 213 + 45)
    my $m = T3Model->new(servers => [ ['O'], [ 'L', 'O' ], [ 'K', 'L' ], [ 'N', 'O' ] ]);
    $m->alive($_, 0) for qw(O L K N);
    my $a = put($m, 'x', 'data', 1, 45);
    run_to($m, 0, 140);
    $m->see($_, 'x', 139, 139.1, 'data', $a) for qw(L K N);
    $before->($m);
    run_to($m, 140, 165);
    $m->ended('O', 165, 'kill -9');
    run_to($m, 165, 205);
    $m->ended('L', 205, 'kill -9');
    $at->($m);
    run_to($m, 205, 213);
    $m->alive('L', 213);
    $after->($m) if $after;
    run_to($m, 213, $until + 11);
    for my $s (qw(L K)) {
        is_kind($m->see($s, 'x', $until + 11, $until + 11.1, 'data', $a), 'right', "$text: $s answers until " . ($until + 11));
        is_kind($m->see($s, 'x', $until + 13, $until + 13.1, 'data', $a), 'late', "... and not until " . ($until + 13));
    }
    is_kind($m->see('N', 'x', 223, 223.1, 'data', $a), 'late', "... and N, which has the zone from the origin, not until 223");
}
# the clock is set back: for 2 s a zone may be answered that had expired before that, at this server, and nothing else
{
    my $m = T3Model->new(servers => [ ['O'], [ 'L', 'O' ], [ 'K', 'O' ] ]);
    $m->alive($_, 0) for qw(O L K);
    my %n = map { $_ => put($m, $_, 'data', 1, 45) } qw(x y);
    run_to($m, 0, 200);
    for my $s (qw(L K)) { $m->see($s, $_, 199, 199.1, 'data', $n{$_}) for qw(x y) }
    $m->ended('O', 200, 'kill -9');
    run_to($m, 200, 262);
    for my $s (qw(L K)) { is_kind($m->see($s, 'x', 260, 260.1, 'expired'), 'right', "$s: expired") }
    $m->clock('L', 262, -900);
    is_kind($m->see('L', 'x', 263.5, 263.6, 'data', $n{x}), 'right', "it had expired, and is answered 1.5 s after the clock was set back");
    is_kind($m->see('L', 'y', 263.5, 263.6, 'data', $n{y}), 'late', "... but not one that nobody has seen expired");
    is_kind($m->see('K', 'x', 263.5, 263.6, 'data', $n{x}), 'late', "... nor at a server whose clock it was not");
    is_kind($m->see('L', 'x', 264.5, 264.6, 'data', $n{x}), 'late', "... nor 2.5 s after it");
    $m->see('L', 'x', 265, 265.1, 'expired');
    $m->clock('L', 266, 0);
    is_kind($m->see('L', 'x', 266.5, 266.6, 'data', $n{x}), 'late', "... nor when it is set forward");
    $m->clock('L', 267, 5000);
    $m->see('L', 'x', 267.5, 267.6, 'expired');
    $m->clock('L', 268, 0);
    is_kind($m->see('L', 'x', 268.5, 268.6, 'data', $n{x}), 'right', "it was ahead and is right again: that is set back too");
}
# the origin was away for longer than the EXPIRE and is back, and the server ends before its copies have the new time: they are expired at the start
for my $wait (20, 200) {
    my $m = two();
    my $a = put($m, 'x', 'data', 1, 170);
    run_to($m, 0, 200);
    $m->see('L', 'x', 199, 199.1, 'data', $a);
    $m->ended('O', 200, 'kill -9');
    run_to($m, 200, 420);
    is_kind($m->see('L', 'x', 419, 419.1, 'expired'), 'right', "expired without the origin");
    $m->alive('O', 420);
    run_to($m, 420, 425);
    is_kind($m->see('L', 'x', 425, 425.1, 'data', $a), 'right', "the origin is back, and so is the zone");
    $m->all_equal(425);
    run_to($m, 425, 425 + $wait);
    $m->ended('L', 425 + $wait, 'kill -9');
    $m->alive('L', 430 + $wait);
    is_kind($m->see('L', 'x', 431 + $wait, 431.1 + $wait, 'expired'), $wait == 20 ? 'right' : 'early', "it starts again ${wait} s later, and has it expired");
}
# a zone is back as it was, with the number that it had
{
    my $m = two();
    my $a = put($m, 'z', 'data', 1);
    run_to($m, 0, 5);
    $m->see('L', 'z', 4, 4.1, 'data', $a);
    put($m, 'z', 'gone', 6);
    is_kind($m->see('L', 'z', 8, 8.1, 'gone'), 'right', "gone");
    is_kind($m->see('L', 'z', 9, 9.1, 'data', $a), 'back', "... and there again before anybody has brought it back");
    my $b = $m->edit('z', 'data', 86400, '', $a);
    $m->begun('O', 'z', $b, 10);
    ok($b == $a, "it has the number that it had");
    is_kind($m->see('L', 'z', 11, 11.1, 'gone'), 'right', "not back yet");
    is_kind($m->see('L', 'z', 12, 12.1, 'data', $a), 'right', "back as it was");
    is_kind($m->see('L', 'z', 13, 13.1, 'gone'), 'missing', "... and gone again: nobody did that");
}
# behind a secondary the bound is another one: that of the secondary itself is not, and it does not grow with the way
{
    my $m = T3Model->new(servers => [ ['P'], [ 'S', 'P', 'lazy' ], [ 'R', 'S' ], [ 'L', 'R' ] ]);
    $m->alive($_, 0) for qw(P S R L);
    my $a = $m->edit('x', 'data', 45);
    $m->begun('P', 'x', $a, 1);
    run_to($m, 0, 200);
    $m->ended('P', 200, 'kill -9');
    run_to($m, 200, 400);
    is_kind($m->see('S', 'x', 250, 250.1, 'data', $a), 'right', "at the secondary after 50 s (EXPIRE 45)");
    is_kind($m->see('S', 'x', 260, 260.1, 'data', $a), 'late', "at the secondary after 60 s");
    for (qw(R L)) {
        is_kind($m->see($_, 'x', 320, 320.1, 'data', $a), 'right', "$_, behind a secondary, after 120 s");
        is_kind($m->see($_, 'x', 325, 325.1, 'data', $a), 'late', "$_, behind a secondary, after 125 s");
    }
}
{
    # a restart: the copies are those of a minute before, until an upstream was heard
    my $m = two();
    my $a = put($m, 'z', 'data', 1);
    run_to($m, 0, 200); $m->see('L', 'z', 2, 2.1, 'data', $a);
    my $b = put($m, 'z', 'data', 100); $m->see('L', 'z', 101, 101.1, 'data', $b);
    my $c = put($m, 'z', 'data', 190); $m->see('L', 'z', 191, 191.1, 'data', $c);
    $m->ended('L', 200, 'kill -9'); $m->alive('L', 201);
    is_kind($m->see('L', 'z', 202, 202.1, 'data', $b), 'right', "after kill -9 the version that the disk had");
    is_kind($m->see('L', 'z', 203, 203.1, 'data', $a), 'back', "... but not one of 100 s before");
    is_kind($m->see('L', 'z', 203, 203.1, 'gone'), 'missing', "... nor none at all");
    is_kind($m->see('L', 'z', 204, 204.1, 'data', $c), 'right', "the present one");
    run_to($m, 201, 310);
    is_kind($m->see('L', 'z', 311, 311.1, 'data', $b), 'back', "the one of the disk when the upstream was heard long ago");
    $m->full('L', 320);
    my $d = put($m, 'z', 'data', 330); $m->see('L', 'z', 331, 331.1, 'data', $d);
    run_to($m, 320, 500);
    $m->ended('L', 500, 'kill -9'); $m->alive('L', 501);
    is_kind($m->see('L', 'z', 502, 502.1, 'data', $c), 'right', "the disk was full for 180 s: the version of before");
    is_kind($m->see('L', 'z', 502, 502.1, 'data', $a), 'back', "... and no older one");
}
{
    # ... also when all were equal meanwhile
    my $m = two();
    my $a = put($m, 'z', 'data', 1);
    run_to($m, 0, 200); $m->see('L', 'z', 2, 2.1, 'data', $a);
    my $b = put($m, 'z', 'data', 190); $m->see('L', 'z', 191, 191.1, 'data', $b);
    $m->all_equal(195);
    is_kind($m->see('L', 'z', 196, 196.1, 'data', $a), 'back', "all were equal: nothing older any more");
    $m->ended('L', 200, 'kill -9'); $m->alive('L', 201);
    is_kind($m->see('L', 'z', 202, 202.1, 'gone'), 'missing', "a zone that was there for 200 s is there after kill -9");
    is_kind($m->see('L', 'z', 202, 202.1, 'data', $a), 'right', "... in the version of the disk");
}
{
    # ... and a disk that somebody has looked at
    my $m = two();
    my $a = put($m, 'z', 'data', 1);
    run_to($m, 0, 10); $m->see('L', 'z', 2, 2.1, 'data', $a);
    $m->copied('L', 9);
    $m->ended('L', 20, 'kill -9'); $m->alive('L', 21);
    is_kind($m->see('L', 'z', 22, 22.1, 'gone'), 'missing', "a copy was on the disk: the zone is there after kill -9, however young it is");
    $m->see('L', 'z', 23, 23.1, 'data', $a);
    my $b = put($m, 'z', 'data', 25); $m->see('L', 'z', 26, 26.1, 'data', $b);
    my $c = put($m, 'y', 'data', 27); $m->see('L', 'y', 28, 28.1, 'data', $c);
    $m->ended('L', 30, 'kill -9'); $m->alive('L', 31); run_to($m, 31, 33);
    is_kind($m->see('L', 'z', 33, 33.1, 'data', $a), 'right', "after another one it has the version of the disk");
    my $d = put($m, 'y', 'data', 34); $m->see('L', 'y', 35, 35.1, 'data', $d);
    is_kind($m->see('L', 'z', 36, 36.1, 'data', $a), 'right', "... also a second after it has something new of another zone");
    run_to($m, 35, 58);
    is_kind($m->see('L', 'z', 58, 58.1, 'data', $a), 'back', "... but not 20 s later");
    put($m, 'z', 'gone', 60); $m->see('L', 'z', 61, 61.1, 'gone');
    $m->ended('L', 62, 'kill -9'); $m->alive('L', 63);
    is_kind($m->see('L', 'z', 64, 64.1, 'data', $b), 'back', "a zone that was gone is not back after a start");
}
{
    # two origins; the one in use ends, and the way to the other one has been open for a short time only
    my $m = T3Model->new(servers => [ ['O1'], ['O2'], [ 'L', 'O1', 'O2' ] ]);
    $m->alive($_, 0) for qw(O1 O2 L);
    my $a = put($m, 'x', 'data', 1, 45, 'O1', 'O2');
    run_to($m, 0, 50); $m->see('L', 'x', 2, 2.1, 'data', $a);
    $m->way('L', 'O2', 0, 50); $m->ended('O1', 50, 'kill -9'); run_to($m, 50, 66);
    $m->way('L', 'O2', 1, 66); run_to($m, 66, 98);
    is_kind($m->see('L', 'x', 98, 98.1, 'expired'), 'right', "expired 48 s after the end of the origin in use: the other one is asked after 60 s");
}
{
    # an origin with an empty store
    my $m = two();
    my $a = put($m, 'z', 'data', 1); $m->see($_, 'z', 2, 2.1, 'data', $a) for qw(O L);
    $m->ended('O', 10, 'a new disk'); $m->empty('O', 1); $m->alive('O', 11);
    is_kind($m->see('O', 'z', 12, 12.1, 'gone'), 'right', "an origin with a new disk does not have the zone yet");
    is_kind($m->see('L', 'z', 12, 12.1, 'gone'), 'missing', "... but who takes it has");
}
{
    # two origins, the second one behind
    my $m = T3Model->new(servers => [ ['O1'], ['O2'], [ 'L', 'O1', 'O2' ] ]);
    $m->alive($_, 0) for qw(O1 O2 L);
    my $a = put($m, 'z', 'data', 1, undef, 'O1', 'O2');
    run_to($m, 0, 100); $m->see($_, 'z', 2, 2.1, 'data', $a) for qw(O1 O2 L);
    my $b = $m->edit('z', 'data', 86400); $m->begun('O1', 'z', $b, 100);
    $m->see($_, 'z', 101, 101.1, 'data', $b) for qw(O1 L);
    is_kind($m->see('L', 'z', 103, 103.1, 'data', $a), 'right', "the other origin is behind, and is taken");
    $m->begun('O2', 'z', $b, 104); $m->see($_, 'z', 104, 104.1, 'data', $b) for qw(O2 L);
    my $c = $m->edit('z', 'data', 86400); $m->begun($_, 'z', $c, 130) for qw(O1 O2);
    $m->see($_, 'z', 131, 131.1, 'data', $c) for qw(O1 L);
    is_kind($m->see('L', 'z', 132, 132.1, 'data', $a), 'back', "one that no origin has had for 25 s");
}

# ---- 2. a simulation.  Servers with a state { zone => number }, and a time of confirmation; replicas ask every second, and take whole states
my @set = ([ 'O - L', [ ['O'], [ 'L', 'O' ] ] ], [ 'two origins', [ ['O1'], ['O2'], [ 'L', 'O1', 'O2' ] ] ],
           [ 'O - R1 - R2 - L', [ ['O'], [ 'R1', 'O' ], [ 'R2', 'R1' ], [ 'L', 'R2' ] ] ], [ 'a ring', [ ['O'], [ 'R1', 'O', 'R2' ], [ 'R2', 'O', 'R1' ], [ 'L', 'R1', 'R2' ] ] ]);
# what is wrong in the simulation, and the names that the model may give it
my %fault = (
    'a zone is lost when a server starts' => qr/^missing/,
    'a server starts with copies of long ago' => qr/^(back|missing|early)/,
    'an older state is taken' => qr/^(back|missing)/,
    'a zone that is in the list without data is deleted' => qr/^missing/,
    'every level says "now"' => qr/^late/,
    'nothing expires' => qr/^late/,
    'the time stands still' => qr/^(early|back)/,
    'one zone is given to another name' => qr/^(bad|future)/,
);
sub simulate {
    my ($servers, $fault, $steps) = @_;
    my $quiet = $fault eq 'the time stands still' ? $steps - 300 : $steps - 150;
    my $m = T3Model->new(servers => $servers);
    my (%s, %way, @bad, $could);
    my @zones = ((map { "s$_" } 1 .. 3), (map { "b$_" } 1 .. 4), (map { "g$_" } 1 .. 3), (map { "x$_" } 1 .. 2));
    my @o = map { $_->[0] } grep { @$_ == 1 } @$servers;
    my (%src, %was);                                       # what the operator has written: origin => zone => number
    my $write = sub { my ($t, $z, $gone) = @_; my $n = $m->edit($z, $gone ? 'gone' : 'data', $z =~ /^x/ ? 45 : 86400); for (@o) { $src{$_}{$z} = $gone ? undef : $n; $m->begun($_, $z, $n, $t) } };
    $write->(0, $_, 0) for @zones;
    for (@$servers) { my ($n, @up) = @$_; $s{$n} = { up => \@up, alive => 1, st => @up ? {} : { %{ $src{$n} } }, conf => @up ? -1e9 : 0, id => 0, disk => {}, disk_t => -1e9 }; $m->alive($n, 0); $way{"$n $_"} = 1 for @up }
    my @later;
    for (my $t = 1; $t < $steps; $t++) {
        for (grep { $_->[0] <= $t } @later) { $_->[1]->($t) }
        @later = grep { $_->[0] > $t } @later;
        if ($t > 10 && $t < $quiet) {
            if (rand() < 0.15) { my $z = $zones[ 3 + int rand(@zones - 3) ]; my $has = defined $src{ $o[0] }{$z}; $write->($t, $z, $has && $z =~ /^g/ && rand() < 0.6) }
            if (rand() < 0.02) {
                my $n = $servers->[ int rand @$servers ][0];
                if ($s{$n}{alive}) {
                    $s{$n}{alive} = 0; $m->ended($n, $t, 'kill -9');
                    push @later, [ $t + 1 + int rand(rand() < 0.3 ? 100 : 8), sub {
                        my $x = $s{$n}; $x->{alive} = 1; $m->alive($n, $_[0]);
                        if (@{ $x->{up} }) {
                            $x->{st} = { %{ $x->{disk} } }; $x->{conf} = $x->{disk_conf} // -1e9; $x->{after} = $_[0] + 5;
                            if ($fault eq 'a zone is lost when a server starts' && defined $x->{st}{s2}) { delete $x->{st}{s2}; $x->{after} = $_[0] + 15; $could = 1 if $_[0] > 200 }
                            if ($fault eq 'a server starts with copies of long ago' && $x->{first}) { $could = 1 if $_[0] > 250; $x->{st} = { %{ $x->{first} } }; $x->{after} = $_[0] + 15 }
                        }
                    } ];
                }
            }
            if (rand() < 0.02) { my $w = (sort keys %way)[ int rand keys %way ]; my ($a, $b) = split / /, $w; if ($way{$w}) { $way{$w} = 0; $m->way($a, $b, 0, $t); push @later, [ $t + 1 + int rand(rand() < 0.3 ? 100 : 30), sub { $way{$w} = 1; $m->way($a, $b, 1, $_[0]) } ] } }
        }
        for (@o) { next unless $s{$_}{alive}; $s{$_}{st} = { %{ $src{$_} } } if $_ ne 'O2' || $t % 5 == 0; $s{$_}{conf} = $t }
        for my $n (map { $_->[0] } grep { @$_ > 1 } @$servers) {
            my $x = $s{$n};
            next unless $x->{alive} && $t >= ($x->{after} // 0);
            my ($best) = grep { $s{$_}{alive} && $way{"$n $_"} && ($s{$_}{conf} >= $x->{conf} || ($fault eq 'an older state is taken' && @{ $x->{up} } > 1)) && keys %{ $s{$_}{st} } && $t >= ($s{$_}{after} // 0) } @{ $x->{up} };
            if (defined $best) {
                my $u = $s{$best};
                my %new = map { $_ => $fault eq 'nothing expires' || !defined $u->{st}{$_} || $_ !~ /^x/ || $t - $u->{conf} <= 45 || !@{ $u->{up} } ? $u->{st}{$_} : $x->{st}{$_} } keys %{ $u->{st} };
                if ($fault eq 'an older state is taken' && $u->{conf} < $x->{conf}) { $could = 1 if !$m->{S}{$n}{reset} && grep { defined $new{$_} && ($x->{st}{$_} // 0) > $new{$_} } keys %new }
                if ($fault eq 'a zone that is in the list without data is deleted' && $t > 100 && $t % 97 < 5) { $new{s1} = undef; $could = 1 }
                if ($fault eq 'one zone is given to another name' && $t > 100 && $t % 90 < 5) { $new{b1} = $new{b2}; $could = 1 }
                $x->{st} = \%new;
                for (keys %new) { $x->{disk}{$_} = undef unless defined $new{$_} }       # (off the disk before it is off the answers)
                $x->{first} = { %new } if $t < 60;
                $x->{conf} = $fault eq 'every level says "now"' ? $t : $u->{conf};
                $x->{conf} = -1000 if $fault eq 'the time stands still' && $t > $quiet;
            }
            if ($t % 60 == 0) { $x->{disk} = { %{ $x->{st} } }; $x->{disk_conf} = $x->{conf} }
        }
        $m->tick($t);
        for my $n (sort keys %s) {
            my $x = $s{$n};
            next unless $x->{alive};
            for my $z (@zones) {
                my $v = $x->{st}{$z};
                my $exp = @{ $x->{up} } && $z =~ /^x/ && $t - $x->{conf} > 45 && $fault ne 'nothing expires';
                $could = 1 if $exp && $fault eq 'the time stands still' && $t > $steps - 20;
                my $e = $m->see($n, $z, $t + 0.1, $t + 0.2, !defined $v ? 'gone' : $exp ? 'expired' : 'data', $v);
                push @bad, "$n $z at $t: $e" if $e;
            }
        }
    }
    return (\@bad, $could, $m);
}
for (@set) {
    my ($name, $servers) = @$_;
    my @wrong;
    for (1 .. $rounds) { my ($bad, undef, $m) = simulate($servers, '', 700); if (@$bad) { my ($n, $z, $t) = $bad->[0] =~ /^(\S+) (\S+) at (\d+)/; push @wrong, "$bad->[0]\n" . $m->explain($n, $z, $t) } }
    ok(!@wrong, "$name: $rounds histories without a fault" . (@wrong ? ": " . @wrong . " are not accepted, as $wrong[0]" : ""));
}
for my $f (sort keys %fault) {
    my ($could, $found, $other) = (0, 0, '');
    for my $i (1 .. $rounds * ($f =~ /older state/ ? 4 : 1)) {
        my ($name, $servers) = @{ $set[ $f =~ /older state/ ? 3 : $f =~ /level/ ? 2 : $i % @set ] };
        my ($bad, $c) = simulate($servers, $f, 700);
        my @right = grep { (split /: /, $_, 2)[1] =~ $fault{$f} } @$bad;
        $could++ if $c || @right;
        $found++ if @right;
        $other = "$name: $bad->[0]" if @$bad && !@right;
    }
    ok($found > 0 && $found >= $could * 0.6, "$f: found in $found of $could histories in which it was there" . ($other ? "; another name for it: $other" : ""));
}
# the two judges of t3_run.pl: each has every method that it calls (set-up "two" takes T3Groups.pm, all the others T3Model.pm)
require T3Groups;
{
    open my $f, "<", dirname(__FILE__) . "/t3_run.pl" or die "t3_run.pl: $!\n";
    my %calls = map { $_ => 1 } map { /\$m->(\w+)/g } <$f>;
    for my $judge (qw(T3Model T3Groups)) {
        my @none = grep { !$judge->can($_) } sort keys %calls;
        ok(keys %calls > 20 && !@none, "$judge has every method that t3_run.pl calls" . (@none ? ", but for @none" : ""));
    }
}
print $checks - $fails, " of $checks checks passed\n";
exit($fails ? 1 : 0);
