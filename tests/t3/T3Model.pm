# ==============================================================================
# tests/t3/T3Model.pm - what each server of a distribution may answer at each moment (0.8 B3, T3)
# ==============================================================================
# The model knows every edit that was made where the zones begin (an origin), when each server ran, and which way was open between which two.  From that it says of every answer whether it may be:
#   back      an older version than one that this server has given before
#   missing   a zone is not there that was there, and nobody took it out
#   future    a version, or the end of a zone, that no origin had at that time
#   late      a zone is answered longer after the last word of the origin than its SOA EXPIRE says, whatever is in between
#   early     a zone has expired although its origin was heard of
#   bad       an answer that no version has
# It asks nobody and starts nothing: tests/t3/model_test.pl gives it answers that are right and answers that are wrong.  Times are seconds of one clock that never jumps (the caller's).
#
# The versions of a zone are numbered by its history: [0] "not there", and then what each edit made of it.  "At least" and "at most" are indexes into it.
#   At most:  the last edit that was begun at an origin of the server.
#   At least: what the server gave last.  Two exceptions, both stated in the plan:
#     - A server that ends without warning has its copies from the disk again, and those are written once a minute: it may go back to what it had `copy` seconds before, until it has heard of an
#       upstream again.  While its disk is full no copy is written.
#       The age of these copies is a time of the clock of the wall.  When that is later at the start than it was when they were written, they are older by the difference, or expired, until the server
#       has heard of an upstream: a start needs the right time (docs/karidns.md, "A wrong clock").  When it is earlier, they are younger by the difference, at most confirmed just now: so the last
#       word of the origins is later too, for this server and for those behind it.
#     - Of two origins the one that is used next can be behind: it may go back to what that one had when the last version was seen, less `lag` seconds.
package T3Model;
use strict;
use warnings;

sub new {
    my ($class, %o) = @_;
    my $m = bless {
        tol => 12,        # seconds that a zone may live beyond the EXPIRE: rounding, and what was on the way when the origin ended
        queue => 65,      # ... and so many more behind a secondary (its REFRESH of 5 s, and 60 s): until a refresh has failed or is a minute late, a feed says that the zone is a healthy one.  Once for all
                          # the servers behind it (docs/kdctl1-spec.md 13.5), and not for the secondary itself
        lag => 15,        # so far behind may the state be that another origin gives out
        copy => 80,       # the copies on the disk are not older than this
        settle => 100,    # an open way for so long: the server has heard of its upstream (30 s for a question, 60 s between two tries)
        fresh => 35,      # ... and hears of it again within this time
        heard => 20,      # ... or it has given something that was made after the way was opened, and at least so long ago
        %o, S => {}, order => [], H => {}, events => [], n => 0,
    }, $class;
    for (@{ $o{servers} }) {
        my ($name, @up) = @$_;
        my $lazy = @up && $up[-1] eq 'lazy' ? pop @up : '';           # (the last word: a server that deletes the copy of a zone some time after the zone)
        $m->{S}{$name} = { name => $name, up => [@up], lazy => $lazy, alive => 0, since => -1e18, start => -1e18, conf => -1e18, sure => -1e18, begun => {}, seen => {}, obs => {}, first => {} };
        push @{ $m->{order} }, $name;
    }
    for my $s (values %{ $m->{S} }) {      # the origins that a server can have its zones from
        my (%had, @o, @todo);
        @todo = ($s->{name});
        while (defined(my $n = shift @todo)) {
            next if $had{$n}++;
            my @up = @{ $m->{S}{$n}{up} };
            push @o, $n unless @up;
            push @todo, @up;
        }
        $s->{origins} = [ sort @o ];
        $s->{over} = $m->{tol} + ((grep { $_ ne $s->{name} && $m->{S}{$_}{lazy} } keys %had) ? $m->{queue} : 0);
        $s->{way} = { map { $_ => { open => 1, since => -1e18 } } @{ $s->{up} } };
    }
    return $m;
}

# ---- what is done to the servers

sub note {
    my ($m, $t, $text) = @_;
    push @{ $m->{events} }, [ $t, $text ];
    shift @{ $m->{events} } if @{ $m->{events} } > 3000;
}

# An edit: $what is 'data' or 'gone'.  Its number is that of all edits, and stands in the zone.  Nobody may give it before begun() says where it is.
# $as: it is there again as it was, with the number that it had.  Only when every server has seen that it was gone: an answer with that number does not say of which time it is.
sub edit {
    my ($m, $z, $what, $expire, $text, $as) = @_;
    my $h = $m->{H}{$z} ||= { v => [ { n => 0, what => 'gone' } ], idx => { 0 => 0 } };
    my $n = $as // ++$m->{n};
    push @{ $h->{v} }, { n => $n, what => $what, expire => $expire, text => $text // '' };
    $h->{idx}{$n} = $#{ $h->{v} };
    return $n;
}
sub begun {
    my ($m, $origin, $z, $n, $t) = @_;
    $m->{S}{$origin}{begun}{$z}[ $m->{H}{$z}{idx}{$n} ] = $t;
}

sub alive {
    my ($m, $s, $t) = @_;
    my $x = $m->{S}{$s};
    @$x{qw(alive since start heard)} = (1, $t, $t, undef);
    @$x{qw(loading loaded gave)} = (0, undef, {});
    $m->note($t, "$s starts");
    return unless $x->{clock} && defined $x->{from};
    my ($is, $least, $most) = ($x->{clock}[-1][1]) x 3;      # from the last one that was set before the copies were written
    for (reverse @{ $x->{clock} }) { $least = $_->[1] if $_->[1] < $least; $most = $_->[1] if $_->[1] > $most; last if $_->[0] <= $x->{from} }
    $x->{ahead} = $is - $least;
    my $young = $x->{conf} + $most - $is;
    $young = $t if $young > $t;
    $x->{conf} = $young if $x->{conf} < $young;
}
# the clock of the wall of $s is wrong by $by seconds from now on
sub clock {
    my ($m, $s, $t, $by) = @_;
    my $x = $m->{S}{$s};
    push @{ $x->{clock} ||= [ [ -1e18, 0 ] ] }, [ $t, $by ];
    # set back: a zone that has expired already can be answered until the server has made its times anew, about a second (docs/karidns.md, "A wrong clock")
    $x->{set_back} = { t => $t, expired => { map { $_ => 1 } grep { @{ $x->{obs}{$_} } && $x->{obs}{$_}[-1][2] eq 'expired' } keys %{ $x->{obs} } } } if $by < $x->{clock}[-2][1];
    $m->note($t, "$s: the clock is " . ($by ? "set by $by s" : "right again"));
}
# $s has ended: from its next start on it has what its disk has
sub ended {
    my ($m, $s, $t, $how) = @_;
    my $x = $m->{S}{$s};
    $m->tick($t);
    @$x{qw(alive since)} = (0, $t);
    $m->note($t, "$s ends ($how)");
    return unless @{ $x->{up} };
    my $from = (defined $x->{full} && $x->{full} < $t ? $x->{full} : $t) - $m->{copy};
    $from = $x->{from} if defined $x->{from} && $x->{from} < $from && $from < $x->{start};      # (it did not run long enough to write anything)
    $x->{from} = $from;
    my %top = $x->{reset} ? %{ $x->{reset}{top} } : ();
    for my $z (keys %{ $x->{seen} }) { my $i = $x->{seen}{$z}[-1][1]; $top{$z} = $i unless defined $top{$z} && $top{$z} > $i }
    $x->{reset} = { from => $from, top => \%top };
    # what the copies say is not later than what was known when they were written: that can be from before a long time without an origin
    my $was = -1e18;
    for (reverse @{ $x->{sures} || [] }) { if ($_->[0] <= $from) { $was = $_->[1]; last } }
    $was = $from if $was > $from;
    $x->{sure} = $was if $x->{sure} > $was;
}
# somebody has looked: the disk of $s has a copy of all that $s had at $t, or a later one
sub copied { my ($m, $s, $t) = @_; my $x = $m->{S}{$s}; $x->{disk} = { map { $_ => at($x, $_, $t) } keys %{ $x->{seen} } } }
sub full {      # the disk of $s has no room from now on; full_end: it has
    my ($m, $s, $t) = @_;
    $m->{S}{$s}{full} //= $t;
    $m->disturb($s, $t, "the disk of $s is full");
}
sub full_end {
    my ($m, $s, $t) = @_;
    $m->{S}{$s}{full_end} = $t;
    $m->disturb($s, $t, "the disk of $s has room");
}
sub way {       # between $s and its upstream $u: open or not
    my ($m, $s, $u, $open, $t, $text) = @_;
    $m->tick($t);
    @{ $m->{S}{$s}{way}{$u} }{qw(open since)} = ($open, $t);
    $m->note($t, "$s - $u: " . ($text // ($open ? "open" : "cut")));
}
# something else at $s that can keep it from hearing of the others for a while: a process that is killed, a way that loses datagrams (then with $u)
sub disturb {
    my ($m, $s, $t, $text, $u) = @_;
    if (defined $u) { $m->{S}{$s}{way}{$u}{since} = $t } else { $m->{S}{$s}{since} = $t }
    $m->note($t, $text);
}

# the file of $z at the origin $s cannot be read: the zone need not be there after a start of $s, until $s has given a later version; and nobody takes it out for that
sub ill { my ($m, $s, $z) = @_; $m->{S}{$s}{ill}{$z} = $#{ $m->{H}{$z}{v} } }

# an origin that starts with an empty store has its zones when it has read them; is: until then
sub empty { my ($m, $s, $is) = @_; $m->{S}{$s}{empty} = $is }
sub is_empty { my ($m, $s) = @_; return $m->{S}{$s}{empty} }
# ... and until its first load is over it looks up a name that it does not know in the database, and says nothing of it while there is no database, or no loader (docs/karidns.md, "The state of the start" and
# "A database that cannot be read").  wiped: its store is empty now; loading: the server says that the load begins (1), or is over (0).  With a store that is complete there is no such time, whatever it says
sub wiped { my ($m, $s) = @_; $m->{S}{$s}{unread} = 1 }
sub loading {
    my ($m, $s, $is, $t) = @_;
    my $x = $m->{S}{$s};
    if ($is) { $x->{loading} = $x->{unread} ? 1 : 0; return }
    $x->{loaded} = $t if $x->{loading};
    @$x{qw(loading unread)} = (0, 0);
}
# may $s say nothing for that reason to a question for $z of the time $t?  Not when it has given the zone since its start
sub unread {
    my ($m, $s, $z, $t) = @_;
    my $x = $m->{S}{$s};
    return 0 unless $x->{loading} || (defined $x->{loaded} && $t <= $x->{loaded});
    return !(defined $x->{gave}{$z} && $x->{gave}{$z} < $t);
}

# To be called often: moves the last word of the origins on over all ways that are open
sub tick {
    my ($m, $t) = @_;
    my $S = $m->{S};
    for my $s (values %$S) {
        next if @{ $s->{up} };
        $s->{conf} = $t if $s->{alive};
        $s->{sure} = $t if $s->{alive} && $t - $s->{since} >= $m->{fresh};
    }
    for (@{ $m->{order} }) {          # as many turns as a way can have steps
        my $moved = 0;
        for my $s (values %$S) {
            next unless @{ $s->{up} } && $s->{alive};
            my $since = $s->{since};     # nothing has changed at the server, its upstreams and the ways to them since then
            for my $u (@{ $s->{up} }) { for ($s->{way}{$u}{since}, $S->{$u}{since}) { $since = $_ if $_ > $since } }
            my $quiet = $t - $since >= $m->{settle} * @{ $s->{up} };
            $quiet ||= $s->{heard} >= $since && $t - $s->{heard} >= $m->{heard} if defined $s->{heard};
            for my $u (@{ $s->{up} }) {
                my ($w, $x) = ($s->{way}{$u}, $S->{$u});
                next unless $w->{open} && $x->{alive};
                if ($x->{conf} > $s->{conf}) { $s->{conf} = $x->{conf}; $moved = 1 }
                next if !$quiet || $x->{reset};
                if ($x->{sure} - $m->{fresh} > $s->{sure}) { $s->{sure} = $x->{sure} - $m->{fresh}; $moved = 1 }
                $m->settled($s, $t) if $s->{reset};
            }
        }
        last unless $moved;
    }
    for my $s (grep { @{ $_->{up} } } values %$S) {
        my $l = $s->{sures} ||= [];
        push @$l, [ $t, $s->{sure} ] if !@$l || $l->[-1][1] != $s->{sure};
        shift @$l while @$l > 1 && $l->[1][0] < $t - 900;
    }
    for my $s (values %$S) { delete @$s{qw(full full_end)} if defined $s->{full_end} && $t - $s->{full_end} > $m->{copy} }
}
# $s has heard of its upstream since it was started: what it had before counts again
sub settled {
    my ($m, $s, $t) = @_;
    my $top = delete($s->{reset})->{top};
    delete $s->{ahead};
    for my $z (keys %$top) { my $r = $s->{seen}{$z} or next; push @$r, [ $t, $top->{$z} ] if $r->[-1][1] < $top->{$z} }
}

# ---- what may be

sub at {        # what $s had given of $z by the time $t
    my ($s, $z, $t) = @_;
    my $r = $s->{seen}{$z} or return 0;
    for (my $i = $#$r; $i >= 0; $i--) { return $r->[$i][1] if $r->[$i][0] <= $t }
    return 0;
}
sub least {
    my ($m, $s, $z, $t) = @_;
    my $r = $s->{seen}{$z} or return 0;
    my $k = $#$r;
    $k-- while $k >= 0 && $r->[$k][0] > $t;
    return 0 if $k < 0;
    my ($when, $i) = @{ $r->[$k] };
    if ($s->{reset}) {
        my $j = at($s, $z, $s->{reset}{from});
        $j = $s->{disk}{$z} if ($s->{disk}{$z} // 0) > $j;
        $i = $j if $j < $i;
    }
    if (@{ $s->{origins} } > 1) { for (@{ $s->{origins} }) { my $j = at($m->{S}{$_}, $z, $when - $m->{lag}); $i = $j if $j < $i } }
    return $i;
}
sub most {
    my ($m, $s, $z, $t) = @_;
    my $i = 0;
    for (@{ $s->{origins} }) {
        my $b = $m->{S}{$_}{begun}{$z} or next;
        my $j = $#$b;
        $j-- while $j > 0 && !(defined $b->[$j] && $b->[$j] <= $t);
        $i = $j if $j > $i;
    }
    return $i;
}

# $s may have had no data of $z at $t0, and may have got some until $t1: a server says nothing while a zone is on its way into it ("silence while loading"), which is better than a wrong "not here"
sub coming {
    my ($m, $s, $z, $t0, $t1) = @_;
    my $x = $m->{S}{$s};
    my $v = ($m->{H}{$z} or return 0)->{v};
    my $gone = 0;
    for ($m->least($x, $z, $t0) .. $m->most($x, $z, $t1)) { return 1 if $gone && $v->[$_]{what} eq 'data'; $gone ||= $v->[$_]{what} eq 'gone' }
    return 0;
}

# An answer of $s for $z: asked at $t0, here at $t1.  $what: 'data' with the number $n of the edit, 'gone' (REFUSED), 'expired' (SERVFAIL), 'bad' (anything else, $n says what).
# Returns undef, or (what is wrong, in words)
sub see {
    my ($m, $s, $z, $t0, $t1, $what, $n) = @_;
    my $x = $m->{S}{$s};
    my $o = $x->{obs}{$z} ||= [];
    my $is = $what eq 'data' ? "n$n" : $what eq 'bad' ? "bad: $n" : $what;
    if (@$o && $o->[-1][2] eq $is) { @{ $o->[-1] }[1, 3] = ($t1, $t0) } else { push @$o, [ $t1, $t1, $is, $t0 ]; shift @$o if @$o > 40 }
    if ($what eq 'gone') { delete $x->{gave}{$z} } else { $x->{gave}{$z} //= $t1 }
    return "bad: $n" if $what eq 'bad';
    my $h = $m->{H}{$z} or return $what eq 'gone' ? undef : "future: nobody ever had this zone";
    my $v = $h->{v};
    my ($lo, $hi) = ($m->least($x, $z, $t0), $m->most($x, $z, $t1));

    if ($what eq 'expired') {
        return defined $x->{ill}{$z} || $x->{empty} ? undef : "early: an origin never expires" unless @{ $x->{up} };
        my $e = $v->[$lo]{expire};
        for ($lo .. $hi) { $e = $v->[$_]{expire} if $v->[$_]{what} eq 'data' && (!defined $e || $v->[$_]{expire} < $e) }
        return "early: it never had this zone" unless defined $e && defined $x->{first}{$z};
        my $sure = $x->{first}{$z} - 60;
        $sure = $x->{sure} if $x->{sure} > $sure;
        $sure -= $x->{ahead} // 0;
        return $t1 >= $sure + $e - 3 ? undef : sprintf("early: expired, and its origin was heard of %.0f s ago; EXPIRE is %d s", $t1 - $sure, $e);
    }

    my $i;
    if ($what eq 'gone') {
        for ($lo .. $hi) { if ($v->[$_]{what} eq 'gone') { $i = $_; last } }
        return undef if !defined $i && $x->{empty};
        return "missing: it had n$v->[$lo]{n}, and nobody took the zone out" unless defined $i;
        # (what is said to be gone is off the disk before; that of a member of a catalog zone is not)
        $x->{disk}{$z} = $i if $x->{first}{$z} && !defined $x->{full} && !$x->{lazy} && $i > ($x->{disk}{$z} // 0);
    } else {
        $i = $h->{idx}{$n};
        return "bad: no edit of this zone has the number $n" unless defined $i && $i > 0;
        return "future: n$n was not made yet" if $i > $hi;
        return "back: n$n, and it had n$v->[$lo]{n} before" if $i < $lo;
        $x->{first}{$z} //= $t0;
        delete $x->{ill}{$z} if $x->{ill} && $i > ($x->{ill}{$z} // $i);
        if (@{ $x->{up} }) {
            my ($made) = sort { $a <=> $b } grep { defined } map { $m->{S}{$_}{begun}{$z}[$i] } @{ $x->{origins} };
            $x->{heard} = $made if $x->{alive} && $made > ($x->{heard} // -1e18);
            $m->tick($t1) if $x->{conf} < $t0 - 1;
            my $over = $t0 - $x->{conf} - $v->[$i]{expire};
            return sprintf("late: answered %.0f s after the last word of its origin; EXPIRE is %d s", $t0 - $x->{conf}, $v->[$i]{expire})
                if $over > $x->{over} && !($x->{set_back} && $x->{set_back}{expired}{$z} && $t0 <= $x->{set_back}{t} + 2);
        }
    }
    my $r = $x->{seen}{$z} ||= [];
    push @$r, [ $t1, $i ] if !@$r || $i > $r->[-1][1] || ($i < $r->[-1][1] && $r->[-1][0] <= $t0);      # (an older answer that comes after a newer one says nothing)
    return undef;
}

# how much longer than the EXPIRE a zone may live at any server
sub longest { my ($m) = @_; my ($n) = sort { $b <=> $a } map { $_->{over} } values %{ $m->{S} }; return $n }

# ---- when all is quiet

# what $s has said of $z: [ since, until, what, the last question ], one behind the other
sub obs { my ($m, $s, $z) = @_; return $m->{S}{$s}{obs}{$z} }
sub last_of { my ($m, $z) = @_; return $m->{H}{$z}{v}[-1] }
sub zones { my ($m) = @_; return sort keys %{ $m->{H} } }
# [server, zone, what it has, what it should have] of every zone that was not seen in its last version in an answer to a question asked after $t
sub behind {
    my ($m, $t, @servers) = @_;
    my @r;
    for my $s (@servers ? @servers : @{ $m->{order} }) {
        for my $z ($m->zones) {
            my $l = $m->last_of($z);
            my $want = $l->{what} eq 'gone' ? 'gone' : "n$l->{n}";
            my $o = $m->{S}{$s}{obs}{$z};
            my $has = $o && $o->[-1][3] >= $t ? $o->[-1][2] : '(not asked)';
            push @r, [ $s, $z, $has, $want ] if $has ne $want;
        }
    }
    return @r;
}
# everything is equal: from here on nothing older counts, but for what the disks have
sub all_equal {
    my ($m, $t) = @_;
    for my $s (values %{ $m->{S} }) {
        delete $s->{reset};
        for my $z ($m->zones) {
            my $r = $s->{seen}{$z} ||= [];
            shift @$r while @$r > 1 && $r->[1][0] < $t - 600;         # (what it had when a copy was written is still asked for)
            push @$r, [ $t, $#{ $m->{H}{$z}{v} } ];
        }
        $s->{sure} = $t - $m->{fresh} if $s->{sure} < $t - $m->{fresh};
    }
    $m->note($t, "all are equal");
}
# a zone that has gone everywhere needs no question any more
sub forget { my ($m, $z) = @_; delete $m->{H}{$z}; for my $s (values %{ $m->{S} }) { delete $s->{$_}{$z} for qw(seen obs first begun disk) } }

# the short history of a zone: its last edits, what $s, its upstreams and origins gave, and what was done meanwhile
sub explain {
    my ($m, $s, $z, $now) = @_;
    my (@l, %who);
    my $rel = sub { sprintf "%+8.1f", $_[0] - $now };
    my $h = $m->{H}{$z} or return "  $z: no history\n";
    my $first = $now - 150;
    my $from = @{ $h->{v} } > 6 ? @{ $h->{v} } - 6 : 1;
    for my $i ($from .. $#{ $h->{v} }) {
        my $v = $h->{v}[$i];
        for my $o (@{ $m->{S}{$s}{origins} }) {
            my $b = $m->{S}{$o}{begun}{$z}[$i];
            push @l, [ $b, "edit  $o: n$v->{n} $v->{what}" . (length $v->{text} ? " ($v->{text})" : "") ] if defined $b;
        }
    }
    my @todo = ($s);
    while (defined(my $n = shift @todo)) {
        next if $who{$n}++;
        for (@{ $m->{S}{$n}{obs}{$z} || [] }) { push @l, [ $_->[0], "saw   $n: $_->[2], until " . $rel->($_->[1]) ] if $_->[1] >= $first }
        push @todo, @{ $m->{S}{$n}{up} };
    }
    push @l, map { [ $_->[0], "      $_->[1]" ] } grep { $_->[0] >= $first } @{ $m->{events} };
    @l = sort { $a->[0] <=> $b->[0] } @l;
    splice @l, 0, @l - 40 if @l > 40;
    my $x = $m->{S}{$s};
    my $end = @{ $x->{up} } ? sprintf("  the last word of an origin %.1f s ago at the latest%s\n", $now - $x->{conf}, $x->{reset} ? "; not settled since its last start" : "") : "";
    return "  $z at $s, seconds before now:\n" . join("", map { "  " . $rel->($_->[0]) . "  $_->[1]\n" } @l) . $end;
}

1;
