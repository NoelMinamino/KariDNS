# ==============================================================================
# tests/t3/T3Groups.pm - two distributions that have servers in common: each zone belongs to one of them, and T3Model.pm judges each of them by itself (0.8 B3, T3, set-up "two")
# ==============================================================================
# It has the methods of T3Model that t3_run.pl calls.  What is said of a zone goes to the model that the zone is of, what happens to a server or to a way to each one that has it.
package T3Groups;
use strict;
use warnings;
use T3Model;

# group: a function that says of a zone which one it is of; servers: { a => [ as for T3Model ], b => ... }
sub new {
    my ($class, %o) = @_;
    my %m = map { $_ => T3Model->new(servers => $o{servers}{$_}) } keys %{ $o{servers} };
    return bless { group => $o{group}, m => \%m }, $class;
}
sub of { my ($g, $z) = @_; return $g->{m}{ $g->{group}->($z) } }
sub with { my ($g, $s) = @_; return grep { $_->{S}{$s} } map { $g->{m}{$_} } sort keys %{ $g->{m} } }
sub all { my ($g) = @_; return map { $g->{m}{$_} } sort keys %{ $g->{m} } }

sub edit { my ($g, $z, @r) = @_; return $g->of($z)->edit($z, @r) }
sub last_of { my ($g, $z) = @_; return $g->of($z)->last_of($z) }
sub begun { my ($g, $s, $z, @r) = @_; return $g->of($z)->begun($s, $z, @r) }
sub ill { my ($g, $s, $z) = @_; return $g->of($z)->ill($s, $z) }
sub see { my ($g, $s, $z, @r) = @_; return $g->of($z)->see($s, $z, @r) }
sub coming { my ($g, $s, $z, @r) = @_; return $g->of($z)->coming($s, $z, @r) }
sub unread { my ($g, $s, $z, @r) = @_; return $g->of($z)->unread($s, $z, @r) }
sub explain { my ($g, $s, $z, @r) = @_; return $g->of($z)->explain($s, $z, @r) }
sub obs { my ($g, $s, $z) = @_; return $g->of($z)->obs($s, $z) }

for my $f (qw(alive ended copied full full_end disturb empty clock wiped loading)) { no strict 'refs'; *$f = sub { my ($g, $s, @r) = @_; $_->$f($s, @r) for $g->with($s) } }
sub is_empty { my ($g, $s) = @_; return scalar grep { $_->is_empty($s) } $g->with($s) }
sub way { my ($g, $s, $u, @r) = @_; $_->way($s, $u, @r) for grep { $_->{S}{$s} && $_->{S}{$s}{way}{$u} } $g->all }
for my $f (qw(note tick all_equal)) { no strict 'refs'; *$f = sub { my ($g, @r) = @_; $_->$f(@r) for $g->all } }
sub longest { my ($g) = @_; my ($n) = sort { $b <=> $a } map { $_->longest } $g->all; return $n }
# those that a server can have; without one, all of them
sub zones { my ($g, $s) = @_; return map { $_->zones } defined $s ? $g->with($s) : $g->all }
sub behind { my ($g, $t) = @_; return map { $_->behind($t) } $g->all }

1;
