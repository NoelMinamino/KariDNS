#!/usr/bin/perl
# peer_mutants.pl - every rule for the connections to primaries and NOTIFY targets with `tls` (0.8 A3) has a test that fails without it: how the word gets from the configuration to the place that connects,
# what is asked of karidns-tls and compared with its answer (dns_peer.c), and the lists of the NOTIFY targets (dns_notify.c).  The link to karidns-tls itself: tls_link_mutants.pl.
#
# Each mutant changes one place in a scratch copy of the tree; the files of the named test are built once, and then the changed one alone:
#   conf    test_config_directives        stmt    test_server_stmt        notify  test_dynamic_update_engine (with tests/notify_tls_cases.h)        axfr  test_axfr_ixfr_engine
#   snap    test_snapshot_rebuild         core    test_server_core        reg     test_db_registry
# The unchanged sources must pass all of them.
#   perl tests/peer_mutants.pl [NAME-REGEXP]        FreeBSD (make -V); CC, default cc.  One after the other, some ten seconds each.  Exit 0 = all found
use strict;
use warnings;
use Cwd qw(abs_path);
use File::Basename qw(dirname basename);
use File::Path qw(make_path);
use File::Temp qw(tempdir);

my $only = shift @ARGV;
my $root = abs_path(dirname($0) . '/..');
my $CC = $ENV{CC} || 'cc';
my %prog = (conf => ['test_config_directives', 'TEST_CONFDIR_SRCS', ''], stmt => ['test_server_stmt', 'TEST_SRVSTMT_SRCS', ''], notify => ['test_dynamic_update_engine', 'TEST_DYN_UPDATE_SRCS', '-DKARIDNS_UNIT_TEST=1'],
    axfr => ['test_axfr_ixfr_engine', 'TEST_AXFR_IXFR_SRCS', '-DKARIDNS_UNIT_TEST=1'], snap => ['test_snapshot_rebuild', 'TEST_SNAPREBUILD_SRCS', '-DKARIDNS_UNIT_TEST=1'], core => ['test_server_core', 'TEST_SERVER_CORE_SRCS', '-DKARIDNS_UNIT_TEST=1'],
    reg => ['test_db_registry', 'TEST_DB_REGISTRY_SRCS', '-DKARIDNS_UNIT_TEST=1']);
my $A = 'src/server/xfr/dns_axfr_ixfr.c';
my ($C, $O, $N, $E, $S, $S2) = ('src/config/dns_config_parser.c', 'src/server/xfr/dns_peer.c', 'src/server/xfr/dns_notify.c', 'src/server/core/dns_tls_peer.c', 'src/server/core/dns_snapshot_rcu.c', 'src/server/core/dns_server_core.c');

# [ test, name, file, text (exactly once in the file), its replacement, ... ]
my @m = (
    # ---- the configuration
    ['stmt', 'lists: the element does not say it before the list', $C, 's->via.way != PEER_UNSET ? &s->via : inherit_via;', 'inherit_via ? inherit_via : s->via.way != PEER_UNSET ? &s->via : NULL;'],
    ['stmt', 'lists: the tls of a list is not handed down', $C, 's->port ? s->port : inherit_port, via, depth + 1', 's->port ? s->port : inherit_port, NULL, depth + 1'],
    ['stmt', 'lists: nothing said is not clear text', $C, '    else t->via.way = PEER_PLAIN;  ', '    else t->via.way = PEER_UNSET;  '],
    ['stmt', 'port: that of plain DNS', $C, '  if (way == PEER_TLS) return cfg && cfg->tls_port ? cfg->tls_port : KARIDNS_TLS_DEFAULT_PORT;', ''],
    ['stmt', 'profiles: those of the primaries do not count', $C, 'bits |= targets_profiles(cfg, x->masters, x->masters_count, any) | ', 'bits |= '],
    ['stmt', 'profiles: those of the options do not count', $C, 'uint32_t bits = targets_profiles(cfg, cfg->also_notify, cfg->also_notify_count, any);', 'uint32_t bits = 0;'],
    ['stmt', 'profiles: those of a view do not count', $C, 'bits |= targets_profiles(cfg, v->also_notify, v->also_notify_count, any);', '(void)0;'],
    ['stmt', 'profiles: with a database not all count', $C, '  if (!cfg->database.enabled || cfg->tls_profile_count == 0) return bits;', '  if (1) return bits;'],
    ['conf', 'name: one that is not there', $C, "  if (p < 0) {\n    notify_cfg_error(ctx, s->where, what, \"tls '", "  if (p < 0) return true;\n  if (0) {\n    notify_cfg_error(ctx, s->where, what, \"tls '"],
    ['conf', 'name: TLS 1.2 only', $C, '  if (t->protocols == 0 || (t->protocols & TLS_PROTO_1_3)) return true;', '  if (1) return true;'],
    ['conf', 'database: the list of the zone replaces one with tls', $C, '    if (replaces_tls(ctx, x->masters, x->masters_count, key)) return false;', ''],
    ['conf', 'database: ... of the NOTIFY targets', $C, '    if (replaces_tls(ctx, x->also_notify, x->also_notify_count, key)) return false;', ''],
    # ---- peer_open()
    ['notify', 'open: one that is not known is clear text', $O, 'via->way == PEER_PLAIN ? open_plain(c, to, o)', 'via->way != PEER_TLS ? open_plain(c, to, o)'],
    ['notify', 'open: tls is clear text', $O, ' : via->way == PEER_TLS ? open_tls(c, via->tls, to, o, who, no)', ' : via->way == PEER_TLS ? open_plain(c, to, o)'],
    ['notify', 'open: the way of the statement is not asked for', $O, '  w->check = (uint32_t)tls_verify_of(cfg, name);', '  w->check = tls_verify_of(cfg, name) ? TLS_CHECK_NONE : TLS_CHECK_UNSET;'],
    ['notify', 'open: the name is not asked for', $O, '    snprintf(w->host, sizeof(w->host), "%s", t->remote_hostname ? t->remote_hostname : "");', ''],
    ['notify', 'open: the path of the CAs is not asked for', $O, '    w->ca_path = t->ca_file ? calc_fnv1a_str(t->ca_file) : 0;', ''],
    ['notify', 'open: the address is not said', $O, '  else memcpy(w->addr, &((const struct sockaddr_in *)(const void *)to)->sin_addr, 4);', ''],
    ['notify', 'open: a statement that is gone', $O, 'no->text = w->check == TLS_CHECK_UNSET ? "its tls statement is not in the configuration"', 'if (w->check == TLS_CHECK_UNSET) w->check = TLS_CHECK_NONE; no->text = 0 ? ""'],
    ['notify', 'open: a server that was started without it', $O, ': !g_tls_cli.wanted ', ': 0 '],
    ['notify', 'open: ... or came up without it after a crash', $O, ': g_tls_cli.off  ', ': 0  '],
    ['notify', 'open: a connection is made before it is known that there is a place', $O, '  if (!place(who, NULL, &why)) return tls_failed(name, why, 0, no);', ''],
    ['notify', 'open: it does not wait for a place that comes back', $O, 'if (*why != TLS_E_FULL || dns_mono_ms() >= end) return false;', 'return false;'],
    ['notify', 'open: it does not wait for the UP', $O, 'if (passed && tls_peer_up(p, &up, up_until)) {', 'if (passed && ((void)&up, (void)up_until, p->up = true)) {'],
    ['notify', 'open: another check than was asked for', $E, 'return as_wanted(&p->want, up) || over(p, TLS_E_CHECKED);', 'return true;'],
    ['notify', 'open: a reload that is on its way is a failure', $O, ' || (why == TLS_E_SETTINGS && !differs_for_long(name, peer_now()))) return PEER_LATER;', ') return PEER_LATER;'],
    ['notify', 'open: ... for ever, when another statement works', $O, '    if (atomic_load_explicit(&d[k].key, memory_order_relaxed) == key) at = k;', '    if (k == 0) at = k;'],
    ['notify', 'open: ... at once, when there was one long ago', $O, 'if (s == 0 || now - last >= DIFFER_GAP_MS) ', 'if (s == 0) '],
    ['notify', 'open: a NOTIFY waits for the handshake as long as a transfer', $O, 'tls_peer_up(p, &up, up_until)', 'tls_peer_up(p, &up, INT64_MAX)'],
    ['axfr', 'reload: a transfer goes on with the primaries of before', $A, '  if (ctx->gen != peer_conf_gen()) {', '  if (0) {'],
    ['axfr', 'reload: ... and the zone waits for its retry time', $A, ' || (ctx->outdated && run.transferred_idx < 0 && run.uptodate == 0)) {', ') {'],
    ['notify', 'reload: what waits goes out as it is', $N, '    if (t->first->gen != gen_now(tcp_wait_view(t->first), tcp_wait_zone(t->first))) {', '    if (0) {'],
    ['notify', 'settings: another number of them says nothing', $N, '<< 32 : 0) | (z ? zext(z)->num : 0); }', '<< 32 : 0) | (z ? 0 : 0); }'],
    ['notify', 'settings: ... of a zone that is not in memory', $N, '      zone_ext_shared_t *const sh = zref_settings(&zr, NULL);', '      zone_ext_shared_t *const sh = NULL;'],
    ['notify', 'settings: what is made again has the number of the sender', $N, 'g_again ? g_again->gen : gen_of(active, zone))) {', 'gen_of(active, zone))) {'],
    ['notify', 'settings: ... of one that is', $N, '      z = zone_entry_config(cfg, zr.entry);', '      z = NULL;'],
    ['conf', 'settings: those with what the primary has sent have no number', $C, '  x->num = zone_ext_number();', ''],
    ['reg', 'settings: new ones of the database have no number', $S, '    fresh->ext.num = zone_ext_number();  ', '    '],
    ['notify', 'reload: what is made again starts what is not', $N, "  if (g_again) return;     ", '  if (0) return;     '],
    ['notify', 'reload: both, as it was before', $N, '    if (t->first->gen != gen_now(tcp_wait_view(t->first), tcp_wait_zone(t->first))) {', '    if (0) {', "  if (g_again) return;     ", '  if (0) return;     ', "  for (tcp_target_t *t = g_tcp_targets; t; t = t->next)\n    for (tcp_wait_t *w; (w = t->old) != NULL;) {", "  for (tcp_target_t *t = g_tcp_targets; t; t = t->next) { t->first = t->old; t->old = NULL; for (tcp_wait_t *w = t->first; w; w = w->next) { t->last = &w->next; t->waiting++; g_tcp_waiting++; } }\n  for (tcp_target_t *t = g_tcp_targets; t; t = t->next)\n    for (tcp_wait_t *w; t->first && (w = t->first)->gen != peer_conf_gen() && (w = tcp_wait_pop(t));) { t->old = w->next;"],
    ['notify', 'reload: the second attempt goes out as the first', $N, '    if (p->gen != gen_now(p->view, p->domain)) {  ', '    if (0) {  '],
    ['notify', 'udp: the NOTIFY of before goes on beside one over TLS', $N, "        notify_slot_release(p);\n        break;", "        break;"],
    ['notify', 'reload: a first attempt that failed does not count', $N, '      end = attempt > 1 ? TCP_PLACE_FAILED : TCP_PLACE_NOT_ASKED;', '      end = TCP_PLACE_NOT_ASKED;'],
    ['notify', 'reload: ... and its NOTIFY is lost', $N, "      back = true;\n", ''],
    ['notify', 'reload: the next datagram', $N, ' || !notify_udp_still(p, now)) continue;', ') continue;'],
    ['notify', 'reload: ... to a target that is gone', $N, 'if (r == AGAIN_DONE && via.way == p->via.way) {', 'if (r == AGAIN_GONE || (r == AGAIN_DONE && via.way == p->via.way)) {'],
    ['notify', 'reload: ... of a zone that cannot be looked at', $N, "  if (r == AGAIN_LATER) {\n    p->next_time", "  if (0) {\n    p->next_time"],
    ['notify', 'reload: the target that has a `tls` now hears nothing', $N, '  if (r == AGAIN_DONE) (void)notify_again(view, zone, &to, via.way, 1, gen, NULL);', ''],
    ['notify', 'later: a target stays asked when its last exchange was not', $N, '  if (t->busy == 0 || t->asked_ms == ', '  if (t->asked_ms == '],
    ['stmt', 'profiles: with a database one with TLSv1.2 only', $C, 'if (cfg->tls_profiles[i].protocols == 0 || (cfg->tls_profiles[i].protocols & TLS_PROTO_1_3)) bits |= 1u << i;', 'bits |= 1u << i;'],
    ['notify', 'open: a karidns-tls that is away is a failure', $O, 'if (why == TLS_E_LINK || ', 'if ('],
    ['notify', 'open: the note is lost', $O, '  no->note = note;', ''],
    ['notify', 'open: a transfer takes the places of the NOTIFYs', $O, 'const bool notify = who != PEER_FOR_TRANSFER, ', 'const bool notify = true, '],
    ['notify', 'open: the broker is not told that it is for TLS', $O, '  t.for_tls = 1;', ''],
    ['notify', 'read: no idle time', $O, 'tls_peer_read(c->tls, ctx->buf, (int64_t)c->secs * 1000, until)', 'tls_peer_read(c->tls, ctx->buf, 30000, until)'],
    ['notify', 'read: no end of the transfer', $O, '    until = dns_mono_ms() + (left > 0 ? (int64_t)left * 1000 : 1);', '    until = left > 0 ? 0 : 1;'],
    ['notify', 'read: the time is up is an error', $O, 'return c->tls->why == TLS_E_IDLE || c->tls->why == TLS_E_UNTIL ? 0 : -1;', 'return -1;'],
    ['notify', 'end: the reason goes with the place', $O, '  c->why = c->tls->why;', ''],
    ['notify', 'end: all reasons are as over TCP', $O, '    default: return tls_peer_why_text(why);', '    default: return NULL;'],
    ['notify', 'exchange: an answer that is too long', $O, 'n < DNS_HEADER_SIZE || n > cap', 'n < DNS_HEADER_SIZE'],
    # ---- NOTIFY
    ['notify', 'udp: a target with tls gets a datagram', $N, "  if (via->way == PEER_TLS) tcp_tries = 1; ", '  '],
    ['notify', 'udp: ... and nobody looks where it is sent', $N, '  if (p->via.way != PEER_PLAIN) {', '  if (0) {'],
    ['notify', 'list: the way of a target is lost', $N, '    t->via = p->via;', ''],
    ['notify', 'list: the way is lost at the start', $N, '  p->via = t->via;', ''],
    ['notify', 'list: another tls is the same target', $N, ' && t->via.way == p->via.way && strcasecmp(t->via.tls, p->via.tls) == 0)) t = t->next;', ')) t = t->next;'],
    ['notify', 'later: it is a failure of the target', $N, "p->domain, a, over, why);\n      end = TCP_PLACE_NOT_ASKED;", "p->domain, a, over, why);\n      end = TCP_PLACE_FAILED;"],
    ['notify', 'later: the NOTIFY is gone', $N, '  tcp_wait_t *const w = *tcp_wait_same(t, &job->p) ? NULL : ', '  tcp_wait_t *const w = 1 ? NULL : '],
    ['notify', 'later: beside a newer one', $N, '  tcp_wait_t *const w = *tcp_wait_same(t, &job->p) ? NULL : ', '  tcp_wait_t *const w = '],
    ['notify', 'later: at the end of its list', $N, '  while (*at && (*at)->order < w->order) at = &(*at)->next;', '  while (*at) at = &(*at)->next;'],
    ['notify', 'later: the end of the list is not known any more', $N, '  if (!(w->next = *at)) t->last = &w->next;', '  w->next = *at;'],
    ['notify', 'later: at once', $N, 'return t->first && tcp_now() >= t->later_ms; }', 'return t->first != NULL; }'],
    ['notify', 'later: the question stays', $N, '    t->asked--;', ''],
    ['notify', 'later: the target stays asked', $N, '  if (t->busy == 0 || t->asked_ms == g_tcp_place[k].start_ms) {', '  if (0) {'],
    ['notify', 'later: the zones of others wait', $N, 'if (!tcp_late(t) && t->away_ms == 0 && tcp_can_go(t)) held', 'if (!tcp_late(t)) held'],
    ['notify', 'later: for ever', $N, '  if (t->away_ms != 0 && tcp_now() - t->away_ms >= NOTIFY_TCP_LATER_MAX_MS) return true;', ''],
    ['notify', 'later: it is away for good', $N, "      t->away_ms = 0;\n", ''],
    ['notify', 'places: more than there are', $N, '(tls >= tls_max || (u', '((u'],
    ['notify', 'places: those that say nothing take all', $N, ' || (u && tls_unknown >= tls_unknown_max))) continue;', ')) continue;'],
    ['notify', 'places: one target takes all', $N, 't->via.way == PEER_TLS ? NOTIFY_TLS_SHARE : ', ''],
    ['notify', 'places: nobody is known', $N, '  job->known = t->answered;', ''],
    ['notify', 'log: over TCP', $N, "  if (p->via.way == PEER_TLS) snprintf(over", "  if (0) snprintf(over"],
    # ---- what cannot be done now takes nothing from what can
    ['notify', 'turns: one that waits for something else holds up the zones', $N, 't->away_ms == 0 && tcp_can_go(t)) held += t->waiting;', 't->away_ms == 0) held += t->waiting + t->noff;'],
    ['notify', 'turns: ... and the others of its target', $N, '  w->after_ms = tcp_now() + NOTIFY_TCP_LATER_MS;', '  t->later_ms = tcp_now() + NOTIFY_TCP_LATER_MS; if (1) { tcp_wait_back(t, w); return; }'],
    ['notify', 'turns: one that is aside is forgotten', $N, '    tcp_wait_return(t, 0, NULL);', ''],
    ['notify', 'turns: ... and is there twice when its zone changes', $N, '  tcp_wait_return(t, hash, p);', ''],
    ['notify', 'turns: a target of a karidns-tls that does not run takes notify-rate', $N, 'if (t->via.way == PEER_TLS && peer_tls_waits(false)) {', 'if (0) {'],
    ['core', 'turns: a refresh that has to wait for karidns-tls', $S2, '      if (*tls == 0) continue;', ''],
    ['core', 'turns: ... for transfers-per-ns', $S2, '    if (!xfr_ns_full(ip, srv && (srv->set & SV_TRANSFERS) ? srv->transfers : per_ns)) return true;', '    if (ip) return true;'],
    ['core', 'turns: ... for the transfers of its server statement', $S2, 'srv && (srv->set & SV_TRANSFERS) ? srv->transfers : per_ns', 'srv ? per_ns : per_ns'],
    ['core', 'turns: without a karidns-tls for peers nobody says why', $O, '  if (g_tls_cli.off || !g_tls_cli.wanted) return false;', '  if (g_tls_cli.off) return false;'],
    ['core', 'turns: whoever failed is asked again as well as the one that was put off', $S2, '    if (only && !(only >> i & 1)) continue;', ''],
    ['axfr', 'turns: one that was put off is forgotten when another one failed', $A, 'ctx->outdated ? run.later : 0;', 'ctx->outdated ? 0 : 0;'],
    ['axfr', 'turns: ... and is asked at once, again and again', $A, 'time(NULL) + XFR_LATER_S, memory_order_relaxed', 'time(NULL), memory_order_relaxed'],
    ['axfr', 'turns: ... another one is asked for it', $A, 'out->later |= 1u << i;', 'out->later |= 1u;'],
    ['notify', 'turns: a NOTIFY whose answer went with karidns-tls is dropped', $N, '  if (rc != NOTIFY_TCP_OK && peer_lost_link(conn) && !p->lost) *later = p->lost = true;', ''],
    ['notify', 'turns: ... or goes out for ever', $N, '  p->lost = w->lost;', ''],
    # ---- what is said about it
    ['notify', 'said: a line for every zone', $O, '  if (!dns_said_once_per(&r->said, now, 60000)) return;', '  (void)dns_said_once_per(&r->said, now, 60000);'],
    ['notify', 'said: another reason has no line of its own', $O, '"%d %s %s %s", primary, at, profile, no->text);', '"%d %s %s", primary, at, profile);'],
    ['notify', 'said: ... another statement', $O, '"%d %s %s %s", primary, at, profile, no->text);', '"%d %s %s", primary, at, no->text);'],
    ['notify', 'said: ... another peer', $O, '"%d %s %s %s", primary, at, profile, no->text);', '"%d %s %s", primary, profile, no->text);'],
    ['notify', 'said: the number is that of all times', $O, '  atomic_fetch_sub_explicit(&r->n, n, memory_order_relaxed);', ''],
    ['notify', 'said: a line of long ago keeps its room', $O, 'memory_order_relaxed) < REFUSED_OLD_MS) continue;', 'memory_order_relaxed) < INT64_MAX) continue;'],
    ['notify', 'said: more peers than there is room for have a line each', $O, '  return r;                                /* (more', '  atomic_store_explicit(&r->said, 0, memory_order_relaxed); return r;                                /* (more'],
    ['notify', 'said: any number is a date', $O, ' && no->note <= 253402300799 ', ' '],
    ['notify', 'said: a date with every reason', $O, '  if ((no->tls == TLS_E_EXPIRED || no->tls == TLS_E_NOT_YET) && ', '  if ('],
    ['notify', 'said: nothing when karidns-tls does not run', $O, "  away(why);\n  no->tls", '  no->tls'],
    ['notify', 'said: ... when nothing is tried because of that', $O, '  away(room ? 0 : why);', '  if (room) away(0);'],
    ['notify', 'said: it does not run since it was last asked for a peer that can be reached', $O, "  if (!place(who, NULL, &why)) return tls_failed(name, why, 0, no);\n  away(0);", '  if (!place(who, NULL, &why)) return tls_failed(name, why, 0, no);'],
    ['notify', 'said: ... since a connection came of it', $O, '  away(room ? 0 : why);', '  if (!room) away(why);'],
    ['notify', 'said: ... at once when it does not run', $O, 'now - s < PEER_AWAY_MS || ', ''],
    ['notify', 'said: verified, when nothing was', $O, 'if (up.check != TLS_CHECK_NONE) {', 'if (1) {'],
    ['notify', 'said: the name, when it was the address', $O, 'if (up.check == TLS_CHECK_CA_ADDR) (void)', 'if (0) (void)'],
    ['notify', 'said: a NOTIFY over TLS is in the log as one over TCP', $N, '  if (peer_over(conn, NULL)[0]) snprintf', '  if (0) snprintf'],
    ['axfr', 'said: the reason stays after a refresh without one', $A, '  if (ctx->entry && zone_x(ctx->entry)) atomic_store_explicit(&zone_x(ctx->entry)->tls_why, NULL, memory_order_relaxed);', ''],
    ['axfr', 'said: zonestatus has no reason', $A, '  if (x) atomic_store_explicit(&x->tls_why, no->text, memory_order_relaxed);', '  (void)x;'],
    ['axfr', 'said: an answer over TCP was verified', $A, 'tls ? ctx->over_check : 0', 'ctx->over_check ? ctx->over_check : 2'],
    ['axfr', 'said: one that did not answer was verified', $A, '  if ((r == XFR_R_TRANSFERRED || r == XFR_R_UPTODATE) && ctx->entry) {', '  if (ctx->entry) {'],
    ['core', 'said: zonestatus of a zone without tls', $S2, 'any = any || c->prim[i].via.way == PEER_TLS;', 'any = true;'],
);

sub slurp { my ($f) = @_; open my $h, '<:raw', $f or die "$f: $!\n"; local $/; my $t = <$h>; close $h; $t =~ s/\r\n/\n/g; return $t }
sub spew { my ($f, $t) = @_; open my $h, '>:raw', $f or die "$f: $!\n"; print $h $t; close $h or die "$f: $!\n" }
my $wrong = 0;
for my $m (@m) {
    my ($test, $name, $file, @e) = @$m;
    my $t = slurp("$root/$file");
    while (my ($from, $to) = splice @e, 0, 2) {
        my $n = () = $t =~ /\Q$from\E/g;
        if ($n != 1) { print "BAD MUTANT  $name: the text is $n times in $file\n"; $wrong++ }
        $t =~ s/\Q$from\E/$to/;
    }
}
if ($wrong) { print "peer_mutants: $wrong have nothing to change: nothing was run\n"; exit 1 }

my $d = tempdir('peer_mutants.XXXXXX', TMPDIR => 1, CLEANUP => 1);
$SIG{INT} = $SIG{TERM} = $SIG{HUP} = sub { exit 130 };
system("cd '$root' && tar -cf - src tools tests/*.[ch] tests/db/*.h Makefile VERSION | tar -xf - -C '$d'") == 0 or die "copy\n";
sub var { my $v = `cd '$d' && make -V '$_[0]'`; chomp $v; return $v }
my $inc = join ' ', map { "-I$_" } grep { -d "$d/$_" } split /\n/, `cd '$d' && find src tools/common -type d`;
my $flags = "-std=c11 -O1 -w -pthread -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED -DKARIDNS_VERSION='\"0\"' $inc -I. -I/usr/local/include";
sub obj { my ($test, $f) = @_; (my $o = $f) =~ s/[^\w]/_/g; return ($prog{$test}[2] ? 'u_' : 'n_') . $o . '.o' }
sub compile { my ($test, $f) = @_; return system("cd '$d' && $CC $flags $prog{$test}[2] -c '$f' -o '" . obj($test, $f) . "' > build.log 2>&1") == 0 }
my %src;
sub build {
    my ($test) = @_;
    $src{$test} //= [split ' ', var($prog{$test}[1])];
    for my $f (@{ $src{$test} }) { next if -e "$d/" . obj($test, $f); compile($test, $f) or die "$f does not build:\n" . slurp("$d/build.log") }
}
sub run {
    my ($test) = @_;
    my $o = join ' ', map { obj($test, $_) } @{ $src{$test} };
    system("cd '$d' && $CC -pthread -o t_$test $o -L/usr/local/lib -lssl -lcrypto -lm > build.log 2>&1") == 0 or return 'BUILD';
    my $pid = fork() // die;
    if (!$pid) { setpgrp; chdir $d; open STDOUT, '>', 'run.log'; open STDERR, '>&', \*STDOUT; alarm 240; exec "./t_$test"; exit 127 }
    waitpid $pid, 0;
    my $rc = $?;
    kill 'KILL', -$pid;
    system("rm -f '$d'/*.core");
    return '' if $rc == 0;
    return 'it hangs' if ($rc & 127) == 14;
    my ($why) = slurp("$d/run.log") =~ /(Assertion failed[^\n]*|\[?FAIL[^\n]*|SUMMARY:[^\n]*)/;
    return $why // "exit status $rc";
}
$| = 1;
my @todo = grep { !defined $only || $_->[1] =~ /$only/ } @m;
my (%ok, @bad);
for my $m (@todo) {
    my ($test, $name, $file, @e) = @$m;
    if (!$ok{$test}++) {
        build($test);
        my $why = run($test);
        print $why eq '' ? "ok          unchanged ($test)\n" : "FAIL        the unchanged sources fail ($test): $why\n";
        push @bad, "unchanged ($test)" if $why ne '';
    }
    my $t = my $was = slurp("$d/$file");
    while (my ($from, $to) = splice @e, 0, 2) { $t =~ s/\Q$from\E/$to/ }
    spew("$d/$file", $t);
    my $why = compile($test, $file) ? run($test) : 'BUILD';
    my $r = $why eq 'BUILD' ? 'BAD MUTANT' : $why eq '' ? 'NOT FOUND' : 'found';
    printf "%-11s %-6s %s%s\n", $r, $test, $name, $why eq '' ? '' : '   <- ' . substr($why eq 'BUILD' ? slurp("$d/build.log") : $why, 0, 170);
    push @bad, $name if $r ne 'found';
    spew("$d/$file", $was);
    compile($test, $file) or die "$file does not build any more\n";
}
printf "peer_mutants: %d mutants, %d not found or no good\n", scalar @todo, scalar @bad;
print "  $_\n" for @bad;
exit(@bad ? 1 : 0);
