#!/usr/bin/perl
# tls_link_mutants.pl - every rule of the link between the Backend and karidns-tls (0.8 A3) has a test that fails without it.
#
# Each mutant leaves one rule out of tls_ring.c, tls_conn.c, dns_tls_conn.c, dns_tls_xfer.c, tls_proxy.c, tls_share.c, karidns_tls.c, or the files of `peer` and `client`, in a scratch copy, and the test named with it must fail:
#   unit    test_tls_link (the cases, and a short model)
#   model   test_tls_link model RUNS: found by both sides against each other alone, without a case that was written for it
#   bell    test_tls_bell bells (one thread, real descriptors)
#   lint    check_tls_layout.pl (a wake-up without its fence is lost too seldom for a test that always runs)
#   proxy   test_tls_proxy (tls_proxy.c and karidns_tls.c with real clients; needs libssl)
#   peer    test_tls_peer (the places of --role client: dns_tls_peer.c, dns_tls_link.c, tls_peer.c)
#   client  test_tls_client (tls_client.c and its contexts with real servers; needs libssl)
# The first one is no mutant: the unchanged sources must pass all of them.
#
#   perl tests/tls_link_mutants.pl [-j N] [-k KEEP-DIR] [NAME-REGEXP]        CC, default cc
# About two hundred builds of a few small files; some minutes.  Exit 0 = all found.  Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use Cwd qw(abs_path);
use File::Basename qw(dirname);
use File::Copy qw(copy);
use File::Path qw(make_path);
use File::Temp qw(tempdir);
use POSIX qw(WNOHANG);

my ($jobs, $keep, $only) = (1, undef, undef);
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '-j' && @ARGV) { $jobs = shift @ARGV; }
    elsif ($a eq '-k' && @ARGV) { $keep = shift @ARGV; }
    elsif ($a !~ /^-/ && !defined $only) { $only = $a; }
    else { print STDERR "usage: tls_link_mutants.pl [-j N] [-k DIR] [NAME-REGEXP]\n"; exit 2; }
}
my $root = abs_path(dirname($0) . '/..');
my $CC = $ENV{CC} || 'cc';
my ($R, $F, $B, $X, $P, $K) = ('src/tls/tls_ring.c', 'src/tls/tls_conn.c', 'src/server/core/dns_tls_conn.c', 'src/server/core/dns_tls_xfer.c', 'src/tls/tls_proxy.c', 'src/tls/karidns_tls.c');
my ($E, $L, $T, $C, $D) = ('src/server/core/dns_tls_peer.c', 'src/server/core/dns_tls_link.c', 'src/tls/tls_peer.c', 'src/tls/tls_client.c', 'src/tls/tls_ctx.c');

# [ test, name, file, text (exactly once in the file), its replacement, ... ]; a text "path:text" is one of another file
my $S = 'src/tls/tls_share.c';
my @m = (
    # ---- the ends of the connections (tls_proxy.c; the sockets reset at close())
    ['proxy', 'end: a slow client is waited for', $P, 'const bool owed = c->clean || ', 'const bool owed = c->why == TLS_WHY_STALLED || c->clean || '],
    ['proxy', 'end: nothing is waited for', $P, 'const bool owed = c->clean || (c->why == TLS_WHY_ASKED && c->x_cut) || c->why == TLS_WHY_HANDSHAKE || c->why == TLS_WHY_LOST;', 'const bool owed = false;'],
    ['proxy', 'end: the alert of the handshake is not waited for', $P, 'c->x_cut) || c->why == TLS_WHY_HANDSHAKE || ', 'c->x_cut) || '],
    ['proxy', 'end: the alert behind the handshake is not waited for', $P, ' || c->why == TLS_WHY_LOST;', ';'],
    ['proxy', 'end: the kernel may still have something', $P, '(k->empty && k->fin && k->eof)', '(k->fin && k->eof)'],
    ['proxy', 'end: the client has not ended it', $P, '(k->empty && k->fin && k->eof)', '(k->empty && k->fin)'],
    ['proxy', 'end: for ever', $P, '      if (k->leave_ms != 0 && now >= k->leave_ms) client_gone(p, &p->conn[i], k);', '      if (false) client_gone(p, &p->conn[i], k);', ' || now >= k->leave_ms) client_gone(p, c, k);', ') client_gone(p, c, k);'],
    ['proxy', 'end: no close_notify', $P, '    k->notify = c->clean;', '    k->notify = false;'],
    ['proxy', 'end: the end of the process waits for nothing', $P, "  leave_all(p);\n  return 0;", '  return 0;'],
    ['proxy', 'end: ... or for everybody', $P, '#define STOP_MS 2000 ', '#define STOP_MS 20000 '],
    # ---- the share of the handshakes (tls_share.c, and its use in tls_proxy.c)
    ['proxy', 'share: the double', $S, '* 10 * (int64_t)s->percent;', '* 20 * (int64_t)s->percent;'],
    ['proxy', 'share: what is saved up has no end', $S, '    if (s->credit_us > TLS_SHARE_BURST_US) s->credit_us = TLS_SHARE_BURST_US;', ''],
    ['proxy', 'share: the same time counts again', $S, '    s->at_ms = now_ms;', ''],
    ['proxy', 'share: a change holds for the time before it', $S, '  if (s->percent) (void)tls_share_count(s, now_ms);', '  if (s->percent) s->at_ms = s->at_ms;'],
    ['proxy', 'share: a change makes good all debts', $S, "  else s->credit_us = TLS_SHARE_BURST_US;\n", "  s->credit_us = TLS_SHARE_BURST_US;\n"],
    ['proxy', 'share: the wait ends too early', $S, '(10 * (int64_t)s->percent) + 1; }', '(10 * (int64_t)s->percent); }'],
    ['proxy', 'share: a line at once', $S, 'now_ms - s->since_ms < TLS_SHARE_LONG_MS || ', ''],
    ['proxy', 'share: a line at every step', $S, ' || (s->said_ms >= 0 && now_ms - s->said_ms < TLS_SHARE_SAY_MS)', ''],
    ['proxy', 'share: the waiting is never over', $S, '  if (s->credit_us >= TLS_SHARE_BURST_US / 2) s->since_ms = -1;', '  '],
    ['proxy', 'sources: each address of an IPv6 network by itself', $S, 'sin6_addr, 8);', 'sin6_addr.s6_addr[8], 8);'],
    ['proxy', 'sources: no secret', $S, '  x ^= t->secret; ', '  '],
    ['proxy', 'sources: nothing is forgotten', $S, 't->used_us[i] >> s : 0;', 't->used_us[i] : 0;'],
    ['proxy', 'sources: the rest of a second is lost', $S, '  t->at_ms += s * 1000;', '  t->at_ms = now_ms;'],
    ['proxy', 'sources: the number wraps', $S, '*u = us < (int64_t)(UINT32_MAX / 2 - *u) ? *u + (uint32_t)us : UINT32_MAX / 2;', '*u += (uint32_t)us;'],
    ['proxy', 'next: begun or not is the same', $S, ' * 2 + !begun;', ' * 2;'],
    ['proxy', 'next: every source is the same', $S, '  return (used > own_us ? used - own_us : 0) / TLS_SOURCE_STEP_US * 2', '  return (used > own_us ? 0 : 0)'],
    ['proxy', 'next: what a client has cost itself puts it behind others', $S, '(used > own_us ? used - own_us : 0)', 'used'],
    ['proxy', 'next: ... is not counted', $P, '    if (us > 0) k->own_us += (uint32_t)us;', ''],
    ['proxy', 'next: always the oldest', $P, '(r == low && !newest)', 'r == low'],
    ['proxy', 'next: always the newest', $P, '(r == low && !newest)', 'false'],
    ['proxy', 'next: a patient client waits behind all others', $P, 'now < p->newest_ms && p->newest_n % OLDEST_EVERY != OLDEST_EVERY - 1;', 'now < p->newest_ms;'],
    ['proxy', 'next: ... nobody counts', $P, '    if (wrote && !k->begun) p->newest_n++;', ''],
    ['proxy', 'gone: it is done all the same', $P, 'return k->lost || (k->eof && k->delayed && !k->begun); }', 'return k->lost && false; }'],
    ['proxy', 'gone: ... after a FIN', $P, 'return k->lost || (k->eof && k->delayed && !k->begun); }', 'return k->lost; }'],
    ['proxy', 'gone: ... after a reset', $P, 'return k->lost || (k->eof && k->delayed && !k->begun); }', 'return k->eof && k->delayed && !k->begun; }'],
    ['proxy', 'gone: a FIN behind the end of a handshake', $P, 'k->eof && k->delayed && !k->begun)', 'k->eof && k->delayed)'],
    ['proxy', 'gone: a place is free when its turn has come', $P, "  shake_gone(p, now);\n  if (tls_share_say", '  if (tls_share_say'],
    ['proxy', 'gone: nothing is learnt from it', $P, "    in_vain(p, k, now);\n    not_shaking(p, k);\n    k->lost = true;", "    not_shaking(p, k);\n    k->lost = true;"],
    ['proxy', 'gone: ... from one whose time is over', $P, "    in_vain(p, k, now);\n    not_shaking(p, k);\n    ERR_clear_error();", "    not_shaking(p, k);\n    ERR_clear_error();"],
    ['proxy', 'gone: ... at once', $P, ' || now - k->since_ms < PATIENCE_MS) return;', ') return;'],
    ['proxy', 'gone: ... for ever', $P, 'p->newest_ms = now + TLS_HANDSHAKE_MS;', 'p->newest_ms = INT64_MAX;'],
    ['proxy', 'sources: nobody halves them', $P, '  tls_sources_count(&p->sources, now);', ''],
    ['proxy', 'end: an alert, or a close_notify alone, keeps its place for 10 s', $P, 'answers ? TLS_LEAVE_MS : SHORT_MS);', 'TLS_LEAVE_MS);'],
    ['proxy', 'end: ... for 30 s', $P, 'k->patient = answers && !c->awaited;', 'k->patient = c->clean && !c->awaited;'],
    ['proxy', 'end: a last answer does not matter', $P, 'const bool answers = c->clean && !k->lost && !all_taken(p, k);', 'const bool answers = false;'],
    ['proxy', 'end: what is on its way has 10 s', $P, 'k->patient ? TLS_STALL_MS : answers', 'answers'],
    ['proxy', 'tail: what the client takes does not count at the end', $P, '  else if (k->patient) k->leave_ms = k->leave_ms + ms <', '  else if (false) k->leave_ms = k->leave_ms + ms <'],
    ['proxy', 'tail: ... nor for the idle time', $P, '  if (k->leave_ms == 0) tls_front_taken(conn_of(p, k), ms, now);', '  if (k->leave_ms == 0) (void)ms;'],
    ['proxy', 'tail: any octet makes good everything', $P, '(room - k->room) * 1000 / TAIL_RATE : 0;', 'INT32_MAX : 0;'],
    ['proxy', 'tail: the idle time runs while the last octets are on their way', $P, '      tls_front_taken(conn_of(p, k), INT64_MAX, now);', ''],
    ['proxy', 'awaited: a CLOSE for a connection that is over is not heard', $F, "      c->awaited = true;                   /*", '      /*'],
    ['unit', 'awaited: ... and nobody is told', $F, "it asked for it) */\n      serve(f, c);", 'it asked for it) */'],
    ['proxy', 'awaited: the client can lengthen it', $P, '  if (k->patient && c->awaited) {', '  if (false) {'],
    ['unit', 'awaited: READY has not gone out', $F, 'c->state == TLS_C_LAST || c->say_ready;', 'c->state == TLS_C_LAST;'],
    ['unit', 'awaited: a CLOSE is forgotten at the end', $F, 'c->state == TLS_C_HANDSHAKE || c->state == TLS_C_LAST || c->say_ready;', 'c->state == TLS_C_HANDSHAKE || c->say_ready;'],
    ['unit', 'awaited: a CLOSE for an older one', $F, 'if (h.gen == c->gen && c->state == TLS_C_GONE && h.type == TLS_F_CLOSE) {', 'if (c->state == TLS_C_GONE && h.type == TLS_F_CLOSE) {'],
    ['proxy', 'tail: a part of a record is no progress', $P, '  tls_front_taken(c, (int64_t)(BIO_number_written', '  (void)((int64_t)(BIO_number_written', '* 1000 / TAIL_RATE, now);', '* 1000 / TAIL_RATE);'],
    ['unit', 'tail: more is made good than has passed', $F, 'return ms < now - from ? from + ms : now;', 'return from + ms;'],
    ['proxy', 'tail: nobody looks', $P, '      else if (k->look_ms != 0 && now >= k->look_ms) look(p, k, now);', ''],
    ['proxy', 'tail: everything taken, and no end of the client: 30 s', $P, "    k->patient = false;\n    k->leave_ms = now + TLS_LEAVE_MS;", '    k->patient = false;'],
    ['proxy', 'handshakes: the share is not looked at', $P, 'i < HANDSHAKES && p->nshake > 0 && may; i++', 'i < HANDSHAKES && p->nshake > 0; i++'],
    ['proxy', 'handshakes: a step costs nothing', $P, '    tls_share_spend(&p->share, us);', ''],
    ['proxy', 'handshakes: a step is not counted for its source', $P, '    tls_source_spend(&p->sources, k->source, us);', ''],
    ['proxy', 'handshakes: the oldest is next', $P, '    client_t *const k = shake_next(p, now);', '    client_t *const k = ((void)shake_next(p, now), TAILQ_FIRST(&p->shake));'],
    ['proxy', 'handshakes: nobody has begun', $P, '    if (wrote) k->begun = true;', ''],
    ['proxy', 'handshakes: awake while they wait', $P, '(p->nshake > 0 && tls_share_may(&p->share)) ||', 'p->nshake > 0 ||'],
    ['proxy', 'handshakes: asleep when their time has come', $P, '        if (ms < 0 || w < ms) ms = w;', '        (void)w;'],
    ['proxy', 'handshakes: a client that waits is counted at every look', $P, '    k->delayed = true;', ''],
    ['proxy', 'handshakes: the option is ignored', $P, '  if (m->handshake_share) tls_share_set(&p->share, m->handshake_share, tls_now_ms());', ''],
    # ---- the mutants of the model of the design, 9.1
    ['model', '1 a generation is used twice', $B, '.gen = ++b->gen, .from', '.gen = b->gen ? b->gen : ++b->gen, .from'],
    ['model', '2 a query is taken without room for its answer', $B, 'return b->broken || (c > 0 && room >= (int64_t)b->reserve);', 'return b->broken || c > 0;'],
    ['model', '3 a query without an answer gets no NONE', $B, '  const int r = tls_ring_put(&b->a, f, v, f->len ? 1 : 0);', '  const int r = f->type == TLS_F_NONE ? 1 : tls_ring_put(&b->a, f, v, f->len ? 1 : 0);'],
    ['model', '5 a late answer goes to whoever has the slot now', $B, '    if (s->state != TLS_S_UP || s->gen != q->gen) s = NULL;', '    if (s->state != TLS_S_UP) s = NULL;'],
    # (with a place more in its own array, or it only writes over the end of that)
    ['model', '6 karidns-tls sends a 17th query', $F, 'c->nopen < TLS_OPEN_MAX && own', 'c->nopen <= TLS_OPEN_MAX && own', 'src/tls/tls_conn.h:open_qid[TLS_OPEN_MAX]', 'open_qid[TLS_OPEN_MAX + 1]'],
    ['model', '9 CLOSE does not end the open queries', $F, "      c->nopen = 0;\n      c->state = TLS_C_LAST;", '      c->state = c->nopen ? c->state : TLS_C_LAST;'],
    ['model', '10 an opening that failed is not reported', $F, "    over(f, c, TLS_WHY_NOT_TAKEN, false);\n    tls_front_closed(f, c);", '    c->state = TLS_C_FREE;'],
    ['model', '14 a CLOSE is ignored in DRAIN', $F, "    if (h.type == TLS_F_CLOSE) {\n", "    if (h.type == TLS_F_CLOSE && c->state == TLS_C_DRAIN) continue;\n    if (h.type == TLS_F_CLOSE) {\n"],
    ['model', '15 the Backend counts time and not its own ticks', $B, "  b->tick_at = now;\n  b->tick++;", "  b->tick += (uint32_t)((now - b->tick_at) / TLS_TICK_MS);\n  b->tick_at = now;"],
    ['unit', '16 the Q ring is not read to its end before the last ticks', $B, 'else if (s->late == 1 && b->empties != s->mark) {', 'else if (s->late == 1) {'],
    ['model', '15 and 16', $B, "  b->tick_at = now;\n  b->tick++;", "  b->tick += (uint32_t)((now - b->tick_at) / TLS_TICK_MS);\n  b->tick_at = now;", 'else if (s->late == 1 && b->empties != s->mark) {', 'else if (s->late == 1) {'],
    ['model', '17 a CLOSE without room is dropped', $B, "    s->close_wanted = true;\n    b->nwanted++;", '    (void)0;'],
    ['model', '18 messages that are here are dropped at the end of the client\'s side', $F, "    c->state = TLS_C_DRAIN;\n    drain_done(f, c);", "    c->state = TLS_C_DRAIN;\n    c->in_need = 0;\n    queue_drop(&f->pool, &c->in);\n    drain_done(f, c);"],

    # ---- zone transfers: the rules that the model of the plan and the two reviews found (2026-12-25)
    ['model', 'H1 a CLOSED with a channel that is not given back is a violation', $X, 'if (x->owed && tick - x->owed_at >= TLS_X_OWED_TICKS)', 'if (x->ended || (x->owed && tick - x->owed_at >= TLS_X_OWED_TICKS))'],
    ['model', 'H1 XFER for a connection that is over is dropped', $F, "      if (xfer) x_release(f, ch, use);     /*", '      /*'],
    ['unit', 'H2 a complete transfer is given back when the client has read it', $F, 'else if (what == X_ENDED) {', 'else if (what == X_ENDED && c->out.octets == 0) {'],
    ['unit', 'H2 an aborted one is cut when the client has read the last message', $F, 'if (what == X_CUT) {', 'if (what == X_CUT && c->out.octets == 0) {'],
    ['unit', 'M1 the octets of a transfer count for the gate', $F, 'return c->out.octets - (c->x_left < behind ? c->x_left : behind);', 'return c->out.octets + 0 * behind;'],
    ['unit', 'M2 aborted is owed only when everything was taken', $X, 'if (x->ended || kind == TLS_X_ABORTED) return 1;', 'if (x->ended) return 1; if (kind == TLS_X_ABORTED) return atomic_load(&x->m->head.v) == (uint32_t)said;'],
    ['unit', 'A1 the position is read before the end mark', $F, "  const uint64_t end = atomic_load_explicit(&f->xmem[i].end.v, memory_order_acquire);\n  X_GAP();\n  const uint32_t tail = atomic_load_explicit(x->r.theirs, memory_order_acquire);",
        "  const uint32_t tail = atomic_load_explicit(x->r.theirs, memory_order_acquire);\n  X_GAP();\n  const uint64_t end = atomic_load_explicit(&f->xmem[i].end.v, memory_order_acquire);"],
    ['model', 'A2 a channel is owed for a use on an older link', $X, 'return x->named && x->epoch == t->epoch && !x->released;', 'return x->named && t->epoch && !x->released;', 'x->m = m;', 'x->m = m; x->ended = false;'],
    ['unit', 'what is owed is forgotten when the head moves', $X, '    if (!x->owed && now > 0) {', '    x->owed = x->owed && owes(t, x) > 0;
    if (!x->owed && owes(t, x) > 0) {'],
    # ---- what the client takes
    ['unit', 'the end: a thread that gives up is not heard any more', $F, 'if (kind == TLS_X_ABORTED) return X_CUT;', ''],
    ['unit', 'the end: a client that takes a part of a message takes nothing', $F, "  c->progress = now;\n  x_moved(f, c);", '  c->progress = now;'],
    ['unit', 'the end: the thread does not look at that', $X, ' || moved != x->moved) x->moved_at = now;', ') x->moved_at = now;'],
    ['unit', 'the end: the word of the last use stays', $X, "  atomic_store_explicit(&m->moved.v, 0, memory_order_relaxed);\n", ''],
    ['unit', 'the time of the client is not new when the channel is given back', $F, "      x_over(f, i);\n      c->progress = now;", '      x_over(f, i);'],
    ['model', 'CLOSED goes without giving the channels back', $F, "  x_all_over(f, c);                        /* (before CLOSED", '  /* (before CLOSED'],
    ['model', 'a CLOSE does not give the channels back', $F, "      x_all_over(f, c);\n      c->nopen = 0;", '      c->nopen = 0;'],
    ['unit', 'close_notify after a transfer that a CLOSE has cut', $F, 'over(f, c, TLS_WHY_ASKED, !c->x_cut);' . "\n      return;", 'over(f, c, TLS_WHY_ASKED, true);' . "\n      return;"],
    ['unit', 'close_notify after a CLOSE that has nothing more to send', $F, "      if (c->out.octets == 0) over(f, c, TLS_WHY_ASKED, !c->x_cut);", '      if (c->out.octets == 0) over(f, c, TLS_WHY_ASKED, true);'],
    ['model', 'close_notify after a transfer that was aborted', $F, 'over(f, c, TLS_WHY_CUT, false);', 'over(f, c, TLS_WHY_CUT, true);'],
    ['model', 'a channel is free before it is given back', $X, '(!out(t, x) || look_at_release(x) > 0)) return (int)i;', 'true) return (int)i;'],
    ['unit', 'a channel is free while its thread runs', $X, '!atomic_load_explicit(&x->runs, memory_order_acquire) && (!out', '(!out'],
    ['unit', 'the mark of another use counts', $F, 'end >> 40 == x->use ?', 'end != 0 ?'],
    ['model', 'the words of the last use stay', $X, "  atomic_store_explicit(&m->tail.v, 0, memory_order_relaxed);      /*", '  /*'],
    ['unit', 'the word of the release stays', $X, "  atomic_store_explicit(&m->rel.v, 0, memory_order_relaxed);\n", ''],
    ['unit', 'use 0', $X, 'x->use = x->use % TLS_X_USE_MAX + 1;', 'x->use = (x->use + 1) & TLS_X_USE_MAX;'],
    ['model', 'every use has the same number', $X, 'x->use = x->use % TLS_X_USE_MAX + 1;', 'x->use = 1;', 'atomic_store_explicit(&m->rel.v, 0, memory_order_relaxed);', '(void)0;'],
    ['unit', 'a second message of a transfer goes into `out`', $F, 'what == X_DATA && c->x_left == 0 && taken', 'what == X_DATA && taken'],
    ['unit', 'a message that has to wait keeps karidns-tls awake', $F, '(what != X_DATA || f->conn[f->x[i].slot].x_left == 0)', 'true'],
    ['unit', 'an end does not wake karidns-tls', $F, '(what != X_DATA || f->conn[f->x[i].slot].x_left == 0)', '(what != X_ENDED && f->conn[f->x[i].slot].x_left == 0)'],
    ['unit', 'the transfers of a connection do not take turns', $F, '  return k == i;', '  return k == i || true;'],
    ['unit', 'a turn takes from every channel', $F, ' && taken < TLS_X_TURN', ''],
    ['unit', 'every turn begins with the same channel', $F, 'const uint32_t first = f->x_first++;', 'const uint32_t first = f->x_first;'],
    ['model', 'a client that has ended its side does not wait for its transfer', $F, 'c->nopen == 0 && c->nx == 0 && c->out.octets == 0) over', 'c->nopen == 0 && c->out.octets == 0) over'],
    ['unit', 'a connection with a transfer has the limits of the others', $F, '} else if (c->nx > 0) {', '} else if (0) {'],
    ['model', 'the thread is not told of room', $F, "      f->x_rings |= 1u << i;\n      c->x_last", '      c->x_last'],
    ['model', 'the thread is not told of the release', $F, "memory_order_release);\n  f->x_rings |= 1u << i;", 'memory_order_release);'],
    ['unit', 'XFER: the channel', $F, 'xfer ? ch >= f->nchan || use == 0 :', 'xfer ? use == 0 :', 'src/tls/tls_conn.h:tls_xin_t x[TLS_XFER_CHANNELS];', 'tls_xin_t x[256];'],
    ['unit', 'XFER: a channel beyond those there are', $F, 'xfer ? ch >= f->nchan ||', 'xfer ? ch >= TLS_XFER_CHANNELS ||'],
    ['unit', 'XFER: use 0', $F, 'xfer ? ch >= f->nchan || use == 0 :', 'xfer ? ch >= f->nchan :'],
    ['unit', 'XFER: a channel that runs', $F, "    if (xfer && f->x[ch].use) return broken(f, TLS_BAD_CHANNEL);", '    '],
    ['unit', 'DATA: the type', $F, 'if (h.type != TLS_F_DATA || h.flags', 'if (h.flags'],
    ['unit', 'DATA: flags', $F, 'h.type != TLS_F_DATA || h.flags != 0 ||', 'h.type != TLS_F_DATA ||'],
    ['unit', 'DATA: the length', $F, 'h.len < 12 || h.slot != i', 'h.slot != i'],
    ['unit', 'DATA: the channel', $F, ' || h.slot != i || h.gen', ' || h.gen'],
    ['unit', 'DATA: the use', $F, ' || h.gen != x->use || h.qid', ' || h.qid'],
    ['unit', 'DATA: a query', $F, ' || h.gen != x->use || h.qid != 0', ' || h.gen != x->use'],
    ['unit', 'DATA: aux', $F, ' || h.qid != 0 || h.aux != 0) return broken(f, TLS_BAD_FRAME);' . "\n      f->x_rings", ' || h.qid != 0) return broken(f, TLS_BAD_FRAME);' . "\n      f->x_rings"],
    ['unit', 'an unknown end mark', $F, 'if (kind > TLS_X_ABORTED || (kind', 'if ((kind'],
    ['unit', 'a complete transfer with another last position', $F, ' || (kind == TLS_X_COMPLETE && tail != (uint32_t)end)) return X_BAD;', ') return X_BAD;'],
    ['unit', 'transfers: goes on with a broken link', $F, "  uint32_t taken = 0;\n  if (f->broken) return -1;", '  uint32_t taken = 0;'],
    ['unit', 'the Backend takes any number for a release', $X, 'return rel == 0 ? 0 : x->released ? 1 : -1;', 'return x->released;'],
    ['unit', 'no limit for a release that is owed', $X, 'if (x->owed && tick - x->owed_at >= TLS_X_OWED_TICKS)', 'if (0)'],
    ['unit', 'owed for one tick less', $X, 'tick - x->owed_at >= TLS_X_OWED_TICKS', 'tick - x->owed_at + 1 >= TLS_X_OWED_TICKS'],
    ['unit', 'the end of the connection does not count', $X, '    x->ended = true;', '    '],
    ['unit', 'the threads of a connection that has ended go on', $X, "    x->ended = true;\n    stop(x);", '    x->ended = true;'],
    ['unit', 'a link that is over hands out channels', $X, "  t->epoch = 0;\n", ''],
    ['unit', 'what was seen on an old link breaks the next one', $X, "  atomic_store_explicit(&x->bad, TLS_OK, memory_order_relaxed);\n", ''],
    ['bell', 'karidns-tls is not rung for "aborted"', $X, "  tls_x_mark(x, complete ? TLS_X_COMPLETE : TLS_X_ABORTED);\n  ring(x);", '  tls_x_mark(x, complete ? TLS_X_COMPLETE : TLS_X_ABORTED);'],
    ['bell', 'a thread turns when its kqueue has failed', $X, '< 0 ? over(x, "it is not possible to wait for the client (kevent failed)") : 0;', '< 0 ? 0 : 0;'],
    ['unit', 'the threads of a link that is over go on', $X, 'for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) stop(&t->x[i]);', ''],
    ['unit', 'all threads are stopped with a connection', $X, ' || x->slot != slot || x->gen != gen) continue;', ') continue;'],
    ['model', 'a thread whose connection had gone before XFER is not stopped', $X, '  if (started) stop(&t->x[i]);', '  if (started) (void)0;'],
    ['unit', 'what a thread has seen is not told', $X, 'if (bad != TLS_OK) return (tls_broken_t)bad;', '(void)bad;'],
    ['unit', 'no max-transfer-time-out', $X, 'if (x->until && now >= x->until)', 'if (0)'],
    ['unit', 'no max-transfer-idle-out', $X, 'if (x->idle_ms && now - x->moved_at >= x->idle_ms)', 'if (0)'],
    ['unit', 'a client that goes on reading runs out of time', $X, 'if (room || x->r.seen != x->moved_to || moved', 'if (room || moved'],
    ['unit', 'the own work of the thread counts as the client\'s time', $X, 'if (room || x->r.seen != x->moved_to || moved', 'if (x->r.seen != x->moved_to || moved'],
    ['unit', 'a thread that is told to stop goes on', $X, "  if (atomic_load_explicit(&x->stop, memory_order_acquire)) return over", '  if (0) return over'],
    ['unit', 'a thread writes on for a client that has gone', $X, "  if (given_back(x)) return over(x, \"the client has closed the connection, or takes nothing\");", ''],
    ['unit', 'last: a transfer that has said everything has no time limit here', $F, '&& kind == TLS_X_COMPLETE) return true;', '&& false) return true;'],
    ['unit', 'last: every transfer has one', $F, '      if (!x_said_all(f, c)) {', '      if (false) {'],
    ['unit', 'last: the mark of another use counts', $F, 'if (end >> 40 == f->x[i].use && kind', 'if (kind'],
    ['unit', 'last: a transfer of somebody else counts', $F, '|| f->x[i].slot != c->slot) continue;
    const uint64_t end', ') continue;
    const uint64_t end'],
    ['unit', 'last: the time before it counts', $F, '(c->progress > c->last_from ? c->progress : c->last_from)', 'c->progress'],
    ['unit', 'last: what the client takes does not count', $F, '(c->progress > c->last_from ? c->progress : c->last_from)', 'c->last_from'],
    ['unit', 'last: 30 s while the channel has the end of the zone', $F, 'c->last_from) + TLS_X_STALL_MS;', 'c->last_from) + TLS_STALL_MS;'],
    ['unit', 'last: 30 s for the last message', $F, 'c->x_left > 0 ? TLS_X_STALL_MS : TLS_STALL_MS', 'TLS_STALL_MS'],
    ['unit', 'last: 60 s for every answer', $F, 'c->x_left > 0 ? TLS_X_STALL_MS : TLS_STALL_MS', 'TLS_X_STALL_MS'],
    ['unit', 'nobody looks at the position after "complete"', $X, 'return left > t->cap ? -1 : left == 0;', 'return left == 0;'],
    ['unit', 'last: the time does not begin again', $F, '        c->last_from = -1;
        continue;', '        continue;'],
    ['unit', 'a thread believes that there is room', $X, '  return room >= (int64_t)x->need;
}', '  return 1;
}'],
    ['unit', 'a thread sleeps although it is to stop', $X, 'if (atomic_load_explicit(&x->stop, memory_order_acquire) || given_back(x)) return true;', 'if (given_back(x)) return true;'],
    ['unit', 'a thread sleeps although the channel was given back', $X, 'if (atomic_load_explicit(&x->stop, memory_order_acquire) || given_back(x)) return true;', 'if (atomic_load_explicit(&x->stop, memory_order_acquire)) return true;'],

    ['proxy', 'end: a close_notify behind a part of a zone', $P, '    if (c->nx > 0 || c->x_left > 0 || c->x_cut) k->lost = true;', ''],
    ['proxy', 'nothing is taken from the transfer channels', $P, '  (void)tls_front_transfers(f, p->buf, now);', ''],
    ['proxy', 'the transfer threads are not rung', $P, 'tls_bell(&p->c.mem->x[i].wait.v, TLS_WANT_ROOM, &p->c.mem->t_rings, p->c.xbell_fd[i]);', '(void)0;'],
    ['proxy', 'the thread of another channel is rung', $P, 'p->c.xbell_fd[i]);', 'p->c.xbell_fd[31 - i]);'],
    ['proxy', 'a CLOSE that cuts a transfer resets the connection', $P, '(c->why == TLS_WHY_ASKED && c->x_cut) || ', ''],

    # ---- rings
    ['unit', 'reader: the capacity is not checked', $R, 'if (used > r->cap || used < r->seen - r->pos || used % 8', 'if (used < r->seen - r->pos || used % 8'],
    ['unit', 'reader: a position can go back', $R, 'used < r->seen - r->pos || used % 8', 'used % 8'],
    ['unit', 'reader: a position need not be a multiple of 8', $R, 'used % 8 != 0 || (used != 0', '(used != 0'],
    ['unit', 'reader: less than a header is enough', $R, ' || (used != 0 && used < TLS_FRAME_HDR)) {', ') {'],
    ['unit', 'reader: the magic is not checked', $R, 'f->magic != TLS_FRAME_MAGIC || ', ''],
    ['unit', 'reader: the length has no limit', $R, 'f->len > r->max || ', ''],
    ['unit', 'reader: a frame can be longer than what is there', $R, ' || tls_frame_size(f->len) > used) {', ') {'],
    ['unit', 'writer: any position of the reader', $R, 'if (used > r->pos - r->seen || used % 8 != 0) return -1;', 'if (used % 8 != 0) return -1;'],
    ['unit', 'writer: the reader can go back', $R, 'if (used > r->pos - r->seen || ', 'if (used > r->cap || '],
    ['unit', 'writer: a position need not be a multiple of 8', $R, ' || used % 8 != 0) return -1;', ') return -1;'],
    ['unit', 'writer: does not ask for room', $R, '  if (room < (int64_t)tls_frame_size(f->len)) return 0;', '  if (room < (int64_t)TLS_FRAME_HDR) return 0;'],
    ['unit', 'a payload does not go round the end', $R, "  memcpy(r->data, (const uint8_t *)src + a, n - a);\n", ''],
    ['unit', 'a header does not go round the end', $R, 'return (_Atomic uint64_t *)(void *)(r->data + (at & (r->cap - 1)));', 'return (_Atomic uint64_t *)(void *)(r->data + ((at - 8) & (r->cap - 1)) + 8);'],

    # ---- bells
    ['lint', 'no fence of the waker', $R, "  atomic_thread_fence(memory_order_seq_cst);\n  /* relaxed: the fence", '  /* relaxed: the fence'],
    ['lint', 'no fence of the sleeper', $R, "  atomic_thread_fence(memory_order_seq_cst);\n  const bool awake", '  const bool awake'],
    ['bell', 'the waker rings only for its own bit', $R, '  if (old == 0) return;', '  if (!(old & bit)) return;'],
    ['bell', 'the waker rings although nobody sleeps', $R, '  if (!(atomic_load_explicit(wait, memory_order_relaxed) & bit)) return;', '  if (!atomic_load_explicit(wait, memory_order_relaxed) && !bit) return;'],
    ['bell', 'the wish is not taken away', $R, 'atomic_exchange_explicit(wait, 0, memory_order_acq_rel)', 'atomic_load_explicit(wait, memory_order_acquire)'],
    ['bell', 'no look before the sleep', $R, '  const bool awake = work(arg);', '  const bool awake = false;'],
    ['bell', 'the wish stays after the sleep', $R, "  atomic_store_explicit(s->wait, 0, memory_order_relaxed);      /*", '  /*'],
    ['bell', 'the wish stays when there is work', $R, '  if (awake) atomic_store_explicit(s->wait, 0, memory_order_relaxed);', ''],
    ['bell', 'no net', $R, '  if (by_net) ms = s->net_ms;', '  if (by_net) ms = -1;'],
    ['bell', 'the net does not count', $R, '    atomic_fetch_add_explicit(s->late, 1, memory_order_relaxed);', ''],
    ['bell', 'every end of a sleep by time counts as late', $R, 'if (n == 0 && by_net && found) {', 'if (n == 0 && found) {'],
    ['bell', 'no nap', $R, 'if (s->empty >= TLS_NAP_AFTER) {', 'if (0) {'],
    ['bell', 'a nap too early', $R, 'if (s->empty >= TLS_NAP_AFTER) {', 'if (s->empty >= TLS_NAP_AFTER / 2) {'],
    ['bell', 'work does not end the naps', $R, "  if (found) s->empty = 0;\n  else if (rang) s->empty++;", '  if (rang && !found) s->empty++;'],
    ['bell', 'work at the last look does not end the naps', $R, "  if (awake) s->empty = 0;\n", ''],
    ['bell', 'every event counts as an empty bell', $R, '  else if (rang) s->empty++;', '  else if (n > 0) s->empty++;'],

    # ---- the transfer thread with its bell
    ['bell', 'karidns-tls is not rung for a message', $X, '  if (r > 0) ring(x);', ''],
    ['bell', 'a thread that sleeps is not woken for its end', $X, '  (void)kevent(x->sleeper.kq, &ev, 1, NULL, 0, NULL);', '  (void)ev;'],
    ['bell', 'a transfer that ran out of time leaves the mark "complete"', $X, "  tls_x_mark(x, complete ? TLS_X_COMPLETE : TLS_X_ABORTED);", '  tls_x_mark(x, TLS_X_COMPLETE);'],
    ['bell', 'the thread is not seen as gone', $X, 'void tls_x_gone(tls_xout_t *x) { atomic_store_explicit(&x->runs, false, memory_order_release); }', 'void tls_x_gone(tls_xout_t *x) { (void)x; }'],

    # ---- karidns-tls: opening
    ['unit', 'open: the magic', $F, 'if (m->magic != TLS_OPEN_MAGIC || m->zero != 0)', 'if (m->zero != 0)'],
    ['unit', 'open: the unused field', $F, 'if (m->magic != TLS_OPEN_MAGIC || m->zero != 0)', 'if (m->magic != TLS_OPEN_MAGIC)'],
    ['unit', 'open: the slot', $F, 'm->slot >= f->nconn || m->listener', 'm->listener'],
    ['unit', 'open: the listener', $F, ' || m->listener >= f->nlisten', ''],
    ['unit', 'open: an old generation', $F, ' || m->gen <= f->last_gen) f->broken', ') f->broken'],
    ['unit', 'open: a place in use', $F, "  else if (f->conn[m->slot].state != TLS_C_FREE) f->broken = TLS_BAD_STATE;\n", ''],
    ['unit', 'open: goes on with a broken link', $F, "  if (f->broken) return NULL;\n  /* the Backend counts", '  /* the Backend counts'],
    # ---- karidns-tls: what the Backend sends
    ['unit', 'answers: the type', $F, "    if (h.type != TLS_F_ANSWER && h.type != TLS_F_NONE && h.type != TLS_F_CLOSE && !xfer) return broken(f, TLS_BAD_FRAME);\n", ''],
    ['unit', 'answers: the flags', $F, 'if (h.flags != 0 || (xfer ? ch', 'if ((xfer ? ch'],
    ['unit', 'answers: aux', $F, '|| use == 0 : h.aux != 0) ||', '|| use == 0 : false) ||'],
    ['unit', 'answers: an answer without a header', $F, 'h.type == TLS_F_ANSWER ? h.len < 12 :', 'h.type == TLS_F_ANSWER ? h.len < 11 :'],
    ['unit', 'answers: a payload where none belongs', $F, 'h.len < 12 : h.len != 0)', 'h.len < 12 : 0)'],
    ['unit', 'answers: a CLOSE with the number of a query', $F, ' || (h.type == TLS_F_CLOSE && h.qid != 0)', ''],
    ['unit', 'answers: the slot', $F, '    if (h.slot >= f->nconn) return broken(f, TLS_BAD_SLOT);', '    if (h.slot >= f->nconn) continue;'],
    ['unit', 'answers: generation 0', $F, 'if (h.gen == 0 || h.gen > c->gen)', 'if (h.gen > c->gen)'],
    ['unit', 'answers: a later generation', $F, 'if (h.gen == 0 || h.gen > c->gen)', 'if (h.gen == 0)'],
    ['unit', 'answers: an older generation breaks the link', $F, 'if (h.gen < c->gen || c->state == TLS_C_GONE', 'if (h.gen < c->gen) return broken(f, TLS_BAD_SLOT);' . "\n" . '    if (c->state == TLS_C_GONE'],
    ['unit', 'answers: in the handshake', $F, 'if (c->state == TLS_C_HANDSHAKE || c->state == TLS_C_LAST || c->say_ready)', 'if (c->state == TLS_C_LAST || c->say_ready)'],
    ['unit', 'answers: behind a CLOSE', $F, 'if (c->state == TLS_C_HANDSHAKE || c->state == TLS_C_LAST || c->say_ready)', 'if (c->state == TLS_C_HANDSHAKE || c->say_ready)'],
    ['unit', 'answers: before READY went out', $F, 'if (c->state == TLS_C_HANDSHAKE || c->state == TLS_C_LAST || c->say_ready)', 'if (c->state == TLS_C_HANDSHAKE || c->state == TLS_C_LAST)'],
    ['unit', 'answers: the end of a query that is not open', $F, '    if (k == c->nopen) return broken(f, TLS_BAD_QUERY);', '    if (k == c->nopen) continue;'],
    ['unit', 'answers: goes on with a broken link', $F, "  int n = 0;\n  if (f->broken) return -1;\n  for (; n < max; n++) {", "  int n = 0;\n  for (; n < max; n++) {"],
    ['unit', 'queries: goes on with a broken link', $F, "  if (f->broken) return -1;\n  f->blocked = 0;", '  f->blocked = 0;'],
    # ---- karidns-tls: times
    ['unit', 'no limit for the handshake', $F, "      end = c->deadline;\n      why = TLS_WHY_HANDSHAKE_TIME;", '      continue;'],
    ['unit', 'no limit for LAST', $F, "      end = c->deadline;\n      why = TLS_WHY_ASKED;", '      continue;'],
    ['unit', 'progress makes LAST longer', $F, "  c->progress = now;\n  x_moved(f, c);", "  c->progress = now;\n  if (c->state == TLS_C_LAST) c->deadline = now + TLS_LAST_MS;\n  x_moved(f, c);"],
    ['unit', 'idle while a query is open', $F, 'else if (c->nopen == 0 && !tls_front_whole(c)) {', 'else if (!tls_front_whole(c)) {'],
    ['unit', 'idle while a message waits', $F, 'else if (c->nopen == 0 && !tls_front_whole(c)) {', 'else if (c->nopen == 0) {'],
    ['unit', 'a part of a message moves the idle time', $F, "  if (!whole && tls_front_whole(c)) {      /*", "  if (!whole) c->idle_from = now;\n  if (!whole && tls_front_whole(c)) {      /*"],
    ['unit', 'a whole message does not move the idle time', $F, "    c->idle_from = now;\n    c->spoke = true;", '    c->spoke = true;'],
    ['unit', 'the manager\'s limit for the handshake is ignored', $F, '(f->handshake_ms < TLS_HANDSHAKE_MS ? f->handshake_ms : TLS_HANDSHAKE_MS)', 'TLS_HANDSHAKE_MS'],
    ['unit', 'a handshake may take longer than the Backend counts on', $F, '(f->handshake_ms < TLS_HANDSHAKE_MS ? f->handshake_ms : TLS_HANDSHAKE_MS)', 'f->handshake_ms'],
    ['unit', 'the time to the first message is that between messages', $F, '(c->spoke ? f->idle_ms : f->initial_ms)', 'f->idle_ms'],
    ['unit', 'the time to the first message goes on after it', $F, '(c->spoke ? f->idle_ms : f->initial_ms)', 'f->initial_ms'],
    ['unit', 'karidns-tls gives no sign of life', $F, "  atomic_fetch_add_explicit(f->beat, 1, memory_order_relaxed);\n", ''],
    ['model', 'karidns-tls gives no sign of life (model)', $F, "  atomic_fetch_add_explicit(f->beat, 1, memory_order_relaxed);\n", ''],
    ['unit', 'the last octet does not move the idle time', $F, "  if (c->out.octets == 0) {\n    c->idle_from = now;", '  if (c->out.octets == 0) {'],
    ['unit', 'NONE does not move the idle time', $F, "      c->idle_from = now;\n      drain_done(f, c);\n    }\n    serve(f, c);", "      drain_done(f, c);\n    }\n    serve(f, c);"],
    ['unit', 'no limit for a client that does not read', $F, "      end = c->progress + (c->x_left > 0", '      end = 0 ? 0 : INT64_MAX - 100000 + (c->x_left > 0'],
    ['unit', 'progress does not count', $F, "  c->progress = now;\n  x_moved(f, c);", '  x_moved(f, c);'],
    ['unit', 'a second answer starts the time of the client again', $F, "if (c->out.octets == 0) c->progress = now;\n      if (!append", "c->progress = now;\n      if (!append"],
    ['unit', 'a deadline one millisecond late', $F, '    if (now >= end) {', '    if (now > end) {'],
    # ---- karidns-tls: gate, pool, order
    ['unit', 'no gate', $F, ' && own_octets(c) < gate(f);', ';'],
    ['unit', 'the gate is the same for many', $F, 'TLS_GATES / (f->up ? f->up : 1)', 'TLS_GATES / 1'],
    ['unit', 'the gate has no lower end', $F, 'g < TLS_GATE_MIN ? TLS_GATE_MIN : g', 'g'],
    ['unit', 'reads on while a message waits', 'src/tls/tls_conn.h', 'return c->state == TLS_C_UP && !tls_front_whole(c);', 'return c->state == TLS_C_UP;'],
    ['unit', 'the pool is empty: the one with the most goes', $F, '(c->over_from >= 0 && (v->over_from < 0 || c->over_from < v->over_from)) || (c->over_from < 0 && v->over_from < 0 && c->in', '(c->in'],
    ['unit', 'the pool is empty: the last one over its gate goes', $F, 'c->over_from < v->over_from))', 'c->over_from > v->over_from))'],
    ['unit', 'the time over the gate is not ended', $F, '<= gate(f)) c->over_from = -1;', '<= gate(f)) return;'],
    ['unit', 'one that is over its gate gets no more answers', $F, "c->progress = now;\n      if (!append(f, c, &c->out, l, 2, now)", "c->progress = now;\n      if (c->over_from >= 0 || !append(f, c, &c->out, l, 2, now)"],
    ['unit', 'a chunk is lost', $F, "    chunk_give(p, q->head);\n    q->head = next;\n    if (!next) q->tail = 0;", "    q->head = next;\n    if (!next) q->tail = 0;"],
    ['unit', 'the first in the row does not wait for its room', $F, "      f->blocked = tls_frame_size(h.len);\n      break;", "      f->blocked = tls_frame_size(h.len);\n      LIST_POP(&f->send, c, in_send, next_send);\n      LIST_ADD(&f->send, c, in_send, next_send);\n      if (++n > 20) break;\n      continue;"],
    ['unit', 'one connection sends all its queries first', $F, "    n++;\n    LIST_POP(&f->send, c, in_send, next_send);\n    if (h.type == TLS_F_CLOSED) {", "    n++;\n    if (h.type != TLS_F_QUERY || c->nopen >= 15) LIST_POP(&f->send, c, in_send, next_send);\n    if (h.type == TLS_F_CLOSED) {"],
    ['unit', 'TLS 1.2: the answers still go out', $F, "    if (discard) {\n", "    if (discard && c->out.octets == 0) {\n"],
    ['unit', 'the place is free before CLOSED is in the ring', $F, "  c->sock_closed = true;\n  send_later(f, c);", "  c->sock_closed = true;\n  send_later(f, c);\n  if (f->send.head != c) c->state = TLS_C_FREE;"],
    ['unit', 'CLOSED goes before the socket is closed', $F, 'return c->state == TLS_C_GONE ? c->sock_closed :', 'return c->state == TLS_C_GONE ? true :'],
    ['unit', 'the caller is not told that it may read again', $F, "      serve(f, c);                         /* (it may read again) */\n", ''],
    ['unit', 'work: one that is over still blocks the row', $F, "  queue_drop(&f->pool, &c->out);\n  f->blocked = 0;", '  queue_drop(&f->pool, &c->out);'],
    ['unit', 'work: one whose gate has closed still blocks the row', $F, "    if (r == 0) break;\n    f->blocked = 0;", '    if (r == 0) break;'],
    ['unit', 'work: a lower gate for all is not seen', $F, "  f->up++;\n  f->blocked = 0;", '  f->up++;'],
    ['model', 'the caller is not told of an answer', $F, "    serve(f, c);\n    send_later(f, c);\n  }\n  return n;", "    send_later(f, c);\n  }\n  return n;"],
    ['unit', 'an end does not let the next query go', $F, "    serve(f, c);\n    send_later(f, c);\n  }\n  return n;", "    serve(f, c);\n  }\n  return n;"],

    # ---- the Backend: what karidns-tls sends
    ['unit', 'frames: the type', $B, "  if (f->type != TLS_F_READY && f->type != TLS_F_QUERY && f->type != TLS_F_CLOSED) return broken(b, TLS_BAD_FRAME);\n", ''],
    ['unit', 'frames: the slot', $B, '  if (f->slot >= b->nslot) return broken(b, TLS_BAD_SLOT);', '  if (f->slot >= b->nslot) return TLS_B_OTHER;'],
    ['unit', 'frames: a free slot', $B, 'if (s->state == TLS_S_FREE || f->gen != s->gen)', 'if (f->gen != s->gen)'],
    ['unit', 'frames: the generation', $B, 'if (s->state == TLS_S_FREE || f->gen != s->gen)', 'if (s->state == TLS_S_FREE)'],
    ['unit', 'READY: a payload', $B, 'if (f->len != 0 || (f->flags & ~', 'if ((f->flags & ~'],
    ['unit', 'READY: unknown flags', $B, '(f->flags & ~(TLS_READY_ALPN_DOT | TLS_READY_CLIENT_CERT)) != 0 || ', ''],
    ['unit', 'READY: the version', $B, ' || (f->aux != 0x0303 && f->aux != 0x0304)', ''],
    ['unit', 'READY: twice', $B, '    if (s->state != TLS_S_OPEN) return broken(b, TLS_BAD_STATE);', ''],
    ['unit', 'CLOSED: a payload', $B, 'if (f->len != 0 || f->flags != 0 || f->qid != 0 ||', 'if (f->flags != 0 || f->qid != 0 ||'],
    ['unit', 'CLOSED: flags', $B, 'if (f->len != 0 || f->flags != 0 || f->qid != 0 ||', 'if (f->len != 0 || f->qid != 0 ||'],
    ['unit', 'CLOSED: a query', $B, 'if (f->len != 0 || f->flags != 0 || f->qid != 0 ||', 'if (f->len != 0 || f->flags != 0 ||'],
    ['unit', 'CLOSED: no reason', $B, 'f->aux < 1 || f->aux >= TLS_WHY_N', 'f->aux >= TLS_WHY_N'],
    ['unit', 'CLOSED: an unknown reason', $B, 'f->aux < 1 || f->aux >= TLS_WHY_N', 'f->aux < 1'],
    ['unit', 'QUERY: flags', $B, '  if (f->flags != 0 || f->aux != 0) return broken(b, TLS_BAD_FRAME);', '  if (f->aux != 0) return broken(b, TLS_BAD_FRAME);'],
    ['unit', 'QUERY: aux', $B, '  if (f->flags != 0 || f->aux != 0) return broken(b, TLS_BAD_FRAME);', '  if (f->flags != 0) return broken(b, TLS_BAD_FRAME);'],
    ['unit', 'QUERY: before READY', $B, '  if (s->state == TLS_S_OPEN) return broken(b, TLS_BAD_STATE);', ''],
    ['unit', 'QUERY: after CLOSE', $B, '  if (s->state == TLS_S_CLOSING) return TLS_B_OTHER;', ''],
    ['unit', 'QUERY: the 17th', $B, '  if (s->nopen >= TLS_OPEN_MAX) return broken(b, TLS_BAD_QUERY);', '  if (s->nopen >= TLS_OPEN_MAX) return TLS_B_OTHER;'],
    ['unit', 'QUERY: a number twice', $B, '    if (s->qid[k] == f->qid) return broken(b, TLS_BAD_QUERY);', ''],
    ['unit', 'next: goes on with a broken link', $B, "  if (b->broken) return TLS_B_BROKEN;\n", ''],
    # ---- the Backend: ends, closes, ticks
    ['unit', 'the ticks of the last link count for the next one', $B, "  b->stuck = 0;\n  b->stuck_at = 1;\n", ''],
    ['unit', 'end: the epoch', $B, ' && q->epoch == b->epoch', ''],
    ['unit', 'end: the slot', $B, ' && q->slot < b->nslot) {', ') {'],
    ['unit', 'end: the query', $B, '  while (s && *k < s->nopen && s->qid[*k] != q->qid) ++*k;', ''],
    ['unit', 'end: a short answer goes out', $B, 'const bool none = !msg || len < 12 || len > TLS_FRAME_MAX;', 'const bool none = !msg || len > TLS_FRAME_MAX;'],
    ['unit', 'end: an answer that is too long goes out', $B, 'const bool none = !msg || len < 12 || len > TLS_FRAME_MAX;', 'const bool none = !msg || len < 12;'],
    ['unit', 'end: the time of the last query is lost', $B, "  s->since[k] = s->since[s->nopen];\n  return 1;", '  return 1;'],
    ['unit', 'a new link counts its connections from 1 again', $B, "  b->epoch = 0;\n  b->broken = TLS_OK;", "  b->epoch = 0;\n  b->gen = 0;\n  b->broken = TLS_OK;"],
    ['unit', 'the reserve has no room for a CLOSE', $B, 'tls_frame_size(TLS_FRAME_MAX) + TLS_FRAME_HDR };', 'tls_frame_size(TLS_FRAME_MAX) };'],
    ['unit', 'a CLOSE that waits does not go first', $B, 'return b->broken || (c > 0 && room >= (int64_t)b->reserve);', 'return b->broken || c == 0 || room >= (int64_t)b->reserve;'],
    ['unit', 'the time of a CLOSE runs before it is in the ring', $B, 'else if (s->state != TLS_S_FREE && !s->close_wanted && !end_in_time(b, s))', 'else if (s->state != TLS_S_FREE && !end_in_time(b, s))'],
    ['unit', 'the time of a CLOSE does not start anew', $B, '  if (r > 0) s->from = b->tick;', ''],
    ['unit', 'no limit for OPEN and CLOSING', $B, '  return s->late < 2 || b->tick - s->from < TLS_GRACE_TICKS;', '  return true;'],
    ['unit', 'READY does not end the last ticks', $B, "    s->late = 0;\n", ''],
    ['unit', 'more than one tick after a pause', $B, "  b->tick_at = now;\n  b->tick++;", "  b->tick_at += TLS_TICK_MS;\n  b->tick++;"],
    ['unit', 'the time of a query cannot start anew', $B, '  if (s) s->since[k] = b->tick;', ''],
    ['unit', 'a query without an end stays', $B, '> TLS_QUERY_TICKS;', '> 1000000;'],
    ['unit', 'a query without an end is not counted', $B, "      count(&b->stats->unanswered, lost);\n", ''],
    ['unit', 'answers that are not taken do not matter', $B, '  if (b->stuck >= TLS_STUCK_TICKS) {', '  if (0) {'],
    ['unit', 'a move of the head does not count', $B, 'b->stuck = head != 1 && head == b->stuck_at ?', 'b->stuck = head != 1 ?'],
    ['unit', 'an empty ring is stuck too', $B, 'b->stuck = head != 1 && head == b->stuck_at ?', 'b->stuck = head == b->stuck_at ?'],
    ['unit', 'a karidns-tls that stands still is not seen', $B, 'return b->still < TLS_STILL_TICKS;', 'return true;'],
    ['unit', 'one that has no connection must give signs of life', $B, 'b->still = b->in_use == 0 || beat', 'b->still = beat'],
    ['unit', 'a sign of life does not count', $B, 'beat != b->beat_seen ? 0', 'false ? 0'],
    ['unit', 'it is not rung', $B, 'b->wake = b->still == TLS_BEAT_TICKS;', 'b->wake = false;'],
    ['unit', 'the quiet ticks of the last link count for the next one', $B, "  b->still = b->beat_seen = 0;\n", ''],
    ['unit', 'tick: goes on with a broken link', $B, "  if (b->broken) return false;\n", ''],
    ['unit', 'waits for queries while there is no room', $B, 'return b->need ? TLS_WANT_ROOM : TLS_WANT_DATA;', 'return TLS_WANT_DATA;'],
    ['unit', 'sleeps with a CLOSE to write', $B, '  if (b->nwanted > 0) b->need = TLS_FRAME_HDR;' . "\n" . '  else if', '  if'],
    ['model', 'sleeps although there is room again', $B, 'return room < 0 || room >= (int64_t)b->need;', 'return room < 0 || room >= (int64_t)b->a.cap;'],

    # ---- karidns-tls with its sockets
    ['proxy', 'a datagram without its socket is dropped', $P, "    if (n < 0 && !known) continue; ", "    if (n != 1) continue; "],
    ['proxy', 'nobody looks for a query behind the handshake', $P, "  tls_front_again(&p->f, c);               /* (its first query", "  /* (its first query"],
    ['proxy', 'the end of the rounds is the end of the work', $P, "  tls_front_again(&p->f, c);\n}\n\nstatic void on_alert", "}\n\nstatic void on_alert"],
    ['proxy', 'one client can keep the thread with records that give nothing', $P, "    k->reads--;\n", ''],
    ['proxy', 'nobody goes on with a socket whose reads were used up', $P, '&& !k->more) return;      /*', ') return;      /*'],
    ['proxy', 'nobody goes on with a handshake whose reads were used up', $P, '      if (k->more) shake_later(p, k, now);', ''],
    ['proxy', 'a socket that was full stays full', $P, '    else if (ev[i].filter == EVFILT_WRITE) k->full = false;', ''],
    ['proxy', 'a close_notify of TLS 1.2 is like a FIN', $P, 'k->notified && SSL_version(k->ssl) == TLS1_2_VERSION', 'false'],
    ['proxy', 'a FIN in TLS 1.2 is like a close_notify', $P, 'k->notified && SSL_version', 'SSL_version'],
    ['proxy', 'the client\'s certificate is not reported', $P, ' | (cert ? TLS_READY_CLIENT_CERT : 0)', ''],
    # ---- another ca-file, and the clients that were let in by the old one
    ['unit', 'drain: what was received still goes to the Backend', $F, "  c->in_need = 0;\n  queue_drop(&f->pool, &c->in);\n  drain_done(f, c);", '  drain_done(f, c);'],
    ['model', 'drain: what was received still goes to the Backend', $F, "  c->in_need = 0;\n  queue_drop(&f->pool, &c->in);\n  drain_done(f, c);", '  drain_done(f, c);'],
    ['unit', 'drain: one that drains still blocks the row', $F, "  f->blocked = 0;                          /* (it may have been the first in the row) */\n", ''],
    ['unit', 'drain: one that has nothing left does not end', $F, "  queue_drop(&f->pool, &c->in);\n  drain_done(f, c);", '  queue_drop(&f->pool, &c->in);'],
    ['unit', 'drain: not when the client has ended its side', $F, 'if (c->state != TLS_C_UP && c->state != TLS_C_DRAIN) return;', 'if (c->state != TLS_C_UP) return;'],
    ['proxy', 'ca-file: a change says nothing to the clients there are', $P, "    if (p->conn[i].listener == (uint32_t)l) tls_front_drain(&p->f, &p->conn[i]);", '    ;'],
    ['proxy', 'ca-file: the clients of all listeners go', $P, "    if (p->conn[i].listener == (uint32_t)l) tls_front_drain(", '    tls_front_drain('],
    ['proxy', 'ca-file: a handshake that began before the change counts', $P, 'if (k->ca != p->ca_no[c->listener]) tls_front_drain', 'if (0) tls_front_drain'],
    ['proxy', 'ca-file: every reload is a change', $P, 'if (memcmp(p->ca[l], ca, CA_DIGEST) != 0) other_ca(p, l);', 'other_ca(p, l);'],
    ['proxy', 'ca-file: none any more is no change', $P, '    memset(ca, 0, CA_DIGEST);', '    if (pem.ca) memset(ca, 0, CA_DIGEST);', "  uint8_t ca[CA_DIGEST];\n  SSL_CTX *const ctx = make_ctx(m, fds", "  uint8_t ca[CA_DIGEST];\n  memcpy(ca, p->ca[0], CA_DIGEST);\n  SSL_CTX *const ctx = make_ctx(m, fds"],
    ['proxy', 'ca-file: its name does not count', $P, '    if (ctx && pem.ca) memcpy(ca + 32, &m->ca_path, sizeof(m->ca_path));', ''],
    ['proxy', 'ca-file: what is in force is not noted', $P, '    memcpy(p->ca[l], ca, CA_DIGEST);', '    ;'],
    ['proxy', 'ca-file: tickets', $P, 'src/tls/tls_ctx.c:  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);', '', 'src/tls/tls_ctx.c:  return SSL_CTX_set_num_tickets(ctx, 0) == 1 ? NULL : "session tickets cannot be switched off";', '  return NULL;'],
    ['proxy', 'the ticket keys stay for ever', $P, '    if (now - p->ticket_ms >= p->c.ticket_key_ms) new_ticket_keys(p, now);', ''],
    ['proxy', 'a file that was lost on the way does not matter', $P, 'if (nfd != __builtin_popcount(m->files)) snprintf', 'if (0) snprintf'],
    ['proxy', 'a certificate goes to every listener', $P, "    if (!(m->listeners & (1u << l))) continue;\n", ''],
    ['proxy', 'a certificate has no number', $P, "    p->ctx_set[l] = m->seq;\n", ''],
    ['proxy', 'a refused certificate is not counted for its set', $P, "    count(&p->c.shm->reload_errors);\n    p->set_refused++;\n", "    count(&p->c.shm->reload_errors);\n"],
    ['proxy', 'refused certificates are counted for the next set too', $P, "  p->set_refused = 0;\n", ''],
    ['proxy', 'tls-idle-timeout is ignored', $P, '  if (m->idle_ms) p->f.idle_ms = m->idle_ms;', ''],
    ['proxy', 'the time to the first message is ignored', $P, '  if (m->initial_ms) p->f.initial_ms = m->initial_ms;', ''],
    ['proxy', 'the time for the handshake is ignored', $P, '  if (m->handshake_ms) p->f.handshake_ms = m->handshake_ms;', ''],
    ['proxy', 'a broken link is an ordinary end', $P, 'return TLS_EXIT_LINK;', 'return 0;'],
    ['proxy', 'SIGTERM is not ignored for the kqueue', $P, "      signal(SIGTERM, SIG_IGN);\n", ''],
    ['proxy', 'the manager need not be the parent', $P, 'ok = dns_parent_watch(p->kq, cfg->manager, NULL);', 'ok = true;'],
    ['proxy', 'any layout will do', $K, 'if (tls_arg_num(argv[2], 0, INT_MAX) != (int)TLS_LAYOUT) return TLS_EXIT_LAYOUT;', ''],
    ['proxy', 'an argument without its value', $K, 'if (argc % 2 == 0 || manager < 1', 'if (manager < 1'],
    ['proxy', 'the check before the start finds nothing', $P, "      rc = TLS_EXIT_CERT;\n", ''],
    ['proxy', 'a listener without a key', $P, 'if (got && m->listeners != 0 && (m->files', 'if (0 && (m->files'],
    ['proxy', 'an argument that nobody knows', $K, '    else return TLS_EXIT_USAGE;', ''],
    # ---- the places for connections to primaries and NOTIFY targets (dns_tls_peer.c, dns_tls_link.c, tls_peer.c); the orders of their steps are in the model of test_tls_peer
    ['peer', 'place: the number of the link goes back', $E, 'if ((int32_t)(EPOCH(s) - l->epoch) > 0) {', 'if (0) {'],
    ['peer', 'place: one that somebody has', $E, 'if (WHAT(s) == P_TAKEN || unreturned(s, l, i)) continue;', 'if (unreturned(s, l, i)) continue;'],
    ['peer', 'place: one that has not come back', $E, 'if (WHAT(s) == P_TAKEN || unreturned(s, l, i)) continue;', 'if (WHAT(s) == P_TAKEN) continue;'],
    ['peer', 'place: a NOTIFY for anybody takes the last ones', $E, 'known ? n : n - nn / 4', 'n'],
    ['peer', 'place: a transfer takes those of the NOTIFYs', $E, 'to = !notify ? n - nn :', 'to = !notify ? n :'],
    ['peer', 'place: a NOTIFY takes those of the transfers', $E, 'from = notify ? n - nn : 0', 'from = 0'],
    ['peer', 'place: the bye of the use before', $E, '&m->moved.v, &m->bye.v, ', '&m->moved.v, '],
    ['peer', 'place: the end of the use before', $E, '  atomic_store_explicit(&m->end.v, 0, memory_order_relaxed);', ''],
    ['peer', 'place: the positions of the use before', $E, '&m->p_tail.v, ', ''],
    ['peer', 'place: free before karidns-tls has given it back', $E, 'STATE(dialed ? P_LEFT : P_FREE, use, l->epoch)', 'STATE(P_FREE, use, l->epoch)'],
    ['peer', 'place: owed, although karidns-tls has never heard of it', $E, 'STATE(dialed ? P_LEFT : P_FREE, use, l->epoch)', 'STATE(P_LEFT, use, l->epoch)'],
    ['peer', 'place: another thread uses the channel at the moment', $E, ' && errno == EAGAIN && i < SENDS; i++)', ' && errno == EAGAIN && i < 0; i++)'],
    ['peer', 'place: the thread leaves without a word', $E, '    atomic_store_explicit(&m->bye.v, use, memory_order_release);', ''],
    ['peer', 'place: ... without a bell', $E, '    tls_bell(&l->peer->t_wait.v, TLS_WANT_DATA, &m->rings, l->fd[TLS_LINK_PEER_BELL]);', ''],
    ['peer', 'place: the link keeps its user', $E, "    tls_bell(&l->peer->t_wait.v, TLS_WANT_DATA, &m->rings, l->fd[TLS_LINK_PEER_BELL]);\n  }\n  tls_link_put(l);", "    tls_bell(&l->peer->t_wait.v, TLS_WANT_DATA, &m->rings, l->fd[TLS_LINK_PEER_BELL]);\n  }"],
    ['peer', 'place: ... when none was free', $E, '  if (!p) tls_link_put(l);', ''],
    ['peer', 'place: ... when it was only asked for', $E, "true, why) != NULL;\n  tls_link_put(l);", "true, why) != NULL;"],
    ['peer', 'place: known targets take those of the others first', $E, 'notify && known ? to - 1 - (k - from) : k;', 'k;'],
    ['peer', 'owed: for ever', $E, 'tick - p->owed_at >= TLS_PEER_OWED_TICKS', 'false'],
    ['peer', 'owed: the time of another use', $E, 'else if (p->owed != s) {', 'else if (!p->owed) {'],
    ['peer', 'owed: also when it has come back', $E, "    if (!unreturned(s, l, i)) {", '    if (WHAT(s) != P_LEFT) {'],
    ['peer', 'what a thread has seen does not reach kd-tls', $E, '  if (bad != TLS_OK) return (tls_broken_t)bad;', ''],
    ['peer', 'frame: of another place', $E, 'f.slot != p->i || ', ''],
    ['peer', 'frame: of another use', $E, 'f.gen != p->use || ', ''],
    ['peer', 'frame: any type for DATA', $E, 'f.type != TLS_F_DATA || f.len < 12', 'f.len < 12'],
    ['peer', 'frame: less than a header', $E, 'f.type != TLS_F_DATA || f.len < 12', 'f.type != TLS_F_DATA'],
    ['peer', 'frame: anything is an UP', $E, 'f.type != TLS_F_UP || f.len', 'f.len'],
    ['peer', 'frame: an UP of any length', $E, 'f.type != TLS_F_UP || f.len != sizeof(tls_up_msg_t)', 'f.type != TLS_F_UP'],
    ['peer', 'frame: an UP longer than its memory', $E, 'p->in.max = p->up ? TLS_FRAME_MAX : sizeof(tls_up_msg_t);', ''],
    ['peer', 'end: of another use', $E, '(uint32_t)(e >> 40) != p->use || ', ''],
    ['peer', 'end: without a reason', $E, 'why == TLS_E_RUNS || ', ''],
    ['peer', 'end: with a reason that is none', $E, ' || why >= TLS_E_N', ''],
    ['peer', 'end: before the last message', $E, '  if ((uint32_t)e != p->in.pos) return 1;', ''],
    ['peer', 'end: behind octets that never came', $E, '    if (r == 0 && e > 0) return breach(p, TLS_BAD_POSITION);', '    if (r == 0 && e > 0) return 0;'],
    ['peer', 'end: without its number', $E, '  p->note = atomic_load_explicit(&p->m->note.v, memory_order_relaxed);', ''],
    ['peer', 'link: its end is not seen', $E, '    if (e == 0 && !gone) return 0;', '    if (e == 0) return 0;'],
    ['peer', 'link: nobody is woken at its end', $E, '    (void)kevent(g_peer[i].kq, &ev, 1, NULL, 0, NULL);', ''],
    ['peer', 'link: a new user after its end', $L, '    if (!atomic_load_explicit(&l->gone, memory_order_acquire)) return true;', '    return true;'],
    ['peer', 'link: ... and before its beginning', $L, '  while (n > 0) {', '  while (true) {'],
    ['peer', 'link: the end of the one before', $E, '  atomic_store_explicit(&l->gone, false, memory_order_release);', ''],
    ['peer', 'link: a thread has it before its bells are watched', $L, '    atomic_store_explicit(&l->gone, true, memory_order_relaxed);', '    atomic_store_explicit(&l->gone, false, memory_order_relaxed);'],
    ['peer', 'place: a socket that was lost is no work', $T, '      if (f->open && tls_pf_lost(f, i)) return true;', ''],
    ['peer', 'place: ... before it takes sockets', $T, '      if (f->open && tls_pf_lost(f, i)) return true;', '      if (tls_pf_lost(f, i)) return true;', 'i < f->n && (f->used || f->open); i++', 'i < f->n; i++'],
    ['peer', 'place: two are none for a NOTIFY', $E, 'return n >= 3 ? n / 3 : n / 2; }', 'return n / 3; }'],
    ['peer', 'link: the breach of the one before', $L, '    atomic_store_explicit(&l->bad, TLS_OK, memory_order_relaxed);', ''],
    ['peer', 'link: a place that is in use', $L, '    if (atomic_load_explicit(&l->used, memory_order_acquire)) continue;', ''],
    ['peer', 'limit: only whole messages count', $E, '    if (m != moved) last = now;  ', '    '],
    ['peer', 'limit: none for a peer that is silent', $E, '    if (idle_ms && now - last >= idle_ms) return over(p, TLS_E_IDLE);', ''],
    ['peer', 'limit: no end', $E, '    if (until && now >= until) return over(p, TLS_E_UNTIL);', ''],
    ['peer', 'limit: the handshake has another name', $E, '    if (p->why == TLS_E_UNTIL) p->why = TLS_E_TIME;', ''],
    ['peer', 'limit: a kqueue that has failed is tried for ever', $E, ' < 0) return over(p, TLS_E_OWN);', ' < -9) return over(p, TLS_E_OWN);'],
    ['peer', 'checked: TLS 1.2', $E, 'u->version != 0x0304 || ', ''],
    ['peer', 'checked: no ALPN', $E, '!u->dot || ', ''],
    ['peer', 'checked: nothing was wanted by mistake', $E, 'w->check == TLS_CHECK_UNSET || ', ''],
    ['peer', 'checked: in another way', $E, ' || u->check != w->check) return false;', ') return false;'],
    ['peer', 'checked: another address', $E, 'u->v6 == w->v6 && memcmp(u->addr, w->addr, w->v6 ? 16 : 4) == 0', 'u->v6 == w->v6'],
    ['peer', 'checked: an address of the other family', $E, 'return u->v6 == w->v6 && ', 'return '],
    ['peer', 'checked: another name', $E, ' && strncmp(u->host, w->host, sizeof(u->host)) == 0);', ');'],
    ['peer', 'checked: an empty name', $E, '(w->host[0] && strncmp', '(strncmp'],
    ['peer', 'checked: and used all the same', $E, 'return as_wanted(&p->want, up) || over(p, TLS_E_CHECKED);', '(void)as_wanted; return true;'],
    ['peer', 'request: before the UP', $E, 'p->why != TLS_E_RUNS || !p->up || ', 'p->why != TLS_E_RUNS || '],
    ['peer', 'request: after a failed check', $E, 'if (p->why != TLS_E_RUNS || !p->up || ', 'if (!p->up || '],
    ['peer', 'request: too short', $E, 'len < 12 || len > TLS_R_MAX', 'len > TLS_R_MAX'],
    ['peer', 'request: too long', $E, 'len < 12 || len > TLS_R_MAX', 'len < 12'],
    ['peer', 'karidns-tls is not rung for room', $E, '  ring(p, TLS_WANT_ROOM);', ''],
    ['peer', 'karidns-tls: any message opens a place', $T, 'm->magic != TLS_DIAL_MAGIC || ', ''],
    ['peer', 'karidns-tls: a place that there is not', $T, 'm->place >= f->n || ', ''],
    ['peer', 'karidns-tls: use 0', $T, 'm->use == 0 || ', ''],
    ['peer', 'karidns-tls: a use that does not fit', $T, 'm->use == 0 || m->use > TLS_X_USE_MAX', 'm->use == 0'],
    ['peer', 'karidns-tls: a place that is in use', $T, 'if (p->use != 0 || ', 'if ('],
    ['peer', 'karidns-tls: the word of the place says another use', $T, ' || atomic_load_explicit(&p->m->use.v, memory_order_acquire) != m->use', ''],
    ['peer', 'karidns-tls: a request of any type', $T, 'h.type != TLS_F_DATA || ', ''],
    ['peer', 'karidns-tls: a request for another place', $T, 'h.slot != i || ', ''],
    ['peer', 'karidns-tls: a request of another use', $T, 'h.gen != p->use || ', ''],
    ['peer', 'karidns-tls: a request without a header', $T, ' || h.len < 12', ''],
    ['peer', 'karidns-tls: a request that is too long', $T, '  p->in.max = TLS_R_MAX;', ''],
    ['peer', 'karidns-tls: a request before the UP', $T, '!p->up || p->asked', 'p->asked'],
    ['peer', 'karidns-tls: two requests', $T, '!p->up || p->asked', '!p->up'],
    ['peer', 'karidns-tls: a second end', $T, '  if (p->ended) return;', ''],
    ['peer', 'karidns-tls: a bye of another use', $T, 'return bye == f->p[i].use ? 1 : broken(f, TLS_BAD_CHANNEL);', 'return 1;'],
    ['peer', 'karidns-tls: a place is not given back', $T, '  atomic_store_explicit(&p->m->rel.v, p->use, memory_order_release);', ''],
    ['peer', 'karidns-tls: room is not waited for', $T, 'p->need = r == 0 ? tls_frame_size(len) : 0;', 'p->need = 0;'],
    ['peer', 'karidns-tls: ... for ever', $T, 'p->need = r == 0 ? tls_frame_size(len) : 0;', 'if (r == 0) p->need = tls_frame_size(len);'],
    ['peer', 'karidns-tls: ... after the end', $T, "  p->ended = true;\n  p->need = 0;", '  p->ended = true;'],
    ['peer', 'karidns-tls: ... a head that cannot be is not seen', $T, 'if (room < 0 || room >= ', 'if (room >= '],
    ['peer', 'karidns-tls: a thread that left is not seen', $T, 'atomic_load_explicit(&p->m->bye.v, memory_order_relaxed) != 0 || tls_ring_any', 'tls_ring_any'],
    ['peer', 'karidns-tls: a request is not seen', $T, ' || tls_ring_any(&p->in)) return true;', ') return true;'],
    ['peer', 'karidns-tls: nobody is rung for a message', $T, '  if (r > 0) f->rings |= 1ull << i;', ''],
    ['peer', 'karidns-tls: nobody is rung for the end', $T, "memory_order_release);\n  f->rings |= 1ull << i;", 'memory_order_release);'],
    ['peer', 'karidns-tls: a place that was given back is rung', $T, '  f->rings &= ~(1ull << i); ', '  '],
    # ---- karidns-tls --role client (tls_client.c, tls_ctx.c).  Many of these lose a word of the tls statement on its way: then nobody may be asked who was not checked as it says
    ['client', 'end: the socket is closed at once', $C, ' && why == TLS_E_CLOSED && end_keep(p, k->fd)) k->fd = -1;', ' && 0) k->fd = -1;'],
    ['client', 'end: a peer that does not end the connection keeps it', $C, '    if (e->fd >= 0 && now >= e->until) end_close(e);', ''],
    ['client', 'end: ... nobody looks at the time', $C, '  if (end >= 0 && (ms < 0 || end < ms)) ms = end;', ''],
    ['client', 'end: one that has no place is lost', $C, '  if (e->fd >= 0) end_close(e);', ''],
    ['client', 'peer: the two sides may check in different ways', $C, 'q->check != k->want.check || ', ''],
    ['client', 'peer: ... with another ca-file', $C, ' || q->ca_path != k->want.ca_path', ''],
    ['client', 'peer: ... another name', $C, ' || strcmp(q->host, k->want.host) != 0) why', ') why'],
    ['client', 'peer: ... no name at all', $C, 'else if (named && !k->want.host[0])', 'else if (0 && named)'],
    ['client', 'peer: a statement that is not there', $C, '  if (!q) why = TLS_E_PROFILE;', '  if (!q) q = &p->prof[0];', '  const profile_t *const q = profile_find(p, k->want.profile);', '  const profile_t *q = profile_find(p, k->want.profile);'],
    ['client', 'peer: files that cannot be used', $C, '  else if (!q->ctx) why = TLS_E_FILES;', ''],
    ['client', 'peer: the name is not given to OpenSSL', $C, 'return X509_VERIFY_PARAM_set1_host(vp, w->host, 0) == 1 && SSL_set', 'return SSL_set'],
    ['client', 'peer: ... and nobody would see that', $C, 'return X509_VERIFY_PARAM_set1_host(vp, w->host, 0) == 1 && SSL_set', 'return SSL_set', '  read_checked(k, &u);', '  u.check = (uint8_t)k->want.check; memcpy(u.host, k->want.host, sizeof(u.host)); memcpy(u.addr, k->want.addr, 16); (void)read_checked;'],
    ['client', 'peer: the address is not given to OpenSSL', $C, 'return X509_VERIFY_PARAM_set1_ip(vp, w->addr, w->v6 ? 16 : 4) == 1;', 'return true;'],
    ['client', 'peer: ... one that is written as the name', $C, 'return X509_VERIFY_PARAM_set1_ip_asc(vp, w->host) == 1;', 'return true;'],
    ['client', 'peer: a name in the CN is enough', $C, 'X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT', 'X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS'],
    ['client', 'peer: an address as the server name', $C, '  if (k->host_is_ip) return X509_VERIFY_PARAM_set1_ip_asc(vp, w->host) == 1;', '  if (k->host_is_ip) return X509_VERIFY_PARAM_set1_ip_asc(vp, w->host) == 1 && SSL_set_tlsext_host_name(k->ssl, w->host) == 1;'],
    ['client', 'peer: no server name', $C, ' && SSL_set_tlsext_host_name(k->ssl, w->host) == 1;', ';'],
    ['client', 'peer: it need not choose "dot"', $C, 'if (alpn_len != 3 || memcmp(alpn, "dot", 3) != 0) {', 'if (0) {'],
    ['client', 'peer: TLS 1.2', $D, 'SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 || SSL_CTX_set_max', 'SSL_CTX_set_max'],
    ['client', 'peer: no CA is no reason', $D, '  if (!pem->ca) return "there is no CA to verify the peers with";', '  if (!pem->ca) return NULL;'],
    ['client', 'peer: ... nor that nobody has said how', $D, '  if (m->check != TLS_CHECK_CA_NAME && m->check != TLS_CHECK_CA_ADDR && m->check != TLS_CHECK_SYSTEM_NAME) return "it is not said how the peers are to be verified";', ''],
    ['client', 'peer: the verification is off', $D, '  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);', '  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);', 'src/tls/tls_client.c:  if (k->want.check != TLS_CHECK_NONE) SSL_set_verify(k->ssl, SSL_VERIFY_PEER, on_verify);', '  (void)on_verify;'],
    ['client', 'peer: the date is not kept', $C, 'if (k->want.check != TLS_CHECK_NONE) SSL_set_verify(k->ssl, SSL_VERIFY_PEER, on_verify);', '(void)on_verify;'],
    ['client', 'peer: a protocol that has no 1.3', $D, '  if (m->protocols && !(m->protocols & TLS_MSG_PROTO_1_3)) return "protocols', '  if (0) return "protocols'],
    ['client', 'time: a handshake has none', $C, 'if (k->state == C_SHAKE && now >= k->deadline) call_over(p, k, TLS_E_TIME, 0);', ''],
    ['client', 'reason: a peer without TLS', $C, 'k->state == C_SHAKE && (!k->heard || ', 'k->state == C_SHAKE && (0 || '],
    ['client', 'reason: ... that says something else', $C, 'r == SSL_R_WRONG_VERSION_NUMBER || ', ''],
    ['client', 'reason: the certificate', $C, "  if (k->bad) {\n    why = cert_means(k->bad);", "  if (0) {\n    why = cert_means(k->bad);"],
    ['client', 'reason: our certificate', $C, 'case SSL_AD_ACCESS_DENIED: case SSL_AD_CERTIFICATE_REQUIRED: return TLS_E_REFUSED;', 'case SSL_AD_ACCESS_DENIED: return TLS_E_REFUSED;'],
    ['client', 'message: shorter than its header', $C, '    if (len < 12) {', '    if (0) {'],
    ['client', 'message: before it is whole', $C, '    if (k->have - at < 2 + (size_t)len) break;', ''],
    ['client', 'message: what comes slowly is not counted', $C, '      tls_pf_moved(&p->f, place_of(p, k));', ''],
    ['client', 'message: reading goes on without room', $C, '    if (deliver(p, k) <= 0) return;', '    if (deliver(p, k) < 0) return;'],
    ['client', 'turn: records without content for as long as they come', $C, "    k->reads--;\n    return ret;", '    return ret;'],
    ['client', 'place: the socket stays open', $C, '  if (k->fd >= 0) close(k->fd);', ''],
    ['client', 'place: the thread that left is not seen', $C, '  if (left != 0) {', '  if (left < 0) {'],
    ['client', 'place: a socket that was lost', $C, '    if (tls_pf_lost(&p->f, i)) tls_pf_give_lost(&p->f, i);', ''],
    ['client', 'place: one that lies in the channel counts as lost', $C, "    open_some(p, now);\n    if (tls_pf_lost", '    if (tls_pf_lost'],
    ['client', 'set: sockets are taken before it is complete', $C, '  if (sockets && p->committed) open_some(p, now);', '  if (sockets) open_some(p, now);', '  bool ok = p->kq >= 0 && g_ex_call >= 0 && ephemeral(p)', '  bool ok = watch(p, (uintptr_t)cfg->chan_fd, EVFILT_READ, EV_ADD, NULL) && p->kq >= 0 && g_ex_call >= 0 && ephemeral(p)'],
    ['client', 'set: another ca-file, and the one before stays', $C, ' && q->ctx_path == m->ca_path;', ';'],
    ['client', 'set: another way, and the context before stays', $C, 'q->ctx && q->check == m->check && ', 'q->ctx && '],
    ['client', 'set: a file that cannot be read takes the context away', $C, '    if (same) return;', ''],
    ['client', 'set: the new name waits for the files', $C, '  snprintf(q->host, sizeof(q->host), "%s", m->host);', '  if (ctx) snprintf(q->host, sizeof(q->host), "%s", m->host);'],
    ['client', 'set: the new path waits for the files', $C, '  q->ca_path = m->ca_path;', '  if (ctx) q->ca_path = m->ca_path;'],
    ['client', 'set: the new way waits for the files', $C, '  q->check = m->check;', '  if (ctx) q->check = m->check;'],
    ['client', 'set: statements that are gone stay', $C, '    if (!(q->bit & m->listeners) && !p->set_lost) profile_drop(q);', '    if (0) profile_drop(q);'],
    ['client', 'set: a message that was lost takes its statement away', $C, '    if (!(q->bit & m->listeners) && !p->set_lost) profile_drop(q);', '    if (!(q->bit & m->listeners)) profile_drop(q);'],
    ['client', 'set: ... for the next sets too', $C, "  p->set_lost = false;\n", ''],
    ['client', 'set: no room for new ones beside the old ones', $C, '#define PROFILES 33 ', '#define PROFILES 17 '],
    ['client', 'set: a file that is missing is counted twice', $C, '    if (!m->missing) count(&p->c.shm->reload_errors); ', '    count(&p->c.shm->reload_errors); '],
    ['client', 'cas: no trusted certificates', $D, 'PEM_read_bio_X509_AUX(b, NULL, no_passphrase, NULL);', 'PEM_read_bio_X509(b, NULL, no_passphrase, NULL);'],
    ['client', 'set: two statements with one bit', $C, 'p->prof[i].bit == m->listeners) p->prof[i].bit = 0;', 'p->prof[i].bit == m->listeners) (void)0;'],
    ['client', 'set: nobody hears what cannot be used', $C, '    else if (!q->ctx) down |= q->bit & m->listeners;', ''],
    ['client', 'set: refused ones are not counted', $C, "(else the manager has counted it, and has said it) */\n    p->set_refused++;", "(else the manager has counted it, and has said it) */"],
    ['client', 'set: ... for the next set too', $C, "  p->set_refused = 0;\n", ''],
    ['client', 'set: it has no number', $C, '  q->set = m->seq;', ''],
    ['client', 'set: the reserved name', $C, ' || strcasecmp(m->name, p->prof[0].name) == 0) {', ') {'],
    ['client', 'set: the CAs of a file are said to be those of the system', $C, '  q->sys = m->check == TLS_CHECK_SYSTEM_NAME;', '  q->sys = true;'],
    ['client', 'end: a broken link is an ordinary end', $C, 'return TLS_EXIT_LINK;', 'return 0;'],
    ['client', 'end: the manager need not be the parent', $C, 'ok = dns_parent_watch(p->kq, cfg->manager, NULL);', 'ok = true;'],
    ['client', 'end: SIGTERM is not ignored for the kqueue', $C, "      signal(SIGTERM, SIG_IGN);\n", ''],
);

my @src = ('src/server/core/dns_tls_sup.c', 'tests/check_tls_layout.pl', 'tests/test_tls_link.c', 'tests/tls_link_model.h', 'tests/tls_xfer_cases.h', 'tests/test_tls_bell.c', 'tests/test_tls_proxy.c', 'tests/test_fork.h', 'tests/tls_test_certs.h', glob_rel('src/tls/*.[ch]'), 'src/server/core/dns_tls_conn.c', 'src/server/core/dns_tls_conn.h', 'src/server/core/dns_tls_xfer.c', 'src/server/core/dns_tls_xfer.h', glob_rel('src/lib/*.[ch]'),
           'tests/test_tls_peer.c', 'tests/test_tls_client.c', 'tests/tls_peer_rig.h', 'tests/tls_place_model.h', map({ ("src/server/core/$_.c", "src/server/core/$_.h") } qw(dns_tls_peer dns_tls_link)), glob_rel('src/config/*.h'));
sub glob_rel { my ($p) = @_; return map { s{^\Q$root\E/}{}r } glob("$root/$p"); }

my $dir = $keep;
if (defined $dir) { make_path($dir); $dir = abs_path($dir); }
else { $dir = tempdir('tls_mutants.XXXXXX', TMPDIR => 1, CLEANUP => 1); }

sub slurp { my ($f) = @_; open my $h, '<:raw', $f or die "$f: $!\n"; local $/; my $t = <$h>; close $h; $t =~ s/\r\n/\n/g; return $t; }
sub spew { my ($f, $t) = @_; open my $h, '>:raw', $f or die "$f: $!\n"; print $h $t; close $h or die "$f: $!\n"; }

# A text that is not there exactly once makes no mutant.  This is looked at for all of them, also for those that NAME-REGEXP leaves out, before anything is built: a change of the sources can take the text of
# a mutant away, and a run of some others would not show it
{
    my ($wrong, %text) = (0);
    for my $m (@m) {
        my ($test, $name, $file, @edit) = @$m;
        my %t;
        while (@edit) {
            my ($from, $to) = splice @edit, 0, 2;
            my $f = $file;
            ($f, $from) = ($1, $2) if $from =~ m{^(src/[\w/.]+):(.*)$}s;
            $t{$f} //= $text{$f} //= slurp("$root/$f");
            my $n = () = $t{$f} =~ /\Q$from\E/g;
            if ($n != 1) { print "BAD MUTANT  $name: the text is $n times in $f\n"; $wrong++; last; }
            $t{$f} =~ s/\Q$from\E/$to/;
        }
    }
    if ($wrong) { print "tls_link_mutants: $wrong mutants have nothing to change: nothing was run\n"; exit 1; }
}

# One mutant, in a process of its own: 0 found, 1 not found, 2 the mutant itself is no good
sub run_one {
    my ($i, $m) = @_;
    my ($test, $name, $file, @edit) = @$m;
    my $d = "$dir/m$i";
    for my $f (@src) {
        make_path("$d/" . dirname($f));
        copy("$root/$f", "$d/$f") or die "$f: $!\n";
    }
    while (@edit) {
        my ($from, $to) = splice @edit, 0, 2;
        my $f = $file;
        ($f, $from) = ($1, $2) if $from =~ m{^(src/[\w/.]+):(.*)$}s;
        my $t = slurp("$d/$f");
        my $n = () = $t =~ /\Q$from\E/g;
        if ($n != 1) { print "BAD MUTANT  $name: the text is $n times in $f\n"; return 2; }
        $t =~ s/\Q$from\E/$to/;
        spew("$d/$f", $t);
    }
    my $prog = $test eq 'bell' ? 'test_tls_bell' : $test eq 'proxy' ? 'test_tls_proxy' : $test eq 'peer' ? 'test_tls_peer' : $test eq 'client' ? 'test_tls_client' : 'test_tls_link';
    my $more = $test eq 'proxy' ? 'src/tls/karidns_tls.c src/tls/tls_proxy.c src/tls/tls_client.c src/tls/tls_peer.c src/tls/tls_ctx.c src/tls/tls_msg.c src/tls/tls_share.c -lssl -lcrypto'
        : $test eq 'client' ? 'src/tls/tls_proxy.c src/tls/tls_client.c src/tls/tls_conn.c src/tls/tls_ctx.c src/tls/tls_share.c -lssl -lcrypto' : '';
    my $files = $test eq 'peer' || $test eq 'client' ? 'src/tls/tls_ring.c src/tls/tls_msg.c src/tls/tls_peer.c src/server/core/dns_tls_link.c src/server/core/dns_tls_peer.c' : 'src/tls/tls_ring.c src/tls/tls_conn.c src/server/core/dns_tls_conn.c src/server/core/dns_tls_xfer.c';
    my $cmd = "cd '$d' && $CC -std=c11 -O1 -g -w -D_GNU_SOURCE -DKARIDNS_UNIT_TEST=1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -Isrc/lib -Isrc/tls -Isrc/server/core -Isrc/config "
        . "tests/$prog.c $files src/lib/dns_log_front.c $more -o t -lpthread > build.log 2>&1";
    if ($test ne 'lint' && system($cmd) != 0) { print "BAD MUTANT  $name: does not build\n" . slurp("$d/build.log"); return 2; }
    my $args = $test eq 'bell' ? 'bells' : $test eq 'model' ? 'model 6000 1' : $test eq 'proxy' || $test eq 'peer' || $test eq 'client' ? '' : '100';
    # a mutant may hang: that is found, too.  The test has a process group of its own, and all of it is ended with the test: what it has started must not go on alone
    my $pid = fork() // die "fork: $!\n";
    if (!$pid) {
        POSIX::setpgid(0, 0);
        open STDOUT, '>', "$d/run.log";
        open STDERR, '>&', \*STDOUT;
        chdir $d;
        alarm($test eq "proxy" || $test eq "model" ? 240 : 90);      # (these two take a minute, on a slow host two)
        exec 'perl', 'tests/check_tls_layout.pl' if $test eq 'lint';
        exec './t', split(/ /, $args);
        exit 127;
    }
    POSIX::setpgid($pid, $pid);              # (whoever of the two is first)
    local $SIG{TERM} = sub { kill 'KILL', -$pid; system('rm', '-rf', $d) unless defined $keep; POSIX::_exit(3) };
    waitpid $pid, 0;
    my $rc = $?;
    kill 'KILL', -$pid;
    for (my $i = 0; $i < 50 && kill(0, -$pid); $i++) { select undef, undef, undef, 0.1 }
    if (kill 0, -$pid) { print "BAD MUTANT  $name: processes of its test are left, group $pid\n"; return 2; }
    my $log = slurp("$d/run.log");
    my ($why) = $log =~ /(\[FAIL\][^\n]*|SUMMARY:[^\n]*|check_tls_layout: [^\n]*)/;
    $why = 'it hangs' if ($rc & 127) == 14;
    $why //= 'exit status ' . $rc;
    system('rm', '-rf', $d) unless defined $keep;
    if ($name eq '') {
        print $rc == 0 ? "ok          unchanged ($test)\n" : "FAIL        the unchanged sources fail ($test): $why\n";
        return $rc == 0 ? 0 : 1;
    }
    printf "%-11s %-5s %s%s\n", $rc ? 'found' : 'NOT FOUND', $test, $name, $rc ? '   <- ' . substr($why, 0, 150) : '';
    return $rc ? 0 : 1;
}

$| = 1;
my @todo = ((map { [$_, '', $R] } qw(unit model bell lint proxy peer client)), grep { !defined $only || $_->[1] =~ /$only/ } @m);
my (%run, @bad);
my $n = 0;
$SIG{INT} = $SIG{HUP} = $SIG{TERM} = sub { local $SIG{TERM} = 'IGNORE'; kill 'TERM', keys %run; 1 while waitpid(-1, 0) > 0; exit 130 };
while (@todo || %run) {
    while (@todo && keys %run < $jobs) {
        my $m = shift @todo;
        my $pid = fork() // die "fork: $!\n";
        if (!$pid) { $SIG{TERM} = 'DEFAULT'; my $rc = run_one($n, $m); POSIX::_exit($rc); }
        $run{$pid} = $m;
        $n++;
    }
    my $pid = waitpid(-1, 0);
    my $m = delete $run{$pid} or next;
    push @bad, $m->[1] || 'unchanged' if $? != 0;
}
printf "tls_link_mutants: %d mutants, %d not found or no good\n", $n - 7, scalar @bad;
print "  $_\n" for @bad;
exit(@bad ? 1 : 0);
