/* dns_tls_xfer.c - see dns_tls_xfer.h */
#include "dns_tls_xfer.h"

#include <string.h>
#include <sys/event.h>
#include "dns_utils.h"

/* ---- kd-tls ---- */

void tls_xfers_init(tls_xfers_t *t) {
  memset(t, 0, sizeof(*t));
  t->cap = TLS_X_CAP;
  t->n = TLS_XFER_CHANNELS;
}

static void stop(tls_xout_t *x) {
  if (!atomic_load_explicit(&x->runs, memory_order_acquire)) return;
  atomic_store_explicit(&x->stop, true, memory_order_release);
  struct kevent ev;
  EV_SET(&ev, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  (void)kevent(x->sleeper.kq, &ev, 1, NULL, 0, NULL);      /* (should it fail, the net of the sleep finds the flag within a second) */
}

void tls_xfers_link(tls_xfers_t *t, tls_link_mem_t *mem, uint32_t epoch) {
  t->mem = mem->x;
  t->epoch = epoch;
}

void tls_xfers_down(tls_xfers_t *t) {
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) stop(&t->x[i]);
  t->epoch = 0;
}

/* Is there something that karidns-tls may still have to do for x?  (Never for a use on another link: its memory is not this one's) */
static bool out(const tls_xfers_t *t, const tls_xout_t *x) { return x->named && x->epoch == t->epoch && !x->released; }

static bool rel_is(uint32_t rel, uint32_t use) { return (rel & ~TLS_X_CUT) == use; }

/* x_rel, looked at while something is out.  0: not given back, 1: given back, -1: a number that was never in use: the word was 0 when this use began, and only this use can be written since */
static int look_at_release(tls_xout_t *x) {
  /* acquire: x_head is the last one when this is seen, and karidns-tls has done with the channel */
  const uint32_t rel = atomic_load_explicit(&x->m->rel.v, memory_order_acquire);
  if (rel_is(rel, x->use)) x->released = true;
  return rel == 0 ? 0 : x->released ? 1 : -1;
}

int tls_xfers_free(tls_xfers_t *t) {
  for (uint32_t i = 0; t->epoch && i < t->n; i++) {
    tls_xout_t *const x = &t->x[i];
    /* acquire: everything that the thread did with x is done */
    if (!atomic_load_explicit(&x->runs, memory_order_acquire) && (!out(t, x) || look_at_release(x) > 0)) return (int)i;
  }
  return -1;
}

tls_xout_t *tls_xfers_take(tls_xfers_t *t, int i, uint32_t slot, uint64_t gen) {
  tls_xout_t *const x = &t->x[i];
  tls_xmem_t *const m = &t->mem[i];
  x->use = x->use % TLS_X_USE_MAX + 1;     /* 1 .. TLS_X_USE_MAX */
  x->epoch = t->epoch;
  x->slot = slot;
  x->gen = gen;
  x->named = x->released = x->ended = x->owed = false;
  x->channel = (uint32_t)i;
  x->m = m;
  atomic_store_explicit(&m->tail.v, 0, memory_order_relaxed);      /* (karidns-tls looks here only after it has read XFER from the A ring) */
  atomic_store_explicit(&m->head.v, 0, memory_order_relaxed);
  atomic_store_explicit(&m->wait.v, 0, memory_order_relaxed);
  atomic_store_explicit(&m->moved.v, 0, memory_order_relaxed);
  atomic_store_explicit(&m->end.v, 0, memory_order_relaxed);
  atomic_store_explicit(&m->rel.v, 0, memory_order_relaxed);
  tls_ring_x_writer(&x->r, m, t->cap);
  x->need = 0;
  x->idle_ms = x->until = 0;
  x->moved_to = x->moved = 0;
  x->moved_at = 0;
  x->why = NULL;
  atomic_store_explicit(&x->stop, false, memory_order_relaxed);
  atomic_store_explicit(&x->said, 0, memory_order_relaxed);
  atomic_store_explicit(&x->bad, TLS_OK, memory_order_relaxed);
  atomic_store_explicit(&x->runs, true, memory_order_release);
  return x;
}

void tls_xfers_named(tls_xfers_t *t, int i) { t->x[i].named = true; }

void tls_xfers_unnamed(tls_xfers_t *t, int i, bool started) {
  if (started) stop(&t->x[i]);
  else tls_x_gone(&t->x[i]);
}

void tls_xfers_closed(tls_xfers_t *t, uint32_t slot, uint64_t gen) {
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) {
    tls_xout_t *const x = &t->x[i];
    if (x->epoch != t->epoch || x->slot != slot || x->gen != gen) continue;
    x->ended = true;
    stop(x);
  }
}

/* The three reasons (see the header) */
static bool owes(const tls_xout_t *x) {
  const uint64_t said = atomic_load_explicit(&x->said, memory_order_acquire);
  const uint32_t kind = (uint32_t)(said >> 32) & 0xff;
  return x->ended || kind == TLS_X_ABORTED || (kind == TLS_X_ANSWER && atomic_load_explicit(&x->m->head.v, memory_order_relaxed) == (uint32_t)said);
}

tls_broken_t tls_xfers_tick(tls_xfers_t *t, uint32_t tick) {
  for (uint32_t i = 0; t->epoch && i < TLS_XFER_CHANNELS; i++) {
    tls_xout_t *const x = &t->x[i];
    if (!out(t, x)) continue;
    const int bad = atomic_load_explicit(&x->bad, memory_order_relaxed), rel = look_at_release(x);
    if (bad != TLS_OK) return (tls_broken_t)bad;
    if (rel < 0) return TLS_BAD_CHANNEL;
    if (rel > 0) continue;
    if (!x->owed && owes(x)) {             /* once owed it stays so: a peer that moves x_head gets no more time */
      x->owed = true;
      x->owed_at = tick;
    }
    if (x->owed && tick - x->owed_at >= TLS_X_OWED_TICKS) return TLS_BAD_SILENT;
  }
  return TLS_OK;
}

/* ---- the transfer thread ---- */

void tls_x_limits(tls_xout_t *x, int64_t idle_ms, int64_t until, int64_t now) {
  x->idle_ms = idle_ms;
  x->until = until;
  x->moved_at = now;
}

static bool given_back(const tls_xout_t *x) { return rel_is(atomic_load_explicit(&x->m->rel.v, memory_order_acquire), x->use); }

static const char k_left[] = "the client has closed the connection, or took nothing at the end";      /* (karidns-tls does not say which) */

static int over(tls_xout_t *x, const char *why) {
  x->why = why;
  return -1;
}

/* The reasons to end that hold whatever the thread waits for.  The client takes something as long as x_head or x_moved moves, or as there is room */
static int limits(tls_xout_t *x, bool room, int64_t now) {
  const uint32_t moved = atomic_load_explicit(&x->m->moved.v, memory_order_relaxed);
  if (room || x->r.seen != x->moved_to || moved != x->moved) x->moved_at = now;
  x->moved_to = x->r.seen;
  x->moved = moved;
  if (atomic_load_explicit(&x->stop, memory_order_acquire)) return over(x, "the connection has ended, or karidns-tls");
  if (x->until && now >= x->until) return over(x, "a time limit of the transfer (max-transfer-time-out)");
  if (x->idle_ms && now - x->moved_at >= x->idle_ms) return over(x, "the client takes nothing (max-transfer-idle-out)");
  return 0;
}

static int bad_position(tls_xout_t *x) {
  atomic_store_explicit(&x->bad, TLS_BAD_POSITION, memory_order_relaxed);      /* kd-tls ends the link at its next tick */
  return over(x, "karidns-tls broke the rules of the link");
}

int tls_x_space(tls_xout_t *x, size_t len, int64_t now) {
  if (len < 12 || len > TLS_FRAME_MAX) return over(x, "a message that is none");
  if (given_back(x)) return over(x, k_left);
  const int64_t room = tls_ring_room(&x->r);
  if (room < 0) return bad_position(x);
  x->need = tls_frame_size((uint32_t)len);
  if (limits(x, room >= (int64_t)x->need, now) < 0) return -1;
  return room >= (int64_t)x->need;
}

int tls_x_put(tls_xout_t *x, const uint8_t *msg, size_t len, int64_t now) {
  const int space = tls_x_space(x, len, now);
  if (space <= 0) return space;
  const struct iovec v = { .iov_base = (void *)(uintptr_t)msg, .iov_len = len };
  tls_frame_t f = { .type = TLS_F_DATA, .len = (uint32_t)len, .slot = x->channel, .gen = x->use };
  const int r = tls_ring_put(&x->r, &f, &v, 1);
  return r < 0 ? bad_position(x) : r;
}

void tls_x_mark(tls_xout_t *x, uint32_t kind) {
  const uint64_t end = tls_x_end(x->use, kind, x->r.pos);
  x->need = 0;
  /* release: the last position is there before the mark that names it (tls_ring_put() wrote it).  Argued, not shown: no test fails on amd64 or arm64 when this one, or the acquire of x_look()
   * (tls_conn.c), is relaxed; the same holds for the word of the release */
  atomic_store_explicit(&x->m->end.v, end, memory_order_release);
  atomic_store_explicit(&x->said, end, memory_order_release);
}

int tls_x_released(tls_xout_t *x, int64_t now) {
  const uint32_t rel = atomic_load_explicit(&x->m->rel.v, memory_order_acquire);
  if (rel_is(rel, x->use)) {
    /* (karidns-tls gives a channel back in the middle when the client has gone) */
    if (!(rel & TLS_X_CUT) && atomic_load_explicit(&x->m->head.v, memory_order_relaxed) == x->r.pos) return 1;
    return over(x, k_left);
  }
  if (tls_ring_room(&x->r) < 0) return bad_position(x);
  return limits(x, false, now);
}

bool tls_x_work(void *arg) {
  tls_xout_t *const x = arg;
  if (atomic_load_explicit(&x->stop, memory_order_acquire) || given_back(x)) return true;
  if (x->need == 0) return false;
  const int64_t room = tls_ring_room(&x->r);
  return room < 0 || room >= (int64_t)x->need;
}

int64_t tls_x_wait_ms(const tls_xout_t *x, int64_t now) {
  int64_t end = x->until;
  if (x->idle_ms && (!end || x->moved_at + x->idle_ms < end)) end = x->moved_at + x->idle_ms;
  return !end ? -1 : end > now ? end - now : 0;
}

/* karidns-tls is rung, and the thread sleeps until there is what it waits for */
static void ring(tls_xout_t *x) { tls_bell(x->t_wait, TLS_WANT_DATA, &x->m->rings, x->t_bell); }
static int rest(tls_xout_t *x) {
  struct kevent ev[2];
  /* (a kqueue that has failed fails for good: without an end here the thread would turn until a limit is over) */
  return tls_sleep(&x->sleeper, TLS_WANT_ROOM, tls_x_work, x, tls_x_wait_ms(x, dns_mono_ms()), true, ev, 2) < 0 ? over(x, "it is not possible to wait for the client (kevent failed)") : 0;
}

bool tls_x_room(tls_xout_t *x, size_t len) {
  int r;
  do r = tls_x_space(x, len, dns_mono_ms()); while (r == 0 && (r = rest(x)) == 0);
  return r > 0;
}

bool tls_x_send(tls_xout_t *x, const uint8_t *msg, size_t len) {
  int r;
  do r = tls_x_put(x, msg, len, dns_mono_ms()); while (r == 0 && (r = rest(x)) == 0);
  if (r > 0) ring(x);
  return r > 0;
}

bool tls_x_finish(tls_xout_t *x, bool complete) {
  if (complete) {
    int r;
    tls_x_mark(x, TLS_X_COMPLETE);
    ring(x);
    do r = tls_x_released(x, dns_mono_ms()); while (r == 0 && (r = rest(x)) == 0);
    if (r > 0) return true;
  }
  tls_x_mark(x, TLS_X_ABORTED);
  ring(x);
  return false;
}

void tls_x_answered(tls_xout_t *x) {
  tls_x_mark(x, TLS_X_ANSWER);
  ring(x);
}

void tls_x_gone(tls_xout_t *x) { atomic_store_explicit(&x->runs, false, memory_order_release); }
