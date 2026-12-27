/* tls_ring.c - see tls_ring.h */
#include "tls_ring.h"

#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

const char *tls_broken_text(tls_broken_t why) {
  static const char *const t[TLS_BAD_N] = {
    [TLS_OK] = "nothing", [TLS_BAD_POSITION] = "a position in a ring that cannot be", [TLS_BAD_FRAME] = "a frame that is none",
    [TLS_BAD_SLOT] = "a frame for a connection that does not exist", [TLS_BAD_STATE] = "a frame that does not fit the state of its connection",
    [TLS_BAD_QUERY] = "more queries than allowed, or an end of a query that is not open", [TLS_BAD_SILENT] = "a connection got no end, or a transfer channel or a place was not given back, long after its time",
    [TLS_BAD_STUCK] = "the answers are not taken", [TLS_LINK_LOST] = "the server could not take its end of the link", [TLS_BAD_STILL] = "it stands still, without a sign of life",
    [TLS_BAD_CHANNEL] = "a zone transfer channel, or a place for a peer, used against its rules",
  };
  return (unsigned)why < TLS_BAD_N ? t[why] : "an unknown reason";
}

/* ---- one end of a ring ---- */

static void end_init(tls_ring_t *r, _Atomic uint32_t *theirs, _Atomic uint32_t *ours, uint8_t *data, uint32_t cap) { *r = (tls_ring_t){ .theirs = theirs, .ours = ours, .data = data, .cap = cap, .max = TLS_FRAME_MAX, .pos = 0 }; }
void tls_ring_q_writer(tls_ring_t *r, tls_link_mem_t *m) { end_init(r, &m->q_head.v, &m->q_tail.v, m->q, TLS_Q_CAP); }
void tls_ring_q_reader(tls_ring_t *r, tls_link_mem_t *m) { end_init(r, &m->q_tail.v, &m->q_head.v, m->q, TLS_Q_CAP); }
void tls_ring_a_writer(tls_ring_t *r, tls_link_mem_t *m) { end_init(r, &m->a_head.v, &m->a_tail.v, m->a, TLS_A_CAP); }
void tls_ring_a_reader(tls_ring_t *r, tls_link_mem_t *m) { end_init(r, &m->a_tail.v, &m->a_head.v, m->a, TLS_A_CAP); }
void tls_ring_x_writer(tls_ring_t *r, tls_xmem_t *m, uint32_t cap) { end_init(r, &m->head.v, &m->tail.v, m->data, cap); }
void tls_ring_x_reader(tls_ring_t *r, tls_xmem_t *m, uint32_t cap) { end_init(r, &m->tail.v, &m->head.v, m->data, cap); }
void tls_ring_p_writer(tls_ring_t *r, tls_pmem_t *m) { end_init(r, &m->p_head.v, &m->p_tail.v, m->p, TLS_P_CAP); }
void tls_ring_p_reader(tls_ring_t *r, tls_pmem_t *m) { end_init(r, &m->p_tail.v, &m->p_head.v, m->p, TLS_P_CAP); }
void tls_ring_r_writer(tls_ring_t *r, tls_pmem_t *m) { end_init(r, &m->r_head.v, &m->r_tail.v, m->r, TLS_R_CAP); }
void tls_ring_r_reader(tls_ring_t *r, tls_pmem_t *m) { end_init(r, &m->r_tail.v, &m->r_head.v, m->r, TLS_R_CAP); }

/* octets go in and out in at most two pieces */
static void copy_in(const tls_ring_t *r, uint32_t at, const void *src, uint32_t n) {
  if (n == 0) return;
  const uint32_t o = at & (r->cap - 1), a = r->cap - o < n ? r->cap - o : n;
  memcpy(r->data + o, src, a);
  memcpy(r->data, (const uint8_t *)src + a, n - a);
}

static void copy_out(const tls_ring_t *r, uint32_t at, void *dst, uint32_t n) {
  const uint32_t o = at & (r->cap - 1), a = r->cap - o < n ? r->cap - o : n;
  memcpy(dst, r->data + o, a);
  memcpy((uint8_t *)dst + a, r->data, n - a);
}

/* A header is four words, each at a multiple of 8, also when it goes round the end.  Atomic: the peer may write there while we read, and every word is then one value or another, read
 * once (a memcpy() promises neither).  Relaxed: the position orders them (acquire below, release of its writer) */
static _Atomic uint64_t *word_at(const tls_ring_t *r, uint32_t at) { return (_Atomic uint64_t *)(void *)(r->data + (at & (r->cap - 1))); }

int64_t tls_ring_room(tls_ring_t *r) {
  /* acquire: the reader has done with the octets that it gave back before we write over them */
  const uint32_t head = atomic_load_explicit(r->theirs, memory_order_acquire), used = r->pos - head;
  if (used > r->pos - r->seen || used % 8 != 0) return -1;      /* (what was in use when we looked last and what we wrote since: never more than cap) */
  r->seen = head;
  return (int64_t)(r->cap - used);
}

int tls_ring_put(tls_ring_t *r, tls_frame_t *f, const struct iovec *iov, int n) {
  const int64_t room = tls_ring_room(r);
  if (room < 0) return -1;
  if (room < (int64_t)tls_frame_size(f->len)) return 0;
  uint64_t w[TLS_FRAME_HDR / 8];
  f->magic = TLS_FRAME_MAGIC;
  memcpy(w, f, sizeof(w));
  for (uint32_t i = 0; i < TLS_FRAME_HDR / 8; i++) atomic_store_explicit(word_at(r, r->pos + 8 * i), w[i], memory_order_relaxed);
  uint32_t at = r->pos + TLS_FRAME_HDR;
  for (int i = 0; i < n; i++) {
    copy_in(r, at, iov[i].iov_base, (uint32_t)iov[i].iov_len);
    at += (uint32_t)iov[i].iov_len;
  }
  r->pos += tls_frame_size(f->len);        /* (up to 7 octets behind the payload are not written: what lies there has been in this ring before) */
  /* release: whoever sees the new position sees the whole frame */
  atomic_store_explicit(r->ours, r->pos, memory_order_release);
  return 1;
}

bool tls_ring_any(const tls_ring_t *r) { return atomic_load_explicit(r->theirs, memory_order_acquire) != r->pos; }

int tls_ring_get(tls_ring_t *r, tls_frame_t *f, uint8_t *buf, tls_broken_t *why) {
  /* acquire: with the release in tls_ring_put() the frame is there when the position says so */
  const uint32_t tail = atomic_load_explicit(r->theirs, memory_order_acquire), used = tail - r->pos;
  if (used > r->cap || used < r->seen - r->pos || used % 8 != 0 || (used != 0 && used < TLS_FRAME_HDR)) {
    *why = TLS_BAD_POSITION;
    return -1;
  }
  if (used == 0) return 0;
  r->seen = tail;
  uint64_t w[TLS_FRAME_HDR / 8];
  for (uint32_t i = 0; i < TLS_FRAME_HDR / 8; i++) w[i] = atomic_load_explicit(word_at(r, r->pos + 8 * i), memory_order_relaxed);
  memcpy(f, w, sizeof(*f));                /* from here on only *f is looked at */
  if (f->magic != TLS_FRAME_MAGIC || f->len > r->max || tls_frame_size(f->len) > used) {
    *why = TLS_BAD_FRAME;
    return -1;
  }
  copy_out(r, r->pos + TLS_FRAME_HDR, buf, f->len);
  /* nothing of buf may be read before it is private: the compiler must not go back to the ring for it */
  __asm__ volatile("" : : "r"(buf) : "memory");
  r->pos += tls_frame_size(f->len);
  /* release: our reads of the frame come before the writer writes there again */
  atomic_store_explicit(r->ours, r->pos, memory_order_release);
  return 1;
}

/* ---- bells and sleep ----
 *   sleeper                                      waker
 *     store(wait, bits)                            publish(tail or head)
 *     fence(seq_cst)                               fence(seq_cst)
 *     look once more; something there: stay up     load(wait) has my bit?  then exchange(wait, 0) != 0?  then write(bell)
 *     else kevent()
 * The two fences: at least one of the two sees the other (C11 7.17.4), so a publication is either seen by the last look or finds the wish.  A store and a load of another word may otherwise
 * pass each other on every CPU, x86 too.
 * The waker rings whenever its exchange returned anything, also when its own bit is not in it any more: the sleeper may have woken, and gone to sleep for something else, between the load and
 * the exchange, and that wish is gone from the word now.  Who takes a wish away fulfils it.  A bell too many costs one look. */

#ifdef KARIDNS_UNIT_TEST
void (*g_tls_test_gap)(int where);
void (*g_tls_test_late)(tls_sleeper_t *s);
bool g_tls_test_old_rule;
#define TEST_GAP(n) do { if (g_tls_test_gap) g_tls_test_gap(n); } while (0)
#else
#define TEST_GAP(n) do { } while (0)
#endif

static void add1(_Atomic uint32_t *c) { atomic_store_explicit(c, atomic_load_explicit(c, memory_order_relaxed) + 1, memory_order_relaxed); }      /* (one writer) */

void tls_bell(_Atomic uint32_t *wait, uint32_t bit, tls_rings_t *mine, int bell) {
  atomic_thread_fence(memory_order_seq_cst);
  /* relaxed: the fence orders it behind the publication, and nothing is read because of it */
  if (!(atomic_load_explicit(wait, memory_order_relaxed) & bit)) return;
  TEST_GAP(0);
  /* an exchange reads the value it replaces: a wish cannot vanish without somebody who rings.  acq_rel is more than is needed (the kernel's lock orders the bell); it costs nothing here */
  const uint32_t old = atomic_exchange_explicit(wait, 0, memory_order_acq_rel);
#ifdef KARIDNS_UNIT_TEST
  if (g_tls_test_old_rule && !(old & bit)) return;
#endif
  if (old == 0) return;
  add1(&mine->taken);
  TEST_GAP(1);
  const uint64_t one = 1;
  (void)!write(bell, &one, sizeof(one));   /* (EAGAIN: its counter is full, so the bell has been rung; it never blocks: EFD_NONBLOCK) */
  add1(&mine->rung);
}

void tls_sleeper_init(tls_sleeper_t *s, int kq, int bell, _Atomic uint32_t *wait, _Atomic uint64_t *late) {
  *s = (tls_sleeper_t){ .kq = kq, .bell = bell, .wait = wait, .late = late, .net_ms = TLS_NET_MS };
}

int tls_sleep(tls_sleeper_t *s, uint32_t bits, bool (*work)(void *), void *arg, int64_t ms, bool net, struct kevent *ev, int nev) {
  if (s->empty >= TLS_NAP_AFTER) {         /* a peer that rings for nothing: from now on 100 looks a second, until there is work */
    const struct timespec nap = { 0, TLS_NAP_MS * 1000000L };
    (void)nanosleep(&nap, NULL);
    s->naps++;
  }
  /* release is more than is needed; the fence makes the order */
  atomic_store_explicit(s->wait, bits, memory_order_release);
  atomic_thread_fence(memory_order_seq_cst);
  const bool awake = work(arg);
  if (awake) atomic_store_explicit(s->wait, 0, memory_order_relaxed);
  const bool by_net = !awake && net && (ms < 0 || ms > s->net_ms);
  if (by_net) ms = s->net_ms;
  const struct timespec ts = { awake || ms < 0 ? 0 : (time_t)(ms / 1000), awake || ms < 0 ? 0 : (long)(ms % 1000) * 1000000L };
  const int n = kevent(s->kq, NULL, 0, ev, nev, awake || ms >= 0 ? &ts : NULL);
  if (awake) s->empty = 0;
  if (n < 0) return errno == EINTR ? 0 : -1;
  if (awake) return n;
  const bool found = work(arg);
  bool rang = false;
  for (int i = 0; i < n; i++) rang |= ev[i].filter == EVFILT_READ && ev[i].ident == (uintptr_t)s->bell;
  if (found) s->empty = 0;
  else if (rang) s->empty++;
  if (n == 0 && by_net && found) {         /* the net caught it: the bell is late (the waker lost its CPU before it rang) or, were the rule wrong, lost */
    atomic_fetch_add_explicit(s->late, 1, memory_order_relaxed);
#ifdef KARIDNS_UNIT_TEST
    if (g_tls_test_late) g_tls_test_late(s);
#endif
  }
  atomic_store_explicit(s->wait, 0, memory_order_relaxed);      /* (up, whatever it was: no bell is needed before the next sleep) */
  return n;
}
