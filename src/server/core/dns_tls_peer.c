/* dns_tls_peer.c - see dns_tls_peer.h */
#include "dns_tls_peer.h"

#include <errno.h>
#include <string.h>
#include <sys/event.h>
#include <time.h>
#include "dns_utils.h"

#define SENDS 1000                         /* tries, 0.1 ms apart, while other threads use the channel */

enum { P_FREE = 0, P_TAKEN = 1, P_LEFT = 2 };
#define STATE(what, use, epoch) ((uint64_t)(what) << 56 | (uint64_t)(use) << 32 | (epoch))
#define WHAT(s) ((unsigned)((s) >> 56))
#define USE(s) ((uint32_t)((s) >> 32) & 0xffffffu)
#define EPOCH(s) ((uint32_t)(s))

#ifdef KARIDNS_UNIT_TEST
int g_tls_test_peer_up_ms = 12000;
#endif
static tls_peer_t g_peer[TLS_PEER_PLACES];
static _Atomic(tls_link_t *) g_cur;        /* the link that the threads may take; NULL: karidns-tls does not run */

_Static_assert((int)TLS_E_N <= (int)TLS_E_LINK, "the reasons of karidns-tls and those of the Backend");

const char *tls_peer_why_text(int why) {
  static const char *const t[] = {
    [TLS_E_RUNS] = "nothing", [TLS_E_CLOSED] = "the peer closed the connection", [TLS_E_LOST] = "the connection was lost", [TLS_E_MESSAGE] = "the peer sent a message that is none",
    [TLS_E_TIME] = "no TLS handshake in time", [TLS_E_NO_TLS] = "the peer does not speak TLS", [TLS_E_VERSION] = "the peer does not speak TLS 1.3",
    [TLS_E_ALPN] = "the peer did not choose the protocol \"dot\" (ALPN)", [TLS_E_CHAIN] = "its certificate does not come from a CA of ca-file, or of the system",
    [TLS_E_NAME] = "its certificate is for another name or address", [TLS_E_EXPIRED] = "its certificate has expired", [TLS_E_NOT_YET] = "its certificate is not valid yet",
    [TLS_E_CERT] = "its certificate cannot be used", [TLS_E_REFUSED] = "the peer refuses our certificate, or wants one", [TLS_E_ALERT] = "the peer ended the connection with an alert of TLS",
    [TLS_E_PROFILE] = "karidns-tls does not know the tls statement", [TLS_E_FILES] = "the files of the tls statement cannot be used",
    [TLS_E_SETTINGS] = "karidns-tls has other settings for the tls statement", [TLS_E_OWN] = "no memory or no descriptor is left for it",
    [TLS_E_LINK] = "karidns-tls does not run", [TLS_E_FULL] = "no place for another connection over TLS is free", [TLS_E_CHECKED] = "karidns-tls did not check what the tls statement says",
    [TLS_E_IDLE] = "the peer sends nothing", [TLS_E_UNTIL] = "the time is up", [TLS_E_RULES] = "karidns-tls broke the rules of the link",
  };
  return why >= 0 && (size_t)why < sizeof(t) / sizeof(t[0]) && t[why] ? t[why] : "an unknown reason";
}

/* ---- kd-tls ---- */

void tls_peers_kq(uint32_t i, int kq) {
  g_peer[i].i = i;
  g_peer[i].kq = kq;
}

int tls_peers_kq_of(uint32_t i) { return g_peer[i].kq; }

void tls_peers_link(tls_link_t *l) {
  for (uint32_t i = 0; i < TLS_PEER_PLACES; i++) g_peer[i].owed = 0;
  /* its bells are watched: now a thread may have it, also one that has known the slot since the link that was in it before (tls_link_try()) */
  atomic_store_explicit(&l->gone, false, memory_order_release);
  atomic_store_explicit(&g_cur, l, memory_order_release);
}

void tls_peers_down(tls_link_t *l) {
  atomic_store_explicit(&g_cur, NULL, memory_order_relaxed);
  /* before the wake-ups: who is woken, or looks for the last time before it sleeps, sees it.  (One that sees it a moment too late has the net of tls_sleep(): a second) */
  atomic_store_explicit(&l->gone, true, memory_order_seq_cst);
  for (uint32_t i = 0; i < g_tls_cli.n; i++) {
    struct kevent ev;
    EV_SET(&ev, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    (void)kevent(g_peer[i].kq, &ev, 1, NULL, 0, NULL);
  }
}

/* A place that was left on this link, and that karidns-tls has not given back */
static bool unreturned(uint64_t s, const tls_link_t *l, uint32_t i) {
  /* acquire: karidns-tls has done with the words of the place when this is seen */
  return WHAT(s) == P_LEFT && EPOCH(s) == l->epoch && atomic_load_explicit(&l->peer->place[i].rel.v, memory_order_acquire) != USE(s);
}

tls_broken_t tls_peers_tick(const tls_link_t *l, uint32_t tick) {
  const int bad = atomic_load_explicit(&l->bad, memory_order_relaxed);
  if (bad != TLS_OK) return (tls_broken_t)bad;
  for (uint32_t i = 0; i < g_tls_cli.n; i++) {
    tls_peer_t *const p = &g_peer[i];
    const uint64_t s = atomic_load_explicit(&p->state, memory_order_acquire);
    if (!unreturned(s, l, i)) {
      p->owed = 0;
    } else if (p->owed != s) {
      p->owed = s;
      p->owed_at = tick;
    } else if (tick - p->owed_at >= TLS_PEER_OWED_TICKS) {
      return TLS_BAD_SILENT;
    }
  }
  return TLS_OK;
}

/* ---- the thread ---- */

/* The words of a place for its next use */
static void words_clear(tls_pmem_t *m, uint32_t use) {
  _Atomic uint32_t *const w[] = { &m->p_tail.v, &m->p_head.v, &m->r_tail.v, &m->r_head.v, &m->wait.v, &m->moved.v, &m->bye.v, &m->rel.v };
  for (size_t i = 0; i < sizeof(w) / sizeof(w[0]); i++) atomic_store_explicit(w[i], 0, memory_order_relaxed);
  atomic_store_explicit(&m->note.v, 0, memory_order_relaxed);
  atomic_store_explicit(&m->end.v, 0, memory_order_relaxed);
  atomic_store_explicit(&m->use.v, use, memory_order_release);      /* release: karidns-tls, which looks for the use of the message here first, sees the others as 0 */
}

/* Of n places a third, and one at least */
static uint32_t notify_places(uint32_t n) { return n >= 3 ? n / 3 : n / 2; }

void tls_peer_notify_places(unsigned *all, unsigned *unknown) {
  const uint32_t n = g_tls_cli.n > 0 ? notify_places(g_tls_cli.n) : TLS_PEER_NOTIFIES;      /* (none: the first one that is tried says why) */
  *all = n;
  *unknown = n - n / 4;
}

/* A free place of the link, taken (look: only seen, and what comes back says nothing but that there is one).  Others take and give places while this goes through them, so it can miss one that is free: three
 * times, and then it is full */
#define TAKE_PASSES 3
static tls_peer_t *find_place(tls_link_t *l, bool notify, bool known, bool look, int *why) {
  const uint32_t n = g_tls_cli.n, nn = notify_places(n), from = notify ? n - nn : 0, to = !notify ? n - nn : known ? n : n - nn / 4;
  *why = TLS_E_FULL;
  for (uint32_t c = 0; c < TAKE_PASSES * (to - from); c++) {
    const uint32_t k = from + c % (to - from);
    const uint32_t i = notify && known ? to - 1 - (k - from) : k;      /* (those that only these may have come first: the others are left to the targets that have not answered yet) */
    tls_peer_t *const p = &g_peer[i];
    /* acquire: everything that the thread before did with p is done */
    uint64_t s = atomic_load_explicit(&p->state, memory_order_acquire);
    /* the number of the link never goes back: a thread that got the link just before its end would else take a place that the next link waits for, and with its state goes the only word about that */
    if ((int32_t)(EPOCH(s) - l->epoch) > 0) {
      *why = TLS_E_LINK;
      break;
    }
    if (WHAT(s) == P_TAKEN || unreturned(s, l, i)) continue;
    if (look) return p;
    const uint32_t use = USE(s) % TLS_X_USE_MAX + 1;      /* 1 .. TLS_X_USE_MAX */
    /* (the use goes up with each change: one that was taken and left meanwhile has another state) */
    if (!atomic_compare_exchange_strong_explicit(&p->state, &s, STATE(P_TAKEN, use, l->epoch), memory_order_acquire, memory_order_relaxed)) continue;
    p->use = use;
    p->link = l;
    p->m = &l->peer->place[i];
    p->dialed = p->up = false;
    p->why = TLS_E_RUNS;
    p->note = 0;
    words_clear(p->m, use);
    tls_ring_p_reader(&p->in, p->m);
    tls_ring_r_writer(&p->out, p->m);
    tls_sleeper_init(&p->sleeper, p->kq, l->fd[TLS_LINK_XBELL + (int)i], &p->m->wait.v, &g_tls_cli.shm->late_wakes);
    return p;
  }
  return NULL;
}

tls_peer_t *tls_peer_take(bool notify, bool known, int *why) {
  tls_link_t *const l = atomic_load_explicit(&g_cur, memory_order_acquire);
  *why = TLS_E_LINK;
  if (!l || !tls_link_try(l)) return NULL;
  tls_peer_t *const p = find_place(l, notify, known, false, why);
  if (!p) tls_link_put(l);
  return p;                                /* (a user of the link until tls_peer_give()) */
}

bool tls_peer_room(bool notify, bool known, int *why) {
  tls_link_t *const l = atomic_load_explicit(&g_cur, memory_order_acquire);
  *why = TLS_E_LINK;
  if (!l || !tls_link_try(l)) return false;
  const bool room = find_place(l, notify, known, true, why) != NULL;
  tls_link_put(l);
  return room;
}

static bool over(tls_peer_t *p, int why) {
  if (p->why == TLS_E_RUNS) p->why = why;
  return false;
}

/* karidns-tls is not to be trusted: kd-tls ends the link at its next tick */
static int breach(tls_peer_t *p, tls_broken_t what) {
  atomic_store_explicit(&p->link->bad, what, memory_order_relaxed);
  (void)over(p, TLS_E_RULES);
  return -1;
}

static void ring(const tls_peer_t *p, uint32_t bit) { tls_bell(&p->link->peer->t_wait.v, bit, &p->m->rings, p->link->fd[TLS_LINK_PEER_BELL]); }

bool tls_peer_dial(tls_peer_t *p, const tls_dial_msg_t *want, int fd) {
  p->want = *want;
  p->want.magic = TLS_DIAL_MAGIC;
  p->want.place = p->i;
  p->want.use = p->use;
  /* (EAGAIN is not a full channel, that is ENOBUFS: FreeBSD says it to a sender that must not wait while another thread is sending there) */
  static const struct timespec nap = { 0, 100000 };
  for (int i = 0; !(p->dialed = tls_pass_socket(p->link->fd[TLS_LINK_CHAN], &p->want, sizeof(p->want), fd)) && errno == EAGAIN && i < SENDS; i++) (void)nanosleep(&nap, NULL);
  return p->dialed || over(p, atomic_load_explicit(&p->link->gone, memory_order_relaxed) ? TLS_E_LINK : TLS_E_FULL);
}

/* What the end mark says.  0: there is none; 1: there is more in the ring before it */
static int look_at_end(tls_peer_t *p) {
  /* acquire: with the last position in it, everything in front of it is there */
  const uint64_t e = atomic_load_explicit(&p->m->end.v, memory_order_acquire);
  if (e == 0) return 0;
  const uint32_t why = (uint32_t)(e >> 32) & 0xff;
  if ((uint32_t)(e >> 40) != p->use || why == TLS_E_RUNS || why >= TLS_E_N) return breach(p, TLS_BAD_CHANNEL);
  if ((uint32_t)e != p->in.pos) return 1;
  p->note = atomic_load_explicit(&p->m->note.v, memory_order_relaxed);
  (void)over(p, (int)why);
  return -1;
}

int tls_peer_step(tls_peer_t *p, uint8_t *buf, uint32_t *len) {
  tls_frame_t f;
  tls_broken_t bad = TLS_OK;
  if (p->why != TLS_E_RUNS) return -1;
  p->in.max = p->up ? TLS_FRAME_MAX : sizeof(tls_up_msg_t);
  int r = tls_ring_get(&p->in, &f, buf, &bad);
  if (r == 0) {
    const bool gone = atomic_load_explicit(&p->link->gone, memory_order_acquire);
    const int e = look_at_end(p);
    if (e < 0) return -1;
    if (e == 0 && !gone) return 0;
    r = tls_ring_get(&p->in, &f, buf, &bad);      /* (what came between the two looks) */
    if (r == 0 && e > 0) return breach(p, TLS_BAD_POSITION);
    if (r == 0) {
      (void)over(p, TLS_E_LINK);
      return -1;
    }
  }
  if (r < 0) return breach(p, bad);
  if (f.slot != p->i || f.gen != p->use || (p->up ? f.type != TLS_F_DATA || f.len < 12 : f.type != TLS_F_UP || f.len != sizeof(tls_up_msg_t))) return breach(p, TLS_BAD_FRAME);
  p->up = true;
  *len = f.len;
  ring(p, TLS_WANT_ROOM);
  return 1;
}

static bool work(void *arg) {
  const tls_peer_t *const p = arg;
  return atomic_load_explicit(&p->link->gone, memory_order_acquire) || tls_ring_any(&p->in) || atomic_load_explicit(&p->m->end.v, memory_order_acquire) != 0;
}

/* The next frame, waited for */
static bool next(tls_peer_t *p, uint8_t *buf, uint32_t *len, int64_t idle_ms, int64_t until) {
  int64_t now = dns_mono_ms(), last = now;
  uint32_t moved = atomic_load_explicit(&p->m->moved.v, memory_order_relaxed);
  for (int r; (r = tls_peer_step(p, buf, len)) <= 0;) {
    if (r < 0) return false;
    now = dns_mono_ms();
    const uint32_t m = atomic_load_explicit(&p->m->moved.v, memory_order_relaxed);
    if (m != moved) last = now;            /* (a peer that sends a long message slowly sends) */
    moved = m;
    if (until && now >= until) return over(p, TLS_E_UNTIL);
    if (idle_ms && now - last >= idle_ms) return over(p, TLS_E_IDLE);
    int64_t ms = until ? until - now : -1;
    if (idle_ms && (ms < 0 || last + idle_ms - now < ms)) ms = last + idle_ms - now;
    struct kevent ev[2];
    /* (a kqueue that has failed fails for good) */
    if (tls_sleep(&p->sleeper, TLS_WANT_DATA, work, p, ms, true, ev, 2) < 0) return over(p, TLS_E_OWN);
  }
  return true;
}

/* Is what was checked what was wanted?  (An UP of a karidns-tls that was taken over says yes: this is for mistakes, ours and those of a reload) */
static bool as_wanted(const tls_dial_msg_t *w, const tls_up_msg_t *u) {
  if (u->version != 0x0304 || !u->dot || w->check == TLS_CHECK_UNSET || u->check != w->check) return false;
  if (w->check == TLS_CHECK_CA_ADDR) return u->v6 == w->v6 && memcmp(u->addr, w->addr, w->v6 ? 16 : 4) == 0;
  return w->check == TLS_CHECK_NONE || (w->host[0] && strncmp(u->host, w->host, sizeof(u->host)) == 0);
}

bool tls_peer_up(tls_peer_t *p, tls_up_msg_t *up, int64_t until) {
  uint32_t len;
  const int64_t most = dns_mono_ms() + TLS_PEER_UP_MS;
  if (!next(p, (uint8_t *)up, &len, 0, until < most ? until : most)) {
    if (p->why == TLS_E_UNTIL) p->why = TLS_E_TIME;
    return false;
  }
  up->host[sizeof(up->host) - 1] = '\0';
  return as_wanted(&p->want, up) || over(p, TLS_E_CHECKED);
}

bool tls_peer_send(tls_peer_t *p, const uint8_t *msg, size_t len) {
  if (p->why != TLS_E_RUNS || !p->up || len < 12 || len > TLS_R_MAX) return over(p, TLS_E_RULES);
  tls_frame_t f = { .type = TLS_F_DATA, .len = (uint32_t)len, .slot = p->i, .gen = p->use };
  const struct iovec v = { .iov_base = (void *)(uintptr_t)msg, .iov_len = len };
  /* (there is room: one request for each connection) */
  if (tls_ring_put(&p->out, &f, &v, 1) != 1) {
    (void)breach(p, TLS_BAD_POSITION);
    return false;
  }
  ring(p, TLS_WANT_DATA);
  return true;
}

uint32_t tls_peer_read(tls_peer_t *p, uint8_t *buf, int64_t idle_ms, int64_t until) {
  uint32_t len = 0;
  return next(p, buf, &len, idle_ms, until) ? len : 0;
}

void tls_peer_give(tls_peer_t *p) {
  tls_link_t *const l = p->link;
  tls_pmem_t *const m = p->m;
  const uint32_t use = p->use;
  const bool dialed = p->dialed;
  /* release: whoever takes it next sees that we have done with p.  (LEFT or bye first: it does not matter, a rel is looked at beside LEFT only) */
  atomic_store_explicit(&p->state, STATE(dialed ? P_LEFT : P_FREE, use, l->epoch), memory_order_release);
  if (dialed) {
    atomic_store_explicit(&m->bye.v, use, memory_order_release);
    tls_bell(&l->peer->t_wait.v, TLS_WANT_DATA, &m->rings, l->fd[TLS_LINK_PEER_BELL]);
  }
  tls_link_put(l);
}
