/*
 * test_tls_bell.c - the bells of the link between the Backend and karidns-tls (0.8 A3, src/tls/tls_ring.c), and the link with a peer that lives, lies or dies.
 *
 *   interleavings  every order of the steps of both sides (sequential consistency): no state in which both sleep and work is left.  Control: the first rule ("ring for my bit") has such states
 *   several wakers the same with 1, 2 and 4 wakers of one sleeper: kd-tls and the threads of the zone transfers ring karidns-tls
 *   memory model   every execution of one waker (or two) and one sleeper that C11 allows (a view machine: release/acquire with fences, no load buffering, which the control dependency and the
 *                  acquire loads exclude): none is lost.  Controls: the first rule, and each of the two fences left out, lose
 *   tls_bell(), tls_sleep()   on real descriptors, one thread: who rings when, the net, the nap, a full counter
 *   the transfer thread       tls_x_send(), tls_x_finish(): it sleeps for room, rings, and ends when it is told to, when a limit is over or the client has gone
 *   pairs          both sides with their real code as two processes (two threads under TSan), real bells, the window between look and exchange widened: every bell comes within 10 s;
 *                  the control with the first rule loses
 *   hostile        a peer that changes every word of the memory at any time, sends frames that are nearly right, floods the bell, or is killed at any point; for each side
 *
 *   test_tls_bell                         everything, short
 *   test_tls_bell bells                   only tls_bell(), tls_sleep() and the transfer thread
 *   test_tls_bell soak SECONDS            only the pairs, all settings in turn; ends at once with 1 when a bell does not come within 10 s
 *   test_tls_bell fences ROUNDS           by hand: tls_bell() against the last look of tls_sleep(), at the same moment, ROUNDS times for each of three delays.  A build of tls_ring.c
 *                                         without one of its two fences loses some (arm64: 7 of 40,000 without that of the waker); check_tls_layout.pl is what always looks for them
 *   test_tls_bell hostile ROUNDS [SEED]   only the hostile peers
 *   test_tls_bell pair CONNS DEPTH ALEN PARK WORK_US GAP_US GAP_EVERY NET_MS TICKER FIRST_RULE MS     one pair of its own (to look for a setting in which a machine loses)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dns_tls_conn.h"
#include "dns_tls_xfer.h"
#include "test_fork.h"
#include "tls_conn.h"
#include "tls_ring.h"

#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define THREADS_ONLY 1
#endif
#endif
#ifndef THREADS_ONLY
#define THREADS_ONLY 0
#endif

static long g_checks, g_failed;
#define CHECK(cond) do { g_checks++; if (!(cond)) { if (g_failed++ < 12) printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define DIE(x) do { perror(x); _exit(99); } while (0)

void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }

static int64_t now_us(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static void nap_us(long us) {
  const struct timespec t = { us / 1000000, us % 1000000 * 1000 };
  nanosleep(&t, NULL);
}

/* ---- every interleaving ----
 * B = the Backend (sleeps for DATA, or for ROOM while the A ring is full), T = karidns-tls (sleeps for DATA, and for ROOM when it could not write), L = a parked query gets ready.  Four
 * queries, a Q ring of two, an A ring of one; every park-th query is parked.  No net.  A state from which nobody can go on while work is left is a lost wake-up */
enum { IL_Q = 4, IL_QCAP = 2, IL_ACAP = 1, IL_HASH = 1 << 16 };
typedef struct {
  uint8_t q, a, sent, got, parked, ready;
  uint8_t b_wait, t_wait, b_bell, t_bell;
  uint8_t b_pc, t_pc, b_bit, t_bit, b_full, t_full, nq;
} il_t;
static il_t *g_il;
static unsigned *g_il_hash, g_il_n;
static bool g_il_first_rule;

static void il_add(const il_t *s) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < sizeof(*s); i++) h = (h ^ ((const uint8_t *)s)[i]) * 16777619u;
  for (h %= IL_HASH; g_il_hash[h]; h = (h + 1) % IL_HASH) {
    if (memcmp(&g_il[g_il_hash[h] - 1], s, sizeof(*s)) == 0) return;
  }
  g_il[g_il_n] = *s;
  g_il_hash[h] = ++g_il_n;
  if (g_il_n > IL_HASH / 2) DIE("too many states");
}

static void il_xchg(uint8_t *wait, uint8_t *bell, uint8_t bit) {
  const uint8_t old = *wait;
  *wait = 0;
  if (g_il_first_rule ? (old & bit) != 0 : old != 0) *bell = 1;
}

/* 0 work, 1 look at the wish, 2 exchange and bell, 3 wish, 4 look once more, 5 asleep */
static bool il_backend(il_t *s) {
  switch (s->b_pc) {
    case 0:
      s->b_full = s->a >= IL_ACAP;
      s->b_pc = 3;
      if (s->b_full) return true;
      if (s->ready) {
        s->ready = 0;
        s->parked--;
        s->a++;
        s->b_bit = TLS_WANT_DATA;
        s->b_pc = 1;
      } else if (s->q) {
        s->q--;
        s->nq++;
        s->b_bit = TLS_WANT_ROOM;
        if (g_il[0].nq && s->nq % g_il[0].nq == 0) {      /* (the first state holds the parameter; see il_run()) */
          s->parked++;
        } else {
          s->a++;
          s->b_bit |= TLS_WANT_DATA;
        }
        s->b_pc = 1;
      }
      return true;
    case 1: s->b_pc = s->t_wait & s->b_bit ? 2 : 0; return true;
    case 2: il_xchg(&s->t_wait, &s->t_bell, s->b_bit); s->b_pc = 0; return true;
    case 3: s->b_wait = s->b_full ? TLS_WANT_ROOM : TLS_WANT_DATA; s->b_pc = 4; return true;
    case 4:
      s->b_pc = 5;
      if (s->b_full ? s->a < IL_ACAP : s->q > 0 || s->ready) {
        s->b_wait = 0;
        s->b_pc = 0;
      }
      return true;
    default:
      if (!s->b_bell && !(s->ready && !s->b_full)) return false;      /* (a parked query that is ready is an event of its own) */
      s->b_bell = 0;
      s->b_pc = 0;
      return true;
  }
}

/* 0 takes an answer, 1 and 2 the bell for ROOM, 3 puts a query, 4 and 5 the bell for DATA, 6 wish, 7 look once more, 8 asleep */
static bool il_tls(il_t *s) {
  switch (s->t_pc) {
    case 0:
      s->t_pc = 3;
      if (!s->a) return true;
      s->a--;
      s->got++;
      s->t_bit = TLS_WANT_ROOM;
      s->t_pc = 1;
      return true;
    case 3:
      s->t_full = 0;
      s->t_pc = 6;
      if (s->sent == IL_Q) return true;
      if (s->q == IL_QCAP) {
        s->t_full = 1;
        return true;
      }
      s->q++;
      s->sent++;
      s->t_bit = TLS_WANT_DATA;
      s->t_pc = 4;
      return true;
    case 1: case 4: s->t_pc = s->b_wait & s->t_bit ? s->t_pc + 1 : 0; return true;
    case 2: case 5: il_xchg(&s->b_wait, &s->b_bell, s->t_bit); s->t_pc = 0; return true;
    case 6: s->t_wait = (uint8_t)(TLS_WANT_DATA | (s->t_full ? TLS_WANT_ROOM : 0)); s->t_pc = 7; return true;
    case 7:
      s->t_pc = 8;
      if (s->a || (s->t_full && s->q < IL_QCAP)) {
        s->t_wait = 0;
        s->t_pc = 0;
      }
      return true;
    default:
      if (!s->t_bell) return false;
      s->t_bell = 0;
      s->t_pc = 0;
      return true;
  }
}

static bool il_ready(il_t *s) {
  if (!s->parked || s->ready) return false;
  s->ready = 1;
  return true;
}

static unsigned il_run(bool first_rule, uint8_t park, unsigned *states) {
  g_il = calloc(IL_HASH, sizeof(*g_il));
  g_il_hash = calloc(IL_HASH, sizeof(*g_il_hash));
  g_il_n = 0;
  g_il_first_rule = first_rule;
  /* place 0 is only the parameter; it is no state of a run (got is out of its range) */
  const il_t par = { .nq = park, .got = 99 }, first = { 0 };
  il_add(&par);
  il_add(&first);
  unsigned lost = 0;
  for (unsigned i = 1; i < g_il_n; i++) {
    bool any = false;
    static bool (*const step[3])(il_t *) = { il_backend, il_tls, il_ready };
    for (int k = 0; k < 3; k++) {
      il_t s = g_il[i];
      if (!step[k](&s)) continue;
      any = true;
      il_add(&s);
    }
    if (!any && g_il[i].got < IL_Q) lost++;
  }
  *states = g_il_n - 1;
  free(g_il);
  free(g_il_hash);
  return lost;
}

static void test_interleavings(void) {
  printf("[bells: every interleaving]\n");
  for (uint8_t park = 0; park < 4; park++) {
    if (park == 1) continue;
    unsigned n, n1;
    const unsigned lost = il_run(false, park, &n), first = il_run(true, park, &n1);
    printf("  every %d. query parked: %u states, %u lost; the first rule: %u states, %u lost\n", park, n, lost, n1, first);
    CHECK(lost == 0 && n > 500 && first > 0);
  }
}

/* Several wakers for one word (kd-tls and the transfer threads ring karidns-tls): each publishes twice in a place of its own.  The sleeper takes one place after the other, wishes, looks at
 * all of them once more, and sleeps.  Control: without the last look */
enum { NW_MAX = 4, NW_PUB = 2, NW_CAP = 1 << 21 };
typedef struct { uint8_t n, wait, bell, s_pc, pub[NW_MAX], seen[NW_MAX], pc[NW_MAX]; } nw_t;
_Static_assert(sizeof(nw_t) == 16, "no gaps");
static nw_t *g_nw;
static unsigned *g_nw_hash, g_nw_n;

static void nw_add(const nw_t *s) {
  uint64_t v[2];
  memcpy(v, s, sizeof(v));
  uint64_t h = (v[0] * 0x9e3779b97f4a7c15u) ^ (v[1] * 0xc2b2ae3d27d4eb4fu);
  unsigned i = (unsigned)(h ^ h >> 29) & (2 * NW_CAP - 1);
  for (; g_nw_hash[i]; i = (i + 1) & (2 * NW_CAP - 1)) {
    if (memcmp(&g_nw[g_nw_hash[i] - 1], s, sizeof(*s)) == 0) return;
  }
  if (g_nw_n >= NW_CAP) DIE("table full");
  g_nw[g_nw_n] = *s;
  g_nw_hash[i] = ++g_nw_n;
}

static bool nw_waker(nw_t *s, int i) {     /* 0 publishes, 1 looks at the wish, 2 takes it away and rings */
  if (s->pc[i] == 0) {
    if (i >= s->n || s->pub[i] == NW_PUB) return false;
    s->pub[i]++;
    s->pc[i] = 1;
  } else if (s->pc[i] == 1) {
    s->pc[i] = s->wait ? 2 : 0;
  } else {
    s->bell |= s->wait;
    s->wait = s->pc[i] = 0;
  }
  return true;
}

static bool nw_sleeper(nw_t *s, bool no_look) {      /* 0 .. n - 1 takes, n wishes, n + 1 .. 2n looks once more, 2n + 1 asleep */
  const uint8_t p = s->s_pc, n = s->n, asleep = (uint8_t)(2 * n + 1);
  if (p == asleep) {
    if (!s->bell) return false;
    s->bell = s->s_pc = 0;
  } else if (p < n) {
    s->seen[p] = s->pub[p];
    s->s_pc++;
  } else if (p == n) {
    s->wait = 1;
    s->s_pc = no_look ? asleep : (uint8_t)(p + 1);
  } else if (s->seen[p - n - 1] != s->pub[p - n - 1]) {
    s->wait = s->s_pc = 0;
  } else {
    s->s_pc++;
  }
  return true;
}

static void test_wakers(void) {
  printf("[bells: every interleaving with several wakers]\n");
  for (uint8_t n = 1; n <= NW_MAX; n *= 2) {
    for (int no_look = 0; no_look < 2; no_look++) {
      g_nw = malloc(sizeof(*g_nw) * NW_CAP);
      g_nw_hash = calloc(2 * NW_CAP, sizeof(*g_nw_hash));
      if (!g_nw || !g_nw_hash) DIE("malloc");
      g_nw_n = 0;
      const nw_t first = { .n = n };
      nw_add(&first);
      unsigned lost = 0;
      for (unsigned i = 0; i < g_nw_n; i++) {
        bool any = false;
        for (int k = 0; k <= n; k++) {
          nw_t s = g_nw[i];
          if (!(k < n ? nw_waker(&s, k) : nw_sleeper(&s, no_look))) continue;
          any = true;
          nw_add(&s);
        }
        if (!any && memcmp(g_nw[i].seen, g_nw[i].pub, NW_MAX) != 0) lost++;
      }
      printf("  %d waker(s)%s: %u states, %u lost\n", n, no_look ? ", no last look" : "", g_nw_n, lost);
      CHECK((lost > 0) == no_look && g_nw_n > 20);
      free(g_nw);
      free(g_nw_hash);
    }
  }
}

/* ---- every execution of the memory model ----
 * Locations: the writer's position (T), the reader's (H), the wait word (W).  A message carries its view; W is a list, because both sides write it (an exchange takes the place directly
 * behind the message it reads).  Views per thread: current, acquired with the next fence, released by the last fence; one view for the seq_cst fences; one that the kernel's lock carries
 * (0: the bell orders nothing).  The waker publishes twice, each time DATA or ROOM, and rings.  Or there
 * are two of them, with one publication each, for different bits or (as the transfer threads do) for the same one.  The sleeper reads both, wishes for either or both, looks again, sleeps.
 * Lost: the waker is done, the sleeper sleeps, no bell, and it has not seen something that it wished for */
enum { MM_S = 2 };                        /* the sleeper among the threads; 0 and 1: the wakers */
enum { MM_T, MM_H, MM_W, MM_LOCS, MM_WMAX = 14, MM_PMAX = 6, MM_CAP = 1 << 20 };
typedef struct { uint8_t p[MM_LOCS]; } mm_view_t;
typedef struct { uint8_t v, rmw; mm_view_t w; } mm_msg_t;
typedef struct {
  uint8_t nt, nh, nw, bell, k_pc[2], k_bit[2], left[2], s_pc, wish, seen_t, seen_h, pad;
  mm_view_t t[MM_PMAX], h[MM_PMAX];
  mm_msg_t m[MM_WMAX];
  mm_view_t cur[3], acq[3], rel[3], sc, kern;
} mm_t;
typedef struct { bool first_rule, no_fence_sleeper, no_fence_waker, bell_orders, two, same; } mm_opt_t;
static mm_t *g_mm;
static unsigned *g_mm_hash, g_mm_n;
static mm_opt_t g_mmo;

static mm_view_t mm_join(mm_view_t x, mm_view_t y) {
  for (int i = 0; i < MM_LOCS; i++) x.p[i] = x.p[i] > y.p[i] ? x.p[i] : y.p[i];
  return x;
}

static void mm_add(const mm_t *s) {
  uint64_t h = 1469598103934665603ull;
  for (size_t i = 0; i < sizeof(*s); i++) h = (h ^ ((const uint8_t *)s)[i]) * 1099511628211ull;
  unsigned i = (unsigned)(h ^ h >> 31) & (2 * MM_CAP - 1);
  for (; g_mm_hash[i]; i = (i + 1) & (2 * MM_CAP - 1)) {
    if (memcmp(&g_mm[g_mm_hash[i] - 1], s, sizeof(*s)) == 0) return;
  }
  if (g_mm_n >= MM_CAP) DIE("table full");
  g_mm[g_mm_n] = *s;
  g_mm_hash[i] = ++g_mm_n;
}

static void mm_fence(mm_t *s, int t) {
  s->sc = s->cur[t] = mm_join(mm_join(s->cur[t], s->acq[t]), s->sc);
  s->acq[t] = mm_join(s->acq[t], s->cur[t]);
  s->rel[t] = s->cur[t];
}

/* A place is made at p in the list of W: all views that point there or behind it move */
static void mm_insert(mm_t *s, int p) {
  if (s->nw >= MM_WMAX) DIE("too many messages");
  memmove(&s->m[p + 1], &s->m[p], sizeof(mm_msg_t) * (size_t)(s->nw - p));
  s->nw++;
  memset(&s->m[p], 0, sizeof(mm_msg_t));
#define MOVE(v) do { if ((v).p[MM_W] >= p) (v).p[MM_W]++; } while (0)
  for (int i = 0; i < MM_PMAX; i++) {
    MOVE(s->t[i]);
    MOVE(s->h[i]);
  }
  for (int i = 0; i < s->nw; i++) {
    if (i != p) MOVE(s->m[i].w);
  }
  for (int t = 0; t < 3; t++) {
    MOVE(s->cur[t]);
    MOVE(s->acq[t]);
    MOVE(s->rel[t]);
  }
  MOVE(s->sc);
  MOVE(s->kern);
#undef MOVE
}

static void mm_raise(mm_view_t *v, int loc, int p) {
  if (v->p[loc] < p) v->p[loc] = (uint8_t)p;
}

/* The sleeper writes its word: at any place behind what it has seen, but not between a message and the exchange that read it */
static void mm_store(const mm_t *o, uint8_t v, bool release, uint8_t next) {
  for (int p = o->cur[MM_S].p[MM_W] + 1; p <= o->nw; p++) {
    if (p < o->nw && o->m[p].rmw) continue;
    mm_t s = *o;
    mm_insert(&s, p);
    s.cur[MM_S].p[MM_W] = (uint8_t)p;
    mm_raise(&s.acq[MM_S], MM_W, p);
    s.m[p].v = v;
    s.m[p].w = release ? s.cur[MM_S] : s.rel[MM_S];
    mm_raise(&s.m[p].w, MM_W, p);
    s.s_pc = next;
    mm_add(&s);
  }
}

static void mm_waker(const mm_t *o, int t) {
  mm_t s;
  switch (o->k_pc[t]) {
    case 0:                                /* publishes: a release store of a position */
      for (int bit = 1; o->left[t] && bit <= 2; bit++) {
        if (g_mmo.two && bit != t + 1) continue;      /* (each has a position of its own) */
        s = *o;
        s.left[t]--;
        s.k_bit[t] = g_mmo.same ? 3 : (uint8_t)bit;
        const int loc = bit == TLS_WANT_DATA ? MM_T : MM_H, p = loc == MM_T ? s.nt++ : s.nh++;
        s.cur[t].p[loc] = (uint8_t)p;
        mm_raise(&s.acq[t], loc, p);
        (loc == MM_T ? s.t : s.h)[p] = s.cur[t];
        s.k_pc[t] = 1;
        mm_add(&s);
      }
      break;
    case 1:
      s = *o;
      if (!g_mmo.no_fence_waker) mm_fence(&s, t);
      s.k_pc[t] = 2;
      mm_add(&s);
      break;
    case 2:                                /* the relaxed look */
      for (int p = o->cur[t].p[MM_W]; p < o->nw; p++) {
        s = *o;
        s.cur[t].p[MM_W] = (uint8_t)p;
        s.acq[t] = mm_join(s.acq[t], s.m[p].w);
        mm_raise(&s.acq[t], MM_W, p);
        s.k_pc[t] = s.m[p].v & s.k_bit[t] ? 3 : 0;
        mm_add(&s);
      }
      break;
    case 3:                                /* the exchange, acq_rel */
      for (int p = o->cur[t].p[MM_W]; p < o->nw; p++) {
        if (p + 1 < o->nw && o->m[p + 1].rmw) continue;
        s = *o;
        const uint8_t old = s.m[p].v;
        const mm_view_t w = s.m[p].w;
        mm_insert(&s, p + 1);
        s.cur[t] = mm_join(s.cur[t], w);
        s.cur[t].p[MM_W] = (uint8_t)(p + 1);
        s.acq[t] = mm_join(s.acq[t], s.cur[t]);
        s.m[p + 1] = (mm_msg_t){ .v = 0, .rmw = 1, .w = mm_join(s.cur[t], w) };
        s.k_pc[t] = (g_mmo.first_rule ? (old & s.k_bit[t]) != 0 : old != 0) ? 4 : 0;
        mm_add(&s);
      }
      break;
    default:                               /* the bell */
      s = *o;
      s.bell = 1;
      if (g_mmo.bell_orders) {
        s.kern = s.cur[t] = mm_join(s.cur[t], s.kern);
        s.acq[t] = mm_join(s.acq[t], s.cur[t]);
      }
      s.k_pc[t] = 0;
      mm_add(&s);
  }
}

/* An acquire load of a position by the sleeper */
static bool mm_look(mm_t *s, int loc, int p) {
  if (p < s->cur[MM_S].p[loc]) return false;
  s->cur[MM_S].p[loc] = (uint8_t)p;
  s->cur[MM_S] = mm_join(s->cur[MM_S], (loc == MM_T ? s->t : s->h)[p]);
  s->acq[MM_S] = mm_join(s->acq[MM_S], s->cur[MM_S]);
  return true;
}

static void mm_sleeper(const mm_t *o) {
  mm_t s;
  switch (o->s_pc) {
    case 0:                                /* does all work that it sees; then any wish */
      for (int p = 0; p < o->nt; p++) {
        for (int q = 0; q < o->nh; q++) {
          for (uint8_t wish = g_mmo.same ? 3 : 1; wish <= 3; wish++) {
            s = *o;
            if (!mm_look(&s, MM_T, p) || !mm_look(&s, MM_H, q)) continue;
            s.seen_t = (uint8_t)p;
            s.seen_h = (uint8_t)q;
            s.wish = wish;
            s.s_pc = 1;
            mm_add(&s);
          }
        }
      }
      break;
    case 1: mm_store(o, o->wish, true, 2); break;
    case 2:
      s = *o;
      if (!g_mmo.no_fence_sleeper) mm_fence(&s, MM_S);
      s.s_pc = 3;
      mm_add(&s);
      break;
    case 3: case 4: {                      /* looks once more, for what it wished */
      const int loc = o->s_pc == 3 ? MM_T : MM_H, n = loc == MM_T ? o->nt : o->nh, seen = loc == MM_T ? o->seen_t : o->seen_h;
      const uint8_t next = o->s_pc == 3 ? 4 : 6;
      if (!(o->wish & (loc == MM_T ? TLS_WANT_DATA : TLS_WANT_ROOM))) {
        s = *o;
        s.s_pc = next;
        mm_add(&s);
        break;
      }
      for (int p = 0; p < n; p++) {
        s = *o;
        if (!mm_look(&s, loc, p)) continue;
        s.s_pc = p > seen ? 5 : next;
        mm_add(&s);
      }
      break;
    }
    case 5: mm_store(o, 0, false, 0); break;
    default:                               /* asleep */
      if (!o->bell) break;
      s = *o;
      s.bell = 0;
      if (g_mmo.bell_orders) {
        s.kern = s.cur[MM_S] = mm_join(s.cur[MM_S], s.kern);
        s.acq[MM_S] = mm_join(s.acq[MM_S], s.cur[MM_S]);
      }
      s.s_pc = 0;
      mm_add(&s);
  }
}

static unsigned mm_run(mm_opt_t opt, unsigned *states) {
  g_mm = malloc(sizeof(mm_t) * MM_CAP);
  g_mm_hash = calloc(2 * MM_CAP, sizeof(unsigned));
  if (!g_mm || !g_mm_hash) DIE("malloc");
  g_mm_n = 0;
  g_mmo = opt;
  mm_t s;
  memset(&s, 0, sizeof(s));
  s.left[0] = opt.two ? 1 : 2;
  s.left[1] = opt.two;
  s.nt = s.nh = s.nw = 1;
  mm_add(&s);
  unsigned lost = 0;
  for (unsigned i = 0; i < g_mm_n; i++) {
    const mm_t o = g_mm[i];
    mm_waker(&o, 0);
    mm_waker(&o, 1);
    mm_sleeper(&o);
    if (o.s_pc == 6 && !o.bell && !o.left[0] && !o.left[1] && o.k_pc[0] == 0 && o.k_pc[1] == 0 && (((o.wish & TLS_WANT_DATA) && o.nt - 1 > o.seen_t) || ((o.wish & TLS_WANT_ROOM) && o.nh - 1 > o.seen_h))) lost++;
  }
  *states = g_mm_n;
  free(g_mm);
  free(g_mm_hash);
  return lost;
}

static void test_memory_model(void) {
  printf("[bells: every execution of the memory model]\n");
  static const struct { const char *what; mm_opt_t o; bool loses; } t[] = {
    { "the rule", { .bell_orders = true }, false },
    { "a bell that orders nothing", { .bell_orders = false }, false },
    { "the first rule", { .first_rule = true, .bell_orders = true }, true },
    { "no fence of the sleeper", { .no_fence_sleeper = true, .bell_orders = true }, true },
    { "no fence of the waker", { .no_fence_waker = true, .bell_orders = true }, true },
    { "two wakers", { .bell_orders = true, .two = true }, false },
    { "two wakers for one bit", { .bell_orders = false, .two = true, .same = true }, false },
    { "two wakers, the first rule", { .first_rule = true, .bell_orders = true, .two = true }, true },
    { "two wakers for one bit, no fence of theirs", { .no_fence_waker = true, .bell_orders = true, .two = true, .same = true }, true },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    unsigned n;
    const unsigned lost = mm_run(t[i].o, &n);
    printf("  %s: %u states, %u lost\n", t[i].what, n, lost);
    CHECK((lost > 0) == t[i].loses && n > 10000);
  }
}

/* ---- one thread, real descriptors ---- */

static int bell_new(void) {
  const int e = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (e < 0) DIE("eventfd");
  return e;
}

static int kq_new(int bell) {
  const int kq = kqueue();
  struct kevent c;
  EV_SET(&c, bell, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
  if (kq < 0 || kevent(kq, &c, 1, NULL, 0, NULL) < 0) DIE("kqueue");
  return kq;
}

static bool rang(int kq) {                 /* the bell, taken away */
  struct kevent ev;
  const struct timespec none = { 0, 0 };
  return kevent(kq, NULL, 0, &ev, 1, &none) == 1;
}

static _Atomic uint32_t g_word;
static uint32_t g_gap_stores;
static bool g_gap_on;
static void gap_store(int where) {
  if (g_gap_on && where == 0) atomic_store(&g_word, g_gap_stores);
}

static void test_bell(void) {
  printf("[bells: tls_bell()]\n");
  const int bell = bell_new(), kq = kq_new(bell);
  tls_rings_t r = { 0 };
  atomic_store(&g_word, 0);
  tls_bell(&g_word, TLS_WANT_DATA, &r, bell);
  CHECK(!rang(kq) && atomic_load(&r.taken) == 0);      /* nobody sleeps: no system call */
  atomic_store(&g_word, TLS_WANT_ROOM);
  tls_bell(&g_word, TLS_WANT_DATA, &r, bell);
  CHECK(!rang(kq) && atomic_load(&g_word) == TLS_WANT_ROOM && atomic_load(&r.taken) == 0);
  tls_bell(&g_word, TLS_WANT_ROOM, &r, bell);
  CHECK(rang(kq) && atomic_load(&g_word) == 0 && atomic_load(&r.taken) == 1 && atomic_load(&r.rung) == 1 && !rang(kq));
  atomic_store(&g_word, TLS_WANT_ROOM | TLS_WANT_DATA);
  tls_bell(&g_word, TLS_WANT_DATA, &r, bell);
  CHECK(rang(kq) && atomic_load(&g_word) == 0);
  /* between the look and the exchange the sleeper was up, and went to sleep for something else: who takes that wish away rings */
  g_tls_test_gap = gap_store;
  g_gap_on = true;
  for (int old = 0; old < 2; old++) {
    g_tls_test_old_rule = old;
    atomic_store(&g_word, TLS_WANT_DATA);
    g_gap_stores = TLS_WANT_ROOM;
    tls_bell(&g_word, TLS_WANT_DATA, &r, bell);
    CHECK(atomic_load(&g_word) == 0 && rang(kq) == !old);
  }
  g_tls_test_old_rule = false;
  /* it is up and stays up: no bell */
  atomic_store(&g_word, TLS_WANT_DATA);
  g_gap_stores = 0;
  const uint32_t before = atomic_load(&r.taken);
  tls_bell(&g_word, TLS_WANT_DATA, &r, bell);
  CHECK(!rang(kq) && atomic_load(&r.taken) == before);
  g_gap_on = false;
  g_tls_test_gap = NULL;
  /* the counter of the bell is full (a hostile sleeper never lets it be read; nobody reads it): the waker does not wait */
  const uint64_t most = UINT64_MAX - 1;
  const int full = bell_new();
  CHECK(write(full, &most, sizeof(most)) == sizeof(most));
  atomic_store(&g_word, TLS_WANT_DATA);
  const int64_t t0 = now_us();
  tls_bell(&g_word, TLS_WANT_DATA, &r, full);
  CHECK(now_us() - t0 < 5000000 && atomic_load(&g_word) == 0);
  close(full);
  close(kq);
  close(bell);
}

typedef struct { int calls, from; uint32_t word; } work_t;      /* work is there from the from-th look on */
static bool work_is(void *arg) {
  work_t *const w = arg;
  w->word = atomic_load(&g_word);
  return ++w->calls >= w->from;
}

static int g_late_seen;
static void late_seen(tls_sleeper_t *s) {
  g_late_seen++;
  CHECK(atomic_load(s->wait) == TLS_WANT_DATA);      /* (the word is still as it was) */
}

static void test_sleep(void) {
  printf("[bells: tls_sleep()]\n");
  const int bell = bell_new(), kq = kq_new(bell);
  _Atomic uint64_t late = 0;
  tls_sleeper_t s;
  struct kevent ev[4];
  const uint64_t one = 1;
  tls_sleeper_init(&s, kq, bell, &g_word, &late);
  CHECK(s.net_ms == 1000);
  g_tls_test_late = late_seen;
  /* work at the last look: no sleep, no wish left; events that are there are taken along */
  work_t w = { .from = 1 };
  int64_t t0 = now_us();
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, false, ev, 4) == 0 && w.calls == 1 && w.word == TLS_WANT_DATA && atomic_load(&g_word) == 0);
  CHECK(write(bell, &one, sizeof(one)) == sizeof(one));
  w = (work_t){ .from = 1 };
  CHECK(tls_sleep(&s, TLS_WANT_ROOM, work_is, &w, 60000, true, ev, 4) == 1 && ev[0].ident == (uintptr_t)bell && w.word == TLS_WANT_ROOM);
  CHECK(now_us() - t0 < 30000000 && s.empty == 0);
  /* the bell ends the sleep, and the word is 0 afterwards */
  CHECK(write(bell, &one, sizeof(one)) == sizeof(one));
  w = (work_t){ .from = 2 };
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, true, ev, 4) == 1 && w.calls == 2 && atomic_load(&g_word) == 0 && s.empty == 0 && atomic_load(&late) == 0);
  /* the caller's time is shorter than the net: no net, whatever is found */
  s.net_ms = 60;
  w = (work_t){ .from = 2 };
  t0 = now_us();
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, 20, true, ev, 4) == 0 && now_us() - t0 >= 19000 && atomic_load(&late) == 0 && g_late_seen == 0);
  /* the net, with and without work; without `net` the caller's time counts */
  w = (work_t){ .from = 99 };
  t0 = now_us();
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, true, ev, 4) == 0 && now_us() - t0 >= 59000 && atomic_load(&late) == 0 && s.empty == 0);
  w = (work_t){ .from = 2 };
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, 60000, true, ev, 4) == 0 && atomic_load(&late) == 1 && g_late_seen == 1 && atomic_load(&g_word) == 0);
  w = (work_t){ .from = 99 };
  t0 = now_us();
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, 200, false, ev, 4) == 0 && now_us() - t0 >= 199000 && atomic_load(&late) == 1);
  /* another event is given to the caller, and is no empty bell */
  struct kevent u;
  EV_SET(&u, 7, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  CHECK(kevent(kq, &u, 1, NULL, 0, NULL) == 0);
  EV_SET(&u, 7, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  CHECK(kevent(kq, &u, 1, NULL, 0, NULL) == 0);
  w = (work_t){ .from = 99 };
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, false, ev, 4) == 1 && ev[0].filter == EVFILT_USER && s.empty == 0);
  /* a hundred empty bells in a row: from then on a nap before each look, until work is found once */
  for (uint32_t i = 0; i < TLS_NAP_AFTER; i++) {
    CHECK(write(bell, &one, sizeof(one)) == sizeof(one));
    w = (work_t){ .from = 99 };
    if (tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, true, ev, 4) != 1 || s.empty != i + 1 || s.naps != 0) CHECK(!"no nap yet");
  }
  t0 = now_us();
  for (uint32_t i = 1; i <= 5; i++) {
    CHECK(write(bell, &one, sizeof(one)) == sizeof(one));
    w = (work_t){ .from = i == 5 ? 2 : 99 };
    CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, true, ev, 4) == 1 && s.naps == i);
  }
  CHECK(now_us() - t0 >= 5 * TLS_NAP_MS * 1000 && s.empty == 0);
  w = (work_t){ .from = 99 };
  CHECK(write(bell, &one, sizeof(one)) == sizeof(one) && tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, true, ev, 4) == 1 && s.naps == 5 && s.empty == 1);
  s.empty = TLS_NAP_AFTER;                 /* work at the last look ends it too */
  w = (work_t){ .from = 1 };
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, -1, true, ev, 4) == 0 && s.empty == 0);
  close(kq);
  w = (work_t){ .from = 99 };
  CHECK(tls_sleep(&s, TLS_WANT_DATA, work_is, &w, 10, true, ev, 4) == -1 && errno == EBADF);
  g_tls_test_late = NULL;
  close(bell);
}

/* ---- the transfer thread with its bell ---- */

typedef struct { tls_xout_t *x; int n; bool sent, done; _Atomic int64_t over_us; } tx_t;
static void *tx_thread(void *arg) {
  tx_t *const t = arg;
  static uint8_t m[400];
  t->sent = true;
  for (int i = 0; t->sent && i < t->n; i++) t->sent = tls_x_send(t->x, m, sizeof(m));
  tls_x_finish(t->x, t->sent);
  t->done = t->sent;
  atomic_store(&t->over_us, now_us());
  tls_x_gone(t->x);
  return NULL;
}

static bool in_10s(_Atomic uint32_t *w, uint32_t v) {
  for (int i = 0; i < 10000 && atomic_load(w) != v; i++) nap_us(1000);
  return atomic_load(w) == v;
}

static void test_transfer_thread(void) {
  printf("[bells: the transfer thread]\n");
  enum { WHOLE = 0, STOPPED, TOO_SLOW, LEFT, NO_KQUEUE, N };
  tls_link_mem_t *const mem = aligned_alloc(4096, sizeof(*mem));
  tls_xfers_t *const t = malloc(sizeof(*t));
  static uint8_t buf[TLS_FRAME_MAX];
  const int xbell = bell_new(), tbell = bell_new(), kq = kq_new(xbell), tkq = kq_new(tbell);
  struct kevent u;
  EV_SET(&u, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  CHECK(kevent(kq, &u, 1, NULL, 0, NULL) == 0);
  for (int k = 0; k < N; k++) {
    memset(mem, 0, sizeof(*mem));
    tls_xfers_init(t);
    tls_xfers_link(t, mem, 1);
    t->cap = 1024;                         /* two messages */
    tls_xmem_t *const m = &mem->x[0];
    _Atomic uint64_t late = 0;
    tls_rings_t mine = { 0 };
    tls_xout_t *const x = tls_xfers_take(t, 0, 0, 1);
    tls_x_limits(x, k == TOO_SLOW ? 150 : 0, 0, now_us() / 1000);
    tls_xfers_named(t, 0);
    tls_sleeper_init(&x->sleeper, k == NO_KQUEUE ? xbell : kq, xbell, &m->wait.v, &late);
    x->sleeper.net_ms = 20000;             /* (what follows comes by the bell or not at all) */
    x->t_wait = &mem->t_wait.v;
    x->t_bell = tbell;
    atomic_store(&mem->t_wait.v, TLS_WANT_DATA);
    tx_t a = { .x = x, .n = 5 };
    pthread_t th;
    const int64_t t0 = now_us();
    /* those two end by themselves, after 150 ms and at once: a host that stands still in between must not make this test look at what is over */
    const bool alone = k == TOO_SLOW || k == NO_KQUEUE;
    if (pthread_create(&th, NULL, tx_thread, &a) != 0) DIE("pthread_create");
    if (!alone) {
      CHECK(in_10s(&m->wait.v, TLS_WANT_ROOM) && rang(tkq) && atomic_load(&mem->t_wait.v) == 0 && atomic_load(&m->tail.v) == 864);      /* karidns-tls was rung; the thread sleeps for room */
      CHECK(atomic_load(&m->end.v) == 0 && atomic_load(&x->runs));
      atomic_store(&mem->t_wait.v, TLS_WANT_DATA);      /* (karidns-tls sleeps again: it is rung for the end as well) */
    }
    if (k == WHOLE) {                      /* karidns-tls takes one, rings, ...; the thread ends with its last word, whatever karidns-tls does with the channel */
      tls_ring_t rd;
      tls_frame_t f;
      tls_broken_t why;
      tls_ring_x_reader(&rd, m, 1024);
      for (int got = 0; got < 5 && now_us() - t0 < 10000000;) {
        if (tls_ring_get(&rd, &f, buf, &why) == 1) got++;
        tls_bell(&m->wait.v, TLS_WANT_ROOM, &mine, xbell);
      }
      while (atomic_load(&m->end.v) == 0 && now_us() - t0 < 10000000) nap_us(1000);
      CHECK(atomic_load(&m->end.v) == tls_x_end(1, TLS_X_COMPLETE, 5 * 432));
    } else if (k == STOPPED) {
      tls_xfers_closed(t, 0, 1);
    } else if (k == LEFT) {
      atomic_store(&m->rel.v, 1);
      tls_bell(&m->wait.v, TLS_WANT_ROOM, &mine, xbell);
    }
    pthread_join(th, NULL);
    CHECK(atomic_load(&a.over_us) - t0 < 15000000 && !atomic_load(&x->runs) && a.done == (k == WHOLE) && a.sent == (k == WHOLE) && atomic_load(&late) == 0);
    CHECK(rang(tkq) && atomic_load(&mem->t_wait.v) == 0);
    if (k != WHOLE) CHECK(atomic_load(&m->end.v) == tls_x_end(1, TLS_X_ABORTED, 864) && x->why != NULL);
    if (k == NO_KQUEUE) CHECK(strstr(x->why, "kevent failed"));
    if (k == TOO_SLOW) CHECK(atomic_load(&a.over_us) - t0 > 50000 && strstr(x->why, "idle"));
    while (rang(kq)) {}
    while (rang(tkq)) {}
  }
  close(kq);
  close(tkq);
  close(xbell);
  close(tbell);
  free(t);
  free(mem);
}

/* ---- the two fences ----
 * One thread publishes and rings, the other one wishes and looks, both as soon as a round begins.  Lost: 2 s later there is work, and there was no bell */
static struct {
  _Alignas(128) _Atomic uint32_t round;
  _Alignas(128) _Atomic uint32_t tail;
  _Alignas(128) _Atomic uint32_t done;
  tls_word_t wait;
  tls_rings_t rings;
  int bell;
  uint32_t rounds, seen;
} g_fe;

static bool fence_work(void *arg) {
  (void)arg;
  return atomic_load_explicit(&g_fe.tail, memory_order_acquire) != g_fe.seen;
}

static void idle_loops(uint32_t n) {
  for (volatile uint32_t k = 0; k < n; k++) {}
}

static void *fence_waker(void *arg) {
  for (uint32_t i = 1; i <= g_fe.rounds; i++) {
    while (atomic_load_explicit(&g_fe.round, memory_order_acquire) != i) {}
    idle_loops(i * 7 % 40);
    atomic_store_explicit(&g_fe.tail, i, memory_order_release);
    tls_bell(&g_fe.wait.v, TLS_WANT_DATA, &g_fe.rings, g_fe.bell);
    atomic_store_explicit(&g_fe.done, i, memory_order_release);
  }
  return arg;
}

static void test_fences(uint32_t rounds) {
  static const uint32_t delay[] = { 60, 200, 400 };
  for (size_t d = 0; d < sizeof(delay) / sizeof(delay[0]); d++) {
    _Atomic uint64_t late = 0;
    tls_sleeper_t s;
    struct kevent ev;
    pthread_t th;
    memset(&g_fe, 0, sizeof(g_fe));
    g_fe.rounds = rounds;
    g_fe.bell = bell_new();
    const int kq = kq_new(g_fe.bell);
    tls_sleeper_init(&s, kq, g_fe.bell, &g_fe.wait.v, &late);
    s.net_ms = 2000;
    if (pthread_create(&th, NULL, fence_waker, NULL) != 0) DIE("pthread_create");
    long bells = 0;
    for (uint32_t i = 1; i <= rounds; i++) {
      atomic_store_explicit(&g_fe.round, i, memory_order_release);
      idle_loops((i * 2654435761u >> 16) % delay[d]);
      do bells += tls_sleep(&s, TLS_WANT_DATA, fence_work, NULL, -1, true, &ev, 1) > 0; while (!fence_work(NULL));
      g_fe.seen = i;
      while (atomic_load_explicit(&g_fe.done, memory_order_acquire) != i) {}
    }
    pthread_join(th, NULL);
    printf("  delay %u: %u rounds, %ld with a bell, %llu LOST\n", delay[d], rounds, bells, (unsigned long long)atomic_load(&late));
    CHECK(atomic_load(&late) == 0);
    close(kq);
    close(g_fe.bell);
  }
}

/* ---- both sides, alive ---- */

typedef struct {                           /* of the test, shared by both parties; not a part of the link */
  _Atomic bool stop;
  _Atomic uint64_t answers, sleeps[2], naps[2], conns;
  _Atomic uint64_t word[2], bell[2], onway[2], lost[2], max_us[2];      /* what a sleep that the net ended found */
  _Atomic uint32_t bad[2];                 /* tls_broken_t + 1 of the party that called the link broken */
  _Atomic uint32_t wrong;                  /* contents that are not what was sent */
  _Atomic uint64_t xfers, xmsgs, xcut;     /* transfers that were complete, their messages, those whose client had gone */
} ctl_t;

typedef struct {
  uint32_t conns, depth, alen;
  uint32_t park;                           /* every n-th query is answered some turns later */
  int work_us;                             /* spent on a query and on an answer */
  int gap_us, gap_every;                   /* the waker stops between look and exchange (or exchange and bell, in turn), every n-th time, from the first one on */
  int net_ms;
  bool ticker;                             /* the Backend also wakes up after 50 us, for another reason, while it waits for queries */
  bool first_rule;
  uint32_t xfer, xlen;                     /* every n-th query is answered by a transfer, a thread of its own: up to 40 messages of up to xlen octets */
  int lost_ms;                             /* a bell that does not come for so long is lost */
} pair_t;

typedef struct {
  tls_link_mem_t *mem;
  tls_shm_t *stats;
  ctl_t *ctl;
  int bell[2];                             /* 0: wakes the Backend, 1: karidns-tls */
  int chan[2];                             /* the opening messages */
  int xbell[TLS_XFER_CHANNELS];            /* wake the transfer threads */
} link_t;

/* ---- the watchman ----
 * A part that does not end is ended by a process of its own, which says before that what everybody waits for.  It is there before any thread is: a fork() beside a thread that is just starting can stand still
 * for ever in a sanitizer build (FreeBSD 15.1: the fork holds the lock of the allocator and wants that of rtld, the new thread the other way round) */
static struct {
  _Atomic int64_t end;                     /* of the part that runs (0: none) */
  char part[160];
  _Atomic bool linked;                     /* mem and ctl are in use */
  _Atomic uint32_t still;                  /* parts that did not end in time: a failure, also when one goes on while it is looked at */
  tls_shm_t stats;
  ctl_t ctl;
  _Alignas(4096) tls_link_mem_t mem;
} *g_watch;

static void watch_say(void) {
  const tls_link_mem_t *const m = &g_watch->mem;
  const ctl_t *const c = &g_watch->ctl;
  printf("  STANDS STILL: %s\n", g_watch->part);
  if (atomic_load(&g_watch->linked)) {
    printf("    stop %d, answers %llu, broken %u %u, wrong %u\n", atomic_load(&c->stop), (unsigned long long)atomic_load(&c->answers), atomic_load(&c->bad[0]), atomic_load(&c->bad[1]), atomic_load(&c->wrong));
    for (int i = 0; i < 2; i++) {
      const tls_rings_t *const r = i ? &m->b_rings : &m->t_rings;
      printf("    %-11s word %u, %llu sleeps, bells for it: taken %u, rung %u; LOST %llu\n", i ? "karidns-tls" : "Backend", atomic_load(i ? &m->t_wait.v : &m->b_wait.v), (unsigned long long)atomic_load(&c->sleeps[i]),
             atomic_load(&r->taken), atomic_load(&r->rung), (unsigned long long)atomic_load(&c->lost[i]));
    }
    printf("    Q ring: tail %u, head %u; A ring: tail %u, head %u\n", atomic_load(&m->q_tail.v), atomic_load(&m->q_head.v), atomic_load(&m->a_tail.v), atomic_load(&m->a_head.v));
  }
  fflush(stdout);
  char cmd[600];
  const long t = (long)getppid();
  snprintf(cmd, sizeof(cmd), "ps -o pid,ppid,state,time,wchan,command -p $(echo %ld $(pgrep -P %ld) | tr ' ' ','); for p in %ld $(pgrep -P %ld); do procstat -kk $p; done; command -v lldb >/dev/null && timeout -s KILL 60 lldb -b -p %ld -o 'thread backtrace all' -o detach 2>/dev/null | grep -E 'thread #|frame #' | cut -c1-200",
           t, t, t, t, t);
  if (system(cmd) != 0) printf("    (no ps or procstat)\n");
  fflush(stdout);
}

static void watch_start(void) {
  g_watch = mmap(NULL, sizeof(*g_watch), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  if (g_watch == MAP_FAILED) DIE("mmap");
  fflush(stdout);
  const pid_t p = test_fork();             /* (it ends with the test) */
  if (p < 0) DIE("fork");
  if (p > 0) return;
  for (;;) {
    nap_us(100000);
    const int64_t end = atomic_load(&g_watch->end);
    if (end == 0 || now_us() < end || end != atomic_load(&g_watch->end)) continue;
    atomic_fetch_add(&g_watch->still, 1);
    watch_say();
    kill(getppid(), SIGKILL);              /* (one that stands in a sanitizer hears no other signal) */
    _exit(0);
  }
}

/* The next part, and how long it may take: many times what it needs */
static void part(int seconds, const char *fmt, ...) {
  va_list ap;
  atomic_store(&g_watch->end, 0);
  va_start(ap, fmt);
  vsnprintf(g_watch->part, sizeof(g_watch->part), fmt, ap);
  va_end(ap);
  atomic_store(&g_watch->end, now_us() + (int64_t)seconds * 1000000);
}

static link_t link_new(void) {
  if (atomic_load(&g_watch->linked)) DIE("one link at a time");
  memset(&g_watch->mem, 0, sizeof(g_watch->mem));
  memset(&g_watch->stats, 0, sizeof(g_watch->stats));
  memset(&g_watch->ctl, 0, sizeof(g_watch->ctl));
  atomic_store(&g_watch->linked, true);
  link_t l = { .mem = &g_watch->mem, .stats = &g_watch->stats, .ctl = &g_watch->ctl, .bell = { bell_new(), bell_new() } };
  if (pipe2(l.chan, O_CLOEXEC | O_NONBLOCK) != 0) DIE("pipe2");
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) l.xbell[i] = bell_new();
  return l;
}

static void link_free(link_t *l) {
  atomic_store(&g_watch->linked, false);
  close(l->bell[0]);
  close(l->bell[1]);
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) close(l->xbell[i]);
  close(l->chan[0]);
  close(l->chan[1]);
}

static const pair_t *g_pair;
static ctl_t *g_ctl;
static _Atomic uint32_t *g_wait_of[2];

static _Thread_local uint32_t g_gap_n;
static void gap_wide(int where) {
  if (g_pair->gap_us && g_gap_n++ % (uint32_t)g_pair->gap_every == 0) nap_us(g_pair->gap_us);
  (void)where;
}

/* A sleep ended by the net although work is there: does the bell come? */
static void late_look(tls_sleeper_t *s) {
  const int k = s->wait == g_wait_of[1];
  const uint32_t word = atomic_load(s->wait);
  if (rang(s->kq)) {
    atomic_fetch_add(&g_ctl->bell[k], 1);
    return;
  }
  if (word) atomic_fetch_add(&g_ctl->word[k], 1);      /* the waker has published, and not looked yet */
  const int64_t t0 = now_us();
  while (now_us() - t0 < (int64_t)g_pair->lost_ms * 1000) {
    struct kevent ev;
    const struct timespec ts = { 0, 20000000 };
    const int n = kevent(s->kq, NULL, 0, &ev, 1, &ts);
    if (n == 1 && ev.ident == (uintptr_t)s->bell && ev.filter == EVFILT_READ) {
      const uint64_t us = (uint64_t)(now_us() - t0);
      atomic_fetch_add(&g_ctl->onway[k], 1);
      if (us > atomic_load(&g_ctl->max_us[k])) atomic_store(&g_ctl->max_us[k], us);
      if (us > 100000) printf("  %s: a bell %llu us late\n", k ? "karidns-tls" : "Backend", (unsigned long long)us);
      return;
    }
    if (atomic_load(&g_ctl->stop)) return;
  }
  atomic_fetch_add(&g_ctl->lost[k], 1);
  if (!g_pair->first_rule) printf("  %s: NO BELL in %d ms (its word was %u, now %u)\n", k ? "karidns-tls" : "Backend", g_pair->lost_ms, word, atomic_load(s->wait));
  atomic_store(&g_ctl->stop, true);
}

static void spin(int us) {
  if (us <= 0) return;
  const int64_t end = now_us() + us;
  while (now_us() < end) {}
}

/* The answer that a query asks for */
static bool answer(tls_back_t *b, const tls_query_t *q, uint8_t size, uint8_t fill, uint32_t alen, uint8_t *ans) {
  const uint32_t len = 12 + size * alen / 256;
  memset(ans, fill, len);
  return tls_back_end(b, q, ans, len);
}

/* The transfer threads: messages of one octet over and over, but for the second one, which says that more will come */
typedef struct { pthread_t th; bool there; tls_xout_t *x; uint32_t n, len; uint8_t fill; ctl_t *ctl; } xthread_t;
static void *xfer_thread(void *arg) {
  xthread_t *const h = arg;
  uint8_t *const m = malloc(TLS_FRAME_MAX);
  bool ok = true;
  for (uint32_t i = 1; ok && i <= h->n; i++) {
    const uint32_t len = 12 + (h->len * i / h->n);
    memset(m, h->fill, len);
    if (i < h->n) m[1] = (uint8_t)~h->fill;
    ok = tls_x_send(h->x, m, len);
  }
  tls_x_finish(h->x, ok);
  atomic_fetch_add(ok ? &h->ctl->xfers : &h->ctl->xcut, 1);
  if (!ok && !strstr(h->x->why, "connection has ended") && !strstr(h->x->why, "client has closed")) (fprintf(stderr, "XWRONG %s i_n %u len %u\n", h->x->why, h->n, h->len), atomic_fetch_add(&h->ctl->wrong, 1));
  free(m);
  tls_x_gone(h->x);
  return NULL;
}

/* The answer to q is a transfer.  false: no channel */
static bool answer_xfer(const link_t *l, const pair_t *p, tls_back_t *b, tls_xfers_t *t, xthread_t *th, const int *kq, const tls_query_t *q, uint8_t fill) {
  const int i = tls_xfers_free(t);
  if (i < 0) return false;
  if (th[i].there) pthread_join(th[i].th, NULL);
  tls_xout_t *const x = tls_xfers_take(t, i, q->slot, q->gen);
  tls_x_limits(x, 60000, 0, now_us() / 1000);
  tls_sleeper_init(&x->sleeper, kq[i], l->xbell[i], &l->mem->x[i].wait.v, &l->stats->late_wakes);
  x->sleeper.net_ms = p->net_ms;
  x->t_wait = &l->mem->t_wait.v;
  x->t_bell = l->bell[1];
  th[i] = (xthread_t){ .x = x, .n = 1 + q->qid * 7 % 40, .len = p->xlen, .fill = fill, .ctl = l->ctl };
  th[i].there = pthread_create(&th[i].th, NULL, xfer_thread, &th[i]) == 0;
  const int r = th[i].there ? tls_back_xfer(b, q, (uint32_t)i, x->use) : 0;
  if (r < 0) (fprintf(stderr, "WRONG at %d\n", __LINE__), atomic_fetch_add(&l->ctl->wrong, 1));
  if (r > 0) tls_xfers_named(t, i);
  else tls_xfers_unnamed(t, i, th[i].there);
  return true;
}

/* The loop of kd-tls, with answers of its own */
enum { PARKED = 4096 };
typedef struct { tls_query_t q; uint8_t size, fill; } parked_t;
static void run_backend(const link_t *l, const pair_t *p) {
  tls_back_t b;
  tls_slot_t *const slot = calloc(p->conns, sizeof(*slot));
  uint8_t *const buf = malloc(TLS_FRAME_MAX), *const ans = malloc(TLS_FRAME_MAX);
  parked_t *const parked = malloc(PARKED * sizeof(*parked));
  uint32_t nparked = 0, asked = 0, xasked = 0, tick = 0;
  tls_xfers_t *const t = malloc(sizeof(*t));
  xthread_t *const th = calloc(TLS_XFER_CHANNELS, sizeof(*th));
  int xkq[TLS_XFER_CHANNELS];
  tls_xfers_init(t);
  tls_xfers_link(t, l->mem, 1);
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) {
    struct kevent u;
    xkq[i] = kq_new(l->xbell[i]);
    EV_SET(&u, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(xkq[i], &u, 1, NULL, 0, NULL) < 0) DIE("kevent");
  }
  tls_sleeper_t s;
  struct kevent ev[4];
  const int kq = kq_new(l->bell[0]);
  tls_back_init(&b, slot, p->conns, l->stats);
  tls_back_link(&b, l->mem, 1, now_us() / 1000);
  tls_sleeper_init(&s, kq, l->bell[0], &l->mem->b_wait.v, &l->stats->late_wakes);
  s.net_ms = p->net_ms;
  while (!atomic_load(&l->ctl->stop)) {
    tls_back_got_t e;
    tls_back_event_t r = TLS_B_NONE;
    int n = 0;
    if (!tls_back_tick(&b, now_us() / 1000)) break;
    if (tick != b.tick) {
      tick = b.tick;
      const tls_broken_t bad = tls_xfers_tick(t, tick);
      if (bad != TLS_OK) {
        tls_back_break(&b, bad);
        break;
      }
    }
    for (; n < 64; n++) {
      r = tls_back_next(&b, &e, buf);
      if (r <= TLS_B_FULL) break;
      if (r == TLS_B_CLOSED) tls_xfers_closed(t, e.q.slot, e.q.gen);
      if (r != TLS_B_QUERY) continue;
      spin(p->work_us);
      if (e.len != 60 || buf[59] != (uint8_t)e.q.slot) (fprintf(stderr, "WRONG at %d\n", __LINE__), atomic_fetch_add(&l->ctl->wrong, 1));
      if (p->xfer && ++xasked % p->xfer == 0 && answer_xfer(l, p, &b, t, th, xkq, &e.q, buf[1])) {}
      else if (p->park && ++asked % p->park == 0 && nparked < PARKED) parked[nparked++] = (parked_t){ e.q, buf[0], buf[1] };
      else if (!answer(&b, &e.q, buf[0], buf[1], p->alen, ans)) (fprintf(stderr, "WRONG at %d\n", __LINE__), atomic_fetch_add(&l->ctl->wrong, 1));
      if (n % 16 == 15) tls_bell(&l->mem->t_wait.v, TLS_WANT_DATA, &l->mem->b_rings, l->bell[1]);
    }
    if (nparked > 3 || r <= TLS_B_FULL) {   /* (one that finds no room waits, and those behind it) */
      uint32_t k = 0;
      while (k < nparked && answer(&b, &parked[k].q, parked[k].size, parked[k].fill, p->alen, ans)) k++;
      memmove(parked, parked + k, (nparked - k) * sizeof(*parked));
      nparked -= k;
      n += (int)k;
    }
    tls_open_msg_t m;
    while (tls_back_open(&b, 0, &m) >= 0) {
      if (write(l->chan[1], &m, sizeof(m)) == sizeof(m)) continue;
      tls_back_unopen(&b, m.slot);
      break;
    }
    if (n) {
      tls_bell(&l->mem->t_wait.v, TLS_WANT_DATA, &l->mem->b_rings, l->bell[1]);
      tls_bell(&l->mem->t_wait.v, TLS_WANT_ROOM, &l->mem->b_rings, l->bell[1]);
    }
    if (r > TLS_B_FULL) continue;
    if (r == TLS_B_BROKEN) break;
    atomic_fetch_add_explicit(&l->ctl->sleeps[0], 1, memory_order_relaxed);
    const uint32_t wish = tls_back_wants(&b);
    if (p->ticker) {
      EV_SET(&ev[0], 1, EVFILT_TIMER, wish == TLS_WANT_DATA ? EV_ADD | EV_ONESHOT : EV_DELETE, NOTE_USECONDS, 50, NULL);
      if (kevent(kq, ev, 1, NULL, 0, NULL) < 0 && errno != ENOENT) DIE("timer");
    }
    if (tls_sleep(&s, wish, tls_back_work, &b, -1, true, ev, 4) < 0) DIE("tls_sleep");
  }
  atomic_store(&l->ctl->naps[0], s.naps);
  if (b.broken) atomic_store(&l->ctl->bad[0], b.broken + 1u);
  tls_xfers_down(t);
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) {
    if (th[i].there) pthread_join(th[i].th, NULL);
    close(xkq[i]);
  }
  free(t);
  free(th);
  close(kq);
  free(slot);
  free(buf);
  free(ans);
  free(parked);
}

static void ring_threads(const link_t *l, tls_front_t *f) {
  for (uint32_t r = tls_front_rings(f), i = 0; r; r >>= 1, i++) {
    if (r & 1) tls_bell(&l->mem->x[i].wait.v, TLS_WANT_ROOM, &l->mem->t_rings, l->xbell[i]);
  }
}

/* The loop of karidns-tls, with clients that ask `depth` questions at once and the next one with each answer; now and then one leaves */
static void run_front(const link_t *l, const pair_t *p) {
  tls_front_t f;
  tls_conn_t *const conn = calloc(p->conns, sizeof(*conn));
  uint32_t *const owed = calloc(p->conns, sizeof(*owed));
  const uint32_t nchunk = 4096;
  tls_chunk_t *const chunk = malloc(nchunk * sizeof(*chunk));
  const size_t outmax = 2 * 65537 * TLS_OPEN_MAX;
  uint8_t *const buf = malloc(TLS_FRAME_MAX), *const out = malloc(outmax);
  uint32_t seq = 0;
  tls_sleeper_t s;
  struct kevent ev[4];
  const int kq = kq_new(l->bell[1]);
  EV_SET(&ev[0], l->chan[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
  if (kevent(kq, ev, 1, NULL, 0, NULL) < 0) DIE("kevent");
  tls_front_init(&f, l->mem, conn, p->conns, 1, chunk, nchunk, 30000, l->stats);
  tls_sleeper_init(&s, kq, l->bell[1], &l->mem->t_wait.v, &l->stats->late_wakes);
  s.net_ms = p->net_ms;
  while (!atomic_load(&l->ctl->stop)) {
    const int64_t now = now_us() / 1000;
    const int n = tls_front_answers(&f, 64, buf, now);
    if (n < 0) break;
    if (n > 0) tls_bell(&l->mem->b_wait.v, TLS_WANT_ROOM, &l->mem->t_rings, l->bell[0]);
    if (tls_front_transfers(&f, buf, now) < 0) break;
    ring_threads(l, &f);
    tls_open_msg_t m;
    while (read(l->chan[0], &m, sizeof(m)) == sizeof(m)) {
      tls_conn_t *const c = tls_front_open(&f, &m, true, now);
      if (!c) break;
      tls_front_ready(&f, c, 0x0304, 0, 1, now);
      owed[c->slot] = p->depth;
      atomic_fetch_add_explicit(&l->ctl->conns, 1, memory_order_relaxed);
    }
    int put = 0;
    for (int again = 0; again < 2; again++) {
      for (uint32_t i = 0; i < p->conns && again == 0; i++) {      /* (new ones have something to ask) */
        while (owed[i] && tls_front_reads(&conn[i])) {
          uint8_t q[62] = { 0, 60 };
          q[2] = (uint8_t)(seq * 151);
          q[3] = (uint8_t)++seq;
          q[61] = (uint8_t)i;
          owed[i]--;
          if (!tls_front_received(&f, &conn[i], q, sizeof(q), now)) break;
        }
      }
      for (tls_conn_t *c; (c = tls_front_next(&f)) != NULL;) {
        if (tls_front_over(c)) {
          owed[c->slot] = 0;
          tls_front_closed(&f, c);
          continue;
        }
        const size_t have = tls_front_gather(&f, c, out, outmax);
        for (size_t at = 0; at < have;) {  /* (only whole answers are put into the queue, and all of it is taken here) */
          const size_t len = (size_t)out[at] << 8 | out[at + 1];
          if (len < 12 || at + 2 + len > have || out[at + 2] != out[at + 1 + len]) {
            (fprintf(stderr, "WRONG at %d\n", __LINE__), atomic_fetch_add(&l->ctl->wrong, 1));
            break;
          }
          spin(p->work_us);
          const bool more = out[at + 3] != out[at + 2];      /* (a transfer that goes on) */
          at += 2 + len;
          if (more) {
            atomic_fetch_add_explicit(&l->ctl->xmsgs, 1, memory_order_relaxed);
            continue;
          }
          owed[c->slot]++;
          atomic_fetch_add_explicit(&l->ctl->answers, 1, memory_order_relaxed);
        }
        tls_front_sent(&f, c, have, now);
        if (have && seq % 5003 == 0) tls_front_end(&f, c, false, now);
      }
      const int k = tls_front_queries(&f);
      if (k < 0) break;
      put += k;
    }
    if (f.broken) break;
    if (put) tls_bell(&l->mem->b_wait.v, TLS_WANT_DATA, &l->mem->t_rings, l->bell[0]);
    const int64_t next = tls_front_tick(&f, now);
    ring_threads(l, &f);
    bool more = n == 64 || f.serve.head;
    for (uint32_t i = 0; i < p->conns && !more; i++) more = owed[i] && tls_front_reads(&conn[i]);
    if (more) continue;
    atomic_fetch_add_explicit(&l->ctl->sleeps[1], 1, memory_order_relaxed);
    if (tls_sleep(&s, tls_front_wants(&f), tls_front_work, &f, next < 0 ? -1 : next > now ? next - now : 0, true, ev, 4) < 0) DIE("tls_sleep");
  }
  atomic_store(&l->ctl->naps[1], s.naps);
  if (f.broken) atomic_store(&l->ctl->bad[1], f.broken + 1u);
  close(kq);
  free(conn);
  free(owed);
  free(chunk);
  free(buf);
  free(out);
}

typedef struct { const link_t *l; const pair_t *p; } arg_t;
static void *thread_backend(void *a) {
  run_backend(((const arg_t *)a)->l, ((const arg_t *)a)->p);
  return NULL;
}

/* Both sides for ms (or until a bell is lost).  true: none was */
static bool pair_run(const pair_t *p, long ms, bool threads, bool quiet) {
  link_t l = link_new();
  g_pair = p;
  g_ctl = l.ctl;
  g_wait_of[0] = &l.mem->b_wait.v;
  g_wait_of[1] = &l.mem->t_wait.v;
  g_tls_test_gap = p->gap_us ? gap_wide : NULL;
  g_tls_test_late = late_look;
  g_tls_test_old_rule = p->first_rule;
  fflush(stdout);
  part((int)(ms / 1000) + 120, "%ux%u, answers up to %u, %d us of work, gap %d us, net %d ms%s%s, as %s", p->conns, p->depth, p->alen, p->work_us, p->gap_us, p->net_ms, p->ticker ? ", ticker" : "",
       p->first_rule ? ", THE FIRST RULE" : "", threads ? "threads" : "processes");
  pid_t child = 0;
  pthread_t th;
  const arg_t arg = { &l, p };
  pid_t clock = 0;                         /* the clock of the test: a process of its own, both parties are busy.  Before the thread: the watchman, above */
  if ((clock = test_fork()) == 0) {
    const int64_t end = now_us() + ms * 1000;
    ctl_t *const c = l.ctl;                /* (on a host that stands still nothing has happened by then: what the test looks for is waited for) */
#define NOTHING_YET (!atomic_load(&c->answers) || (p->xfer && (!atomic_load(&c->xfers) || !atomic_load(&c->xmsgs))))
    while ((now_us() < end || (NOTHING_YET && now_us() < end + 60000000)) && !atomic_load(&c->stop)) nap_us(5000);
#undef NOTHING_YET
    atomic_store(&l.ctl->stop, true);
    const uint64_t one = 1;
    for (int i = 0; i < 2; i++) (void)!write(l.bell[i], &one, sizeof(one));
    _exit(0);
  }
  if (threads) {
    if (pthread_create(&th, NULL, thread_backend, (void *)(uintptr_t)&arg) != 0) DIE("pthread_create");
  } else if ((child = test_fork()) == 0) {
    run_backend(&l, p);
    fflush(stdout);
    _exit(0);
  } else if (child < 0) {
    DIE("fork");
  }
  const int64_t t0 = now_us();
  run_front(&l, p);
  const double secs = (double)(now_us() - t0) / 1e6;
  atomic_store(&l.ctl->stop, true);
  int st = 0;
  if (threads) pthread_join(th, NULL);
  else waitpid(child, &st, 0);
  waitpid(clock, NULL, 0);
  ctl_t *const c = l.ctl;
  if (!quiet) {
    printf("  %ux%u, answers up to %u, %d us of work, gap %d us, net %d ms%s%s: %.0f answers/s, %llu connections\n", p->conns, p->depth, p->alen, p->work_us, p->gap_us, p->net_ms, p->ticker ? ", ticker" : "",
           p->first_rule ? ", THE FIRST RULE" : "", (double)atomic_load(&c->answers) / secs, (unsigned long long)atomic_load(&c->conns));
    for (int i = 0; i < 2; i++) {
      const tls_rings_t *const r = i ? &l.mem->b_rings : &l.mem->t_rings;
      printf("    %-11s %llu sleeps, %u bells for it (taken %u), %llu naps; ended by the net with work there: bell just come %llu, waker had not looked %llu, came later %llu (at most %llu us), LOST %llu\n", i ? "karidns-tls" : "Backend",
             (unsigned long long)atomic_load(&c->sleeps[i]), atomic_load(&r->rung), atomic_load(&r->taken), (unsigned long long)atomic_load(&c->naps[i]), (unsigned long long)atomic_load(&c->bell[i]), (unsigned long long)atomic_load(&c->word[i]),
             (unsigned long long)atomic_load(&c->onway[i]), (unsigned long long)atomic_load(&c->max_us[i]), (unsigned long long)atomic_load(&c->lost[i]));
    }
  }
  if (p->xfer) {
    if (!quiet) printf("    transfers: %llu complete, %llu whose client had gone, %llu messages\n", (unsigned long long)atomic_load(&c->xfers), (unsigned long long)atomic_load(&c->xcut), (unsigned long long)atomic_load(&c->xmsgs));
    CHECK(atomic_load(&c->xfers) > 0 && atomic_load(&c->xmsgs) > 0);
    for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) CHECK(atomic_load(&l.mem->x[i].rings.taken) == atomic_load(&l.mem->x[i].rings.rung));
  }
  const bool kept = atomic_load(&c->lost[0]) + atomic_load(&c->lost[1]) == 0;
  if (st || atomic_load(&c->bad[0]) || atomic_load(&c->bad[1]) || atomic_load(&c->wrong) || !atomic_load(&c->answers)) printf("  VALUES st %x bad %u %u wrong %u answers %llu secs %.2f\n", st, atomic_load(&c->bad[0]), atomic_load(&c->bad[1]), atomic_load(&c->wrong), (unsigned long long)atomic_load(&c->answers), secs);
  CHECK(st == 0 && atomic_load(&c->bad[0]) == 0 && atomic_load(&c->bad[1]) == 0 && atomic_load(&c->wrong) == 0 && atomic_load(&c->answers) > 0);
  CHECK(atomic_load(&l.stats->memory_closes) == 0 && atomic_load(&l.stats->unanswered) == 0);
  if (!p->first_rule) {
    CHECK(kept);
    CHECK(atomic_load(&l.mem->b_rings.taken) == atomic_load(&l.mem->b_rings.rung) && atomic_load(&l.mem->t_rings.taken) == atomic_load(&l.mem->t_rings.rung));
  }
  g_tls_test_gap = NULL;
  g_tls_test_late = NULL;
  g_tls_test_old_rule = false;
  link_free(&l);
  return kept;
}

static const pair_t k_pairs[] = {
  { .conns = 100, .depth = 16, .alen = 200, .net_ms = 1000, .lost_ms = 10000 },
  { .conns = 200, .depth = 16, .alen = 20000, .park = 5, .net_ms = 1000, .lost_ms = 10000 },      /* the A ring is full most of the time */
  { .conns = 1, .depth = 1, .alen = 100, .net_ms = 1000, .lost_ms = 10000 },           /* a sleep for every query */
  { .conns = 3, .depth = 2, .alen = 300, .work_us = 5, .net_ms = 2, .lost_ms = 10000, .ticker = true },      /* the shortest net: late bells are seen, and must come */
  { .conns = 200, .depth = 16, .alen = 20000, .work_us = 2, .net_ms = 20, .lost_ms = 10000, .ticker = true, .gap_us = 1000, .gap_every = 7 },
  { .conns = 200, .depth = 16, .alen = 60000, .park = 3, .net_ms = 20, .lost_ms = 10000, .ticker = true, .gap_us = 300, .gap_every = 2 },
  { .conns = 40, .depth = 1, .alen = 60000, .net_ms = 20, .lost_ms = 10000, .ticker = true, .gap_us = 1000, .gap_every = 1 },      /* that of the control */
  /* transfers: up to 32 threads, kd-tls and karidns-tls on one word, and each thread on its own */
  { .conns = 40, .depth = 2, .alen = 200, .net_ms = 1000, .lost_ms = 10000, .xfer = 3, .xlen = 20000 },
  { .conns = 2, .depth = 2, .alen = 100, .net_ms = 2, .lost_ms = 10000, .ticker = true, .xfer = 1, .xlen = 100 },
  { .conns = 8, .depth = 4, .alen = 100, .net_ms = 20, .lost_ms = 10000, .ticker = true, .gap_us = 300, .gap_every = 2, .xfer = 2, .xlen = 60000 },
};
#define PAIRS (sizeof(k_pairs) / sizeof(k_pairs[0]))
/* the setting in which the first rule must lose: the Backend wakes up for other reasons while karidns-tls stands between look and exchange, fills the A ring, and sleeps for ROOM */
static const pair_t k_control = { .conns = 40, .depth = 1, .alen = 60000, .net_ms = 20, .lost_ms = 400, .ticker = true, .gap_us = 1000, .gap_every = 1, .first_rule = true };

static void test_pairs(long ms) {
  printf("[both sides alive, as %s]\n", THREADS_ONLY ? "threads" : "processes");
  for (size_t i = 0; i < PAIRS; i++) pair_run(&k_pairs[i], ms, THREADS_ONLY, false);
  if (!THREADS_ONLY) pair_run(&k_pairs[4], ms, true, false);
}

static bool control_loses(int tries, long ms) {
  for (int i = 0; i < tries; i++) {
    if (!pair_run(&k_control, ms, THREADS_ONLY, i > 0)) return true;
  }
  return false;
}

#if !THREADS_ONLY
/* ---- a hostile peer ---- */

static uint64_t g_rng;
static uint32_t rnd(uint32_t n) {
  g_rng ^= g_rng << 13;
  g_rng ^= g_rng >> 7;
  g_rng ^= g_rng << 17;
  return (uint32_t)((g_rng >> 20) % n);
}

/* One word somewhere: a position, a wait word, a counter, or an octet of a ring near the place where both sides are */
static void scribble(tls_link_mem_t *m, bool front) {
  _Atomic uint32_t *const word[] = { &m->q_tail.v, &m->a_head.v, &m->b_wait.v, &m->t_wait.v, &m->q_head.v, &m->a_tail.v, &m->b_rings.taken, &m->t_rings.rung };
  const uint32_t k = rnd(10);
  if (k == 0) {
    _Atomic uint32_t *const w = word[rnd(8)];
    const uint32_t v = atomic_load(w);
    static const uint32_t some[] = { 0, 1, 2, 3, 8, 32, 0xffffffffu, 0x80000000u, TLS_Q_CAP, TLS_A_CAP };
    atomic_store(w, rnd(2) ? v + (rnd(64) - 32) * 8 : rnd(2) ? some[rnd(10)] : v ^ 1u << rnd(32));
    return;
  }
  uint8_t *const d = front ? m->q : m->a;
  const uint32_t cap = front ? TLS_Q_CAP : TLS_A_CAP, at = atomic_load(rnd(2) ? word[front ? 0 : 5] : word[front ? 4 : 1]) + rnd(4096) - 2048;
  _Atomic uint32_t *const w = (_Atomic uint32_t *)(void *)(d + (at & (cap - 1) & ~3u));
  static const uint32_t val[] = { TLS_FRAME_MAGIC, 0, 12, 65535, 65536, 0xffffffffu, 0xffffffe0u, 1, 2, 3, 4, 5, 7 };
  atomic_store_explicit(w, rnd(2) ? val[rnd(13)] : atomic_load_explicit(w, memory_order_relaxed) ^ 1u << rnd(32), memory_order_relaxed);
}

static uint32_t near(uint32_t v) { return rnd(3) ? v + 1 - 2 * rnd(2) : rnd(2) ? rnd(70000) : 0xffffffffu - rnd(3); }

/* One thing about a frame that was right */
static void twist(tls_frame_t *f) {
  switch (rnd(8)) {
    case 0: f->type = (uint16_t)rnd(10); break;
    case 1: f->flags = (uint16_t)near(f->flags); break;
    case 2: f->len = near(f->len) % (TLS_FRAME_MAX + 1); break;
    case 3: f->slot = near(f->slot); break;
    case 4: f->gen += rnd(2) ? 1 : (uint64_t)0 - 1; break;
    case 5: f->aux = near(f->aux); break;
    default: f->qid = near(f->qid); break;
  }
}

/* karidns-tls, taken over: frames that are nearly right, words that change all the time, bells, silence */
static void hostile_front(const link_t *l, int mode) {
  tls_ring_t q, a;
  static uint8_t buf[TLS_FRAME_MAX];
  tls_open_msg_t open[64] = { 0 };
  tls_ring_q_writer(&q, l->mem);
  tls_ring_a_reader(&a, l->mem);
  uint32_t n = 0;
  const uint64_t one = 1;
  const uint32_t odds = mode == 4 ? 300 : 40;
  for (;;) {
    tls_open_msg_t m;
    while (read(l->chan[0], &m, sizeof(m)) == sizeof(m)) {
      if (m.slot < 64) open[m.slot] = m;
      tls_frame_t f = { .type = TLS_F_READY, .slot = m.slot, .gen = m.gen, .aux = 0x0304 };
      if (rnd(200)) tls_ring_put(&q, &f, NULL, 0);
    }
    if (mode == 3) {                       /* only bells */
      (void)!write(l->bell[0], &one, sizeof(one));
      continue;
    }
    if (mode == 0 || mode == 2) scribble(l->mem, true);
    if (mode >= 1) {
      tls_open_msg_t *const o = &open[rnd(8)];
      if (!o->gen) continue;
      tls_frame_t f = { .type = TLS_F_QUERY, .slot = o->slot, .gen = o->gen, .qid = n++, .len = rnd(rnd(9) ? 200 : TLS_FRAME_MAX) };
      if (!rnd(30)) {
        f = (tls_frame_t){ .type = TLS_F_CLOSED, .slot = o->slot, .gen = o->gen, .aux = 1 + rnd(9) };
        if (rnd(odds)) o->gen = 0;
      }
      if (!rnd(odds)) twist(&f);
      const struct iovec v = { buf, f.len };
      if (tls_ring_put(&q, &f, &v, 1) != 1) q.pos = atomic_load(&l->mem->q_tail.v);
      tls_frame_t g;
      tls_broken_t why;
      for (int i = 0; i < 4 && rnd(8); i++) {
        if (tls_ring_get(&a, &g, buf, &why) != 1) {
          a.pos = a.seen = atomic_load(&l->mem->a_head.v);
          break;
        }
      }
    }
    if (!rnd(4)) (void)!write(l->bell[0], &one, sizeof(one));
  }
}

/* The Backend, taken over */
static void hostile_backend(const link_t *l, int mode) {
  tls_ring_t q, a;
  static uint8_t buf[TLS_FRAME_MAX];
  tls_ring_q_reader(&q, l->mem);
  tls_ring_a_writer(&a, l->mem);
  uint64_t gen = 0, slot_gen[8] = { 0 };
  tls_frame_t last[16];
  memset(last, 0, sizeof(last));
  uint32_t n = 0;
  const uint64_t one = 1;
  const uint32_t odds = mode == 4 ? 300 : 40;
  for (;;) {
    if (mode == 3) {
      (void)!write(l->bell[1], &one, sizeof(one));
      continue;
    }
    if (rnd(6) == 0) {
      const uint32_t s = rnd(8);
      if (!slot_gen[s] || !rnd(20 * odds)) {
        tls_open_msg_t m = { .magic = TLS_OPEN_MAGIC, .slot = s, .gen = ++gen };
        if (!rnd(odds)) ((uint32_t *)(void *)&m)[rnd(6)] ^= 1u << rnd(32);
        slot_gen[s] = gen;
        (void)!write(l->chan[1], &m, sizeof(m));
      }
    }
    if (mode == 0 || mode == 2) scribble(l->mem, false);
    if (mode >= 1) {
      tls_frame_t g;
      tls_broken_t why;
      const int r = tls_ring_get(&q, &g, buf, &why);
      if (r < 0) q.pos = q.seen = atomic_load(&l->mem->q_head.v);
      if (r > 0 && g.type == TLS_F_CLOSED) slot_gen[g.slot % 8] = 0;
      if (r > 0 && g.type == TLS_F_QUERY) last[n++ % 16] = g;
      if (r > 0 && g.type != TLS_F_QUERY) continue;
      if (r <= 0 && rnd(20)) continue;
      if (n == 0) continue;
      const tls_frame_t *const o = &last[rnd(odds) ? (n - 1) % 16 : rnd(16)];
      tls_frame_t f = { .type = TLS_F_ANSWER, .slot = o->slot, .gen = o->gen, .qid = o->qid, .len = 12 + rnd(rnd(9) ? 500 : TLS_FRAME_MAX - 11) };
      if (!rnd(200)) f = (tls_frame_t){ .type = TLS_F_CLOSE, .slot = o->slot, .gen = o->gen };
      if (!rnd(odds)) twist(&f);
      const struct iovec v = { buf, f.len };
      if (tls_ring_put(&a, &f, &v, 1) != 1) a.pos = atomic_load(&l->mem->a_tail.v);
    }
    if (!rnd(4)) (void)!write(l->bell[1], &one, sizeof(one));
  }
}

/* One round: one side honest, the other not, killed after some milliseconds.  Whatever it did, the honest side ends with a reason or goes on, and answers its own clock */
static void hostile_round(uint64_t seed, bool front, long seen[TLS_BAD_N], long *whole) {
  static const pair_t p = { .conns = 8, .depth = 4, .alen = 3000, .park = 2, .net_ms = 20, .lost_ms = 10000 };
  link_t l = link_new();
  part(120, "a hostile peer: %s taken over, seed %llu", front ? "karidns-tls" : "the Backend", (unsigned long long)seed);
  g_rng = seed * 0x9e3779b97f4a7c15u + 12345;
  const int mode = (int)rnd(6);            /* 0 words, 1 frames, 2 both, 3 bells, 4 frames that are right nearly always, 5 an honest one that dies */
  g_pair = &p;
  g_ctl = l.ctl;
  g_wait_of[0] = &l.mem->b_wait.v;
  g_wait_of[1] = &l.mem->t_wait.v;
  fflush(stdout);
  const pid_t peer = test_fork();
  if (peer < 0) DIE("fork");
  if (peer == 0) {
    if (mode == 5 && front) run_front(&l, &p);
    if (mode == 5 && !front) run_backend(&l, &p);
    if (front) hostile_front(&l, mode);
    else hostile_backend(&l, mode);
    _exit(0);
  }
  const long ms = 2 + rnd(30);
  const pid_t clock = test_fork();
  if (clock < 0) DIE("fork");
  if (clock == 0) {
    nap_us(ms * 1000);
    kill(peer, SIGKILL);                   /* at any point */
    nap_us(3000);                          /* (the honest side goes on alone with what is there) */
    atomic_store(&l.ctl->stop, true);
    const uint64_t one = 1;
    for (int i = 0; i < 2; i++) (void)!write(l.bell[i], &one, sizeof(one));
    _exit(0);
  }
  const int64_t t0 = now_us();
  if (front) run_backend(&l, &p);
  else run_front(&l, &p);
  CHECK(now_us() - t0 < 60000000);         /* (nothing that the peer does holds it) */
  kill(peer, SIGKILL);
  waitpid(peer, NULL, 0);
  waitpid(clock, NULL, 0);
  const uint32_t bad = atomic_load(&l.ctl->bad[front ? 0 : 1]);
  CHECK(bad <= TLS_BAD_N);
  if (bad) seen[bad - 1]++;
  else ++*whole;
  if (mode == 3) CHECK(bad == 0);
  if (mode == 5) CHECK(bad == 0);          /* one that dies has only ever published whole frames */
  link_free(&l);
}

static void test_hostile(long rounds, uint64_t seed) {
  printf("[a hostile peer: %ld rounds for each side]\n", rounds);
  for (int front = 1; front >= 0; front--) {
    long seen[TLS_BAD_N] = { 0 }, whole = 0;
    for (long i = 0; i < rounds; i++) hostile_round(seed + (uint64_t)i, front, seen, &whole);
    printf("  %s taken over: %ld rounds without a violation; position %ld, frame %ld, slot %ld, state %ld, query %ld\n", front ? "karidns-tls" : "the Backend", whole, seen[TLS_BAD_POSITION], seen[TLS_BAD_FRAME], seen[TLS_BAD_SLOT],
           seen[TLS_BAD_STATE], seen[TLS_BAD_QUERY]);
    CHECK(whole > 0 && whole < rounds);
    if (rounds >= 400) CHECK(seen[TLS_BAD_POSITION] > 0 && seen[TLS_BAD_FRAME] > 0 && seen[TLS_BAD_SLOT] > 0 && seen[TLS_BAD_STATE] > 0 && seen[TLS_BAD_QUERY] > 0);
  }
}
#endif

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  watch_start();
  part(200, "the models, and the parts without a partner");
  if (argc == 3 && strcmp(argv[1], "soak") == 0) {
    const int64_t end = now_us() + atoll(argv[2]) * 1000000;
    /* the control first: a machine on which the first rule never loses would prove nothing */
    const bool loses = control_loses(40, 2000);
    printf("  the first rule %s on this machine\n", loses ? "loses" : "DID NOT LOSE");
    CHECK(loses);
    for (size_t i = 0; now_us() < end && !g_failed; i++) pair_run(&k_pairs[i % PAIRS], 30000, THREADS_ONLY, false);
  } else if (argc == 4 && strcmp(argv[1], "one") == 0) {
    const int64_t end = now_us() + atoll(argv[3]) * 1000000;
    pair_t p = k_pairs[atoi(argv[2])];
    if (getenv("GAP")) p.gap_us = atoi(getenv("GAP"));
    while (now_us() < end && !g_failed) pair_run(&p, getenv("MS") ? atoi(getenv("MS")) : 700, THREADS_ONLY, false);
  } else if (argc == 2 && strcmp(argv[1], "bells") == 0) {
    test_bell();
    test_sleep();
    test_transfer_thread();
  } else if (argc == 3 && strcmp(argv[1], "fences") == 0) {
    part(3600, "the fences");
    test_fences((uint32_t)strtoul(argv[2], NULL, 10));
  } else if (argc == 13 && strcmp(argv[1], "pair") == 0) {
    int v[11];
    for (int i = 0; i < 11; i++) v[i] = atoi(argv[2 + i]);
    const pair_t p = { .conns = (uint32_t)v[0], .depth = (uint32_t)v[1], .alen = (uint32_t)v[2], .park = (uint32_t)v[3], .work_us = v[4], .gap_us = v[5], .gap_every = v[6], .net_ms = v[7], .ticker = v[8], .first_rule = v[9], .lost_ms = v[9] ? 400 : 10000 };
    pair_run(&p, v[10], THREADS_ONLY, false);
#if !THREADS_ONLY
  } else if (argc >= 3 && strcmp(argv[1], "hostile") == 0) {
    test_hostile(atol(argv[2]), argc > 3 ? strtoull(argv[3], NULL, 10) : 1);
#endif
  } else {
    test_interleavings();
    test_wakers();
    if (!THREADS_ONLY) test_memory_model();
    test_bell();
    test_sleep();
    test_transfer_thread();
    test_pairs(700);
#if !THREADS_ONLY
    printf("[both sides alive: the control with the first rule]\n");
    CHECK(control_loses(40, 2000));
    test_hostile(150, 1);
#endif
  }
  CHECK(atomic_load(&g_watch->still) == 0);
  printf("%ld checks, %ld failed\n", g_checks, g_failed);
  return g_failed ? 1 : 0;
}
