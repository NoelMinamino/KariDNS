/*
 * test_park.c - the park table, the wake rings and the fetch rings (dns_park.c, D1a milestone 2).
 *
 * Single threaded cases for every rule of the table (full, too big, timeout, wake by key, generation mismatch, TCP cancel), then a
 * concurrency case: three workers (one table each) park queries while one "ingest" thread wakes them through the rings and takes
 * their fetch requests.  Under ThreadSanitizer (make test_park-tsan) it shows that the rings hand data over correctly, under
 * AddressSanitizer (make test_park-asan) that nothing is touched out of bounds.  Every parked query ends exactly once: answered after
 * a wake, answered after its timeout, or cancelled.
 *
 * B2 W5 (the admission gate of the workers): the pool of places (take / give, a lower limit, a place given back twice, eight threads against a limit of five), the
 * fetch-rate bucket (fill, burst, the half rule, a token given back, the wrap of the clock, eight threads for exactly the burst), the claim bit on a request, the wake of
 * one worker and one trigger per worker (park_wake_queue_one / _all / _flush), and the sleep protocol of the ingest thread (a trigger only while it may be asleep; producers
 * against a consumer that sleeps: no request is left in a ring with the thread asleep).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <time.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/wait.h>
#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>
#endif

#include "../dns_park.h"
#include "../dns_db_stream.h"      /* KDB_FETCH_* (the values the rings carry) */

static _Atomic int g_checks, g_failed;      /* (the concurrency case checks from several threads) */
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static udp_ipc_t mk_ipc(int tag) {
  udp_ipc_t i;
  memset(&i, 0, sizeof(i));
  i.sock_fd_idx = tag;
  i.addr_len = 16;
  i.payload_len = 20;
  return i;
}

static void test_table(void) {
  printf("[park table]\n");
  park_table_t t;
  CHECK(!park_init(&t, 0));
  CHECK(park_init(&t, 4));
  uint8_t pay[PARK_UDP_MAX + 8];
  memset(pay, 0xA5, sizeof(pay));
  udp_ipc_t ipc = mk_ipc(7);
  CHECK(park_next_deadline_ms(&t, 1000) == -1);

  int32_t a = park_udp(&t, 1000, 1500, "v2", "a.test.", 3, &ipc, pay, 40);
  CHECK(a == 0 && t.nwait == 1 && t.nfree == 3);
  park_entry_t *ea = park_get(&t, a, t.e[a].gen);
  CHECK(ea && ea->state == PARK_WAIT && ea->kind == PARK_UDP && strcmp(park_entry_view(ea), "v2") == 0 && strcmp(park_entry_zone(ea), "a.test.") == 0 && ea->zlen == 7);
  /* (0.7 #402: a park-timeout of 1500 is held to the answer budget, PARK_ANSWER_BUDGET_MS = 800 from the park: b21495d gave 2500) */
  CHECK(ea->deadline_ms == 1800 && ea->limit_ms == 1800 && ea->udp_len == 40 && park_entry_ipc(ea)->sock_fd_idx == 7 && park_entry_req(ea)[39] == 0xA5 && ea->fd == 3);
  CHECK(park_next_deadline_ms(&t, 1000) == 800 && park_next_deadline_ms(&t, 3000) == 0);

  /* refused: a request that is too big, an empty zone name, a zone name that does not fit (and nothing was taken) */
  CHECK(park_udp(&t, 1000, 1500, "v0", "b.test.", 3, &ipc, pay, PARK_UDP_MAX + 1) == -1 && t.n_toobig == 1);
  CHECK(park_udp(&t, 1000, 1500, "v0", "", 3, &ipc, pay, 40) == -1);
  char longz[PARK_ZONE_MAX + 4];
  memset(longz, 'x', sizeof(longz));
  longz[sizeof(longz) - 1] = '\0';
  CHECK(park_udp(&t, 1000, 1500, "v0", longz, 3, &ipc, pay, 40) == -1);
  CHECK(park_udp(&t, 1000, 1500, "v0", NULL, 3, &ipc, pay, 40) == -1);
  char longv[PARK_VIEW_MAX + 4];
  memset(longv, 'v', sizeof(longv));
  longv[sizeof(longv) - 1] = '\0';
  CHECK(park_udp(&t, 1000, 1500, longv, "a.test.", 3, &ipc, pay, 40) == -1);            /* a view name that does not fit */
  CHECK(park_udp(&t, 1000, 1500, "", "a.test.", 3, &ipc, pay, 40) == -1 && park_udp(&t, 1000, 1500, NULL, "a.test.", 3, &ipc, pay, 40) == -1);
  CHECK(t.nwait == 1 && t.nfree == 3);
  CHECK(park_udp(&t, 1000, 1500, "v0", "e.test.", 3, &ipc, pay, PARK_UDP_MAX) >= 0);   /* the biggest one fits */
  park_release(&t, &t.e[1]);

  /* full: four entries, the fifth is refused; releasing one makes room */
  CHECK(park_udp(&t, 1000, 1500, "v0", "b.test.", 3, &ipc, pay, 20) == 1);
  CHECK(park_udp(&t, 1000, 100, "v0", "c.test.", 3, &ipc, pay, 20) == 2);
  CHECK(park_udp(&t, 1000, 1500, "v1", "b.test.", 3, &ipc, pay, 20) == 3);
  CHECK(park_udp(&t, 1000, 1500, "v0", "d.test.", 3, &ipc, pay, 20) == -1 && t.n_full == 1 && t.nwait == 4 && t.nfree == 0);
  CHECK(t.nudp == 4);                                                              /* (0.7 #402: the UDP entries, answers owed; refusals not counted) */
  CHECK(park_has_wait(&t, "v0", "b.test.") && park_has_wait(&t, "v1", "b.test.") && !park_has_wait(&t, "v2", "b.test.") && !park_has_wait(&t, "v0", "d.test."));

  /* a wake by key: the same zone in another view stays asleep; one that does not exist wakes nobody */
  CHECK(park_wake(&t, "v0", "nope.test.") == 0);
  CHECK(park_wake(&t, "v0", "b.test.") == 1 && t.nwait == 3 && t.nready == 1);
  CHECK(park_wake(&t, "v0", "b.test.") == 0);                                      /* (already awake) */
  park_entry_t *d = park_next_done(&t);
  CHECK(d && d->state == PARK_READY && strcmp(park_entry_zone(d), "b.test.") == 0 && strcmp(park_entry_view(d), "v0") == 0);
  CHECK(park_next_done(&t) == d);                                                 /* (the entry stays at the head of the done list until it is released) */
  uint32_t gen_b = d->gen;
  int32_t idx_b = (int32_t)(d - t.e);
  CHECK(t.nudp == 4);                                                              /* (woken, not released: still owed) */
  park_release(&t, d);
  CHECK(t.nudp == 3);
  park_release(&t, d);                                                             /* (released twice: once) */
  CHECK(t.nudp == 3);
  CHECK(t.nready == 0 && t.nfree == 1 && d->state == PARK_FREE && park_next_done(&t) == NULL);
  CHECK(park_get(&t, idx_b, gen_b) == NULL);                                     /* a handle to a free entry */
  park_release(&t, d);                                                           /* a second release changes nothing */
  CHECK(t.nfree == 1);

  /* the entry is given out again: the old handle names nothing, the new one does */
  int32_t again = park_udp(&t, 1000, 1500, "v0", "f.test.", 3, &ipc, pay, 20);
  CHECK(again == idx_b);
  CHECK(park_get(&t, again, gen_b) == NULL);                                     /* generation mismatch */
  CHECK(park_get(&t, again, t.e[again].gen) != NULL && t.e[again].gen != gen_b);
  CHECK(park_get(&t, -1, 1) == NULL && park_get(&t, 99, 1) == NULL);

  /* timeouts: c.test. had 100 ms; a deadline in the past is "timed out", the others keep waiting */
  CHECK(park_expire(&t, 1050) == 0);
  CHECK(park_expire(&t, 1100) == 1 && t.nwait == 3 && t.nready == 1 && t.n_timeout == 1);
  CHECK(park_expire(&t, 1100) == 0);
  d = park_next_done(&t);
  CHECK(d && d->state == PARK_TIMEOUT && strcmp(park_entry_zone(d), "c.test.") == 0);
  CHECK(park_wake(&t, "v0", "c.test.") == 0);                                       /* a timed out entry is not woken */
  park_release(&t, d);
  CHECK(park_next_deadline_ms(&t, 1200) == 600);                                 /* a.test. 1800, the rest 1800 (park-timeout 1500 held to the budget) */
  CHECK(park_expire(&t, 1799) == 0 && park_expire(&t, 1800) == 3 && t.nwait == 0 && t.nready == 3);
  CHECK(park_next_deadline_ms(&t, 3000) == -1);
  uint32_t served = 0;
  while ((d = park_next_done(&t))) {
    park_release(&t, d);
    served++;
  }
  CHECK(served == 3 && t.nready == 0 && t.nwait == 0 && t.nfree == 4);

  /* wake everything */
  CHECK(park_udp(&t, 0, 1500, "v0", "a.test.", 3, &ipc, pay, 20) >= 0 && park_udp(&t, 0, 1500, "v1", "b.test.", 3, &ipc, pay, 20) >= 0);
  CHECK(park_wake_all(&t) == 2 && t.nwait == 0 && t.nready == 2);
  while ((d = park_next_done(&t))) park_release(&t, d);
  CHECK(t.nfree == 4);

  /* a failed fetch: the entries for the zone are done at once, as a timeout (park_fail), the others stay */
  CHECK(park_udp(&t, 0, 1500, "v0", "bad.test.", 3, &ipc, pay, 20) >= 0 && park_udp(&t, 0, 1500, "v0", "bad.test.", 3, &ipc, pay, 20) >= 0 && park_udp(&t, 0, 1500, "v1", "bad.test.", 3, &ipc, pay, 20) >= 0);
  CHECK(park_fail(&t, "v0", "nope.test.") == 0 && park_fail(&t, "v0", "bad.test.") == 2 && t.nwait == 1 && t.nready == 2 && t.n_failed == 2);
  while ((d = park_next_done(&t))) {
    CHECK(d->state == PARK_TIMEOUT && strcmp(park_entry_view(d), "v0") == 0);
    park_release(&t, d);
  }
  CHECK(park_wake_all(&t) == 1);
  while ((d = park_next_done(&t))) park_release(&t, d);
  CHECK(t.nfree == 4);

  /* (Gemini audit F-52) the name key folds only A-Z: zones that differ in bit 5 of another octet ('_' and DEL, '@' and '`', '[' and '{') are other zones; A-Z still match a-z */
  CHECK(park_name_key("v0", "a_b.test.") != park_name_key("v0", "a\x7f" "b.test.") && park_name_key("v0", "a@b.test.") != park_name_key("v0", "a`b.test.") &&
        park_name_key("v0", "a[b.test.") != park_name_key("v0", "a{b.test.") && park_name_key("v0", "AB.Test.") == park_name_key("v0", "ab.test."));
  CHECK(park_udp(&t, 0, 1500, "v0", "_sip.test.", 3, &ipc, pay, 20) >= 0 && park_udp(&t, 0, 1500, "v0", "\x7f" "sip.test.", 3, &ipc, pay, 20) >= 0);
  CHECK(park_wake(&t, "v0", "_sip.test.") == 1 && park_has_wait(&t, "v0", "\x7f" "sip.test.") && park_fail(&t, "v0", "_sip.test.") == 0);   /* (one zone's wake did not wake the other) */
  CHECK(park_wake_all(&t) == 1);
  while ((d = park_next_done(&t))) park_release(&t, d);
  CHECK(t.nfree == 4);

  /* the generation is never 0, also after the counter wraps */
  t.next_gen = UINT32_MAX;
  int32_t w1 = park_udp(&t, 0, 10, "v0", "w.test.", 3, &ipc, pay, 20), w2 = park_udp(&t, 0, 10, "v0", "w.test.", 3, &ipc, pay, 20);
  CHECK(w1 >= 0 && w2 >= 0 && t.e[w1].gen == UINT32_MAX && t.e[w2].gen == 1);
  park_free(&t);
  CHECK(t.e == NULL && t.cap == 0);
}

static void test_tcp(void) {
  printf("[parked TCP connections]\n");
  park_table_t t;
  CHECK(park_init(&t, 8));
  int32_t a = park_tcp(&t, 0, 1500, "v1", "t.test.", 17, 5, 100);
  int32_t b = park_tcp(&t, 0, 1500, "v1", "t.test.", 18, 6, 200);
  CHECK(a >= 0 && b >= 0 && t.nwait == 2 && t.nudp == 0);                         /* (0.7 #402: a TCP answer is not owed to a router's queue) */
  park_entry_t *ea = park_get(&t, a, t.e[a].gen);
  CHECK(ea && ea->kind == PARK_TCP && ea->fd == 17 && ea->ctx_idx == 5 && ea->ctx_gen == 100);
  const uint32_t ga = ea->gen, gb = t.e[b].gen;
  /* the connection keeps the handle (index, generation) of its entry (tcp_stream_ctx_t.park_idx / park_gen): a handle that names a free entry, or an entry that was given out again, cancels nothing */
  CHECK(!park_cancel_tcp(&t, a, ga + 1));
  CHECK(!park_cancel_tcp(&t, 7, 1));
  CHECK(!park_cancel_tcp(&t, -1, ga));
  CHECK(t.nwait == 2);
  CHECK(park_cancel_tcp(&t, a, ga) && t.nwait == 1 && t.n_cancelled == 1);
  CHECK(park_get(&t, a, ga) == NULL);
  CHECK(!park_cancel_tcp(&t, a, ga));
  /* an awake entry is cancelled too (the connection closed before the worker served it) */
  CHECK(park_wake(&t, "v1", "t.test.") == 1);
  CHECK(park_cancel_tcp(&t, b, gb) && t.nwait == 0 && t.nready == 0 && t.nfree == 8 && park_next_done(&t) == NULL);
  /* a UDP entry is never cancelled by a TCP context */
  udp_ipc_t ipc = mk_ipc(1);
  uint8_t pay[20] = { 0 };
  int32_t u = park_udp(&t, 0, 1500, "v1", "u.test.", 3, &ipc, pay, 20);
  CHECK(u >= 0 && !park_cancel_tcp(&t, u, t.e[u].gen) && t.nwait == 1);
  park_free(&t);
}

static void test_rings(void) {
  printf("[wake ring and fetch ring]\n");
  park_wake_ring_t *wr = park_wake_ring(PARK_MAX_WORKERS - 1);
  park_key_t k;
  CHECK(wr && !park_wake_pop(wr, &k));
  CHECK(!park_wake_pending(wr));                                                             /* nothing: the worker's loop does not go on */
  CHECK(park_wake_push(wr, "v3", "one.test.", false) && park_wake_pending(wr));
  CHECK(park_wake_pop(wr, &k) && !park_wake_pending(wr));
  atomic_store(&wr->overflow, true);
  CHECK(park_wake_pending(wr) && park_wake_take_overflow(wr) && !park_wake_pending(wr));    /* a dropped wake is something too */
  CHECK(park_wake_push(wr, "v3", "one.test.", false) && park_wake_push(wr, "v4", "two.test.", false));
  CHECK(park_wake_pop(wr, &k) && park_key_is(&k, "v3", "one.test.") && !park_key_is(&k, "v4", "one.test.") && !park_key_is(&k, "v3", "two.test.") && !k.failed && !k.retry && !k.fetch);
  CHECK(park_wake_pop(wr, &k) && park_key_is(&k, "v4", "two.test."));
  CHECK(!park_wake_pop(wr, &k) && !park_wake_take_overflow(wr));
  /* full: the key is dropped and the overflow flag says the consumer must look at everything */
  for (int i = 0; i < PARK_WAKE_RING; i++) CHECK(park_wake_push(wr, "v0", "z.test.", false));
  CHECK(!park_wake_push(wr, "v0", "late.test.", false) && park_wake_take_overflow(wr) && !park_wake_take_overflow(wr));
  CHECK(atomic_load(&wr->dropped) == 1);
  for (int i = 0; i < PARK_WAKE_RING; i++) CHECK(park_wake_pop(wr, &k));
  CHECK(!park_wake_pop(wr, &k));
  CHECK(!park_wake_push(wr, "v0", "", false));                                              /* no empty key */
  CHECK(park_wake_take_overflow(wr));
  /* the ring keeps working when the indexes pass the size many times over */
  for (int i = 0; i < 3 * PARK_WAKE_RING; i++) {
    char nm[32];
    snprintf(nm, sizeof(nm), "n%d.test.", i);
    char vn[16];
    snprintf(vn, sizeof(vn), "view%d", i);
    CHECK(park_wake_push(wr, vn, nm, false) && park_wake_pop(wr, &k) && park_key_is(&k, vn, nm));
  }

  park_fetch_ring_t *fr = park_fetch_ring(PARK_MAX_WORKERS - 2);
  park_fetch_req_t q;
  CHECK(fr && !park_fetch_pop(fr, &q));
  CHECK(park_fetch_push(fr, "v1", "f1.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL) && park_fetch_push(fr, "v2", "f2.test.", KDB_FETCH_PRIO_WARM, KDB_FETCH_SUMMARY));
  CHECK(park_fetch_pop(fr, &q) && strcmp(q.view, "v1") == 0 && q.prio == KDB_FETCH_PRIO_QUERY && q.mode == KDB_FETCH_FULL && strcmp(q.zone, "f1.test.") == 0);
  CHECK(park_fetch_pop(fr, &q) && strcmp(q.view, "v2") == 0 && q.prio == KDB_FETCH_PRIO_WARM && q.mode == KDB_FETCH_SUMMARY);
  CHECK(!park_fetch_pop(fr, &q));
  for (int i = 0; i < PARK_FETCH_RING; i++) CHECK(park_fetch_push(fr, "v0", "x.test.", 0, 0));
  CHECK(!park_fetch_push(fr, "v0", "over.test.", 0, 0) && atomic_load(&fr->dropped) == 1);
  CHECK(!park_fetch_push(fr, "v0", "", 0, 0));
  for (int i = 0; i < PARK_FETCH_RING; i++) CHECK(park_fetch_pop(fr, &q));

  /* the workers' side: a request from worker 5 and one from worker 9 reach the ingest side; a wake reaches every registered worker */
  park_register_worker(5, -1);
  park_register_worker(9, -1);
  CHECK(park_fetch_request(5, "v1", "a.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL) && park_fetch_request(9, "v2", "b.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(!park_fetch_request(-1, "v1", "a.test.", 0, 0) && !park_fetch_request(PARK_MAX_WORKERS, "v1", "a.test.", 0, 0));
  int got = 0;
  while (park_fetch_next(&q)) got += q.view[1] - '0';
  CHECK(got == 3);
  park_wake_broadcast("v7", "wake.test.", false);
  CHECK(park_wake_pop(park_wake_ring(5), &k) && park_key_is(&k, "v7", "wake.test.") && park_wake_pop(park_wake_ring(9), &k) && park_key_is(&k, "v7", "wake.test."));
  park_unregister_worker(9);
  park_wake_broadcast("v8", "wake2.test.", false);
  CHECK(park_wake_pop(park_wake_ring(5), &k) && park_key_is(&k, "v8", "wake2.test.") && !park_wake_pop(park_wake_ring(9), &k));
  park_unregister_worker(5);
  CHECK(park_wake_ring(-1) == NULL && park_wake_ring(PARK_MAX_WORKERS) == NULL && park_fetch_ring(-1) == NULL);
}

/* ------------------------------------------------------------------ concurrency */
#define CW 3                     /* workers */
#define CZONES 5                 /* zones the queries wait for */
#define CROUNDS 4000

static int64_t mono_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static _Atomic bool g_stop;
static _Atomic uint64_t g_fetched, g_requested;
static uint64_t g_served_wake[CW], g_served_timeout[CW], g_parked[CW];
static pthread_barrier_t g_bar;

static void zname(int z, char *buf, size_t n) { snprintf(buf, n, "c%d.test.", z); }

/* a worker: parks a query for one of the zones, asks for the zone (once per zone while one waits), and serves what the rings and the
 * deadlines hand back; it ends when it has parked CROUNDS queries and served them all */
static void *worker(void *arg) {
  int w = (int)(intptr_t)arg;
  park_table_t t;
  CHECK(park_init(&t, 64));
  park_register_worker(w, -1);
  park_wake_ring_t *wr = park_wake_ring(w);
  unsigned seed = (unsigned)w * 7919u + 1;
  udp_ipc_t ipc = mk_ipc(w);
  uint8_t pay[32];
  memset(pay, w, sizeof(pay));
  pthread_barrier_wait(&g_bar);
  uint32_t parked = 0;
  while (parked < CROUNDS || t.nwait + t.nready > 0) {
    /* park */
    if (parked < CROUNDS) {
      seed = seed * 1103515245u + 12345u;
      int z = (int)((seed >> 8) % CZONES);
      char nm[32];
      zname(z, nm, sizeof(nm));
      bool never = (seed >> 12) % 7 == 0;                                             /* a zone nobody asks for and nobody wakes: it runs out */
      if (never) snprintf(nm, sizeof(nm), "never.test.");
      uint32_t to = never ? 2 : 50;
      bool had = park_has_wait(&t, "v1", nm);
      int32_t i = park_udp(&t, mono_ms(), to, "v1", nm, 3, &ipc, pay, sizeof(pay));
      if (i >= 0) {
        parked++;
        g_parked[w]++;
        if (!never && !had && park_fetch_request(w, "v1", nm, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL)) atomic_fetch_add(&g_requested, 1);
      }
    }
    /* what the ingest thread said */
    park_key_t k;
    while (park_wake_pop(wr, &k)) (void)park_wake_key(&t, k.key);
    if (park_wake_take_overflow(wr)) (void)park_wake_all(&t);
    (void)park_expire(&t, mono_ms());
    park_entry_t *e;
    while ((e = park_next_done(&t))) {
      if (e->state == PARK_READY) g_served_wake[w]++;
      else g_served_timeout[w]++;
      if (e->kind != PARK_UDP || park_entry_ipc(e)->sock_fd_idx != w || park_entry_req(e)[31] != (uint8_t)w) {
        CHECK(false);                                                               /* the request came back as it went in */
      }
      park_release(&t, e);
    }
    if (parked >= CROUNDS && t.nwait > 0) usleep(200);
  }
  CHECK(t.nfree == t.cap && t.nwait == 0 && t.nready == 0);
  park_unregister_worker(w);
  park_free(&t);
  return NULL;
}

/* the ingest thread: takes the fetch requests and, a moment later, says the zone is there */
static void *ingest(void *arg) {
  (void)arg;
  pthread_barrier_wait(&g_bar);
  park_fetch_req_t q;
  while (!atomic_load(&g_stop)) {
    if (park_fetch_next(&q)) {
      atomic_fetch_add(&g_fetched, 1);
      if (atomic_load(&g_fetched) % 3 != 0) park_wake_broadcast(q.view, q.zone, false);     /* every third fetch is "lost": the queries time out */
    } else {
      usleep(100);
    }
  }
  return NULL;
}

static void test_concurrent(void) {
  printf("[workers parking while the ingest thread wakes them]\n");
  pthread_t th[CW], ig;
  pthread_barrier_init(&g_bar, NULL, CW + 1);
  pthread_create(&ig, NULL, ingest, NULL);
  for (long i = 0; i < CW; i++) pthread_create(&th[i], NULL, worker, (void *)(intptr_t)i);
  for (int i = 0; i < CW; i++) pthread_join(th[i], NULL);
  atomic_store(&g_stop, true);
  pthread_join(ig, NULL);
  /* the requests the workers made after the ingest thread's last look (their queries were answered by the timeout) are still in the ring: take them here, so that the
   * next test starts with an empty ring (CI 2026-11-27: 3 left behind made test_any's first park_fetch_next() true) */
  park_fetch_req_t q;
  uint64_t left = 0;
  while (park_fetch_next(&q)) left++;
  uint64_t parked = 0, w = 0, to = 0;
  for (int i = 0; i < CW; i++) {
    parked += g_parked[i];
    w += g_served_wake[i];
    to += g_served_timeout[i];
  }
  printf("  %llu parked, %llu answered after a wake, %llu after the timeout, %llu fetch requests (%llu taken, %llu left at the end)\n", (unsigned long long)parked,
         (unsigned long long)w, (unsigned long long)to, (unsigned long long)atomic_load(&g_requested), (unsigned long long)atomic_load(&g_fetched),
         (unsigned long long)left);
  CHECK(atomic_load(&g_fetched) + left == atomic_load(&g_requested));       /* every request that was queued is taken once */
  CHECK(parked == (uint64_t)CW * CROUNDS);
  CHECK(w + to == parked);                      /* every parked query was served exactly once */
  CHECK(w > 0 && to > 0);
}

/* D1a step 7: the requests of threads that are not workers (the transfer threads): 16 slots, any number of producers, one consumer */
#define AW 4
#define AN 3000
static _Atomic uint64_t g_any_taken;
static void *any_producer(void *arg) {
  long id = (long)(intptr_t)arg;
  char zn[64];
  for (int i = 0; i < AN; i++) {
    snprintf(zn, sizeof(zn), "z%ld-%d.test.", id, i);
    while (!park_fetch_request_any("v1", zn, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL)) usleep(20);      /* (a full table: the caller asks again later) */
  }
  return NULL;
}
static void *any_consumer(void *arg) {
  (void)arg;
  park_fetch_req_t q;
  uint64_t seen = 0;
  while (seen < (uint64_t)AW * AN) {
    if (park_fetch_next(&q)) {
      long id = -1;
      int i = -1;
      if (strcmp(q.view, "v1") == 0 && sscanf(q.zone, "z%ld-%d.test.", &id, &i) == 2 && id >= 0 && id < AW && i >= 0 && i < AN && q.zlen == strlen(q.zone))
        seen++;
      else
        CHECK(false);                                  /* (a request that is not whole) */
    } else {
      usleep(50);
    }
  }
  atomic_store(&g_any_taken, seen);
  return NULL;
}

static void test_any(void) {
  printf("[requests of threads that are not workers]\n");
  park_fetch_req_t q;
  CHECK(!park_fetch_next(&q));
  /* the names must fit */
  char longz[PARK_ZONE_MAX + 10];
  memset(longz, 'a', sizeof(longz));
  longz[sizeof(longz) - 1] = '\0';
  CHECK(!park_fetch_request_any("v1", longz, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(!park_fetch_request_any("", "a.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  /* 16 slots: the 17th request finds none; taking one frees one */
  char zn[40];
  int ok = 0;
  for (int i = 0; i < 17; i++) {
    snprintf(zn, sizeof(zn), "s%d.test.", i);
    ok += park_fetch_request_any("v1", zn, i % 2 ? KDB_FETCH_PRIO_WARM : KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL);
  }
  CHECK(ok == 16);
  CHECK(park_fetch_next(&q) && strcmp(q.view, "v1") == 0 && strncmp(q.zone, "s", 1) == 0 && q.mode == KDB_FETCH_FULL);
  CHECK(park_fetch_request_any("v1", "again.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_SUMMARY));
  int got = 1, summary = 0;
  while (park_fetch_next(&q)) {
    got++;
    summary += q.mode == KDB_FETCH_SUMMARY && strcmp(q.zone, "again.test.") == 0 && q.prio == KDB_FETCH_PRIO_BACKGROUND;
  }
  CHECK(got == 17 && summary == 1);
  CHECK(!park_fetch_next(&q));
  /* park_bg_fetch(): a request that finds no free slot is neither made nor remembered as made (the next call makes it); one that was queued is made once in PARK_BG_MS */
  for (int i = 0; i < 16; i++) {
    snprintf(zn, sizeof(zn), "f%d.test.", i);
    CHECK(park_fetch_request_any("v1", zn, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  }
  park_bg_fetch("v1", "bg.test.");                        /* (no slot) */
  CHECK(park_fetch_next(&q));                             /* (one is free now) */
  park_bg_fetch("v1", "bg.test.");                        /* (the first call was not remembered: this one is queued) */
  park_bg_fetch("v1", "bg.test.");                        /* (and now it was: not again) */
  int bg_n = 0, bg_got = 0;
  while (park_fetch_next(&q)) {
    bg_n++;
    bg_got += strcmp(q.zone, "bg.test.") == 0 && q.prio == KDB_FETCH_PRIO_BACKGROUND && q.mode == KDB_FETCH_FULL;
  }
  CHECK(bg_n == 15 + 1 && bg_got == 1);
  CHECK(!park_fetch_next(&q));
  /* four producers, one consumer: every request arrives once, whole */
  pthread_t th[AW], cons;
  pthread_create(&cons, NULL, any_consumer, NULL);
  for (long i = 0; i < AW; i++) pthread_create(&th[i], NULL, any_producer, (void *)(intptr_t)i);
  for (int i = 0; i < AW; i++) pthread_join(th[i], NULL);
  pthread_join(cons, NULL);
  CHECK(atomic_load(&g_any_taken) == (uint64_t)AW * AN);
}

/* D1a review 7c: the slots of the transfer threads take turns with the workers' rings: a ring that is never empty does not starve them */
static void test_slots_not_starved(void) {
  printf("[the slots of the transfer threads are not starved by a busy worker ring]\n");
  park_register_worker(0, -1);
  park_fetch_ring_t *r0 = park_fetch_ring(0);
  for (int i = 0; i < PARK_FETCH_RING - 1; i++) CHECK(park_fetch_push(r0, "v1", "busy.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(park_fetch_request_any("v1", "xfer.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  park_fetch_req_t q;
  int calls = 0;
  bool seen = false;
  while (calls < 130 && !seen) {                       /* one turn of the round robin is 129 sources; the ring is refilled after every request */
    CHECK(park_fetch_next(&q));
    seen = strcmp(q.zone, "xfer.test.") == 0;
    if (!seen) CHECK(park_fetch_push(r0, "v1", "busy.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    calls++;
  }
  CHECK(seen);
  while (park_fetch_next(&q)) {}
  park_unregister_worker(0);
}

/* B2 W3: the totals of dbstatus "fetchq:" (park_stats_get) follow the per-table counters and the ring drops, across tables */
static void test_stats(void) {
  park_stats_t s0, s1;
  park_table_t t1, t2;
  udp_ipc_t ipc;
  uint8_t pay[64];
  memset(&ipc, 0, sizeof(ipc));
  memset(pay, 0, sizeof(pay));
  CHECK(park_init(&t1, 1) && park_init(&t2, 1));
  park_stats_get(&s0);
  CHECK(park_udp(&t1, 0, 100, "v0", "a.test.", 3, &ipc, pay, 20) == 0);
  CHECK(park_udp(&t1, 0, 100, "v0", "b.test.", 3, &ipc, pay, 20) == -1);            /* table 1 is full */
  CHECK(park_tcp(&t1, 0, 100, "v0", "c.test.", 5, 1, 1) == -1);                      /* ... for TCP too */
  CHECK(park_udp(&t2, 0, 100, "v0", "a.test.", 3, &ipc, pay, 20) == 0);
  CHECK(park_udp(&t2, 0, 100, "v0", "b.test.", 3, &ipc, pay, 20) == -1);            /* table 2 (another worker) is full */
  CHECK(park_expire(&t1, 50) == 0 && park_expire(&t1, 100) == 1 && park_expire(&t2, 100) == 1);
  park_register_worker(5, -1);
  park_fetch_ring_t *r5 = park_fetch_ring(5);
  park_fetch_req_t q;
  while (park_fetch_pop(r5, &q)) {}                                                  /* (what the earlier tests left) */
  for (int i = 0; i < PARK_FETCH_RING; i++) CHECK(park_fetch_request(5, "v1", "ring.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(!park_fetch_request(5, "v1", "ring.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));   /* the ring is full: dropped */
  CHECK(!park_fetch_request(5, "v1", "ring.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  park_stats_get(&s1);
  CHECK(s1.full - s0.full == 3 && s1.timeout - s0.timeout == 2 && s1.ring_dropped - s0.ring_dropped == 2);
  while (park_fetch_pop(r5, &q)) {}
  park_unregister_worker(5);
  park_stats_get(&s0);
  CHECK(s0.full == s1.full && s0.timeout == s1.timeout && s0.ring_dropped == s1.ring_dropped);   /* nothing moves by itself */
  park_free(&t1);
  park_free(&t2);
}


/* ------------------------------------------------------------------ B2 W5: the admission gate */
/* places: a lock-free pool bounded by the limit; a lower limit takes effect as places come back; a place given back twice makes no room */
static void test_places(void) {
  printf("[admission gate: places]\n");
  park_places_set_limit(3);
  CHECK(park_places_used() == 0);
  CHECK(park_place_take() && park_place_take() && park_place_take());
  CHECK(!park_place_take() && park_places_used() == 3);
  park_place_give();
  CHECK(park_places_used() == 2 && park_place_take() && !park_place_take());
  park_places_set_limit(1);                                  /* lowered below what is in use: nothing is taken away, nothing new is given */
  CHECK(!park_place_take() && park_places_used() == 3);
  park_place_give();
  park_place_give();
  CHECK(!park_place_take() && park_places_used() == 1);      /* (as many as the limit) */
  park_place_give();
  CHECK(park_place_take() && !park_place_take());
  park_places_set_limit(4);                                  /* raised: room at once */
  CHECK(park_place_take() && park_place_take() && park_place_take() && !park_place_take() && park_places_used() == 4);
  for (int i = 0; i < 4; i++) park_place_give();
  park_place_give();                                         /* given back twice: no credit */
  park_place_give();
  CHECK(park_places_used() == 0);
  park_places_set_limit(2);
  CHECK(park_place_take() && park_place_take() && !park_place_take());
  park_place_give();
  park_place_give();
  park_places_set_limit(0);                                  /* (fetch-concurrency is at least 2 in the server; 0 here means no place at all) */
  CHECK(!park_place_take());
  park_places_set_limit(1u << 31);                           /* (a limit that does not fit is capped, not negative) */
  CHECK(park_place_take());
  park_place_give();
  park_places_set_limit(INT32_MAX);
  CHECK(park_places_used() == 0);
  /* park_place_avail(): is a place free (nothing is taken) */
  park_places_set_limit(2);
  CHECK(park_place_avail() && park_place_take() && park_place_avail() && park_place_take() && !park_place_avail() && park_places_used() == 2);
  park_place_give();
  CHECK(park_place_avail() && park_places_used() == 1);
  park_place_give();
  park_places_set_limit(1);
  CHECK(park_place_take() && !park_place_avail());
  park_place_give();
  park_places_set_limit(INT32_MAX);
}

/* the bucket: the fill by time, the burst, the half-full rule for the background work, a token given back, the wrap of the 32-bit clock, a clock that is a little behind */
static void test_rate(void) {
  printf("[admission gate: the fetch-rate bucket]\n");
  park_rate_set(0);
  CHECK(park_rate_take(5000, false) && park_rate_take(5000, true) && park_rate_check(5000, true) && park_rate_level(5000) == 0);   /* (no rate: no limit) */
  /* 0.7 P-A: with no rate (the default) a take is one load and returns: the word of the bucket is never written (no compare-and-swap on the query path), however many take */
  park_rate_reset();
  bool all_ok = true;
  for (int i = 0; i < 100000; i++) all_ok = park_rate_take(7000 + i, i % 2 == 0) && all_ok;
  CHECK(all_ok);
  park_rate_give();
  park_rate_set(10);                                                     /* no reset: a bucket that was never used is full */
  CHECK(park_rate_level(9000) == 10000);
  park_rate_reset();
  const int64_t t = 1000000;

  CHECK(park_rate_level(t) == 10000);                                    /* a new bucket is full: one second of the rate */
  for (int i = 0; i < 10; i++) CHECK(park_rate_take(t, false));
  CHECK(!park_rate_take(t, false) && park_rate_level(t) == 0);
  CHECK(!park_rate_take(t + 99, false) && park_rate_level(t + 99) == 990);   /* (a refusal writes nothing: the time still counts from t) */
  CHECK(park_rate_take(t + 100, false) && !park_rate_take(t + 100, false));  /* 10 per second: one token per 100 ms */
  CHECK(park_rate_level(t + 100 + 5000) == 10000);                       /* the burst is one second of the rate, however long it was idle */
  /* a token that was not used goes back (a read that was not made), up to the burst */
  park_rate_reset();
  CHECK(park_rate_take(t, false) && park_rate_level(t) == 9000);
  park_rate_give();
  CHECK(park_rate_level(t) == 10000);
  park_rate_give();
  park_rate_give();
  CHECK(park_rate_level(t) == 10000);
  /* half: the queries come first.  At least half full (and a whole token) for the warm-up, the summaries, the background requests */
  park_rate_set(100);
  park_rate_reset();
  for (int i = 0; i < 51; i++) CHECK(park_rate_take(t, false));          /* 49 tokens left of 100 */
  CHECK(!park_rate_check(t, true) && !park_rate_take(t, true));
  CHECK(park_rate_check(t, false) && park_rate_take(t, false));
  park_rate_give();
  park_rate_give();                                                      /* 50: half */
  CHECK(park_rate_check(t, true) && park_rate_take(t, true));
  park_rate_set(1);                                                      /* a rate of 1: half a token is not enough, one is: the rule is "a whole token" */
  park_rate_reset();
  CHECK(park_rate_take(t, true) && !park_rate_take(t, true) && !park_rate_take(t, false));
  /* the rate drops: the bucket cannot hold more than the new burst */
  park_rate_set(100);
  park_rate_reset();
  CHECK(park_rate_take(t, false));
  park_rate_set(10);
  CHECK(park_rate_level(t) == 10000);
  /* the low 32 bits of the clock wrap (after 49 days of uptime); a clock read a few ms before another thread's time is not a huge jump */
  park_rate_set(1000);
  park_rate_reset();
  const int64_t w0 = 0xFFFFFF00LL;
  for (int i = 0; i < 1000; i++) CHECK(park_rate_take(w0, false));
  CHECK(!park_rate_take(w0, false));
  CHECK(!park_rate_take(w0 - 5, false) && park_rate_level(w0 - 5) == 0);   /* (5 ms behind the stamp: nothing has passed) */
  const int64_t w1 = 0x100000000LL + 0x40;                               /* 0x140 = 320 ms later, across the wrap */
  CHECK(park_rate_level(w1) == 320000);
  for (int i = 0; i < 320; i++) CHECK(park_rate_take(w1, false));
  CHECK(!park_rate_take(w1, false));
  /* (B2 L1) a caller whose clock is seconds behind the stamp (it read the clock, lost the CPU, and another thread wrote a later time): nothing has passed for it.  The bucket
   * does not refill (it did when the lag was over 256 ms: the difference wrapped to about 2^32 ms) and the stamp does not move back */
  park_rate_set(10);
  park_rate_reset();
  for (int i = 0; i < 5; i++) CHECK(park_rate_take(t, false));           /* 5 left of 10, stamp t */
  CHECK(park_rate_level(t - 1500) == 5000 && park_rate_level(t - 2000) == 5000 && park_rate_level(t - 600000) == 5000);
  CHECK(park_rate_check(t - 1500, false) && park_rate_take(t - 1500, false) && park_rate_level(t) == 4000);      /* (a take from the past: 4, not 9) */
  CHECK(park_rate_level(t + 100) == 5000);                               /* (the stamp is still t: 100 ms at 10 a second is one token) */
  for (int i = 0; i < 4; i++) CHECK(park_rate_take(t, false));
  CHECK(!park_rate_take(t - 2000, false) && !park_rate_take(t, false));  /* (empty: the past does not fill it) */
  /* a stamp that is old, not ahead: idle for 25 days (the 32 bits of the clock have gone round past the half), the bucket is full again */
  CHECK(park_rate_level(t + 0x80000005LL) == 10000 && park_rate_take(t + 0x80000005LL, false));
  park_rate_set(0);
  park_rate_reset();
}

#define GTH 8
static _Atomic uint64_t g_gt_ok;
static void *rate_taker(void *arg) {
  (void)arg;
  for (int i = 0; i < 400; i++)
    if (park_rate_take(2000000, false)) atomic_fetch_add(&g_gt_ok, 1);
  return NULL;
}

static _Atomic int g_held, g_held_max, g_held_bad;
static _Atomic uint64_t g_pl_ok, g_pl_no;
#define PL_LIMIT 5
static void *place_user(void *arg) {
  (void)arg;
  for (int i = 0; i < 40000; i++) {
    if (park_place_take()) {
      int c = atomic_fetch_add(&g_held, 1) + 1;                          /* (the holders that this thread knows of: it must never be more than the limit) */
      if (c > PL_LIMIT) atomic_fetch_add(&g_held_bad, 1);
      int m = atomic_load(&g_held_max);
      while (c > m && !atomic_compare_exchange_weak(&g_held_max, &m, c)) {}
      atomic_fetch_add(&g_pl_ok, 1);
      if (i % 64 == 0) usleep(1);
      atomic_fetch_sub(&g_held, 1);
      park_place_give();
    } else {
      atomic_fetch_add(&g_pl_no, 1);
    }
  }
  return NULL;
}

/* the stress case: eight threads take and give places (never more holders than the limit, none lost) and take tokens from one bucket (exactly the burst) */
static void test_gate_stress(void) {
  printf("[admission gate: concurrent claims]\n");
  pthread_t th[GTH];
  park_places_set_limit(PL_LIMIT);
  for (int i = 0; i < GTH; i++) pthread_create(&th[i], NULL, place_user, NULL);
  for (int i = 0; i < GTH; i++) pthread_join(th[i], NULL);
  printf("  %llu places taken, %llu refused, at most %d held at once\n", (unsigned long long)atomic_load(&g_pl_ok), (unsigned long long)atomic_load(&g_pl_no), atomic_load(&g_held_max));
  CHECK(atomic_load(&g_held_bad) == 0 && atomic_load(&g_held_max) <= PL_LIMIT && atomic_load(&g_held_max) >= 2);
  CHECK(atomic_load(&g_pl_ok) > 0);        /* (refusals depend on the scheduling: a slow, instrumented build may see none; g_held_max shows the contention) */
  CHECK(park_places_used() == 0 && atomic_load(&g_held) == 0);
  park_places_set_limit(INT32_MAX);
  /* 1000 tokens in the bucket, no time passes: eight threads that try 400 times each get exactly 1000 */
  park_rate_set(1000);
  park_rate_reset();
  atomic_store(&g_gt_ok, 0);
  for (int i = 0; i < GTH; i++) pthread_create(&th[i], NULL, rate_taker, NULL);
  for (int i = 0; i < GTH; i++) pthread_join(th[i], NULL);
  CHECK(atomic_load(&g_gt_ok) == 1000);
  park_rate_set(0);
  park_rate_reset();
}

/* the claim bit travels with the request: a request of a worker comes out with claimed set, the plain priority and its ring; a request of a thread that is not a worker has none */
static void test_claim_ring(void) {
  printf("[admission gate: the claim on the request]\n");
  park_fetch_req_t q;
  park_register_worker(2, -1);
  while (park_fetch_next(&q)) {}
  CHECK(park_fetch_request(2, "v1", "c.test.", KDB_FETCH_PRIO_QUERY | PARK_PRIO_CLAIMED, KDB_FETCH_FULL));
  CHECK(park_fetch_request(2, "v1", "u.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(park_fetch_request_any("v1", "x.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_FULL));
  int seen = 0;
  while (park_fetch_next(&q)) {
    if (strcmp(q.zone, "c.test.") == 0) seen += (q.claimed && q.prio == KDB_FETCH_PRIO_QUERY && q.worker == 2 && q.mode == KDB_FETCH_FULL) ? 1 : 100;
    else if (strcmp(q.zone, "u.test.") == 0) seen += (!q.claimed && q.prio == KDB_FETCH_PRIO_QUERY && q.worker == 2) ? 2 : 100;
    else if (strcmp(q.zone, "x.test.") == 0) seen += (!q.claimed && q.prio == KDB_FETCH_PRIO_BACKGROUND && q.worker == -1) ? 4 : 100;
    else seen += 1000;
  }
  CHECK(seen == 7);
  /* the raw ring keeps the bit, park_fetch_next() takes it off */
  CHECK(park_fetch_request(2, "v1", "c.test.", KDB_FETCH_PRIO_WARM | PARK_PRIO_CLAIMED, KDB_FETCH_FULL));
  CHECK(park_fetch_pop(park_fetch_ring(2), &q) && q.prio == (KDB_FETCH_PRIO_WARM | PARK_PRIO_CLAIMED));
  /* a claim that was not used: the mark goes, and nothing else is touched (a worker holds neither a place nor a token any more: 0.7 P-B) */
  park_places_set_limit(2);
  park_rate_set(10);
  park_rate_reset();
  uint64_t ck = park_claim_key("v1", "c.test.");
  CHECK(park_claim_mark(ck) && park_claim_held(ck));
  park_claim_release("v1", "c.test.");
  CHECK(!park_claim_held(ck) && park_places_used() == 0 && park_rate_level(1000) == 10000);
  park_places_set_limit(INT32_MAX);
  park_rate_set(0);
  park_rate_reset();
  park_unregister_worker(2);
}

#ifdef __FreeBSD__
static int kq_events(int kq) {
  struct kevent ev[4];
  struct timespec z = { 0, 0 };
  return kevent(kq, NULL, 0, ev, 4, &z);
}
static int kq_make(unsigned ident) {
  int kq = kqueue();
  struct kevent ev;
  EV_SET(&ev, ident, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  if (kq >= 0 && kevent(kq, &ev, 1, NULL, 0, NULL) != 0) {
    close(kq);
    return -1;
  }
  return kq;
}

/* the keys go into the ring at once; the trigger comes with park_wake_flush(), once per worker; one worker's key reaches that worker alone */
static void test_wake_queue(void) {
  printf("[wake: one worker, and one trigger per worker]\n");
  int kq6 = kq_make(PARK_WAKE_IDENT), kq7 = kq_make(PARK_WAKE_IDENT);
  CHECK(kq6 >= 0 && kq7 >= 0);
  park_register_worker(6, kq6);
  park_register_worker(7, kq7);
  park_key_t k;
  while (park_wake_pop(park_wake_ring(6), &k)) {}
  while (park_wake_pop(park_wake_ring(7), &k)) {}
  park_wake_flush();
  (void)kq_events(kq6);
  (void)kq_events(kq7);
  park_wake_queue_one(6, "v1", "a.test.", false);
  park_wake_queue_one(6, "v1", "b.test.", true);
  park_wake_queue_one(-1, "v1", "none.test.", true);                   /* a thread that is not a worker: nobody waits */
  park_wake_queue_one(PARK_MAX_WORKERS + 1, "v1", "none.test.", true);
  park_wake_queue_one(40, "v1", "none.test.", true);                   /* (not registered) */
  CHECK(kq_events(kq6) == 0 && kq_events(kq7) == 0);                   /* the keys are in the ring, nobody was triggered yet */
  CHECK(park_wake_pending(park_wake_ring(6)) && !park_wake_pending(park_wake_ring(7)));
  park_wake_flush();
  CHECK(kq_events(kq6) == 1 && kq_events(kq7) == 0);                   /* worker 6 once (for two keys), worker 7 not at all */
  CHECK(park_wake_pop(park_wake_ring(6), &k) && park_key_is(&k, "v1", "a.test.") && !k.failed);
  CHECK(park_wake_pop(park_wake_ring(6), &k) && park_key_is(&k, "v1", "b.test.") && k.failed);
  CHECK(!park_wake_pop(park_wake_ring(6), &k) && !park_wake_pop(park_wake_ring(7), &k));
  park_wake_flush();                                                   /* nothing queued since: no trigger */
  CHECK(kq_events(kq6) == 0 && kq_events(kq7) == 0);
  park_wake_queue_all("v1", "c.test.", false);
  CHECK(kq_events(kq6) == 0 && kq_events(kq7) == 0);
  park_wake_flush();
  CHECK(kq_events(kq6) == 1 && kq_events(kq7) == 1);
  CHECK(park_wake_pop(park_wake_ring(6), &k) && park_key_is(&k, "v1", "c.test.") && park_wake_pop(park_wake_ring(7), &k) && park_key_is(&k, "v1", "c.test."));
  park_wake_broadcast("v1", "d.test.", false);                         /* the old call: key and trigger at once */
  CHECK(kq_events(kq6) == 1 && kq_events(kq7) == 1);
  CHECK(park_wake_pop(park_wake_ring(6), &k) && park_wake_pop(park_wake_ring(7), &k));
  park_unregister_worker(7);
  park_wake_queue_one(7, "v1", "e.test.", false);                      /* gone: no key, no trigger */
  park_wake_flush();
  CHECK(!park_wake_pop(park_wake_ring(7), &k) && kq_events(kq7) == 0);
  park_unregister_worker(6);
  close(kq6);
  close(kq7);
}

/* the sleep protocol: a worker triggers only while the ingest thread may be asleep */
static void test_sleep_protocol(void) {
  printf("[sleep protocol: a trigger only when the ingest thread may be asleep]\n");
  int ikq = kq_make(PARK_FETCH_IDENT);
  CHECK(ikq >= 0);
  park_fetch_set_notify(ikq);
  park_register_worker(6, -1);
  park_fetch_req_t q;
  while (park_fetch_next(&q)) {}
  CHECK(!park_fetch_pending());
  CHECK(park_fetch_request(6, "v1", "s1.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(kq_events(ikq) == 0);                                          /* the thread is awake: no system call for it */
  CHECK(park_fetch_pending() && park_fetch_sleep_prepare());           /* a request is there: it must not sleep, and it is not marked asleep */
  CHECK(park_fetch_request(6, "v1", "s2.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL) && kq_events(ikq) == 0);
  while (park_fetch_next(&q)) {}
  CHECK(!park_fetch_pending() && !park_fetch_sleep_prepare());         /* nothing: it sleeps, and says so */
  CHECK(park_fetch_request(6, "v1", "s3.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(kq_events(ikq) == 1);                                          /* ... so a request wakes it */
  park_fetch_sleep_done();
  CHECK(park_fetch_request(6, "v1", "s4.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL) && kq_events(ikq) == 0);
  while (park_fetch_next(&q)) {}
  /* a slot of a transfer thread (and park_bg_fetch(), which uses one) follows the same rule */
  CHECK(!park_fetch_sleep_prepare());
  CHECK(park_fetch_request_any("v1", "x1.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL) && kq_events(ikq) == 1);
  park_fetch_sleep_done();
  CHECK(park_fetch_request_any("v1", "x2.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL) && kq_events(ikq) == 0);
  CHECK(park_fetch_pending() && park_fetch_sleep_prepare());           /* (a slot that is ready is a request too) */
  while (park_fetch_next(&q)) {}
  CHECK(!park_fetch_pending());
  park_fetch_sleep_done();
  park_unregister_worker(6);
  park_fetch_set_notify(-1);
  close(ikq);
}

/* the race: producers push requests while the ingest side goes to sleep.  The consumer waits for a trigger with a timeout, and finds a request pending after a timeout
 * without the trigger having come: that is a lost wake-up.  (Without the fences of the protocol this shows up in the first seconds.) */
#define SP_PROD 3
#define SP_N 6000
static int g_sp_kq;
static _Atomic uint64_t g_sp_lost, g_sp_consumed, g_sp_sleeps;
static void *sp_producer(void *arg) {
  int w = 10 + (int)(intptr_t)arg;
  unsigned seed = (unsigned)w * 2654435761u;
  char zn[32];
  for (int i = 0; i < SP_N; i++) {
    snprintf(zn, sizeof(zn), "p%d-%d.test.", w, i);
    while (!park_fetch_request(w, "v1", zn, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL)) usleep(50);
    seed = seed * 1103515245u + 12345u;
    if ((seed >> 16) % 5 == 0) usleep((seed >> 8) % 300);             /* (gaps: the consumer runs dry and goes to sleep) */
  }
  return NULL;
}
static void test_sleep_race(void) {
  printf("[sleep protocol: producers against a consumer that goes to sleep]\n");
  g_sp_kq = kq_make(PARK_FETCH_IDENT);
  CHECK(g_sp_kq >= 0);
  park_fetch_set_notify(g_sp_kq);
  pthread_t th[SP_PROD];
  for (int i = 0; i < SP_PROD; i++) park_register_worker(10 + i, -1);
  atomic_store(&g_sp_lost, 0);
  atomic_store(&g_sp_consumed, 0);
  atomic_store(&g_sp_sleeps, 0);
  for (long i = 0; i < SP_PROD; i++) pthread_create(&th[i], NULL, sp_producer, (void *)(intptr_t)i);
  park_fetch_req_t q;
  const uint64_t total = (uint64_t)SP_PROD * SP_N;
  while (atomic_load(&g_sp_consumed) < total) {
    while (park_fetch_next(&q)) atomic_fetch_add(&g_sp_consumed, 1);
    if (atomic_load(&g_sp_consumed) >= total) break;
    if (park_fetch_sleep_prepare()) continue;
    struct kevent ev;
    struct timespec ts = { 0, 300 * 1000000L };
    atomic_fetch_add(&g_sp_sleeps, 1);
    int n = kevent(g_sp_kq, NULL, 0, &ev, 1, &ts);
    park_fetch_sleep_done();
    if (n == 0 && park_fetch_pending()) {                              /* the time ran out with a request waiting: was a trigger on its way? */
      usleep(20000);
      if (kq_events(g_sp_kq) == 0) atomic_fetch_add(&g_sp_lost, 1);
    }
  }
  for (int i = 0; i < SP_PROD; i++) pthread_join(th[i], NULL);
  printf("  %llu requests, the consumer slept %llu times, %llu lost wake-ups\n", (unsigned long long)atomic_load(&g_sp_consumed), (unsigned long long)atomic_load(&g_sp_sleeps),
         (unsigned long long)atomic_load(&g_sp_lost));
  CHECK(atomic_load(&g_sp_consumed) == total && atomic_load(&g_sp_lost) == 0 && atomic_load(&g_sp_sleeps) > 10);
  for (int i = 0; i < SP_PROD; i++) park_unregister_worker(10 + i);
  park_fetch_set_notify(-1);
  close(g_sp_kq);
}
#endif
/* (B2 M1) the claim marks: one worker holds the claim for a zone, the others find it; a view is part of the key; a mark is cleared by the key; a window with no room, two
 * marks for one zone, and the threads that race for one zone: exactly one wins */
static _Atomic int g_cl_won;
static _Atomic bool g_cl_go;
static void *claim_racer(void *arg) {
  (void)arg;
  while (!atomic_load(&g_cl_go)) {}
  if (park_claim_mark(park_claim_key("v1", "race.test."))) atomic_fetch_add(&g_cl_won, 1);
  return NULL;
}

static void test_claims(void) {
  printf("[admission gate: the claim marks of a zone]\n");
  uint64_t a = park_claim_key("v1", "a.test."), b = park_claim_key("v2", "a.test."), c = park_claim_key("v1", "b.test.");
  CHECK(a != 0 && b != 0 && c != 0 && a != b && a != c);
  CHECK(a == park_claim_key("v1", "A.TEST."));                           /* (the zone's case does not matter: the directory's name and the request's are one) */
  CHECK(!park_claim_held(a) && !park_claim_held(b));
  CHECK(park_claim_mark(a) && park_claim_held(a) && !park_claim_held(b) && !park_claim_held(c));
  CHECK(!park_claim_mark(a));                                            /* (marked already: the second worker does not hold the claim) */
  CHECK(park_claim_mark(b) && park_claim_mark(c) && park_claim_held(b) && park_claim_held(c));
  park_claim_clear(a);
  CHECK(!park_claim_held(a) && park_claim_held(b) && park_claim_held(c));
  park_claim_clear(a);                                                   /* (clearing what is not marked does nothing) */
  CHECK(park_claim_mark(a) && !park_claim_mark(a));
  park_claim_clear(a);
  park_claim_clear(b);
  park_claim_clear(c);
  CHECK(!park_claim_held(a) && !park_claim_held(b) && !park_claim_held(c));
  /* the release of a claim that was not used: the mark goes, a place and a token that others hold are not touched (a worker holds neither: 0.7 P-B) */
  park_places_set_limit(2);
  park_rate_set(10);
  park_rate_reset();
  CHECK(park_place_take() && park_rate_take(1000, false) && park_claim_mark(a) && park_places_used() == 1 && park_rate_level(1000) == 9000);
  park_claim_release("v1", "a.test.");
  CHECK(park_places_used() == 1 && park_rate_level(1000) == 9000 && !park_claim_held(a));
  park_place_give();
  park_rate_give();
  park_places_set_limit(INT32_MAX);
  park_rate_set(0);
  park_rate_reset();
  /* no room: the slots a key may use (a window of 8) are all taken by other zones: the claim stands without a mark (true), the zone cannot be found held, and the clear finds nothing */
  {
    enum { N = 4096 };
    static uint64_t keys[N];
    int used = 0, nk = 0;
    for (; nk < N && used < 600; nk++) {
      char z[32];
      snprintf(z, sizeof(z), "fill%d.test.", nk);
      keys[nk] = park_claim_key("v1", z);
      if (park_claim_mark(keys[nk])) used++;
    }
    /* 600 marks in 1024 slots: some window is full; find a zone whose mark was not made although it was not held */
    int nomark = 0;
    for (int i = 0; i < nk; i++) {
      if (!park_claim_held(keys[i])) {
        CHECK(park_claim_mark(keys[i]));                                 /* (true: the claim is taken, no matter that there was no room for the mark) */
        if (!park_claim_held(keys[i])) nomark++;
        park_claim_clear(keys[i]);                                       /* (harmless) */
      }
    }
    for (int i = 0; i < nk; i++) park_claim_clear(keys[i]);
    for (int i = 0; i < nk; i++) CHECK(!park_claim_held(keys[i]));
    printf("  %d marks set, %d claims without room for a mark\n", used, nomark);
  }
  /* sixteen threads against one zone: one holds the claim, and when it is cleared one more can */
  pthread_t th[16];
  atomic_store(&g_cl_won, 0);
  atomic_store(&g_cl_go, false);
  for (int i = 0; i < 16; i++) pthread_create(&th[i], NULL, claim_racer, NULL);
  atomic_store(&g_cl_go, true);
  for (int i = 0; i < 16; i++) pthread_join(th[i], NULL);
  CHECK(atomic_load(&g_cl_won) == 1 && park_claim_held(park_claim_key("v1", "race.test.")));
  park_claim_clear(park_claim_key("v1", "race.test."));
  CHECK(!park_claim_held(park_claim_key("v1", "race.test.")) && park_claim_mark(park_claim_key("v1", "race.test.")));
  park_claim_clear(park_claim_key("v1", "race.test."));
}

/* ------------------------------------------------------------------ 0.7 store: the park table of a worker is indexed (hash by zone, wheel of deadlines, done list), O(1) per operation */
static double mono_s(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void test_indexed_table(void) {
  printf("[park table: hash by zone, wheel of deadlines, done list]\n");
  enum { N = 16384 };
  park_table_t t;
  CHECK(park_init(&t, N));
  udp_ipc_t ipc = mk_ipc(3);
  uint8_t pay[60];
  memset(pay, 7, sizeof(pay));
  char zn[40];
  /* a full table of 16384 queries, 8192 zones, two queries each: every operation on a zone is a step in its own chain, not a walk of the table (a scan of 16384 entries of 4.4 KB for each of
   * the 32768 calls below took tens of seconds) */
  double t0 = mono_s();
  for (int i = 0; i < N; i++) {
    snprintf(zn, sizeof(zn), "z%d.test.", i / 2);
    CHECK(park_udp(&t, 1000, 1500, "v0", zn, 3, &ipc, pay, sizeof(pay)) >= 0);
  }
  CHECK(t.nwait == N && t.nfree == 0 && park_udp(&t, 1000, 1500, "v0", "over.test.", 3, &ipc, pay, 10) == -1);
  for (int i = 0; i < N / 2; i++) {
    snprintf(zn, sizeof(zn), "z%d.test.", i);
    CHECK(park_has_wait(&t, "v0", zn) && !park_has_wait(&t, "v1", zn));
  }
  for (int i = 0; i < N / 2; i += 2) {                                       /* (every other zone: the two queries of each) */
    snprintf(zn, sizeof(zn), "z%d.test.", i);
    CHECK(park_wake(&t, "v0", zn) == 2);
  }
  CHECK(t.nready == N / 2 && t.nwait == N / 2);
  uint32_t served = 0;
  park_entry_t *d;
  while ((d = park_next_done(&t))) {
    CHECK(d->state == PARK_READY && strcmp(park_entry_view(d), "v0") == 0 && park_entry_req(d)[59] == 7 && park_entry_ipc(d)->sock_fd_idx == 3);
    park_release(&t, d);
    served++;
  }
  CHECK(served == N / 2 && t.nfree == N / 2);
  CHECK(park_expire(&t, 1800) == N / 2 && t.nwait == 0 && t.nready == N / 2);                 /* (the rest run out of time, in one pass over the wheel) */
  while ((d = park_next_done(&t))) park_release(&t, d);
  CHECK(t.nfree == N && t.nready == 0);
  const double took = mono_s() - t0;
  printf("  %d queries parked, asked for, woken and timed out in %.3f s\n", N, took);
  CHECK(took < 3.0);
  park_free(&t);

  /* the longest park-timeout (60 s) is held to the answer budget (0.7 #402: 800 ms from the park; b21495d: 60 s); a wheel slot is a millisecond */
  CHECK(park_init(&t, 8));
  CHECK(park_udp(&t, 1000, 60000, "v0", "far.test.", 3, &ipc, pay, 20) >= 0 && park_udp(&t, 1000, 10, "v0", "near.test.", 3, &ipc, pay, 20) >= 0);
  CHECK(park_next_deadline_ms(&t, 1000) == 10 && park_expire(&t, 1009) == 0 && park_expire(&t, 1010) == 1);
  CHECK(park_next_deadline_ms(&t, 1010) == PARK_ANSWER_BUDGET_MS - 10 && park_expire(&t, 1000 + PARK_ANSWER_BUDGET_MS - 1) == 0 && t.nwait == 1);
  CHECK(park_expire(&t, 1000 + PARK_ANSWER_BUDGET_MS) == 1 && t.nwait == 0);
  CHECK(park_expire(&t, 1000 + PARK_ANSWER_BUDGET_MS + 3 * 65536) == 0);     /* (a gap longer than the wheel: every slot is looked at once) */
  while ((d = park_next_done(&t))) park_release(&t, d);
  /* a query that is parked after a long time with nothing parked starts the wheel at its own tick */
  CHECK(park_udp(&t, 1000000, 5, "v0", "late.test.", 3, &ipc, pay, 20) >= 0 && park_next_deadline_ms(&t, 1000000) == 5 && park_expire(&t, 1000005) == 1);
  while ((d = park_next_done(&t))) park_release(&t, d);
  park_free(&t);

  /* the payload blocks: a request of the usual size takes a block of 256 bytes, a long one the long block, of which there is one for eight entries (at least 16: here all eight) */
  CHECK(park_init(&t, 64));
  uint8_t big[PARK_UDP_MAX];
  memset(big, 1, sizeof(big));
  int nbig = 0;
  for (int i = 0; i < 20; i++) {
    snprintf(zn, sizeof(zn), "b%d.test.", i);
    if (park_udp(&t, 0, 1500, "v0", zn, 3, &ipc, big, sizeof(big)) >= 0) nbig++;
  }
  CHECK(nbig == 16 && t.n_full == 4 && t.nfree == 64 - 16);                  /* (the table has room: the long blocks are what ran out) */
  CHECK(park_udp(&t, 0, 1500, "v0", "small.test.", 3, &ipc, pay, 60) >= 0);  /* (the usual request still parks) */
  park_free(&t);
  /* the names themselves: the longest zone and view that fit, with a request after them */
  CHECK(park_init(&t, 4));
  char lz[PARK_ZONE_MAX + 1], lv[PARK_VIEW_MAX + 1];
  memset(lz, 'z', PARK_ZONE_MAX);
  lz[PARK_ZONE_MAX] = '\0';
  memset(lv, 'v', PARK_VIEW_MAX);
  lv[PARK_VIEW_MAX] = '\0';
  int32_t li = park_udp(&t, 0, 1500, lv, lz, 3, &ipc, big, PARK_UDP_MAX);
  CHECK(li >= 0 && strcmp(park_entry_zone(&t.e[li]), lz) == 0 && strcmp(park_entry_view(&t.e[li]), lv) == 0 && park_entry_req(&t.e[li])[PARK_UDP_MAX - 1] == 1 && park_has_wait(&t, lv, lz));
  park_free(&t);
}

/* a request that a full ring refused: the entry stays parked, is asked for again in order, and the marks it holds are not lost with it */
static void test_pending(void) {
  printf("[park table: requests that are made again]\n");
  park_table_t t;
  CHECK(park_init(&t, 8));
  udp_ipc_t ipc = mk_ipc(1);
  uint8_t pay[20] = { 0 };
  int32_t a = park_udp(&t, 0, 1500, "v0", "p1.test.", 3, &ipc, pay, 20), b = park_udp(&t, 0, 1500, "v0", "p2.test.", 3, &ipc, pay, 20), c = park_udp(&t, 0, 1500, "v0", "p1.test.", 3, &ipc, pay, 20);
  CHECK(a >= 0 && b >= 0 && c >= 0 && park_pending_head(&t) == NULL && t.nunsent == 0);
  park_pending_set(&t, &t.e[a], PARK_PEND_FETCH, 0, KDB_FETCH_PRIO_QUERY);
  park_pending_set(&t, &t.e[b], PARK_PEND_ATTACH_NAME, 0, 0);
  CHECK(t.nunsent == 2 && park_pending_head(&t) == &t.e[a]);
  park_pending_set(&t, &t.e[a], PARK_PEND_FETCH, 0, KDB_FETCH_PRIO_QUERY);   /* (again: it keeps its place) */
  CHECK(t.nunsent == 2 && park_pending_head(&t) == &t.e[a]);
  park_pending_done(&t, &t.e[a]);
  CHECK(t.nunsent == 1 && park_pending_head(&t) == &t.e[b] && t.e[a].pend == PARK_PEND_NONE);
  /* an entry that is woken leaves the list (its request is not made for a zone that is there) */
  CHECK(park_wake(&t, "v0", "p2.test.") == 1 && t.nunsent == 0 && park_pending_head(&t) == NULL);
  park_entry_t *d;
  while ((d = park_next_done(&t))) park_release(&t, d);
  /* a pending fetch request that held the claim mark of its zone: another query of the zone takes the request over when the entry is dropped, and the mark goes with the last one */
  const uint64_t key = park_claim_key("v0", "p1.test.");
  CHECK(park_claim_mark(key));
  park_pending_set(&t, &t.e[a], PARK_PEND_FETCH, 0, (uint8_t)(KDB_FETCH_PRIO_QUERY | PARK_PRIO_CLAIMED));
  park_release(&t, &t.e[a]);
  CHECK(t.e[c].pend == PARK_PEND_FETCH && (t.e[c].prio & PARK_PRIO_CLAIMED) && t.nunsent == 1 && park_claim_held(key) && park_pending_head(&t) == &t.e[c]);
  park_release(&t, &t.e[c]);
  CHECK(t.nunsent == 0 && !park_claim_held(key) && t.nwait == 0 && t.nfree == 8);
  /* a pending attach request: the worker's bit leaves the claim of the zone with the last query, and the claim with the last bit */
  CHECK(park_att_claim(3, 777, 2) == 1);
  int32_t e1 = park_udp(&t, 0, 1500, "v0", "p3.test.", 3, &ipc, pay, 20);
  park_pending_set(&t, &t.e[e1], PARK_PEND_ATTACH_ZID, ((uint64_t)3 << 32) | 777, 2);
  park_release(&t, &t.e[e1]);
  CHECK(park_att_take(3, 777) == PARK_ATT_ALL);                                  /* (nothing was left to take: the claim was gone) */
  park_free(&t);
}

/* the attach ring: 8 bytes a request, PARK_ATTACH_RING of them, a full ring says so; the store threads take requests without a lock, each one exactly once */
#define ATC 4
#define ATN 20000
static _Atomic uint32_t g_at_seen[ATN];
static _Atomic bool g_at_stop;
static void *at_consumer(void *arg) {
  (void)arg;
  park_attach_req_t q;
  while (!atomic_load(&g_at_stop)) {
    if (park_attach_next(&q)) {
      if (q.by_name || q.sview != 5 || q.zid >= ATN || q.worker != 11) CHECK(false);
      else atomic_fetch_add(&g_at_seen[q.zid], 1);
    } else {
      usleep(50);
    }
  }
  while (park_attach_next(&q)) {
    if (q.zid < ATN) atomic_fetch_add(&g_at_seen[q.zid], 1);
  }
  return NULL;
}

static void test_attach_ring(void) {
  printf("[attach requests: the ring, the claims]\n");
  park_attach_req_t q;
  CHECK(!park_attach_next(&q) && !park_attach_pending());
  for (int i = 0; i < PARK_ATTACH_RING; i++) CHECK(park_attach_zid_at(11, 5, (uint32_t)i, false, 0));      /* (one time for all: a slow (instrumented) fill is not "behind") */
  CHECK(!park_attach_zid(11, 5, 99999) && park_attach_pending());                              /* (full: the caller keeps the query parked and asks again) */
  CHECK(!park_attach_zid(-1, 5, 1) && !park_attach_zid(PARK_MAX_WORKERS, 5, 1));
  for (int i = 0; i < PARK_ATTACH_RING; i++) CHECK(park_attach_next_at(&q, 0) && !q.by_name && q.sview == 5 && q.zid == (uint32_t)i && q.worker == 11);
  CHECK(!park_attach_next(&q) && !park_attach_pending());
  /* by name: the slots of the other threads, 16 of them; a worker's ring and the slots take turns */
  CHECK(park_attach_request_any("v1", "a.test.") && park_attach_request_bg("v1", "b.test.") && !park_attach_request_any("v1", "") && park_attach_pending());
  CHECK(park_attach_next(&q) && q.by_name && strcmp(q.view, "v1") == 0 && strcmp(q.zone, "a.test.") == 0 && q.prio == 0 && q.worker == -1);
  CHECK(park_attach_next(&q) && q.by_name && strcmp(q.zone, "b.test.") == 0 && q.prio == 2);
  CHECK(!park_attach_next(&q));
  /* park_bg_attach(): one request in PARK_BG_MS for a zone, the same rule as park_bg_fetch() */
  park_bg_attach("v1", "bgat.test.");
  park_bg_attach("v1", "bgat.test.");
  CHECK(park_attach_next(&q) && q.by_name && strcmp(q.zone, "bgat.test.") == 0 && q.prio == 2 && !park_attach_next(&q));
  /* one producer, four consumers: every request comes out once */
  pthread_t th[ATC];
  atomic_store(&g_at_stop, false);
  for (int i = 0; i < ATC; i++) pthread_create(&th[i], NULL, at_consumer, NULL);
  for (uint32_t i = 0; i < ATN; i++)
    while (!park_attach_zid(11, 5, i)) usleep(20);
  while (park_attach_pending()) usleep(200);
  atomic_store(&g_at_stop, true);
  for (int i = 0; i < ATC; i++) pthread_join(th[i], NULL);
  int once = 0;
  for (int i = 0; i < ATN; i++) once += atomic_load(&g_at_seen[i]) == 1;
  CHECK(once == ATN);

  /* the claims: the first worker asks (1), the others join (0 when the request is in a ring, 2 when it is not yet); the thread that did the zone takes the claim and every worker that joined */
  CHECK(park_att_claim(2, 100, 0) == 1);
  CHECK(park_att_claim(2, 100, 3) == 2);                                                       /* (the request is not in a ring yet: this worker asks too) */
  park_att_requested(2, 100);
  CHECK(park_att_claim(2, 100, 3) == 0 && park_att_claim(2, 100, 4) == 0);
  CHECK(park_att_claim(2, 101, 0) == 1 && park_att_claim(3, 100, 0) == 1);                    /* (another zone, another view: other claims) */
  uint32_t set = park_att_take(2, 100);
  CHECK(set == ((1u << 0) | (1u << 3) | (1u << 4)));
  CHECK(park_att_take(2, 100) == PARK_ATT_ALL);                                                /* (taken: whoever asks finds none, and a request without one wakes everybody) */
  CHECK(park_att_claim(2, 100, 7) == 1);                                                       /* (a new claim after the take) */
  CHECK(park_att_leave(2, 100, 7) && park_att_take(2, 100) == PARK_ATT_ALL);                  /* (the last worker leaves: the claim goes) */
  CHECK(park_att_claim(2, 101, 5) == 2 && park_att_leave(2, 101, 0) && park_att_take(2, 101) == (1u << 5));
  {                                                                                            /* the read of a claim for a diagnostic: nothing changes */
    uint32_t pset = 99;
    bool preq = true;
    CHECK(!park_att_peek(2, 555, &pset, &preq) && pset == 0 && !preq);
    CHECK(park_att_claim(2, 555, 4) == 1 && park_att_peek(2, 555, &pset, &preq) && pset == (1u << 4) && !preq);
    park_att_requested(2, 555);
    CHECK(park_att_peek(2, 555, &pset, &preq) && preq && park_att_take(2, 555) == (1u << 4) && !park_att_peek(2, 555, &pset, &preq));
  }
  CHECK(park_att_claim(3, 100, 20) == 2 && (park_att_take(3, 100) & 0xFFFF8000u) == 0xFFFF8000u);   /* (workers above 14 share a bit: every worker from 15 up is woken) */
  (void)park_att_take(3, 100);
  /* the zone id 0 of the view 0 is a zone like any other (the claim is the exact zone, never 0) */
  CHECK(park_att_claim(0, 0, 1) == 1 && park_att_claim(0, 0, 2) == 2 && park_att_take(0, 0) == 6u);
}

/* 0.7 review fixes: the claims of the workers from 15 up (they share a bit), and the wakes by which the queries ask for their zones' fetches themselves */
static void test_att_group_and_ask(void) {
  printf("[claims of the workers from 15 up; queries that ask for the fetch themselves]\n");
  /* M1: a worker of the group that leaves must not take the wake of another that still waits (the bit is shared) */
  CHECK(park_att_claim(4, 500, 3) == 1 && park_att_claim(4, 500, 20) == 2 && park_att_claim(4, 500, 21) == 2);
  park_att_requested(4, 500);
  CHECK(park_att_leave(4, 500, 20));
  uint32_t s = park_att_take(4, 500);
  CHECK((s & 0xFFFF8000u) == 0xFFFF8000u && (s & 8u));                            /* (worker 21 is woken, and worker 3) */
  CHECK(park_att_claim(4, 500, 3) == 1 && park_att_claim(4, 500, 20) == 2 && park_att_claim(4, 500, 21) == 2 && park_att_claim(4, 500, 125) == 2);
  CHECK(park_att_leave(4, 500, 20) && park_att_leave(4, 500, 125) && park_att_leave(4, 500, 3));
  s = park_att_take(4, 500);
  CHECK(s == PARK_ATT_ALL);                                                       /* (no request was made: the claim went with its last worker that asked; whoever waits is woken) */
  CHECK(park_att_claim(4, 501, 20) == 1 && park_att_claim(4, 501, 22) == 2);
  park_att_requested(4, 501);
  CHECK(park_att_leave(4, 501, 20) && park_att_leave(4, 501, 3));                 /* (worker 3 never joined: the leave of a worker that is not in the set changes nothing) */
  CHECK(park_att_take(4, 501) == 0xFFFF8000u);                                    /* (the request is in a ring: the claim stays for the take, and wakes the whole group) */
  CHECK(park_att_claim(4, 502, 20) == 1 && park_att_leave(4, 502, 20) && park_att_take(4, 502) == PARK_ATT_ALL);   /* (a claim of the group that nobody asked for goes) */

  /* L2, L3: the keys of the wake ring */
  park_register_worker(12, -1);
  park_register_worker(13, -1);
  park_key_t k;
  while (park_wake_pop(park_wake_ring(12), &k)) {}
  while (park_wake_pop(park_wake_ring(13), &k)) {}
  park_wake_queue_ask("v1", "ask.test.", (1u << 12) | (1u << 13));
  CHECK(park_wake_pop(park_wake_ring(12), &k) && k.ask == 1 && park_key_is(&k, "v1", "ask.test.") && park_wake_pop(park_wake_ring(13), &k) && k.ask == 1);
  park_wake_queue_zid(4, 500, 1u << 12);
  CHECK(park_wake_pop(park_wake_ring(12), &k) && k.ask == 2 && k.key == (((uint64_t)4 << 32) | 500) && !park_wake_pop(park_wake_ring(13), &k));
  park_wake_queue_retry("v1", "ask.test.", 1u << 12, true);
  CHECK(park_wake_pop(park_wake_ring(12), &k) && k.ask == 0 && k.retry);
  park_wake_flush();

  /* the worker's side: the queries of the zone stay parked with the new deadline, and the worker asks from its own ring */
  park_table_t t;
  CHECK(park_init(&t, 16));
  udp_ipc_t ipc = mk_ipc(1);
  uint8_t pay[20] = { 0 };
  const int64_t dl = 600;
  int32_t a = park_udp(&t, 0, 200, "v1", "ask.test.", 3, &ipc, pay, 20), b = park_udp(&t, 0, 200, "v1", "ask.test.", 3, &ipc, pay, 20), c = park_udp(&t, 0, 200, "v1", "other.test.", 3, &ipc, pay, 20);
  CHECK(a >= 0 && b >= 0 && c >= 0);
  park_fetch_req_t q;
  while (park_fetch_next(&q)) {}
  park_mark_attach(&t, a, 1);
  park_entry_attach_zid(&t.e[a], 4, 500);
  park_entry_attach_zid(&t.e[c], 4, 501);
  CHECK(park_ask_fetch_key(&t, 13, park_name_key("v1", "ask.test."), dl) == 2 && t.e[a].deadline_ms == dl && t.e[b].deadline_ms == dl && t.e[a].attach == 0 && t.e[a].azid == 0 && t.e[c].deadline_ms == 200);
  CHECK(park_fetch_next(&q) && strcmp(q.view, "v1") == 0 && strcmp(q.zone, "ask.test.") == 0 && q.worker == 13 && q.prio == KDB_FETCH_PRIO_QUERY && !park_fetch_next(&q));   /* (one request for the zone) */
  CHECK(t.nunsent == 0 && t.e[c].azid == 1);
  /* by the zone id: whatever zone the queries were parked for */
  CHECK(park_ask_fetch_zid(&t, 13, ((uint64_t)4 << 32) | 999, dl) == 0 && !park_fetch_next(&q));                       /* (no query waits for that id) */
  CHECK(park_ask_fetch_zid(&t, 13, ((uint64_t)4 << 32) | 501, dl) == 1 && t.e[c].deadline_ms == dl && t.e[c].azid == 0);
  CHECK(park_fetch_next(&q) && strcmp(q.zone, "other.test.") == 0 && !park_fetch_next(&q));
  /* a ring that is full: the request stays pending on the entry and is made again later (no answer, no SERVFAIL) */
  int32_t d = park_udp(&t, 0, 200, "v1", "full.test.", 3, &ipc, pay, 20);
  CHECK(d >= 0);
  for (int i = 0; i < PARK_FETCH_RING; i++) CHECK(park_fetch_request(13, "v1", "fill.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
  CHECK(park_ask_fetch_key(&t, 13, park_name_key("v1", "full.test."), dl) == 1 && t.e[d].pend == PARK_PEND_FETCH && t.nunsent == 1 && t.e[d].state == PARK_WAIT && t.e[d].deadline_ms == dl);
  while (park_fetch_next(&q)) {}
  /* 0.7 #402: a new deadline is held to the entry's answer budget, 800 ms from its park (b21495d: 5000), and never moves back */
  CHECK(park_retry_key(&t, park_name_key("v1", "ask.test."), 5000) == 2 && t.e[a].deadline_ms == PARK_ANSWER_BUDGET_MS && t.e[b].deadline_ms == PARK_ANSWER_BUDGET_MS);
  CHECK(park_retry_key(&t, park_name_key("v1", "ask.test."), 100) == 2 && t.e[a].deadline_ms == PARK_ANSWER_BUDGET_MS);
  /* a query parked again keeps its first deadline (park_limit()): its limit and deadline go down to it, never up; a later new deadline is held to it */
  const int32_t r = park_udp(&t, 100, 500, "v1", "again.test.", 3, &ipc, pay, 20);
  CHECK(r >= 0 && t.e[r].deadline_ms == 600 && t.e[r].limit_ms == 100 + PARK_ANSWER_BUDGET_MS);
  park_limit(&t, r, 400);
  CHECK(t.e[r].deadline_ms == 400 && t.e[r].limit_ms == 400);
  park_limit(&t, r, 700);
  park_limit(&t, -1, 1); park_limit(&t, 9999, 1);                                         /* (out of range: nothing) */
  CHECK(t.e[r].deadline_ms == 400 && t.e[r].limit_ms == 400);
  CHECK(park_retry_key(&t, park_name_key("v1", "again.test."), 5000) == 1 && t.e[r].deadline_ms == 400);
  CHECK(park_expire(&t, 399) == 0 && park_expire(&t, 400) == 1 && t.e[r].state == PARK_TIMEOUT);
  park_free(&t);
  park_unregister_worker(12);
  park_unregister_worker(13);
}

/* 0.7 fix 7: the worker that attaches a zone itself hands its registration to the store threads through its attach ring: room first, then the request with PARK_ATT_ADOPT */
static void test_attach_adopt(void) {
  printf("[the worker's attach: the room in the ring, the adoption request]\n");
  park_attach_req_t q;
  CHECK(!park_attach_next(&q));
  CHECK(park_attach_room(13) && !park_attach_room(-1) && !park_attach_room(PARK_MAX_WORKERS));
  CHECK(park_attach_adopt(13, 7, 424242));
  CHECK(park_attach_zid(13, 7, 1));
  CHECK(park_attach_next(&q) && q.adopt && !q.by_name && q.sview == 7 && q.zid == 424242 && q.worker == 13);        /* (the flag is not part of the view's id) */
  CHECK(park_attach_next(&q) && !q.adopt && q.sview == 7 && q.zid == 1 && q.worker == 13);
  CHECK(!park_attach_next(&q));
  /* a full ring has no room, and the adoption is refused like any other request; room is back when a request is taken */
  for (int i = 0; i < PARK_ATTACH_RING; i++) CHECK(park_attach_zid(13, 7, (uint32_t)i));
  CHECK(!park_attach_room(13) && !park_attach_adopt(13, 7, 5));
  CHECK(park_attach_next(&q) && park_attach_room(13) && park_attach_adopt(13, 7, 5));
  while (park_attach_next(&q)) {}
  CHECK(!park_attach_pending());
  /* a request by name and a request of the by_name kind never carry the flag */
  CHECK(park_attach_request_any("v1", "adopt.test.") && park_attach_next(&q) && !q.adopt && q.by_name);
}

/* 0.7 attach shed: a request that nobody waits for any more is dropped unread, and the store threads take the newest requests first when they are behind (dns_park.h PARK_ATT_BEHIND_MS) */
#define ASN 30000
static _Atomic uint32_t g_as_seen[ASN];
static _Atomic bool g_as_stop;
static void *as_consumer(void *arg) {
  (void)arg;
  park_attach_req_t q;
  for (;;) {
    const bool stop = atomic_load(&g_as_stop);
    if (park_attach_next_at(&q, 60000)) {                                   /* (every request is a minute old: the store threads are behind, newest first, one take in eight the oldest) */
      if (q.by_name || q.sview != 6 || q.zid >= ASN || q.worker != 16) CHECK(false);
      else atomic_fetch_add(&g_as_seen[q.zid], 1);
    } else if (stop) {
      return NULL;
    } else {
      usleep(50);
    }
  }
}

extern void park_test_turn_newest(void);   /* (dns_park.c, KARIDNS_UNIT_TEST: the next take is not the one in PARK_ATT_FIFO_EVERY that takes the oldest) */

/* 0.7: the hand-off of a cold name (dns_park.h park_cold_ask()): the name goes through the worker's table of names and a word of its attach ring; a store thread reads it back whole; a slot that
 * the worker wrote again since the word was made drops the old word (counted); a joined entry writes its slot without a request, and a pending request that passes to it reads it; a full ring
 * leaves the request to park_cold_push() */
static void test_cold_handoff(void) {
  printf("[cold names: from the worker's table to a store thread]\n");
  park_table_t t;
  CHECK(park_init(&t, 64));
  uint8_t pay[64];
  memset(pay, 0x5A, sizeof(pay));
  udp_ipc_t ipc = mk_ipc(3);
  CHECK(!park_cold_fits(&t, 5, "default", "www.c1.test."));        /* (no worker yet: no table of names) */
  park_set_worker(&t, 13);
  CHECK(park_cold_fits(&t, 5, "default", "www.c1.test.") && park_cold_fits(&t, 0, "default", "www.c1.test.") && park_cold_fits(&t, PARK_COLD_SID_MAX - 1, "default", "www.c1.test."));
  /* re-audit L-3: a view id park_cold_ask() cannot carry is no hand-off here either (the query is looked up again, waiting for the disk, not parked to wait out park-timeout) */
  CHECK(!park_cold_fits(&t, PARK_COLD_SID_MAX, "default", "www.c1.test.") && !park_cold_fits(&t, -1, "default", "www.c1.test.") && !park_cold_fits(&t, 0xFFFF, "default", "www.c1.test."));
  CHECK(!park_cold_fits(&t, 5, "", "www.c1.test.") && !park_cold_fits(&t, 5, "default", ""));
  uint64_t asked0, stale0, asked, stale, shed0_, shed_;
  park_cold_counts(&asked0, &stale0, &shed0_);
  park_attach_req_t q;
  /* one name: the store thread gets the view of the key, the view's id in the store and the name */
  const int32_t a = park_udp(&t, 1000, 1500, "default", "www.c1.test.", 3, &ipc, pay, 40);
  CHECK(a >= 0);
  CHECK(park_cold_ask(&t, a, 5, "default", "www.c1.test.", true) == 1);
  CHECK(park_attach_next(&q) && q.cold && !q.adopt && !q.by_name && q.worker == 13 && q.sview == 5);
  CHECK(strcmp(q.view, "default") == 0 && strcmp(q.zone, "www.c1.test.") == 0);
  CHECK(!park_attach_next(&q));
  /* the longest names fit whole */
  char longz[PARK_ZONE_MAX + 1], longv[PARK_VIEW_MAX + 1];
  memset(longz, 'a', PARK_ZONE_MAX);
  longz[PARK_ZONE_MAX] = 0;
  memset(longv, 'v', PARK_VIEW_MAX);
  longv[PARK_VIEW_MAX] = 0;
  CHECK(park_cold_ask(&t, a, 31, longv, longz, true) == 1);
  CHECK(park_attach_next(&q) && q.cold && q.sview == 31 && strcmp(q.view, longv) == 0 && strcmp(q.zone, longz) == 0);
  /* the slot written again before the store thread came: the old word is dropped and counted, the new one is read */
  CHECK(park_cold_ask(&t, a, 5, "default", "old.test.", true) == 1);
  CHECK(park_cold_ask(&t, a, 5, "default", "new.test.", true) == 1);
  CHECK(park_attach_next(&q) && q.cold && strcmp(q.zone, "new.test.") == 0);
  CHECK(!park_attach_next(&q));
  park_cold_counts(&asked, &stale, &shed_);
  CHECK(asked - asked0 == 4u);
  CHECK(stale - stale0 == 1u);
  /* a joined entry writes its slot only (no word); the word made again for it (park_cold_push(), the pending request that passed to it) reads its name */
  const int32_t b = park_udp(&t, 1000, 1500, "default", "www.c1.test.", 3, &ipc, pay, 40);
  CHECK(b >= 0 && b != a);
  CHECK(park_cold_ask(&t, b, 5, "default", "www.c1.test.", false) == 1);
  CHECK(!park_attach_next(&q));
  CHECK(park_cold_push(&t, b));
  CHECK(park_attach_next(&q) && q.cold && strcmp(q.zone, "www.c1.test.") == 0);
  park_cold_counts(&asked, &stale, &shed_);
  CHECK(asked - asked0 == 4u);                                     /* (the joined entry asked nothing) */
  /* a full ring: the slot holds the name, the request is 0; with room again the push makes it */
  for (int i = 0; i < PARK_ATTACH_RING; i++) CHECK(park_attach_zid_at(13, 6, (uint32_t)i, false, 0));
  CHECK(park_cold_ask(&t, a, 5, "default", "full.test.", true) == 0);
  int left = 0;
  while (park_attach_next_at(&q, 0) && !q.cold) left++;
  CHECK(left == PARK_ATTACH_RING);
  CHECK(park_cold_push(&t, a));
  CHECK(park_attach_next(&q) && q.cold && strcmp(q.zone, "full.test.") == 0);
  CHECK(!park_attach_next(&q) && !park_attach_pending());                      /* (the take that finds nothing moves the tail past the taken slots) */
  /* admission (park_cold_admit()): an empty ring admits; a ring whose oldest request waits at most PARK_ATT_BEHIND_MS admits; an older one does not, and the refusal is counted */
  {
    uint64_t a0, st0, sh0, a1, st1, sh1;
    park_cold_counts(&a0, &st0, &sh0);
    CHECK(park_cold_admit_at(&t, 50000));
    CHECK(park_attach_zid_at(13, 6, 77, false, 50000));
    CHECK(park_cold_admit_at(&t, 50000 + 100));
    CHECK(!park_cold_admit_at(&t, 50000 + PARK_ATT_BEHIND_MS + 100));
    park_cold_counts(&a1, &st1, &sh1);
    CHECK(sh1 == sh0 + 1);
    CHECK(park_attach_next_at(&q, 50000 + 100) && q.zid == 77 && !q.cold);
    CHECK(!park_attach_next_at(&q, 50000 + 100) && park_cold_admit_at(&t, 50000 + 5000));     /* (taken: the ring keeps no promise any more) */
  }
  /* flake 137: a cold request older than PARK_ANSWER_BUDGET_MS has lost its query: it does not make the ring behind (the next request decides); older than PARK_COLD_DEAD_MS a store thread drops it unwalked,
   * counted (store.cold_page.dead); younger, it counts as before.  (A cold word made here directly: only its flags and its time matter until it is walked) */
  {
    uint64_t a0, st0, sh0, a1, st1, sh1;
    const uint64_t d0 = park_cold_dead_count();
    park_cold_counts(&a0, &st0, &sh0);
    CHECK(park_attach_zid_at(13, (uint16_t)(PARK_ATT_COLD | 5), 1, false, 60000));
    CHECK(park_attach_zid_at(13, 6, 78, false, 60000 + 700));
    CHECK(!park_cold_admit_at(&t, 60000 + 400));                                          /* (the cold one, 400 ms: may still have its query) */
    CHECK(!park_cold_admit_at(&t, 60000 + PARK_ANSWER_BUDGET_MS + 100));                   /* (900 ms: lost, but nothing of the ring was taken in time lately: behind, below) */
    CHECK(park_attach_zid_at(13, 6, 79, false, 60000 + 850));
    park_test_turn_newest();
    CHECK(park_attach_next_at(&q, 60000 + 860) && q.zid == 79);                           /* (taken 10 ms after it was made: the store threads keep up with what comes) */
    CHECK(park_cold_admit_at(&t, 60000 + PARK_ANSWER_BUDGET_MS + 100));                    /* (now the lost one is looked past; the next one is 200 ms old) */
    CHECK(!park_cold_admit_at(&t, 60000 + 700 + PARK_ATT_BEHIND_MS + 100));                /* (the live one is behind in its turn) */
    park_cold_counts(&a1, &st1, &sh1);
    CHECK(sh1 == sh0 + 3);
    CHECK(park_attach_next_at(&q, 60000 + PARK_COLD_DEAD_MS + 100) && q.zid == 78 && !q.cold);   /* (1100 ms: the dead one dropped on the way, unread) */
    CHECK(park_cold_dead_count() == d0 + 1);
    CHECK(!park_attach_next_at(&q, 60000 + PARK_COLD_DEAD_MS + 100) && !park_attach_pending());
    /* an adopt is never dead by age (no query made it); it is taken as before */
    CHECK(park_attach_zid_at(13, (uint16_t)(PARK_ATT_COLD | PARK_ATT_ADOPT | 5), 9, false, 61000));
    CHECK(park_attach_next_at(&q, 61000 + 5000) && q.adopt && q.zid == 9);
    CHECK(park_cold_dead_count() == d0 + 1);
  }
  /* review of #427: the scan past dead cold requests (att_ring_behind()) goes on past a hole (a slot a newest-first take or a hand-over left), and a scan that ends among dead ones short of the
   * head says "behind" (a live request after them may be old); only dead ones and no more: not behind */
  {
    const int64_t T = 70000;
    const uint64_t d0 = park_cold_dead_count();
    /* a cold request C1 and a plain A2 made at T; at T+400 the store threads are behind: the newest (A2) is taken (a newest-first take: park_test_turn_newest()), a hole after C1; A3 comes
     * at T+450; A4 made at T+880 is taken at T+890, in time (the lost C1 is looked past below) */
    CHECK(park_attach_zid_at(13, (uint16_t)(PARK_ATT_COLD | 5), 1, false, T) && park_attach_zid_at(13, 6, 2, false, T));
    park_test_turn_newest();
    CHECK(park_attach_next_at(&q, T + 400) && q.zid == 2 && !q.cold);
    CHECK(park_attach_zid_at(13, 6, 3, false, T + 450) && park_attach_zid_at(13, 6, 5, false, T + 880));
    park_test_turn_newest();
    CHECK(park_attach_next_at(&q, T + 890) && q.zid == 5);
    /* at T+900 C1 is lost, A3 is 450 ms old: behind (the hole does not end the scan) */
    CHECK(!park_cold_admit_at(&t, T + 900));
    uint32_t att;
    bool behind = false;
    park_fg_attach_at(&att, &behind, T + 900);
    CHECK(behind);
    CHECK(park_attach_next_at(&q, T + PARK_COLD_DEAD_MS + 100) && q.zid == 3 && !park_attach_next_at(&q, T + PARK_COLD_DEAD_MS + 100));
    CHECK(park_cold_dead_count() == d0 + 1);
    /* more dead ones at the tail than the scan looks at, then a plain request 800 ms old: behind; a few dead ones alone while the store threads take what comes in time: not behind */
    const int64_t U = 80000;
    for (uint32_t i = 0; i < 3; i++) CHECK(park_attach_zid_at(13, (uint16_t)(PARK_ATT_COLD | 5), 100 + i, false, U));
    CHECK(park_attach_zid_at(13, 6, 6, false, U + 880));
    park_test_turn_newest();
    CHECK(park_attach_next_at(&q, U + 890) && q.zid == 6);
    CHECK(park_cold_admit_at(&t, U + 900));
    for (uint32_t i = 3; i < 70; i++) CHECK(park_attach_zid_at(13, (uint16_t)(PARK_ATT_COLD | 5), 100 + i, false, U));
    CHECK(park_attach_zid_at(13, 6, 4, false, U + 100));
    CHECK(!park_cold_admit_at(&t, U + 900));
    behind = false;
    park_fg_attach_at(&att, &behind, U + 900);
    CHECK(behind);
    CHECK(park_attach_next_at(&q, U + PARK_COLD_DEAD_MS + 100) && q.zid == 4 && !q.cold && !park_attach_next_at(&q, U + PARK_COLD_DEAD_MS + 100));
    CHECK(park_cold_dead_count() == d0 + 71 && !park_attach_pending());
  }
  /* review of #427 (its scenario d: a starved worker, or store threads that wait for the disk): lost requests alone in the ring look the same after a
   * flood that the store threads have left behind (a) and when they do not keep up (b).  (b) a worker that last ran 900 ms ago: only lost requests of its last run, and the store threads took
   * nothing of the ring in time since: behind; a take of an old request changes nothing.  (a) a request made 10 ms before it is taken: the store threads keep up with what comes, the lost ones are
   * looked past, a new cold query is admitted; with nothing taken in time for longer than PARK_ATT_BEHIND_MS it is behind again, and once the store threads drop the dead ones it is empty */
  {
    const int64_t V = 90000;
    const uint64_t d0 = park_cold_dead_count();
    uint32_t att;
    bool behind = false;
    for (uint32_t i = 0; i < 5; i++) CHECK(park_attach_zid_at(13, (uint16_t)(PARK_ATT_COLD | 5), 200 + i, false, V));
    CHECK(!park_cold_admit_at(&t, V + 900));                                                  /* (b) */
    park_fg_attach_at(&att, &behind, V + 900);
    CHECK(behind);
    CHECK(park_attach_zid_at(13, 6, 7, false, V + 100));
    park_test_turn_newest();
    CHECK(park_attach_next_at(&q, V + 880) && q.zid == 7);                                   /* (780 ms after it was made: not in time) */
    CHECK(!park_cold_admit_at(&t, V + 900));
    CHECK(park_attach_zid_at(13, 6, 8, false, V + 890));
    park_test_turn_newest();
    CHECK(park_attach_next_at(&q, V + 900) && q.zid == 8);                                   /* (a) */
    CHECK(park_cold_admit_at(&t, V + 900));
    behind = true;
    park_fg_attach_at(&att, &behind, V + 900);
    CHECK(!behind);
    CHECK(!park_cold_admit_at(&t, V + 900 + PARK_ATT_BEHIND_MS + 50));
    CHECK(!park_attach_next_at(&q, V + 900 + PARK_ATT_BEHIND_MS + 50) && park_cold_dead_count() == d0 + 5);
    CHECK(park_cold_admit_at(&t, V + 900 + PARK_ATT_BEHIND_MS + 50) && !park_attach_pending());
  }
  park_free(&t);
}

/* flake 137 (review of #427): a query for a name another query waits for joins it (park_has_wait(): no request of its own, no admission).  A store thread drops a cold request older than
 * PARK_COLD_DEAD_MS unwalked, which the queries that joined may outlive, so when the query that made the request leaves while the request is still queued, the request is taken back and made again
 * for the waiter that may wait longest, with its own name in its slot and the time of now (park_release(): cold_hand_over(), store.cold_page.rejoin).  A cold request still to be made passes with
 * the other's slot written with its own name (pend_abandon(): before, the slot of a lookup's entry could hold an older entry's name, which a store thread walked) */
static int cold_ref_idx(const park_attach_req_t *q) { return (int)(q->zid & 0xFFFFFu); }   /* (the entry of a cold word: COLD_IDX_BITS) */
static void test_cold_hand_over(void) {
  printf("[cold names: the request of a query that leaves passes to one that waits]\n");
  park_table_t t;
  CHECK(park_init(&t, 64));
  park_set_worker(&t, 11);
  uint8_t pay[64];
  memset(pay, 0x5A, sizeof(pay));
  udp_ipc_t ipc = mk_ipc(3);
  park_attach_req_t q;
  uint64_t a0, s0, sh0, a1, s1, sh1;
  park_cold_counts(&a0, &s0, &sh0);
  const uint64_t rj0 = park_cold_rejoin_count(), d0 = park_cold_dead_count();
  /* H makes the request of the name; K1 and K2 come later and join it (the callers' test: park_has_wait()) */
  const int32_t h = park_udp(&t, 1000, 800, "default", "j.test.", 3, &ipc, pay, 40);
  CHECK(h >= 0);
  t.e[h].cold = 1;                                                                          /* (as the worker's cold_ask()) */
  CHECK(park_cold_ask(&t, h, 5, "default", "j.test.", true) == 1 && t.e[h].cold_req == 1);
  CHECK(park_has_wait(&t, "default", "j.test."));
  const int32_t k1 = park_udp(&t, 1300, 800, "default", "j.test.", 3, &ipc, pay, 40);
  const int32_t k2 = park_udp(&t, 1500, 800, "default", "j.test.", 3, &ipc, pay, 40);
  CHECK(k1 >= 0 && k2 >= 0);
  park_limit(&t, k2, 1900);                                                                /* (K2 was read late: its limit 1900 is before K1's 2100) */
  t.e[k1].cold = t.e[k2].cold = 1;
  CHECK(park_cold_ask(&t, k1, 5, "default", "j.test.", false) == 1 && park_cold_ask(&t, k2, 5, "default", "j.test.", false) == 1);
  CHECK(!t.e[k1].cold_req && !t.e[k2].cold_req);
  /* H leaves (its time is up) while its request is queued: the request is taken back and made for K1 (the latest limit, though K2 came later), counted; still one request of the name, one hand-off */
  CHECK(park_expire(&t, 1800) == 1 && park_next_done(&t) == &t.e[h] && t.e[h].state == PARK_TIMEOUT);
  CHECK(park_cold_rejoin_count() == rj0);                                                   /* (H's request passes when H is released, after its answer or drop) */
  park_release(&t, &t.e[h]);
  CHECK(park_cold_rejoin_count() == rj0 + 1 && t.e[k1].cold_req == 1 && !t.e[k2].cold_req);
  park_cold_counts(&a1, &s1, &sh1);
  CHECK(a1 == a0 + 1 && s1 == s0);
  CHECK(park_attach_next(&q) && q.cold && q.worker == 11 && q.sview == 5 && cold_ref_idx(&q) == k1 && strcmp(q.view, "default") == 0 && strcmp(q.zone, "j.test.") == 0);
  CHECK(!park_attach_next(&q));                                                             /* (H's word is gone) */
  /* K1's request was taken (its walk wakes the name): K1 leaves, nothing is made again */
  park_release(&t, &t.e[k1]);
  CHECK(park_cold_rejoin_count() == rj0 + 1 && !park_attach_next(&q) && !t.e[k2].cold_req);
  park_release(&t, &t.e[k2]);                                                               /* (no request of its own: nothing) */
  CHECK(park_cold_rejoin_count() == rj0 + 1 && !park_attach_pending());
  /* the worker comes late: H's request was dropped as dead (older than PARK_COLD_DEAD_MS) before H was released: it is made again for K as well */
  {
    const int32_t hh = park_udp(&t, 3000, 800, "default", "late.test.", 3, &ipc, pay, 40);
    const int32_t k = park_udp(&t, 3100, 800, "default", "late.test.", 3, &ipc, pay, 40);
    CHECK(hh >= 0 && k >= 0);
    t.e[hh].cold = t.e[k].cold = 1;
    CHECK(park_cold_ask(&t, hh, 5, "default", "late.test.", true) == 1 && park_cold_ask(&t, k, 5, "default", "late.test.", false) == 1);
    t.e[hh].cold_t = (uint16_t)((t.e[hh].cold_t - (PARK_COLD_DEAD_MS + 100) / 4) & 0x3FFFu);      /* (made 1100 ms ago by the worker's clock) */
    CHECK(!park_attach_next_at(&q, mono_ms() + PARK_COLD_DEAD_MS + 100) && park_cold_dead_count() == d0 + 1);
    park_release(&t, &t.e[hh]);
    CHECK(park_cold_rejoin_count() == rj0 + 2 && t.e[k].cold_req == 1);
    CHECK(park_attach_next(&q) && q.cold && cold_ref_idx(&q) == k && strcmp(q.zone, "late.test.") == 0 && !park_attach_next(&q));
    park_release(&t, &t.e[k]);
  }
  /* a request 900 ms old has lost its query by the limits (it makes no ring behind while the store threads keep up; here they took nothing in time lately: behind), but the worker may not have passed that query's deadline yet: it is still walked, not dropped */
  {
    const int32_t x = park_udp(&t, 3500, 800, "default", "lost.test.", 3, &ipc, pay, 40);
    CHECK(x >= 0);
    CHECK(park_cold_ask(&t, x, 5, "default", "lost.test.", true) == 1);
    const uint64_t dd = park_cold_dead_count();
    CHECK(!park_cold_admit_at(&t, mono_ms() + PARK_ANSWER_BUDGET_MS + 100));
    CHECK(park_attach_next_at(&q, mono_ms() + PARK_ANSWER_BUDGET_MS + 100) && q.cold && strcmp(q.zone, "lost.test.") == 0 && park_cold_dead_count() == dd);
    park_release(&t, &t.e[x]);
  }
  /* nothing passes: no other waiter (the request stays, walked as before); another waiter with a request of its own; a waiter with another request pending */
  {
    const int32_t x = park_udp(&t, 4000, 800, "default", "x.test.", 3, &ipc, pay, 40);
    CHECK(x >= 0);
    t.e[x].cold = 1;
    CHECK(park_cold_ask(&t, x, 5, "default", "x.test.", true) == 1);
    park_release(&t, &t.e[x]);
    CHECK(park_cold_rejoin_count() == rj0 + 2 && park_attach_next(&q) && strcmp(q.zone, "x.test.") == 0 && !park_attach_next(&q));
    const int32_t y1 = park_udp(&t, 4000, 800, "default", "y.test.", 3, &ipc, pay, 40);
    const int32_t y2 = park_udp(&t, 4100, 800, "default", "y.test.", 3, &ipc, pay, 40);
    CHECK(y1 >= 0 && y2 >= 0);
    t.e[y1].cold = t.e[y2].cold = 1;
    CHECK(park_cold_ask(&t, y1, 5, "default", "y.test.", true) == 1 && park_cold_ask(&t, y2, 5, "default", "y.test.", true) == 1);
    park_release(&t, &t.e[y1]);
    CHECK(park_cold_rejoin_count() == rj0 + 2);
    CHECK(park_attach_next(&q) && strcmp(q.zone, "y.test.") == 0 && cold_ref_idx(&q) == y1);   /* (y1's word stays, its slot not written again yet) */
    CHECK(park_attach_next(&q) && strcmp(q.zone, "y.test.") == 0 && cold_ref_idx(&q) == y2 && !park_attach_next(&q));
    park_release(&t, &t.e[y2]);
    const int32_t z = park_udp(&t, 4000, 800, "default", "z.test.", 3, &ipc, pay, 40);
    const int32_t zl = park_udp(&t, 4100, 800, "default", "z.test.", 3, &ipc, pay, 40);
    CHECK(z >= 0 && zl >= 0);
    t.e[z].cold = 1;
    CHECK(park_cold_ask(&t, z, 5, "default", "z.test.", true) == 1);
    park_pending_set(&t, &t.e[zl], PARK_PEND_LOOKUP, 0, 0);                                  /* (a lookup's request a full ring left pending) */
    park_release(&t, &t.e[z]);
    CHECK(park_cold_rejoin_count() == rj0 + 2 && t.e[zl].pend == PARK_PEND_LOOKUP && !t.e[zl].cold_req);
    CHECK(park_attach_next(&q) && cold_ref_idx(&q) == z && !park_attach_next(&q));
    park_release(&t, &t.e[zl]);
  }
  /* a full ring: the request taken back is made for the waiter later (pending, park_ask_again() pushes it) */
  {
    CHECK(park_attach_zid_at(11, 6, 1, false, 0));                                           /* (one before it: the request is not at the tail) */
    const int32_t f = park_udp(&t, 5000, 800, "default", "full.test.", 3, &ipc, pay, 40);
    const int32_t fk = park_udp(&t, 5100, 800, "default", "full.test.", 3, &ipc, pay, 40);
    CHECK(f >= 0 && fk >= 0);
    t.e[f].cold = t.e[fk].cold = 1;
    CHECK(park_cold_ask(&t, f, 5, "default", "full.test.", true) == 1 && park_cold_ask(&t, fk, 5, "default", "full.test.", false) == 1);
    for (int i = 2; i < PARK_ATTACH_RING; i++) CHECK(park_attach_zid_at(11, 6, (uint32_t)i, false, 0));
    CHECK(!park_attach_room(11));
    park_release(&t, &t.e[f]);
    CHECK(park_cold_rejoin_count() == rj0 + 3 && t.e[fk].pend == PARK_PEND_COLD && !t.e[fk].cold_req && t.nunsent == 1);
    int left = 0;
    while (park_attach_next_at(&q, 0)) {
      CHECK(!q.cold);
      left++;
    }
    CHECK(left == PARK_ATTACH_RING - 1);
    CHECK(park_cold_push(&t, fk));
    park_pending_done(&t, &t.e[fk]);
    CHECK(park_attach_next(&q) && q.cold && cold_ref_idx(&q) == fk && strcmp(q.zone, "full.test.") == 0 && !park_attach_next(&q));
    park_release(&t, &t.e[fk]);
  }
  /* review finding 4: a cold request still to be made passes to a lookup's entry whose slot holds an older entry's name: the slot is written with its own name, and that name is walked */
  {
    const int32_t p = park_udp(&t, 6000, 800, "default", "f4.test.", 3, &ipc, pay, 40);
    CHECK(p >= 0);
    t.e[p].cold = 1;
    CHECK(park_cold_ask(&t, p, 5, "default", "f4.test.", false) == 1);
    park_pending_set(&t, &t.e[p], PARK_PEND_COLD, 0, 0);                                      /* (as cold_ask() with a full ring) */
    const int32_t x = park_udp(&t, 6000, 800, "default", "old.test.", 3, &ipc, pay, 40);
    CHECK(x >= 0);
    CHECK(park_cold_ask(&t, x, 5, "default", "old.test.", false) == 1);
    park_release(&t, &t.e[x]);
    const int32_t l = park_udp(&t, 6100, 800, "default", "f4.test.", 3, &ipc, pay, 40);      /* (a lookup of the first start that joined: the index x had, its slot old.test.) */
    CHECK(l == x);
    park_release(&t, &t.e[p]);
    if (t.e[l].pend == PARK_PEND_COLD) {                                                      /* (as park_ask_again()) */
      CHECK(park_cold_push(&t, l));
      park_pending_done(&t, &t.e[l]);
    }
    CHECK(park_attach_next(&q) && q.cold && q.sview == 5 && cold_ref_idx(&q) == l && strcmp(q.zone, "f4.test.") == 0 && strcmp(q.view, "default") == 0);
    CHECK(!park_attach_next(&q));
    park_release(&t, &t.e[l]);
    /* ... and not to a waiter that has a request of its own (one request of the name) */
    const int32_t p2 = park_udp(&t, 7000, 800, "default", "g.test.", 3, &ipc, pay, 40);
    CHECK(p2 >= 0);
    t.e[p2].cold = 1;
    CHECK(park_cold_ask(&t, p2, 5, "default", "g.test.", false) == 1);
    park_pending_set(&t, &t.e[p2], PARK_PEND_COLD, 0, 0);
    const int32_t o2 = park_udp(&t, 7100, 800, "default", "g.test.", 3, &ipc, pay, 40);
    CHECK(o2 >= 0);
    t.e[o2].cold = 1;
    CHECK(park_cold_ask(&t, o2, 5, "default", "g.test.", true) == 1 && t.e[o2].cold_req == 1);
    park_release(&t, &t.e[p2]);
    CHECK(t.e[o2].pend == PARK_PEND_NONE && t.nunsent == 0);
    CHECK(park_attach_next(&q) && cold_ref_idx(&q) == o2 && !park_attach_next(&q));
    park_release(&t, &t.e[o2]);
  }
  CHECK(!park_attach_pending());
  park_free(&t);
}

/* 0.7 (plan A, C3): the attach side of the foreground pressure (park_fg_attach()) and the one test of "behind" it shares with the cold admission (att_ring_behind() under park_cold_admit_at()) */
static _Atomic bool g_fga_stop;
static void *fga_consumer(void *arg) {
  (void)arg;
  park_attach_req_t q;
  while (!atomic_load(&g_fga_stop)) (void)park_attach_next(&q);
  return NULL;
}
static void test_fg_attach(void) {
  printf("[the attach side of the foreground pressure: the requests that wait, and the store threads behind]\n");
  park_attach_req_t q;
  uint32_t att = 99;
  bool behind = true;
  while (park_attach_next_at(&q, 0)) {}
  park_fg_attach_at(&att, &behind, 70000);
  CHECK(att == 0 && !behind);                                         /* (empty rings) */
  park_table_t t;
  CHECK(park_init(&t, 8));
  park_set_worker(&t, 12);
  /* one request made at 70000 (4 ms units: 70000 is a multiple of 4): 296 ms later not behind, 304 ms later behind; the cold admission says the same at the same times */
  CHECK(park_attach_zid_at(12, 6, 501, false, 70000));
  park_fg_attach_at(&att, &behind, 70000 + 296);
  CHECK(att == 1 && !behind && park_cold_admit_at(&t, 70000 + 296));
  park_fg_attach_at(&att, &behind, 70000 + 304);
  CHECK(att == 1 && behind && !park_cold_admit_at(&t, 70000 + 304));
  /* a second, younger request: the oldest decides; once it is taken the tail settles and the younger one is the oldest */
  CHECK(park_attach_zid_at(12, 6, 502, false, 70200));
  park_fg_attach_at(&att, &behind, 70000 + 304);
  CHECK(att == 2 && behind);
  CHECK(park_attach_next_at(&q, 70000 + 100) && q.zid == 501);
  park_fg_attach_at(&att, &behind, 70000 + 304);
  CHECK(att == 1 && !behind && park_cold_admit_at(&t, 70000 + 304));
  CHECK(park_attach_next_at(&q, 70300) && q.zid == 502 && !park_attach_next_at(&q, 70300));
  /* a ready any-slot is counted (a request by name, of a thread that is not a worker) */
  CHECK(park_attach_request_any("default", "any.test."));
  park_fg_attach_at(&att, &behind, 70400);
  CHECK(att == 1 && !behind);
  CHECK(park_attach_next_at(&q, 70400) && q.by_name && !park_attach_next_at(&q, 70400));
  park_fg_attach_at(&att, &behind, 70400);
  CHECK(att == 0 && !behind);
  /* a full ring: every slot is counted */
  for (int i = 0; i < PARK_ATTACH_RING; i++) CHECK(park_attach_zid_at(12, 6, (uint32_t)i, false, 80000));
  park_fg_attach_at(&att, &behind, 80000);
  CHECK(att == PARK_ATTACH_RING && !behind);
  park_fg_attach_at(&att, &behind, 80000 + PARK_ATT_BEHIND_MS + 8);
  CHECK(behind && !park_cold_admit_at(&t, 80000 + PARK_ATT_BEHIND_MS + 8));
  while (park_attach_next_at(&q, 80004)) {}
  park_fg_attach_at(&att, &behind, 80004);
  CHECK(att == 0 && !behind);
  /* beside consumers (TSan): the reads and the settles of park_fg_attach() race with the takes and pushes without harm, and the rings end empty */
  atomic_store(&g_fga_stop, false);
  pthread_t th[2];
  for (int i = 0; i < 2; i++) pthread_create(&th[i], NULL, fga_consumer, NULL);
  for (int i = 0; i < 20000; i++) {
    (void)park_attach_zid(12, 6, (uint32_t)i);
    park_fg_attach(&att, &behind);
  }
  atomic_store(&g_fga_stop, true);
  for (int i = 0; i < 2; i++) pthread_join(th[i], NULL);
  while (park_attach_next(&q)) {}
  park_fg_attach(&att, &behind);
  CHECK(att == 0);
  park_free(&t);
}

/* 0.7 plan A C8: the count of the attach requests a query waits for (g_att_fg) against a recount of the rings and the any-slots.  The model: one thread, random pushes of every kind (unclaimed,
 * claimed with no claim (dropped as nobody waits at the take), an adopt, a cold name with no table (dropped as stale at the take), an any-slot of a query, a background any-slot), random takes in time
 * order and past PARK_ATT_BEHIND_MS (newest first), full rings; after every step the count is never below 0 and every 16 steps it equals the recount, and it is 0 when the rings are drained */
extern int64_t park_test_fg_recount(void);
extern int64_t park_test_fg_count(void);
static uint64_t fgm_rand(uint64_t *x) { *x ^= *x << 13; *x ^= *x >> 7; *x ^= *x << 17; return *x; }
static _Atomic bool g_fgt_stop;
static _Atomic int g_fgt_any_ok;
static void *fgt_producer(void *arg) {
  const int w = (int)(intptr_t)arg;
  for (uint32_t i = 0; !atomic_load(&g_fgt_stop); i++) {
    if (i % 3 == 0) (void)park_attach_adopt(w, 6, i);
    else (void)park_attach_zid(w, 6, i);
    if (i % 64 == 0) sched_yield();
  }
  return NULL;
}
static void *fgt_any(void *arg) {
  const bool bg = arg != NULL;
  while (!atomic_load(&g_fgt_stop)) {
    if (bg ? park_attach_request_bg("default", "bg.test.") : park_attach_request_any("default", "fg.test.")) atomic_fetch_add(&g_fgt_any_ok, 1);
    sched_yield();
  }
  return NULL;
}
static void test_fg_count(void) {
  printf("[the count of the attach requests that queries wait for: a model against a recount, threads, the drift check]\n");
  park_attach_req_t q;
  while (park_attach_next_at(&q, 0)) {}
  CHECK(park_test_fg_count() == 0 && park_test_fg_recount() == 0);
  /* a background any-slot is not counted; it is made and counted apart (store.attach.bg_requests); the one of a query is */
  uint64_t wt0, bg0, dr0, wt, bg, dr;
  park_fg_counts(&wt0, &bg0, &dr0);
  uint32_t att;
  bool behind;
  CHECK(park_attach_request_bg("default", "bg.test."));
  park_fg_attach_at(&att, &behind, 90000);
  park_fg_counts(&wt, &bg, &dr);
  CHECK(att == 0 && !park_fg_waiting() && wt == 0 && bg == bg0 + 1 && park_attach_pending());       /* (pending for the store threads and hot_defer(), not waited for) */
  CHECK(park_attach_request_any("default", "fg.test."));
  park_fg_attach_at(&att, &behind, 90000);
  CHECK(att == 1 && park_fg_waiting());
  while (park_attach_next_at(&q, 90000)) {}
  CHECK(park_test_fg_count() == 0 && !park_fg_waiting());
  /* the model */
  const uint64_t seed = 0x5eed0c8ull;
  uint64_t x = seed;
  int64_t now = 100000;
  long bad = -1, neg = -1;
  int64_t badc = 0, badr = 0;
  const long STEPS = 1000000;
  for (long step = 0; step < STEPS; step++) {
    const uint64_t r = fgm_rand(&x);
    const int w = (int)(r % 4);
    const uint32_t zid = (uint32_t)(r >> 8) & 0xFFFFFu;
    switch ((r >> 40) % 14) {                                                                   /* (seven kinds of push, seven of take: the rings stay short, and a recount is cheap) */
    case 0: case 1: (void)park_attach_zid_at(w, 6, zid, false, now); break;
    case 2: (void)park_attach_zid_at(w, 6, zid, true, now); break;                            /* (claimed, with no claim: nobody waits, dropped at the take) */
    case 3: (void)park_attach_adopt(w, 6, zid); break;
    case 4: (void)park_attach_zid_at(w, (uint16_t)(PARK_ATT_COLD | 6), zid, false, now); break;  /* (a cold name with no table: dropped as stale at the take) */
    case 5: (void)park_attach_request_any("default", "fg.test."); break;
    case 6: (void)park_attach_request_bg("default", "bg.test."); break;
    default: (void)park_attach_next_at(&q, now); break;
    }
    now += (int64_t)((r >> 50) % 9);
    if ((r >> 58) == 0) now += PARK_ATT_BEHIND_MS + 40;                                           /* (now and then the store threads are behind: newest-first takes) */
    const int64_t c = park_test_fg_count();
    if (c < 0 && neg < 0) neg = step;
    if (step % 16 == 15 && bad < 0) {                                  /* (a recount every 16 steps: a count that went wrong stays wrong, and a recount costs a scan of the rings) */
      const int64_t rc = park_test_fg_recount();
      if (c != rc) { bad = step; badc = c; badr = rc; }
    }
  }
  if (bad >= 0 || neg >= 0) printf("  seed %#llx: count %lld against the recount %lld at step %ld; below 0 at step %ld\n", (unsigned long long)seed, (long long)badc, (long long)badr, bad, neg);
  CHECK(bad < 0 && neg < 0);
  while (park_attach_next_at(&q, now)) {}
  CHECK(park_test_fg_count() == 0 && park_test_fg_recount() == 0);
  /* threads: 8 producers on their own rings (the workers), one of queries' and one of background any-slots, 4 consumers (the store threads); drained at the end: 0 */
  atomic_store(&g_fga_stop, false);
  atomic_store(&g_fgt_stop, false);
  pthread_t cons[4], prod[8], anyt[2];
  for (int i = 0; i < 4; i++) pthread_create(&cons[i], NULL, fga_consumer, NULL);
  for (int i = 0; i < 8; i++) pthread_create(&prod[i], NULL, fgt_producer, (void *)(intptr_t)(40 + i));
  pthread_create(&anyt[0], NULL, fgt_any, NULL);
  pthread_create(&anyt[1], NULL, fgt_any, (void *)1);
  for (int i = 0; i < 30; i++) {
    struct timespec ts = { 0, 100000000L };
    nanosleep(&ts, NULL);
    park_fg_attach(&att, &behind);                                                                /* (a reader beside them) */
  }
  atomic_store(&g_fgt_stop, true);
  for (int i = 0; i < 8; i++) pthread_join(prod[i], NULL);
  pthread_join(anyt[0], NULL);
  pthread_join(anyt[1], NULL);
  atomic_store(&g_fga_stop, true);
  for (int i = 0; i < 4; i++) pthread_join(cons[i], NULL);
  while (park_attach_next(&q)) {}
  if (park_test_fg_count() != 0 || park_test_fg_recount() != 0) printf("  after the threads: count %lld, recount %lld\n", (long long)park_test_fg_count(), (long long)park_test_fg_recount());
  CHECK(park_test_fg_count() == 0 && park_test_fg_recount() == 0);
  CHECK(atomic_load(&g_fgt_any_ok) > 0);
  /* the drift check: 0 resets it; above 0 at two sleeps 10 s apart is one drift, said once */
  park_fg_counts(&wt0, &bg0, &dr0);
  CHECK(!park_fg_drift_check(200000));
  CHECK(park_attach_zid_at(3, 6, 7, false, 200000));
  CHECK(!park_fg_drift_check(200000) && !park_fg_drift_check(209999));
  park_fg_counts(&wt, &bg, &dr);
  CHECK(dr == dr0 && wt == 1);
  const bool first = park_fg_drift_check(210000);
  park_fg_counts(&wt, &bg, &dr);
  CHECK(dr == dr0 + 1 && first == (dr0 == 0));
  CHECK(!park_fg_drift_check(215000));                                                            /* (10 s from the last one) */
  CHECK(park_attach_next_at(&q, 215000) && park_test_fg_count() == 0 && !park_attach_next_at(&q, 215000));   /* (the second call settles the tail: the next test counts head - tail) */
  CHECK(!park_fg_drift_check(216000) && !park_fg_drift_check(230000));                           /* (0: no drift, and the watch starts again) */
  park_fg_counts(&wt, &bg, &dr);
  CHECK(dr == dr0 + 1);
}

static void test_attach_shed_order(void) {
  printf("[attach requests: dropped when nobody waits; newest first when behind]\n");
  park_attach_req_t q;
  uint64_t shed0, new0, queued;
  park_attach_counts(&shed0, &new0, &queued);
  CHECK(!park_attach_next(&q) && queued == 0);
  /* in time (the oldest at most PARK_ATT_BEHIND_MS old): in the order they came */
  for (uint32_t i = 1; i <= 10; i++) CHECK(park_attach_zid_at(14, 6, i, false, 1000));
  park_attach_counts(&shed0, &new0, &queued);
  CHECK(queued == 10);
  CHECK(park_attach_next_at(&q, 1000 + PARK_ATT_BEHIND_MS) && q.zid == 1 && q.worker == 14 && q.sview == 6 && !q.adopt);
  /* behind: the newest first, and one take in PARK_ATT_FIFO_EVERY the oldest (a request whose queries keep waiting is not left behind) */
  uint32_t got[PARK_ATT_FIFO_EVERY];
  for (int i = 0; i < PARK_ATT_FIFO_EVERY; i++) CHECK(park_attach_next_at(&q, 1000 + PARK_ATT_BEHIND_MS + 8) && (got[i] = q.zid) > 0);
  int oldest = 0;
  uint32_t want = 10;
  for (int i = 0; i < PARK_ATT_FIFO_EVERY; i++) {
    if (got[i] == 2) {
      oldest++;
      continue;
    }
    CHECK(got[i] == want);
    want--;
  }
  uint64_t shed1, new1;
  park_attach_counts(&shed1, &new1, &queued);
  CHECK(oldest == 1 && new1 - new0 == PARK_ATT_FIFO_EVERY - 1 && shed1 == shed0);
  CHECK(park_attach_next_at(&q, 1100) && q.zid == 3 && !park_attach_next_at(&q, 1100));   /* (the last one: 3; the age is told in 4 ms steps) */
  park_attach_counts(&shed1, &new1, &queued);
  CHECK(queued == 0 && !park_attach_pending());

  /* a request made with the zone's claim: dropped unread when the claim is gone (every worker left it), kept while one waits; a request without a claim and an adopt are never dropped */
  CHECK(park_att_claim(6, 900, 14) == 1 && park_attach_zid_at(14, 6, 900, true, 2000));
  park_att_requested(6, 900);
  CHECK(park_att_claim(6, 901, 14) == 1 && park_attach_zid_at(14, 6, 901, true, 2000));
  park_att_requested(6, 901);
  CHECK(park_attach_zid_at(14, 6, 902, false, 2000) && park_attach_zid_at(14, (uint16_t)(6 | PARK_ATT_ADOPT), 903, true, 2000));
  CHECK(park_att_leave(6, 900, 14));                                                 /* (the worker's last query for 900 ended without it) */
  CHECK(park_attach_next_at(&q, 2004) && q.zid == 901 && park_att_take(6, 901) == (1u << 14));
  CHECK(park_attach_next_at(&q, 2004) && q.zid == 902 && park_attach_next_at(&q, 2004) && q.zid == 903 && q.adopt && !park_attach_next_at(&q, 2004));
  park_attach_counts(&shed1, &new1, &queued);
  CHECK(shed1 - shed0 == 1);
  /* behind, with requests nobody waits for at the bottom: they are dropped on the way, whichever take it is, and the request that still has a query is taken */
  for (uint32_t i = 910; i < 915; i++) {
    CHECK(park_att_claim(6, i, 14) == 1 && park_attach_zid_at(14, 6, i, true, 3000));
    park_att_requested(6, i);
    CHECK(park_att_leave(6, i, 14));
  }
  CHECK(park_att_claim(6, 920, 14) == 1 && park_attach_zid_at(14, 6, 920, true, 4400));
  park_att_requested(6, 920);
  CHECK(park_attach_next_at(&q, 4500) && q.zid == 920 && !park_attach_next_at(&q, 4500));
  (void)park_att_take(6, 920);
  park_attach_counts(&shed1, &new1, &queued);
  CHECK(shed1 - shed0 == 6 && queued == 0);
  /* a ring that is full of old requests: a newest-first take leaves a hole, the tail moves when the oldest go, the room comes back */
  for (int i = 0; i < PARK_ATTACH_RING; i++) CHECK(park_attach_zid_at(15, 6, (uint32_t)i, false, 0));
  CHECK(!park_attach_room(15));
  int newest = 0;
  for (int i = 0; i < PARK_ATT_FIFO_EVERY; i++) {
    CHECK(park_attach_next_at(&q, 5000) && q.worker == 15);
    newest += q.zid == PARK_ATTACH_RING - 1 - (uint32_t)newest;
  }
  CHECK(newest == PARK_ATT_FIFO_EVERY - 1 && park_attach_room(15));                  /* (the one oldest take freed the slot at the tail) */
  int left = 0;
  while (park_attach_next_at(&q, 5000)) left++;
  CHECK(left == PARK_ATTACH_RING - PARK_ATT_FIFO_EVERY && !park_attach_pending());
  /* one producer of old requests and four consumers that are behind (newest first, the slots taken out of order): every request comes out once */
  pthread_t th[ATC];
  atomic_store(&g_as_stop, false);
  for (int i = 0; i < ATC; i++) pthread_create(&th[i], NULL, as_consumer, NULL);
  for (uint32_t i = 0; i < ASN; i++)
    while (!park_attach_zid_at(16, 6, i, false, 0)) usleep(20);
  while (park_attach_pending()) usleep(200);
  atomic_store(&g_as_stop, true);
  for (int i = 0; i < ATC; i++) pthread_join(th[i], NULL);
  int once = 0;
  for (int i = 0; i < ASN; i++) once += atomic_load(&g_as_seen[i]) == 1;
  CHECK(once == ASN);
  /* the worker's call, with the clock */
  CHECK(park_att_claim(6, 940, 13) == 1 && park_attach_claimed(13, 6, 940));
  park_att_requested(6, 940);
  CHECK(park_attach_next(&q) && q.zid == 940 && q.worker == 13 && park_att_take(6, 940) == (1u << 13) && !park_attach_next(&q));
  /* a worker from 15 up shares its bit: its request is never dropped, though the claim went (the group leaves a claim of only its bit with no request in a ring) */
  uint32_t set0;
  bool req0;
  park_attach_counts(&shed0, &new0, &queued);
  CHECK(park_att_claim(6, 941, 20) == 1 && park_attach_claimed(20, 6, 941) && park_att_leave(6, 941, 20) && !park_att_peek(6, 941, &set0, &req0));
  CHECK(park_attach_next(&q) && q.zid == 941 && q.worker == 20 && !park_attach_next(&q));
  park_attach_counts(&shed1, &new1, &queued);
  CHECK(shed1 == shed0);
  /* the leave of a worker that is not in the set changes nothing, also for a claim whose request is not in a ring yet (its owner is about to make it) */
  CHECK(park_att_claim(6, 942, 3) == 1 && park_att_leave(6, 942, 4) && park_att_peek(6, 942, &set0, &req0) && set0 == (1u << 3) && park_att_take(6, 942) == (1u << 3));

  /* the worker's side: the last query of the table that waits for the attach leaves the claim when it ends without the zone; another query for the zone takes its part first */
  park_table_t t;
  CHECK(park_init(&t, 16));
  udp_ipc_t ipc = mk_ipc(2);
  uint8_t pay[20] = { 0 };
  park_set_worker(&t, 14);
  int32_t a = park_udp(&t, 0, 200, "v1", "shed.test.", 3, &ipc, pay, 20), b = park_udp(&t, 0, 900, "v1", "shed.test.", 3, &ipc, pay, 20);
  CHECK(a >= 0 && b >= 0);
  park_mark_attach(&t, a, 1);
  park_entry_attach_zid(&t.e[a], 6, 930);
  CHECK(park_att_claim(6, 930, 14) == 1);
  park_att_requested(6, 930);
  uint32_t set;
  bool req;
  CHECK(park_expire(&t, 400) == 1);                                                  /* (a: its whole park-timeout is up) */
  park_entry_t *e = park_next_done(&t);
  CHECK(e == &t.e[a] && e->state == PARK_TIMEOUT);
  park_release(&t, e);
  CHECK(park_att_peek(6, 930, &set, &req) && set == (1u << 14) && t.e[b].azid == 1 && t.e[b].preq == (((uint64_t)6 << 32) | 930));   /* (b waits for the zone: the claim stays, b holds it) */
  CHECK(park_expire(&t, 1000) == 1 && (e = park_next_done(&t)) == &t.e[b]);
  park_release(&t, e);
  CHECK(!park_att_peek(6, 930, &set, &req));                                         /* (nobody waits: the claim went, a request for it would be dropped unread) */
  /* a table without its worker (park_set_worker() never called, or out of range) leaves no claim */
  park_set_worker(&t, PARK_MAX_WORKERS);
  int32_t c = park_udp(&t, 1000, 200, "v1", "shed2.test.", 3, &ipc, pay, 20);
  CHECK(c >= 0 && t.att_w == -1);
  park_entry_attach_zid(&t.e[c], 6, 931);
  CHECK(park_att_claim(6, 931, 14) == 1);
  park_release(&t, &t.e[c]);
  CHECK(park_att_peek(6, 931, &set, &req) && park_att_take(6, 931) == (1u << 14));
  park_free(&t);
}

/* 0.7 fix 3 / park-max 16384: what a table of the new default size reserves, and what a table full of the usual requests touches (the pages that no entry used are not memory) */
static long touched_kb(void) {                                    /* the pages this process has touched for the first time since it began (page faults of the zero-fill kind), in KB */
  struct rusage ru;
  getrusage(RUSAGE_SELF, &ru);
  return ru.ru_minflt * (sysconf(_SC_PAGESIZE) / 1024);
}
/* the child of test_park_max_memory(): a process of its own (so that what the allocator kept from earlier tests does not hide the first touches): the table of the default size is made and filled
 * with the usual requests (a 40-byte query, names of ten characters); the pages that were touched for it are counted.  0: not more than 12 MB. */
static int park_mem_child(void) {
  const long before = touched_kb();
  park_table_t pt;
  if (!park_init(&pt, PARK_DEFAULT_MAX)) return 2;
  uint8_t pay[64];
  memset(pay, 0x5A, sizeof(pay));
  udp_ipc_t ipc = mk_ipc(1);
  for (uint32_t i = 0; i < PARK_DEFAULT_MAX; i++) {
    char z[32];
    snprintf(z, sizeof(z), "z%u.test.", i);
    if (park_udp(&pt, 1000, 1500, "default", z, 3, &ipc, pay, 40) < 0) return 3;
  }
  if (pt.nwait != PARK_DEFAULT_MAX || park_udp(&pt, 1000, 1500, "default", "over.test.", 3, &ipc, pay, 40) >= 0) return 4;       /* (full: the next query is answered at once) */
  const long grew_kb = touched_kb() - before;
  printf("  a full table of %u usual requests: %ld KB touched, %zu bytes reserved\n", (unsigned)PARK_DEFAULT_MAX, grew_kb, park_bytes(&pt));
  fflush(stdout);
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
  return 0;                                                       /* (a sanitizer's shadow memory and quarantine are touched too: the figure is for the plain build) */
#else
#if defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
  return 0;
#endif
#endif
  return grew_kb < 12 * 1024 && grew_kb > 2 * 1024 ? 0 : 5;
#endif
}

static const char *g_self = "";
static void test_park_max_memory(void) {
  printf("[park-max %d: the memory of a full table]\n", PARK_DEFAULT_MAX);
  CHECK(PARK_DEFAULT_MAX == 16384);
  park_table_t t;
  CHECK(park_init(&t, PARK_DEFAULT_MAX));
  const size_t reserved = park_bytes(&t);
  CHECK(reserved > (size_t)PARK_DEFAULT_MAX * 256 && reserved < (size_t)24 << 20);          /* (about 16 MB reserved: entries, small blocks, a long block for every eighth entry, the wheel) */
  CHECK(park_bytes(&(park_table_t){ 0 }) == 0);
  park_free(&t);
  if (g_self[0]) {
    char cmd[600];
    fflush(stdout);
    snprintf(cmd, sizeof(cmd), "%s parkmem", g_self);
    CHECK(system(cmd) == 0);
  }
}

#define CLW 8
static _Atomic int g_cl_ask[CLW], g_clw_go;
static void *claim_worker(void *arg) {
  int w = (int)(intptr_t)arg;
  while (!atomic_load(&g_clw_go)) {}
  for (uint32_t z = 0; z < 2000; z++) {
    int c = park_att_claim(9, z, w);
    if (c == 1 || c == 2) atomic_fetch_add(&g_cl_ask[w], 1);
  }
  return NULL;
}
static void test_claim_race(void) {
  printf("[attach claims: eight workers for the same zones]\n");
  pthread_t th[CLW];
  for (long i = 0; i < CLW; i++) pthread_create(&th[i], NULL, claim_worker, (void *)(intptr_t)i);
  atomic_store(&g_clw_go, 1);
  for (int i = 0; i < CLW; i++) pthread_join(th[i], NULL);
  int asked = 0, all_in = 0;
  for (int i = 0; i < CLW; i++) asked += atomic_load(&g_cl_ask[i]);
  for (uint32_t z = 0; z < 2000; z++) all_in += park_att_take(9, z) == 0xFFu;                 /* (every worker joined every claim: none was lost to a race) */
  CHECK(all_in == 2000);
  CHECK(asked >= 2000 && asked <= 2000 * CLW);
}

/* B1: the claim keeps the name key of the zone its first worker waits for, and the take gives it back */
static void test_att_tag(void) {
  printf("[the claim's name key (B1); the lookups (0.7)]\n");
  const uint64_t ka = park_name_key("v1", "old.test."), kb = park_name_key("v1", "new.test.");
  uint64_t tag = 99;
  CHECK(park_att_claim_tag(5, 900, 2, ka) == 1);
  CHECK(park_att_claim_tag(5, 900, 3, kb) == 2);                                 /* (another worker joins: the key of the first stays) */
  CHECK(park_att_take_tag(5, 900, &tag) == ((1u << 2) | (1u << 3)) && tag == ka);
  CHECK(park_att_take_tag(5, 900, &tag) == PARK_ATT_ALL && tag == 0);            /* (no claim: no key) */
  CHECK(park_att_claim(5, 901, 1) == 1 && park_att_take_tag(5, 901, &tag) == (1u << 1) && tag == 0);   /* (a claim made without a key has none) */
  CHECK(park_att_claim_tag(5, 902, 0, kb) == 1 && park_att_claim_tag(5, 903, 0, ka) == 1);     /* (two claims: each has its own) */
  CHECK(park_att_take_tag(5, 903, &tag) == 1u && tag == ka && park_att_take_tag(5, 902, &tag) == 1u && tag == kb);

  /* the lookups (0.7): no fixed window of places any more (the ingest thread gives a lookup a place of fetch-concurrency); what the workers count is the requests they could not make now */
  const uint64_t tf = park_lookup_take_fails();
  park_lookup_note_take_fail();
  park_lookup_note_take_fail();
  CHECK(park_lookup_take_fails() == tf + 2);

  /* B1, the worker's side: a query that waits for the attach of a zone id that another zone has now is asked for its own zone's fetch by the id (park_ask_fetch_zid()), the query for the new zone is woken by its key first */
  park_register_worker(14, -1);
  park_key_t k;
  while (park_wake_pop(park_wake_ring(14), &k)) {}
  park_wake_queue_mask("v1", "new.test.", 1u << 14, false);
  park_wake_queue_zid(5, 900, 1u << 14);
  CHECK(park_wake_pop(park_wake_ring(14), &k) && k.ask == 0 && !k.failed && park_key_is(&k, "v1", "new.test."));
  CHECK(park_wake_pop(park_wake_ring(14), &k) && k.ask == 2 && k.key == (((uint64_t)5 << 32) | 900));      /* (after it, in the order of the ring) */
  park_wake_flush();
  park_unregister_worker(14);
}

/* 0.7: the mark of an entry that waits for a by-name lookup: the wake or the failure by the name (the answer) clears it, the wake of every query (park_wake_all()) and a retry do not */
static void test_lookup_mark(void) {
  printf("[the lookup mark of an entry]\n");
  park_table_t t;
  CHECK(park_init(&t, 8));
  udp_ipc_t ipc = mk_ipc(7);
  uint8_t pay[40];
  memset(pay, 1, sizeof(pay));
  const int32_t a = park_udp(&t, 1000, 1500, "v1", "a.late.test.", 3, &ipc, pay, 40), b = park_udp(&t, 1000, 1500, "v1", "b.late.test.", 3, &ipc, pay, 40),
                c = park_udp(&t, 1000, 1500, "v1", "c.late.test.", 3, &ipc, pay, 40), d = park_udp(&t, 1000, 1500, "v1", "d.zone.test.", 3, &ipc, pay, 40);
  CHECK(a >= 0 && b >= 0 && c >= 0 && d >= 0 && !t.e[a].lookup);
  park_mark_lookup(&t, a);
  park_mark_lookup(&t, b);
  park_mark_lookup(&t, c);
  park_mark_lookup(&t, -1);                                                       /* (no entry: nothing) */
  park_mark_lookup(&t, 99);
  CHECK(t.e[a].lookup && t.e[b].lookup && t.e[c].lookup && !t.e[d].lookup);
  CHECK(park_retry(&t, "v1", "a.late.test.", 9000) == 1 && t.e[a].lookup);        /* (a retry leaves it waiting, still for the lookup) */
  CHECK(park_wake(&t, "v1", "a.late.test.") == 1 && t.e[a].state == PARK_READY && !t.e[a].lookup);     /* the answer */
  CHECK(park_fail(&t, "v1", "b.late.test.") == 1 && t.e[b].state == PARK_TIMEOUT && t.e[b].lookup && t.e[b].end == PARK_END_FAIL);   /* the failure (the mark stays: the worker answers a failed lookup "not ready") */
  CHECK(park_wake_all(&t) == 2 && t.e[c].state == PARK_READY && t.e[c].lookup && t.e[d].state == PARK_READY && !t.e[d].lookup);   /* no answer: the mark stays */
  park_mark_lookup(&t, c);                                                        /* (not waiting any more: nothing) */
  park_entry_t *e;
  while ((e = park_next_done(&t))) park_release(&t, e);
  CHECK(t.nfree == t.cap);
  const int32_t a2 = park_udp(&t, 1000, 1500, "v1", "a.late.test.", 3, &ipc, pay, 40);
  CHECK(a2 >= 0 && !t.e[a2].lookup);                                              /* (a new entry has no mark: the slot of an old one is cleared) */
  park_release(&t, &t.e[a2]);
  CHECK(t.nlook == 0);                                                            /* (every mark that was set was cleared: by the answer, the failure, the release) */
  park_free(&t);
}

/* 0.7: the entries that wait for a lookup are counted, and may take three quarters of the table (a flood of names that no zone has must leave room for the queries that wait for a zone) */
static void test_lookup_room(void) {
  printf("[the share of the table that the lookups may take]\n");
  park_table_t t;
  park_table_t none;
  memset(&none, 0, sizeof(none));
  CHECK(!park_lookup_room(&none));                                                /* (no table) */
  CHECK(park_init(&t, 8));
  udp_ipc_t ipc = mk_ipc(7);
  uint8_t pay[40];
  memset(pay, 1, sizeof(pay));
  int32_t id[8];
  int n = 0;
  char nm[40];
  while (park_lookup_room(&t)) {
    snprintf(nm, sizeof(nm), "n%d.late.test.", n);
    id[n] = park_udp(&t, 1000, 1500, "v1", nm, 3, &ipc, pay, 40);
    CHECK(id[n] >= 0);
    park_mark_lookup(&t, id[n]);
    park_mark_lookup(&t, id[n]);                                                  /* (marked twice: counted once) */
    n++;
  }
  CHECK(n == 6 && t.nlook == 6 && t.nfree == 2);                                  /* (8 entries: 6 for the lookups, 2 for the others) */
  const int32_t z = park_udp(&t, 1000, 1500, "v1", "zone.test.", 3, &ipc, pay, 40);
  CHECK(z >= 0 && !park_lookup_room(&t));                                         /* (an entry for a zone does not count, and is not refused) */
  CHECK(park_wake(&t, "v1", "n0.late.test.") == 1 && t.nlook == 5 && park_lookup_room(&t));       /* (the answer gives the share back) */
  CHECK(park_fail(&t, "v1", "n1.late.test.") == 1 && t.nlook == 5);                 /* (a failed lookup keeps its mark until the entry is released) */
  CHECK(park_wake_all(&t) == 5 && t.nlook == 5);                                  /* (a wake that is not an answer keeps the marks: the queries are parked again) */
  park_entry_t *e;
  while ((e = park_next_done(&t))) park_release(&t, e);
  CHECK(t.nlook == 0 && t.nfree == t.cap);
  park_free(&t);
}

/* 0.7: why an entry ended: its deadline, a failure, or a drop by the ingest thread (overload); the drops and the failures of the lookups are counted */
static void test_end_and_counters(void) {
  printf("[why an entry ended; the counters of the drops]\n");
  park_table_t t;
  CHECK(park_init(&t, 8));
  udp_ipc_t ipc = mk_ipc(7);
  uint8_t pay[40];
  memset(pay, 1, sizeof(pay));
  const int32_t a = park_udp(&t, 1000, 300, "v1", "a.late.test.", 3, &ipc, pay, 40), b = park_udp(&t, 1000, 700, "v1", "b.late.test.", 3, &ipc, pay, 40),
                c = park_udp(&t, 1000, 700, "v1", "c.zone.test.", 3, &ipc, pay, 40), d = park_udp(&t, 1000, 700, "v1", "d.zone.test.", 3, &ipc, pay, 40);
  CHECK(a >= 0 && b >= 0 && c >= 0 && d >= 0);
  park_mark_lookup(&t, b);
  CHECK(park_expire(&t, 1400) == 1 && t.e[a].state == PARK_TIMEOUT && t.e[a].end == PARK_END_TIME);      /* (the time is up) */
  CHECK(park_drop_key(&t, park_name_key("v1", "b.late.test.")) == 1 && t.e[b].state == PARK_TIMEOUT && t.e[b].end == PARK_END_DROP && t.e[b].lookup);   /* (dropped: the lookup queue was full) */
  CHECK(park_drop_key(&t, park_name_key("v1", "c.zone.test.")) == 1 && t.e[c].state == PARK_TIMEOUT && t.e[c].end == PARK_END_DROP);      /* (a wait queue that was full, for a zone) */
  CHECK(park_drop_key(&t, park_name_key("v1", "c.zone.test.")) == 0 && park_drop_key(&t, park_name_key("v1", "nobody.test.")) == 0);
  CHECK(park_fail(&t, "v1", "d.zone.test.") == 1 && t.e[d].end == PARK_END_FAIL);
  park_entry_t *e;
  while ((e = park_next_done(&t))) park_release(&t, e);
  CHECK(t.nfree == t.cap && t.nlook == 0);
  park_free(&t);
  uint64_t before[PARK_CNT_N];
  for (int i = 0; i < PARK_CNT_N; i++) before[i] = park_cnt_get(i);
  for (int i = 0; i < PARK_CNT_N; i++) {
    park_cnt_note(i);
    park_cnt_note(i);
  }
  park_cnt_note(-1);                                                              /* (no such counter: nothing) */
  park_cnt_note(PARK_CNT_N);
  for (int i = 0; i < PARK_CNT_N; i++) CHECK(park_cnt_get(i) == before[i] + 2);
  CHECK(park_cnt_get(-1) == 0 && park_cnt_get(PARK_CNT_N) == 0);
  /* the wake of a drop: the key says so (PARK_ASK_DROP), to every worker or to one */
  park_register_worker(13, -1);
  park_register_worker(12, -1);
  park_key_t k;
  while (park_wake_pop(park_wake_ring(13), &k)) {}
  while (park_wake_pop(park_wake_ring(12), &k)) {}
  park_wake_queue_drop_one(13, "v1", "x.late.test.");
  CHECK(park_wake_pop(park_wake_ring(13), &k) && k.ask == PARK_ASK_DROP && !k.failed && park_key_is(&k, "v1", "x.late.test.") && !park_wake_pop(park_wake_ring(12), &k));
  park_wake_queue_drop_all("v1", "y.late.test.");
  CHECK(park_wake_pop(park_wake_ring(13), &k) && k.ask == PARK_ASK_DROP && park_key_is(&k, "v1", "y.late.test.") && park_wake_pop(park_wake_ring(12), &k) && k.ask == PARK_ASK_DROP);
  park_wake_queue_drop_one(13, "v1", "");                                         /* (a name that does not fit: nothing) */
  CHECK(!park_wake_pop(park_wake_ring(13), &k));
  park_wake_flush();
  park_unregister_worker(13);
  park_unregister_worker(12);
}

/* 0.7: the names whose lookup was shed are remembered (park_shed_*): held for the ttl, renewed by a second shed, forgotten by a release, a full window gives its oldest entry up, a ttl of 0 remembers nothing,
 * a stamp a little ahead of the reader's clock is not stale, a stamp that is far off is */
static void test_shed_names(void) {
  printf("[the shed names]\n");
  const uint64_t n0 = park_shed_remembered(), r0 = park_shed_releases();
  const int64_t T = 100000;
  const uint64_t ka = park_lookup_claim_key("v1", "a.late.test."), kb = park_lookup_claim_key("v1", "b.late.test.");
  CHECK(ka != kb);
  park_shed_set_ttl(0);                                                           /* (no ttl: nothing is remembered, nothing held) */
  park_shed_remember(ka, T);
  CHECK(!park_shed_held(ka, T) && park_shed_remembered() == n0);
  park_shed_set_ttl(1500);
  CHECK(!park_shed_held(ka, T) && !park_shed_held(kb, T));
  park_shed_remember(ka, T);
  CHECK(park_shed_held(ka, T) && park_shed_held(ka, T + 1499) && !park_shed_held(ka, T + 1500) && !park_shed_held(kb, T) && park_shed_remembered() == n0 + 1);
  CHECK(park_shed_held(ka, T - 500) && !park_shed_held(ka, T - 5000));            /* (a clock behind the writer's by a little: the entry is new, not stale; one that is far behind: another age) */
  park_shed_remember(ka, T + 1000);                                               /* (shed again: the time is renewed, in the same slot) */
  CHECK(park_shed_held(ka, T + 2499) && !park_shed_held(ka, T + 2500));
  park_shed_remember(kb, T + 1000);
  CHECK(park_shed_held(kb, T + 1200) && park_shed_held(ka, T + 1200));
  park_shed_release(T + 1300);                                                    /* (released: every name remembered until then is free to be asked again) */
  CHECK(!park_shed_held(ka, T + 1300) && !park_shed_held(kb, T + 1301) && park_shed_releases() == r0 + 1);
  park_shed_remember(ka, T + 1302);                                               /* (and one that is shed after the release is held) */
  CHECK(park_shed_held(ka, T + 1400) && !park_shed_held(kb, T + 1400));
  park_shed_release(T + 1500);
  park_shed_release(T + 1600);                                                    /* (a release that had nothing to forget is not counted) */
  CHECK(!park_shed_held(ka, T + 1700) && park_shed_releases() == r0 + 2);
  /* a release and a shed in one millisecond: the stamp cannot tell before from after, so the names of the release's own millisecond are kept; the one shed after the release must be held (test_db_store proto7 part 7
   * saw its three shed names released by the catch-up of the same millisecond, floor = stamp + 1) */
  park_shed_remember(ka, T + 1750);
  park_shed_release(T + 1800);
  park_shed_remember(kb, T + 1800);
  CHECK(!park_shed_held(ka, T + 1800) && park_shed_held(kb, T + 1800) && park_shed_held(kb, T + 1900) && park_shed_releases() == r0 + 3);
  park_shed_release(T + 1901);
  CHECK(!park_shed_held(kb, T + 1901));
  /* a window of PARK_SHED_WIN = 8 slots that are all live: the oldest gives its place up.  Keys that point at the same slot (key >> 8 equal) and differ in their high halves. */
  uint64_t kw[10];
  for (int i = 0; i < 10; i++) kw[i] = ((uint64_t)(0x1000 + i) << 32) | 0x5500u | 1u;
  const int64_t W = T + 10000;
  for (int i = 0; i < 9; i++) park_shed_remember(kw[i], W + i * 10);
  CHECK(!park_shed_held(kw[0], W + 100) && park_shed_held(kw[1], W + 100) && park_shed_held(kw[8], W + 100));      /* (the first of nine is the oldest: out) */
  park_shed_remember(kw[9], W + 200);
  CHECK(park_shed_held(kw[9], W + 200) && !park_shed_held(kw[1], W + 200) && park_shed_held(kw[2], W + 200));
  park_shed_remember(kw[0], W + 300);                                             /* (every slot is live still: the oldest, kw[2], makes room) */
  CHECK(park_shed_held(kw[0], W + 300) && !park_shed_held(kw[2], W + 300) && park_shed_held(kw[3], W + 300));
  park_shed_release(W + 1000);
  CHECK(!park_shed_held(kw[0], W + 1000) && !park_shed_held(kw[9], W + 1000));
  park_shed_set_ttl(100);
  park_shed_remember(kw[3], W + 2000);
  park_shed_remember(kw[4], W + 2050);
  CHECK(park_shed_held(kw[3], W + 2099) && !park_shed_held(kw[3], W + 2100) && park_shed_held(kw[4], W + 2100));
  park_shed_remember(kw[1], W + 2200);                                            /* (a name that is not in the window takes a slot of an entry that is over) */
  CHECK(park_shed_held(kw[1], W + 2200) && !park_shed_held(kw[4], W + 2200));
  park_shed_set_ttl(1500);
  /* the whole table is used (PARK_SHED_SLOTS, not the mask of the claim table): keys whose slots differ only above the claim table's 32768 slots are in windows of their own, so nine of them are all held
   * (0.7 review: with the claim mask they shared one window of eight and the first gave its place up) */
  uint64_t kx[9];
  for (int i = 0; i < 9; i++) kx[i] = ((uint64_t)(0x2000 + i) << 32) | ((uint64_t)(i % 8) << 23) | 0x7700u | 1u;
  const int64_t X = W + 5000;
  for (int i = 0; i < 9; i++) park_shed_remember(kx[i], X + i);
  for (int i = 0; i < 9; i++) CHECK(park_shed_held(kx[i], X + 20));
  park_shed_release(X + 100);
}

/* 0.7, PARK_PEND_LOOKUP: the request of a lookup that a full ring refused stays with the entry that waits; when that entry goes first (time, release) the entry for the same name that waits too takesit over;
 * a lone entry that goes takes it with it */
static void test_lookup_pending(void) {
  printf("[a lookup that a full ring refused]\n");
  park_table_t t;
  CHECK(park_init(&t, 8));
  udp_ipc_t ipc = mk_ipc(7);
  uint8_t pay[40];
  memset(pay, 1, sizeof(pay));
  const int32_t p1 = park_udp(&t, 1000, 300, "v1", "p.late.test.", 3, &ipc, pay, 40), p2 = park_udp(&t, 1000, 700, "v1", "p.late.test.", 3, &ipc, pay, 40);
  CHECK(p1 >= 0 && p2 >= 0);
  park_mark_lookup(&t, p1);
  park_mark_lookup(&t, p2);
  park_pending_set(&t, &t.e[p1], PARK_PEND_LOOKUP, 0, 0);
  CHECK(t.nunsent == 1 && park_pending_head(&t) == &t.e[p1] && t.e[p1].pend == PARK_PEND_LOOKUP && t.e[p2].pend == PARK_PEND_NONE);
  CHECK(park_expire(&t, 1400) == 1 && t.e[p1].state == PARK_TIMEOUT && t.nunsent == 0);     /* (the first entry's time is up: it is not asked for any more ...) */
  park_entry_t *e = park_next_done(&t);
  CHECK(e == &t.e[p1]);
  park_release(&t, e);                                                            /* (... and the entry that waits for the same name takes its request over) */
  CHECK(t.nunsent == 1 && park_pending_head(&t) == &t.e[p2] && t.e[p2].pend == PARK_PEND_LOOKUP);
  park_pending_done(&t, &t.e[p2]);                                                /* (made: the worker's ring had room) */
  CHECK(t.nunsent == 0 && t.e[p2].pend == PARK_PEND_NONE && park_pending_head(&t) == NULL);
  park_pending_set(&t, &t.e[p2], PARK_PEND_LOOKUP, 0, 0);
  park_release(&t, &t.e[p2]);                                                     /* (a lone entry that goes takes the request with it: nothing waits for the name) */
  CHECK(t.nunsent == 0 && park_pending_head(&t) == NULL && t.nfree == t.cap && t.nlook == 0);
  park_free(&t);
}

/* 0.7 review: the claim of a lookup is a key of its own, not the zone's (a lookup of the name "x.test." in flight must not make the fetch of the zone "x.test." a duplicate), and the end of a
 * claimed request is told to the workers that asked for it, not pushed into the wake ring of every worker (a flood of shed requests overflowed the rings) */
static void test_lookup_claim_and_workers(void) {
  printf("[claims: the key of a lookup, the workers of a claim]\n");
  const uint64_t zk = park_claim_key("v1", "x.test."), lk = park_lookup_claim_key("v1", "x.test.");
  CHECK(zk != 0 && lk != 0 && zk != lk && lk == park_lookup_claim_key("v1", "x.test.") && lk != park_lookup_claim_key("v2", "x.test."));
  CHECK(park_claim_mark(lk) && park_claim_held(lk) && !park_claim_held(zk));          /* (the lookup's mark is not the zone's) */
  CHECK(park_claim_mark(zk) && park_claim_held(zk));                                  /* ... and the zone's fetch may still be claimed */
  park_claim_clear(lk);
  CHECK(!park_claim_held(lk) && park_claim_held(zk));
  park_claim_clear(zk);
  CHECK(!park_claim_held(zk));
  /* the workers that asked: only they get the key; the wake rings of the others stay empty */
  for (int w = 0; w < 5; w++) park_register_worker(w, -1);
  park_key_t k;
  for (int w = 0; w < 5; w++) while (park_wake_pop(park_wake_ring(w), &k)) {}
  CHECK(park_claim_mark(lk));
  park_claim_note_worker(lk, 1);
  park_claim_note_worker(lk, 3);
  park_claim_note_worker(lk, 3);
  park_claim_note_worker(lk, -1);                                                     /* (not a worker: ignored) */
  park_claim_note_worker(lk, 99999);
  park_wake_queue_claim("v1", "x.test.", lk, false, PARK_ASK_DROP);
  int got[5] = {0};
  for (int w = 0; w < 5; w++) while (park_wake_pop(park_wake_ring(w), &k)) { got[w]++; CHECK(k.ask == PARK_ASK_DROP && k.key == park_name_key("v1", "x.test.") && !k.failed); }
  CHECK(got[0] == 0 && got[1] == 1 && got[2] == 0 && got[3] == 1 && got[4] == 0);
  park_wake_queue_claim("v1", "x.test.", lk, true, 0);                                /* (a failure: the same workers, with the failed flag) */
  for (int w = 0; w < 5; w++) { int n = 0; while (park_wake_pop(park_wake_ring(w), &k)) { n++; CHECK(k.failed && k.ask == 0); } CHECK(n == ((w == 1 || w == 3) ? 1 : 0)); }
  park_claim_clear(lk);                                                               /* the claim is over: the set goes with it */
  park_wake_queue_claim("v1", "x.test.", lk, false, 0);                               /* a claim nobody knows is told to every worker that is registered */
  for (int w = 0; w < 5; w++) { int n = 0; while (park_wake_pop(park_wake_ring(w), &k)) n++; CHECK(n == 1); }
  CHECK(park_claim_mark(lk));                                                         /* a claim with no worker noted: every worker too (nothing is known) */
  park_wake_queue_claim("v1", "x.test.", lk, false, PARK_ASK_DROP);
  for (int w = 0; w < 5; w++) { int n = 0; while (park_wake_pop(park_wake_ring(w), &k)) n++; CHECK(n == 1); }
  park_claim_note_worker(lk, 1);
  park_claim_clear(lk);
  CHECK(park_claim_mark(lk));                                                         /* a mark that was cleared and made again starts with no worker (a stale bit would limit the wake to worker 1) */
  park_wake_queue_claim("v1", "x.test.", lk, false, PARK_ASK_DROP);
  for (int w = 0; w < 5; w++) { int n = 0; while (park_wake_pop(park_wake_ring(w), &k)) n++; CHECK(n == 1); }
  park_claim_clear(lk);
  for (int w = 0; w < 5; w++) park_unregister_worker(w);
}

/* Flake row 103 (0.7): a producer of a wake ring that finds the producers' lock taken gives its CPU away (dns_spin.h).  It used to spin without bound; with the holder
 * preempted on a busy host (the CI VM, 4 vCPU, the suite at -j4) the spinners kept the CPU from it for 1 to 3 s, and the ingest thread and the store threads, the producers,
 * stalled every query that waited for them (names with no zone too).  The lock is held here for WL_HOLD_MS by the test (a holder that does not run): the producer waits that
 * long, the key is in the ring after it, and the producer's own CPU time over the wait is a small part of it (a spin would use all of it). */
#define WL_HOLD_MS 300
#define WL_PRODUCERS 4
#define WL_KEYS 20000
static park_wake_ring_t g_wl_ring;
static _Atomic int g_wl_phase;
static _Atomic int64_t g_wl_cpu_ns, g_wl_wall_ns;
static int64_t wl_ns(clockid_t c) {
  struct timespec ts;
  clock_gettime(c, &ts);
  return (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
}
static void *wl_waiter(void *arg) {
  (void)arg;
  const int64_t c0 = wl_ns(CLOCK_THREAD_CPUTIME_ID), w0 = wl_ns(CLOCK_MONOTONIC);
  atomic_store(&g_wl_phase, 1);
  (void)park_wake_push_key(&g_wl_ring, 42, false, false, false);
  atomic_store(&g_wl_cpu_ns, wl_ns(CLOCK_THREAD_CPUTIME_ID) - c0);
  atomic_store(&g_wl_wall_ns, wl_ns(CLOCK_MONOTONIC) - w0);
  return NULL;
}
static void *wl_producer(void *arg) {
  const uint64_t base = (uint64_t)(intptr_t)arg * WL_KEYS;
  for (uint64_t i = 0; i < WL_KEYS; i++) (void)park_wake_push_key(&g_wl_ring, base + i + 1, false, false, false);
  return NULL;
}
static uint8_t g_wl_seen[WL_PRODUCERS * WL_KEYS + 1];
static uint64_t g_wl_got, g_wl_dup;                      /* (the consumer's; read after its join) */
static void *wl_consumer(void *arg) {
  (void)arg;
  park_key_t k;
  for (;;) {
    const bool last = atomic_load(&g_wl_phase) == 1;     /* (read before the pops: a key pushed before the phase changed is taken by them) */
    while (park_wake_pop(&g_wl_ring, &k)) {
      if (k.key >= 1 && k.key <= (uint64_t)WL_PRODUCERS * WL_KEYS && g_wl_seen[k.key]++) g_wl_dup++;
      g_wl_got++;
    }
    if (last) return NULL;
  }
}
static void test_wake_ring_lock(void) {
  printf("[a producer of a wake ring waits for a held lock without spinning; producers that take turns lose no key]\n");
  memset(&g_wl_ring, 0, sizeof(g_wl_ring));
  atomic_store(&g_wl_ring.plock, true);                  /* (the holder that does not run) */
  pthread_t th;
  pthread_create(&th, NULL, wl_waiter, NULL);
  while (atomic_load(&g_wl_phase) == 0) usleep(1000);
  usleep(WL_HOLD_MS * 1000);
  CHECK(atomic_load(&g_wl_ring.head) == 0);             /* (it waited for the lock) */
  atomic_store_explicit(&g_wl_ring.plock, false, memory_order_release);
  pthread_join(th, NULL);
  park_key_t k;
  CHECK(park_wake_pop(&g_wl_ring, &k) && k.key == 42 && !atomic_load(&g_wl_ring.plock));
  const int64_t cpu = atomic_load(&g_wl_cpu_ns), wall = atomic_load(&g_wl_wall_ns);
  printf("  the producer waited %lld ms and used %lld ms of CPU\n", (long long)(wall / 1000000), (long long)(cpu / 1000000));
  CHECK(wall >= (WL_HOLD_MS - 50) * 1000000ll);
  CHECK(cpu < WL_HOLD_MS * 1000000ll / 4);               /* (a spin uses about WL_HOLD_MS of CPU) */
  /* four producers at once, one consumer: every key is taken once or counted as dropped (a full ring) */
  memset(&g_wl_ring, 0, sizeof(g_wl_ring));
  pthread_t pr[WL_PRODUCERS];
  atomic_store(&g_wl_phase, 0);
  pthread_t co;
  pthread_create(&co, NULL, wl_consumer, NULL);
  for (long i = 0; i < WL_PRODUCERS; i++) pthread_create(&pr[i], NULL, wl_producer, (void *)(intptr_t)i);
  for (int i = 0; i < WL_PRODUCERS; i++) pthread_join(pr[i], NULL);
  atomic_store(&g_wl_phase, 1);                          /* (the consumer takes what is left, then ends) */
  pthread_join(co, NULL);
  const uint64_t got = g_wl_got, dup = g_wl_dup;
  printf("  %llu keys taken, %llu dropped (a full ring), %llu twice\n", (unsigned long long)got, (unsigned long long)atomic_load(&g_wl_ring.dropped), (unsigned long long)dup);
  CHECK(dup == 0 && got + atomic_load(&g_wl_ring.dropped) == (uint64_t)WL_PRODUCERS * WL_KEYS);
  CHECK(!atomic_load(&g_wl_ring.plock));
}

int main(int argc, char **argv) {
  g_self = argv[0];
  if (argc > 1 && strcmp(argv[1], "parkmem") == 0) return park_mem_child();
  test_table();
  test_tcp();
  test_rings();
  test_concurrent();
  test_any();
  test_slots_not_starved();
  test_stats();
  test_places();
  test_rate();
  test_gate_stress();
  test_claim_ring();
  test_claims();
  test_indexed_table();
  test_pending();
  test_attach_ring();
  test_attach_adopt();
  test_cold_handoff();
  test_cold_hand_over();
  test_fg_attach();
  test_fg_count();
  test_attach_shed_order();
  test_park_max_memory();
  test_claim_race();
  test_att_group_and_ask();
  test_att_tag();
  test_lookup_mark();
  test_lookup_room();
  test_end_and_counters();
  test_shed_names();
  test_lookup_pending();
  test_lookup_claim_and_workers();
  test_wake_ring_lock();
#ifdef __FreeBSD__
  test_wake_queue();
  test_sleep_protocol();
  test_sleep_race();
#endif
  printf("\n%d checks, %d failed\n", g_checks, g_failed);
  if (g_failed) return 1;
  printf("=== test_park: all checks passed ===\n");
  return 0;
}
