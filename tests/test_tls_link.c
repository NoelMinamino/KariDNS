/*
 * test_tls_link.c - the message link between the Backend and karidns-tls (0.8 A3): src/tls/tls_ring.c, src/tls/tls_conn.c (the connections of karidns-tls) and
 * src/server/core/dns_tls_conn.c (the slots of the Backend), without a process, a socket or a clock.
 *
 *   rings        every size of a message, round the end and round 2^32; full and empty; every position and every header that cannot be
 *   karidns-tls  every state and every deadline to the millisecond, the gate, the pool, who goes when it is empty; every rule for what the Backend sends
 *   Backend      every state and every limit to the tick, a CLOSE without room, the end of a query in every state; every rule for what karidns-tls sends
 *   transfers    tls_xfer_cases.h: the channels, both sides (dns_tls_xfer.c)
 *   model        tls_link_model.h: both sides, the real code, against each other
 * Each check is there because a build without the rule fails it: tests/tls_link_mutants.pl.  The bells are in test_tls_bell.c.
 *
 *   test_tls_link [RUNS]                  everything, the model with RUNS runs (400)
 *   test_tls_link model RUNS [SEED]       only the model
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "dns_tls_conn.h"
#include "dns_tls_xfer.h"
#include "tls_conn.h"
#include "tls_ring.h"

static long g_checks, g_failed;
#define CHECK(cond) do { g_checks++; if (!(cond)) { if (g_failed++ < 12) printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static int g_logged;                       /* lines with the code */
void syslog(int priority, const char *format, ...) {
  char line[512];
  va_list ap;
  va_start(ap, format);
  vsnprintf(line, sizeof(line), format, ap);
  va_end(ap);
  if ((priority & 7) == LOG_ERR && strstr(line, "[TLS] (tls.link.broken) ") == line) g_logged++;
}

/* ---- both sides on one memory ---- */

typedef struct {
  tls_link_mem_t *mem;
  tls_shm_t stats;
  tls_front_t f;
  tls_conn_t *conn;
  tls_chunk_t *chunk;
  tls_back_t b;
  tls_slot_t *slot;
  tls_xfers_t t;
  uint8_t buf[TLS_FRAME_MAX];
} world_t;

static world_t *world_new(uint32_t n, uint32_t chunks) {
  world_t *const w = calloc(1, sizeof(*w));
  w->mem = aligned_alloc(4096, sizeof(tls_link_mem_t));
  memset(w->mem, 0, sizeof(*w->mem));
  w->conn = calloc(n, sizeof(tls_conn_t));
  w->slot = calloc(n, sizeof(tls_slot_t));
  w->chunk = malloc((chunks ? chunks : 1) * sizeof(tls_chunk_t));
  tls_front_init(&w->f, w->mem, w->conn, n, 4, w->chunk, chunks, 30000, &w->stats);
  tls_back_init(&w->b, w->slot, n, &w->stats);
  tls_back_link(&w->b, w->mem, 1, 0);
  tls_xfers_init(&w->t);
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) w->t.x[i].sleeper.kq = -1;      /* (no thread sleeps here) */
  tls_xfers_link(&w->t, w->mem, 1);
  return w;
}

static void world_free(world_t *w) {
  free(w->mem);
  free(w->conn);
  free(w->slot);
  free(w->chunk);
  free(w);
}

/* All four positions at p, as after a long time */
static void ends_at(uint32_t p, tls_ring_t *w, tls_ring_t *r) {
  w->pos = w->seen = r->pos = r->seen = p;
  atomic_store(w->ours, p);
  atomic_store(r->ours, p);
}

static void fill(uint8_t *p, size_t n, uint32_t seed) {
  for (size_t i = 0; i < n; i++) {
    seed = seed * 1664525u + 1013904223u;
    p[i] = (uint8_t)(seed >> 24);
  }
}

/* ---- rings ---- */

static void test_ring_sizes(void) {
  printf("[ring: all sizes, round the end, round 2^32]\n");
  world_t *const w = world_new(1, 1);
  static uint8_t in[TLS_FRAME_MAX], out[TLS_FRAME_MAX];
  fill(in, sizeof(in), 1);
  for (int side = 0; side < 2; side++) {
    tls_ring_t *const wr = side ? &w->b.a : &w->f.q, *const rd = side ? &w->f.a : &w->b.q;
    ends_at((uint32_t)0 - 40u * 1024 * 1024, wr, rd);      /* (the sum of all sizes is 2 GB: 2^32 is passed on the way) */
    long bad = 0;
    for (uint32_t n = 0; n <= TLS_FRAME_MAX; n++) {
      tls_frame_t f = { .type = (uint16_t)(n % 7 + 1), .flags = (uint16_t)n, .len = n, .slot = ~n, .gen = ((uint64_t)n << 32) | 5, .qid = n * 3, .aux = n ^ 0x55555555u }, g;
      const uint32_t cut = n / 3;
      const struct iovec v[3] = { { in, cut }, { in + cut, 0 }, { in + cut, n - cut } };
      tls_broken_t why = TLS_OK;
      memset(out, 0xee, 8);
      if (tls_ring_put(wr, &f, v, 3) != 1 || !tls_ring_any(rd) || tls_ring_get(rd, &g, out, &why) != 1 || memcmp(&f, &g, sizeof(f)) != 0 || memcmp(in, out, n) != 0) bad++;
      if (tls_ring_any(rd) || tls_ring_get(rd, &g, out, &why) != 0 || tls_ring_room(wr) != (int64_t)wr->cap) bad++;
    }
    CHECK(bad == 0);
    CHECK(wr->pos == rd->pos && wr->pos % 8 == 0 && wr->pos < 0xd0000000u);      /* it went round 2^32 */
  }
  /* the header in two parts, at the end: each of its three places; and a payload that ends there */
  for (uint32_t at = 8; at <= 48; at += 8) {
    ends_at(TLS_Q_CAP - at, &w->f.q, &w->b.q);
    tls_frame_t f = { .type = TLS_F_QUERY, .len = 16, .gen = 7 }, g;
    const struct iovec v = { in, 16 };
    tls_broken_t why;
    memset(w->mem->a, 0xaa, 64);
    CHECK(tls_ring_put(&w->f.q, &f, &v, 1) == 1 && w->mem->a[0] == 0xaa && memcmp(w->mem->a, w->mem->a + 1, 63) == 0);      /* (what lies behind the ring) */
    CHECK(tls_ring_get(&w->b.q, &g, out, &why) == 1 && memcmp(&f, &g, sizeof(f)) == 0 && memcmp(in, out, 16) == 0);
  }
  world_free(w);
}

static void test_ring_full(void) {
  printf("[ring: full, empty]\n");
  world_t *const w = world_new(1, 1);
  tls_ring_t *const wr = &w->f.q, *const rd = &w->b.q;
  static uint8_t in[TLS_Q_CAP], out[TLS_FRAME_MAX];
  ends_at(0xffffff00u, wr, rd);
  tls_frame_t g;
  tls_broken_t why = TLS_OK;
  const struct iovec v = { in, 100 };      /* 136 octets with its header */
  int n = 0;
  for (;; n++) {
    fill(in, 100, (uint32_t)n);
    tls_frame_t f = { .type = TLS_F_QUERY, .len = 100, .qid = (uint32_t)n };
    const int r = tls_ring_put(wr, &f, &v, 1);
    if (r != 1) {
      CHECK(r == 0);
      break;
    }
  }
  CHECK(n == (int)(TLS_Q_CAP / 136));
  CHECK(tls_ring_room(wr) == (int64_t)(TLS_Q_CAP - (uint32_t)n * 136));
  /* the rest is filled to the last octet; then not even a header */
  tls_frame_t f = { .type = TLS_F_QUERY, .len = (uint32_t)tls_ring_room(wr) - 32, .qid = (uint32_t)n };
  const struct iovec rest = { in, f.len };
  CHECK(tls_ring_put(wr, &f, &rest, 1) == 1 && tls_ring_room(wr) == 0);
  f.len = 0;
  const uint32_t before = atomic_load(wr->ours);
  CHECK(tls_ring_put(wr, &f, NULL, 0) == 0 && atomic_load(wr->ours) == before && wr->pos == before);
  for (int i = 0; i < n; i++) {
    fill(in, 100, (uint32_t)i);
    CHECK(tls_ring_get(rd, &g, out, &why) == 1 && g.qid == (uint32_t)i && g.len == 100 && memcmp(in, out, 100) == 0);
    if (i == 0) CHECK(tls_ring_room(wr) == 136);
  }
  CHECK(tls_ring_get(rd, &g, out, &why) == 1 && g.qid == (uint32_t)n && tls_ring_get(rd, &g, out, &why) == 0);
  CHECK(tls_ring_room(wr) == (int64_t)TLS_Q_CAP);
  world_free(w);
}

static void test_ring_bad(void) {
  printf("[ring: positions and headers that cannot be]\n");
  world_t *const w = world_new(1, 1);
  static uint8_t out[TLS_FRAME_MAX];
  tls_ring_t *const wr = &w->f.q, *const rd = &w->b.q;
  tls_frame_t g;
  /* the reader: the writer's position */
  static const struct { int32_t d; bool good; } tail[] = { { 0, true }, { 8, false }, { 24, false }, { 31, false }, { 33, false }, { -8, false }, { TLS_Q_CAP + 8, false }, { INT32_MIN, false } };
  for (size_t i = 0; i < sizeof(tail) / sizeof(tail[0]); i++) {
    ends_at(0xfffffff0u, wr, rd);
    atomic_store(wr->ours, 0xfffffff0u + (uint32_t)tail[i].d);
    tls_broken_t why = TLS_OK;
    const int r = tls_ring_get(rd, &g, out, &why);
    CHECK(tail[i].good ? r == 0 : r == -1 && why == TLS_BAD_POSITION);
    CHECK(rd->pos == 0xfffffff0u);
  }
  /* it goes back: 96 octets were there */
  ends_at(64, wr, rd);
  tls_frame_t f = { .type = TLS_F_QUERY };
  tls_broken_t why = TLS_OK;
  CHECK(tls_ring_put(wr, &f, NULL, 0) == 1 && tls_ring_put(wr, &f, NULL, 0) == 1 && tls_ring_put(wr, &f, NULL, 0) == 1);
  CHECK(tls_ring_get(rd, &g, out, &why) == 1);
  atomic_store(wr->ours, 64 + 64);
  CHECK(tls_ring_get(rd, &g, out, &why) == -1 && why == TLS_BAD_POSITION);
  atomic_store(wr->ours, 64 + 32);
  CHECK(tls_ring_get(rd, &g, out, &why) == -1 && why == TLS_BAD_POSITION);
  /* the writer: the reader's position */
  static const struct { int32_t d; int64_t room; } head[] = { { 0, TLS_Q_CAP }, { -8, -1 }, { 8, -1 }, { 4, -1 }, { INT32_MIN, -1 }, { -(int32_t)TLS_Q_CAP, -1 } };
  for (size_t i = 0; i < sizeof(head) / sizeof(head[0]); i++) {
    ends_at(0x10, wr, rd);
    atomic_store(rd->ours, 0x10u + (uint32_t)head[i].d);
    CHECK(tls_ring_room(wr) == head[i].room);
    CHECK(tls_ring_put(wr, &f, NULL, 0) == (head[i].room < 0 ? -1 : 1));
  }
  /* it goes back: what was free once stays free */
  ends_at(0, wr, rd);
  for (int i = 0; i < 4; i++) CHECK(tls_ring_put(wr, &f, NULL, 0) == 1);
  atomic_store(rd->ours, 64);
  CHECK(tls_ring_room(wr) == (int64_t)TLS_Q_CAP - 64);
  atomic_store(rd->ours, 68);
  CHECK(tls_ring_room(wr) == -1);
  atomic_store(rd->ours, 32);
  CHECK(tls_ring_room(wr) == -1);
  atomic_store(rd->ours, 96);
  CHECK(tls_ring_room(wr) == (int64_t)TLS_Q_CAP - 32);
  /* headers */
  static const struct { uint32_t magic, len, there; bool good; } h[] = {
    { TLS_FRAME_MAGIC, 8, 40, true }, { TLS_FRAME_MAGIC, 0, 32, true }, { TLS_FRAME_MAGIC ^ 1, 8, 40, false }, { 0, 0, 32, false }, { TLS_FRAME_MAGIC, 9, 40, false },
    { TLS_FRAME_MAGIC, TLS_FRAME_MAX, 32 + 65536, true }, { TLS_FRAME_MAGIC, TLS_FRAME_MAX + 1, 32 + 65536, false }, { TLS_FRAME_MAGIC, 0xffffffffu, 32, false }, { TLS_FRAME_MAGIC, 0xfffffff8u, TLS_Q_CAP, false },
  };
  for (size_t i = 0; i < sizeof(h) / sizeof(h[0]); i++) {
    ends_at(0, wr, rd);
    memset(w->mem->q, 0, 64);
    tls_frame_t x = { .magic = h[i].magic, .type = TLS_F_QUERY, .len = h[i].len };
    memcpy(w->mem->q, &x, sizeof(x));
    atomic_store(wr->ours, h[i].there);
    why = TLS_OK;
    const int r = tls_ring_get(rd, &g, out, &why);
    CHECK(h[i].good ? r == 1 && rd->pos == h[i].there && atomic_load(rd->ours) == h[i].there : r == -1 && why == TLS_BAD_FRAME && rd->pos == 0);
  }
  for (int i = 0; i < TLS_BAD_N; i++) CHECK(tls_broken_text((tls_broken_t)i)[0] != '\0' && strcmp(tls_broken_text((tls_broken_t)i), "an unknown reason") != 0);
  CHECK(strcmp(tls_broken_text(TLS_BAD_N), "an unknown reason") == 0);
  world_free(w);
}

/* ---- karidns-tls ---- */

/* The test is the Backend: whole control over what is in the A ring */
static int say(world_t *w, uint16_t type, const tls_conn_t *c, uint32_t qid, uint32_t len) {
  static uint8_t zero[TLS_FRAME_MAX];
  tls_frame_t f = { .type = type, .len = len, .slot = c->slot, .gen = c->gen, .qid = qid };
  const struct iovec v = { zero, len };
  return tls_ring_put(&w->b.a, &f, &v, 1);
}

static bool live_tick(world_t *w, int64_t now) {      /* the Backend's tick, with a karidns-tls that lives */
  atomic_fetch_add(&w->mem->t_beat.v, 1);
  return tls_back_tick(&w->b, now);
}

static bool hear(world_t *w, tls_frame_t *f) {
  tls_broken_t why;
  return tls_ring_get(&w->b.q, f, w->buf, &why) == 1;
}

static tls_conn_t *opened(world_t *w, uint32_t slot, uint64_t gen, int64_t now) {
  const tls_open_msg_t m = { .magic = TLS_OPEN_MAGIC, .slot = slot, .listener = slot % 4, .gen = gen };
  return tls_front_open(&w->f, &m, true, now);
}

static tls_conn_t *up(world_t *w, uint32_t slot, uint64_t gen, int64_t now) {
  tls_conn_t *const c = opened(w, slot, gen, now);
  tls_frame_t f;
  tls_front_ready(&w->f, c, 0x0304, 0, 1, now);
  tls_front_queries(&w->f);
  if (!hear(w, &f) || f.type != TLS_F_READY) CHECK(!"READY");
  return c;
}

/* A message of n octets from the client */
static bool ask(world_t *w, tls_conn_t *c, uint32_t n, int64_t now) {
  static uint8_t m[2 + TLS_FRAME_MAX];
  m[0] = (uint8_t)(n >> 8);
  m[1] = (uint8_t)n;
  fill(m + 2, n, n);
  return tls_front_received(&w->f, c, m, n + 2, now);
}

/* The socket is closed; the frame CLOSED must come, with this reason, and the place is free */
static void ends(world_t *w, tls_conn_t *c, tls_why_t why, bool clean, int line) {
  tls_frame_t f = { 0 };
  g_checks++;
  bool ok = tls_front_over(c) && c->why == why && c->clean == clean && tls_front_queries(&w->f) == 0;
  tls_front_closed(&w->f, c);
  ok = ok && !tls_front_over(c) && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.type == TLS_F_CLOSED && f.aux == why && f.len == 0 && f.qid == 0 && f.flags == 0 && f.slot == c->slot && f.gen == c->gen &&
       c->state == TLS_C_FREE && c->in.octets == 0 && c->out.octets == 0 && c->nopen == 0;
  if (!ok) {
    g_failed++;
    printf("  [FAIL] line %d: state %d, why %d (expected %d), clean %d, frame %d aux %u\n", line, c->state, c->why, why, c->clean, f.type, f.aux);
  }
}
#define ENDS(c, why, clean) ends(w, c, why, clean, __LINE__)

static void test_front_open(void) {
  printf("[karidns-tls: opening, handshake]\n");
  world_t *w = world_new(3, 64);
  tls_conn_t *c = opened(w, 1, 5, 1000);
  tls_frame_t f;
  CHECK(c == &w->conn[1] && c->state == TLS_C_HANDSHAKE && c->gen == 5 && c->listener == 1 && w->f.up == 0);
  CHECK(tls_front_tick(&w->f, 1000) == 11000 && tls_front_tick(&w->f, 10999) == 11000 && !tls_front_over(c));
  CHECK(!tls_front_reads(c) && tls_front_received(&w->f, c, (const uint8_t *)"abc", 3, 1000) && c->in.octets == 0);
  CHECK(tls_front_tick(&w->f, 11000) == -1 && tls_front_next(&w->f) == c && tls_front_next(&w->f) == NULL);
  ENDS(c, TLS_WHY_HANDSHAKE_TIME, false);
  /* its place and the next one */
  c = opened(w, 1, 6, 0);
  CHECK(c && c->state == TLS_C_HANDSHAKE);
  tls_front_fail(&w->f, c, TLS_WHY_HANDSHAKE);
  tls_front_fail(&w->f, c, TLS_WHY_LOST);  /* (the first reason stays) */
  ENDS(c, TLS_WHY_HANDSHAKE, false);
  c = opened(w, 1, 7, 0);
  tls_front_end(&w->f, c, false, 0);
  ENDS(c, TLS_WHY_LOST, false);
  /* READY carries what the Backend needs later */
  c = opened(w, 2, 8, 0);
  tls_front_ready(&w->f, c, 0x0303, TLS_READY_ALPN_DOT | TLS_READY_CLIENT_CERT, 77, 0);
  tls_front_ready(&w->f, c, 0x0304, 0, 78, 0);
  CHECK(tls_front_queries(&w->f) == 1 && hear(w, &f) && f.type == TLS_F_READY && f.slot == 2 && f.gen == 8 && f.aux == 0x0303 && f.flags == 3 && f.qid == 77 && f.len == 0 && w->f.up == 1);
  tls_front_closed(&w->f, c);              /* (not over: nothing happens) */
  CHECK(c->state == TLS_C_UP && tls_front_queries(&w->f) == 0);
  tls_front_fail(&w->f, c, TLS_WHY_LOST);
  CHECK(w->f.up == 0);
  ENDS(c, TLS_WHY_LOST, false);
  tls_front_fail(&w->f, c, TLS_WHY_LOST);
  tls_front_closed(&w->f, c);
  CHECK(c->state == TLS_C_FREE && tls_front_queries(&w->f) == 0);
  /* over before its READY went out: only CLOSED */
  c = opened(w, 0, 9, 0);
  tls_front_ready(&w->f, c, 0x0304, 0, 1, 0);
  tls_front_end(&w->f, c, true, 0);
  ENDS(c, TLS_WHY_CLIENT, true);
  /* no descriptor: still a CLOSED */
  tls_open_msg_t m = { .magic = TLS_OPEN_MAGIC, .slot = 0, .listener = 0, .gen = 10 };
  c = tls_front_open(&w->f, &m, false, 0);
  CHECK(c && c->state == TLS_C_GONE && !tls_front_over(c) && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.type == TLS_F_CLOSED && f.aux == TLS_WHY_NOT_TAKEN && f.gen == 10 && c->state == TLS_C_FREE);
  /* one that is GONE, whose CLOSED is not in the ring, keeps its place */
  m.gen = 11;
  c = tls_front_open(&w->f, &m, true, 0);
  tls_front_fail(&w->f, c, TLS_WHY_LOST);
  tls_front_closed(&w->f, c);
  m.gen = 12;
  CHECK(tls_front_open(&w->f, &m, true, 0) == NULL && w->f.broken == TLS_BAD_STATE);
  world_free(w);

  static const struct { tls_open_msg_t m; tls_broken_t why; } bad[] = {
    { { TLS_OPEN_MAGIC, 2, 3, 0, 6 }, TLS_OK },
    { { TLS_OPEN_MAGIC ^ 1, 2, 3, 0, 6 }, TLS_BAD_FRAME },
    { { TLS_OPEN_MAGIC, 2, 3, 1, 6 }, TLS_BAD_FRAME },
    { { TLS_OPEN_MAGIC, 3, 3, 0, 6 }, TLS_BAD_SLOT },
    { { TLS_OPEN_MAGIC, 2, 4, 0, 6 }, TLS_BAD_SLOT },
    { { TLS_OPEN_MAGIC, 2, 3, 0, 5 }, TLS_BAD_SLOT },
    { { TLS_OPEN_MAGIC, 2, 3, 0, 0 }, TLS_BAD_SLOT },
    { { TLS_OPEN_MAGIC, 1, 3, 0, 6 }, TLS_BAD_STATE },
  };
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    w = world_new(3, 4);
    opened(w, 1, 5, 0);
    const tls_conn_t *const r = tls_front_open(&w->f, &bad[i].m, true, 0);
    CHECK(w->f.broken == bad[i].why && (r != NULL) == (bad[i].why == TLS_OK));
    if (bad[i].why != TLS_OK) {            /* nothing goes on after that */
      const tls_open_msg_t good = { TLS_OPEN_MAGIC, 2, 3, 0, 9 };
      CHECK(tls_front_open(&w->f, &good, true, 0) == NULL && tls_front_answers(&w->f, 9, w->buf, 0) == -1 && tls_front_queries(&w->f) == -1 && tls_front_work(&w->f));
      const tls_open_msg_t other = { TLS_OPEN_MAGIC, bad[i].why == TLS_BAD_SLOT ? 1 : 99, 3, 0, 9 };
      CHECK(tls_front_open(&w->f, &other, true, 0) == NULL && w->f.broken == bad[i].why);      /* (the first reason stays) */
    }
    world_free(w);
  }
}

static void test_front_limits(void) {
  printf("[karidns-tls: the time limits that the manager gives]\n");
  world_t *const w = world_new(3, 64);
  tls_frame_t f;
  w->f.handshake_ms = 2500;
  w->f.initial_ms = 4000;
  w->f.idle_ms = 9000;
  tls_conn_t *c = opened(w, 0, 1, 1000);
  CHECK(tls_front_tick(&w->f, 3499) == 3500 && tls_front_tick(&w->f, 3500) == -1);
  ENDS(c, TLS_WHY_HANDSHAKE_TIME, false);
  w->f.handshake_ms = 60000;               /* (never more than the Backend counts on) */
  c = opened(w, 0, 2, 0);
  CHECK(c->deadline == TLS_HANDSHAKE_MS);
  tls_front_ready(&w->f, c, 0x0304, 0, 1, 10000);
  /* until the first whole message the one, from then on the other */
  CHECK(tls_front_queries(&w->f) == 1 && hear(w, &f) && tls_front_tick(&w->f, 10000) == 14000);
  CHECK(tls_front_received(&w->f, c, (const uint8_t *)"\0", 1, 13000) && tls_front_tick(&w->f, 13000) == 14000);
  CHECK(tls_front_received(&w->f, c, (const uint8_t *)"\0", 1, 13500) && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.type == TLS_F_QUERY);      /* (a message of 0 octets) */
  CHECK(say(w, TLS_F_NONE, c, f.qid, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 20000) == 1 && tls_front_tick(&w->f, 20000) == 29000 && tls_front_tick(&w->f, 29000) == -1);
  ENDS(c, TLS_WHY_IDLE, true);
  /* one that says nothing; and its place forgets that the last one spoke */
  c = up(w, 0, 3, 30000);
  CHECK(tls_front_tick(&w->f, 33999) == 34000 && tls_front_tick(&w->f, 34000) == -1);
  ENDS(c, TLS_WHY_IDLE, true);
  /* every look at the deadlines is a sign of life */
  const uint32_t beat = atomic_load(&w->mem->t_beat.v);
  (void)tls_front_tick(&w->f, 50000);
  CHECK(atomic_load(&w->mem->t_beat.v) == beat + 1);
  world_free(w);
}

static void test_front_messages(void) {
  printf("[karidns-tls: messages, idle, stall]\n");
  world_t *const w = world_new(2, 256);
  tls_conn_t *const c = up(w, 0, 1, 0);
  static uint8_t m[2 + TLS_FRAME_MAX];
  tls_frame_t f;
  /* octet by octet: a message is sent when it is whole, and only a whole one moves the idle time */
  m[0] = 0x04;
  m[1] = 0x01;                             /* 1025 */
  fill(m + 2, 1025, 9);
  CHECK(tls_front_tick(&w->f, 0) == 30000);
  for (int i = 0; i < 1026; i++) {
    CHECK(tls_front_reads(c) && tls_front_received(&w->f, c, m + i, 1, 20000));
    if (tls_front_queries(&w->f) != 0) CHECK(!"sent too early");
  }
  CHECK(tls_front_tick(&w->f, 20001) == 30000);
  CHECK(tls_front_received(&w->f, c, m + 1026, 1, 25000) && !tls_front_reads(c) && tls_front_tick(&w->f, 90000) == -1);      /* (a whole one waits: not idle, no more is read) */
  CHECK(tls_front_queries(&w->f) == 1 && hear(w, &f) && f.type == TLS_F_QUERY && f.len == 1025 && f.slot == 0 && f.gen == 1 && f.aux == 0 && f.flags == 0 && memcmp(w->buf, m + 2, 1025) == 0);
  CHECK(tls_front_next(&w->f) == c && tls_front_reads(c) && c->nopen == 1 && c->in.octets == 0 && w->f.pool.used == 0);
  CHECK(tls_front_tick(&w->f, 900000) == -1);      /* a query is open: never idle */
  /* its answer: the idle time runs from the last octet */
  const uint32_t q1 = f.qid;
  CHECK(say(w, TLS_F_ANSWER, c, q1, 3000) == 1 && tls_front_work(&w->f) && tls_front_answers(&w->f, 9, w->buf, 1000000) == 1 && c->nopen == 0 && c->out.octets == 3002 && tls_front_next(&w->f) == c);
  const uint8_t *p = NULL;
  CHECK(tls_front_out(&w->f, c, &p) == TLS_CHUNK - 8 && p[0] == 3000 >> 8 && p[1] == (uint8_t)3000 && p[2] == 0);
  CHECK(tls_front_gather(&w->f, c, w->buf, sizeof(w->buf)) == 3002 && tls_front_gather(&w->f, c, w->buf, 1500) == 1500 && tls_front_gather(&w->f, c, w->buf, 0) == 0 && w->buf[1] == (uint8_t)3000);
  /* 30 s without progress, from the moment the first octet waited; any octet starts them again */
  CHECK(tls_front_tick(&w->f, 1000000) == 1030000 && tls_front_tick(&w->f, 1029999) == 1030000);
  tls_front_sent(&w->f, c, 1, 1029999);
  CHECK(tls_front_tick(&w->f, 1059998) == 1059999);
  tls_front_sent(&w->f, c, 0, 1059998);    /* (nothing went) */
  tls_front_sent(&w->f, c, 5000, 1059998); /* (more than there is: ignored) */
  CHECK(c->out.octets == 3001 && tls_front_tick(&w->f, 1059998) == 1059999);
  tls_front_sent(&w->f, c, 3000, 1059998);
  CHECK(c->out.octets == 1);
  tls_front_sent(&w->f, c, 1, 1060000);
  CHECK(c->out.octets == 0 && tls_front_out(&w->f, c, &p) == 0 && w->f.pool.used == 0 && tls_front_tick(&w->f, 1060000) == 1090000);
  /* what the client has taken makes good a part of the time, and never more than has passed */
  tls_front_taken(c, 700, 1061000);
  CHECK(c->idle_from == 1060700 && tls_front_tick(&w->f, 1061000) == 1090700);
  tls_front_taken(c, 301, 1061000);
  CHECK(c->idle_from == 1061000 && c->progress <= 1061000);
  tls_front_taken(c, INT64_MAX, 1062000);
  CHECK(c->idle_from == 1062000 && c->progress == 1062000);
  /* a whole message moves it, and NONE is an end as well */
  CHECK(ask(w, c, 12, 1070000) && c->idle_from == 1070000 && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.qid != q1);
  CHECK(say(w, TLS_F_NONE, c, f.qid, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 1080000) == 1 && c->nopen == 0 && tls_front_tick(&w->f, 1109999) == 1110000 && !tls_front_over(c));
  CHECK(tls_front_tick(&w->f, 1110000) == -1);
  ENDS(c, TLS_WHY_IDLE, true);
  /* stall: an unread answer; a second answer does not start the time again */
  tls_conn_t *const d = up(w, 1, 2, 0);
  CHECK(ask(w, d, 20, 0) && ask(w, d, 20, 0) && tls_front_queries(&w->f) == 2 && hear(w, &f) && say(w, TLS_F_ANSWER, d, f.qid, 12) == 1 && hear(w, &f));
  CHECK(tls_front_answers(&w->f, 9, w->buf, 5000) == 1 && say(w, TLS_F_ANSWER, d, f.qid, 12) == 1 && tls_front_answers(&w->f, 9, w->buf, 20000) == 1);
  CHECK(tls_front_tick(&w->f, 34999) == 35000 && !tls_front_over(d) && tls_front_tick(&w->f, 35000) == -1);
  ENDS(d, TLS_WHY_STALLED, false);
  /* messages of 0 octets (the Backend decides what they are) and of the largest size, cut anywhere */
  tls_conn_t *const e = up(w, 1, 3, 0);
  m[0] = m[1] = 0xff;
  fill(m + 2, TLS_FRAME_MAX, 11);
  CHECK(ask(w, e, 0, 0) && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.len == 0);
  size_t at = 0;
  for (size_t k = 1; at < sizeof(m); k = k * 3 % 5003 + 1) {
    const size_t n = k < sizeof(m) - at ? k : sizeof(m) - at;
    CHECK(tls_front_reads(e) && tls_front_received(&w->f, e, m + at, n, 0));
    at += n;
  }
  CHECK(tls_front_queries(&w->f) == 1 && hear(w, &f) && f.len == TLS_FRAME_MAX && memcmp(w->buf, m + 2, TLS_FRAME_MAX) == 0 && w->f.pool.used == 0);
  world_free(w);
}

static void test_front_gate(void) {
  printf("[karidns-tls: 16 queries, the gate]\n");
  world_t *w = world_new(1, 1024);
  tls_conn_t *c = up(w, 0, 1, 0);
  tls_frame_t f;
  uint32_t qid[16];
  for (int i = 0; i < 40; i++) CHECK(ask(w, c, 12, 0));
  CHECK(tls_front_queries(&w->f) == 16 && c->nopen == 16 && tls_front_queries(&w->f) == 0 && !tls_front_reads(c));
  for (int i = 0; i < 16; i++) {
    CHECK(hear(w, &f));
    qid[i] = f.qid;
  }
  CHECK(say(w, TLS_F_ANSWER, c, qid[7], 12) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && tls_front_queries(&w->f) == 1 && c->nopen == 16);
  /* 64 KB wait for the client: no more queries, also with places free; one octet less, and they go on */
  CHECK(say(w, TLS_F_ANSWER, c, qid[0], 60000) == 1 && say(w, TLS_F_ANSWER, c, qid[1], 65536 - 60000 - 2 - 14 - 2) == 1);
  CHECK(tls_front_answers(&w->f, 9, w->buf, 0) == 2 && c->out.octets == 65536 && c->nopen == 14 && tls_front_queries(&w->f) == 0);
  tls_front_sent(&w->f, c, 1, 0);
  CHECK(tls_front_queries(&w->f) == 2 && c->nopen == 16);
  /* the gate holds back questions, never answers */
  CHECK(say(w, TLS_F_ANSWER, c, qid[2], 60000) == 1 && say(w, TLS_F_ANSWER, c, qid[3], 60000) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 2 && c->out.octets == 65535 + 120004);
  world_free(w);
  /* with many connections less for each */
  static const struct { uint32_t n, gate; } g[] = { { 1, 65536 }, { 128, 65536 }, { 200, 41943 }, { 1000, 8388 }, { 2048, 4096 }, { 3000, 4096 } };
  for (size_t i = 0; i < sizeof(g) / sizeof(g[0]); i++) {
    w = world_new(g[i].n, 256);
    for (uint32_t k = 0; k < g[i].n; k++) c = up(w, k, k + 1, 0);
    CHECK(w->f.up == g[i].n && ask(w, c, 12, 0) && ask(w, c, 12, 0) && ask(w, c, 12, 0) && ask(w, c, 12, 0) && tls_front_queries(&w->f) == 4);
    for (int k = 0; k < 4; k++) {
      CHECK(hear(w, &f));
      qid[k] = f.qid;
    }
    /* gate - 1 octets wait: the next query goes; one more octet, and it does not */
    const uint32_t a = g[i].gate - 3 > 60000 ? 60000 : g[i].gate - 3;
    CHECK(say(w, TLS_F_ANSWER, c, qid[0], a) == 1);
    if (g[i].gate - 1 > a + 2) CHECK(say(w, TLS_F_ANSWER, c, qid[1], g[i].gate - 1 - a - 4) == 1);
    CHECK(tls_front_answers(&w->f, 9, w->buf, 0) >= 1 && c->out.octets == g[i].gate - 1 && ask(w, c, 12, 0) && tls_front_queries(&w->f) == 1 && hear(w, &f));
    tls_front_sent(&w->f, c, 13, 0);
    CHECK(say(w, TLS_F_ANSWER, c, f.qid, 12) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && c->out.octets == g[i].gate && ask(w, c, 12, 0) && tls_front_queries(&w->f) == 0);
    world_free(w);
  }
}

static void test_front_end(void) {
  printf("[karidns-tls: the end of the client's side, CLOSE]\n");
  world_t *const w = world_new(2, 512);
  tls_frame_t f;
  /* 40 messages are here when the client ends its side (TLS 1.3, a FIN): all are asked and answered */
  tls_conn_t *c = up(w, 0, 1, 0);
  for (int i = 0; i < 40; i++) CHECK(ask(w, c, 12, 0));
  CHECK(tls_front_received(&w->f, c, (const uint8_t *)"\0\5abc", 5, 0));      /* (and a part of one) */
  tls_front_end(&w->f, c, false, 0);
  CHECK(c->state == TLS_C_DRAIN && !tls_front_reads(c) && tls_front_received(&w->f, c, (const uint8_t *)"\0", 1, 0));
  int asked = 0;
  while (c->state == TLS_C_DRAIN && asked < 100) {
    tls_front_queries(&w->f);
    if (!hear(w, &f)) break;
    asked++;
    CHECK(say(w, asked % 5 ? TLS_F_ANSWER : TLS_F_NONE, c, f.qid, asked % 5 ? 12 : 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1);
    if (asked < 39) tls_front_sent(&w->f, c, c->out.octets, 0);
  }
  CHECK(asked == 40 && c->state == TLS_C_DRAIN && c->out.octets == 14);
  CHECK(tls_front_tick(&w->f, 29999) == 30000);      /* (the client has to take them) */
  tls_front_sent(&w->f, c, 14, 0);
  ENDS(c, TLS_WHY_CLIENT, true);
  /* nothing due: over at once; an open query is waited for */
  c = up(w, 0, 2, 0);
  tls_front_end(&w->f, c, false, 0);
  ENDS(c, TLS_WHY_CLIENT, true);
  c = up(w, 0, 3, 0);
  CHECK(ask(w, c, 12, 0) && tls_front_queries(&w->f) == 1 && hear(w, &f));
  tls_front_end(&w->f, c, false, 0);
  CHECK(c->state == TLS_C_DRAIN && tls_front_tick(&w->f, 1000000) == -1 && say(w, TLS_F_NONE, c, f.qid, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1);
  ENDS(c, TLS_WHY_CLIENT, true);
  /* the ca-file of the listener has changed: what the Backend has is answered, and nothing more goes to it; also when the client had ended its side before */
  for (int k = 0; k < 2; k++) {
    c = up(w, 0, 100 + (uint64_t)k, 0);
    for (int i = 0; i < 18; i++) CHECK(ask(w, c, 12, 0));
    CHECK(tls_front_queries(&w->f) == 16 && tls_front_received(&w->f, c, (const uint8_t *)"\0\5abc", 5, 0));
    if (k) tls_front_end(&w->f, c, false, 0);
    tls_front_drain(&w->f, c);
    CHECK(c->state == TLS_C_DRAIN && c->in.octets == 0 && !tls_front_reads(c) && w->f.pool.used == 0);
    for (int i = 0; i < 16; i++) CHECK(hear(w, &f) && say(w, TLS_F_ANSWER, c, f.qid, 12) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && tls_front_queries(&w->f) == 0);
    CHECK(c->state == TLS_C_DRAIN && c->out.octets == 16 * 14);
    tls_front_sent(&w->f, c, 16 * 14, 0);
    ENDS(c, TLS_WHY_CLIENT, true);
  }
  /* ... before its READY went out: only CLOSED.  In the handshake, at its end and behind it: nothing */
  c = opened(w, 0, 102, 0);
  tls_front_drain(&w->f, c);
  CHECK(c->state == TLS_C_HANDSHAKE);
  tls_front_ready(&w->f, c, 0x0304, 0, 1, 0);
  tls_front_drain(&w->f, c);
  tls_front_drain(&w->f, c);
  ENDS(c, TLS_WHY_CLIENT, true);
  tls_front_drain(&w->f, c);
  CHECK(c->state == TLS_C_FREE);
  /* a close_notify of TLS 1.2: what is queued goes away */
  c = up(w, 0, 104, 0);
  CHECK(ask(w, c, 12, 0) && ask(w, c, 12, 0) && tls_front_queries(&w->f) == 2 && hear(w, &f) && say(w, TLS_F_ANSWER, c, f.qid, 500) == 1 && hear(w, &f) && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && c->out.octets == 502);
  tls_front_end(&w->f, c, true, 0);
  CHECK(w->f.pool.used == 0);
  ENDS(c, TLS_WHY_CLIENT, true);
  CHECK(say(w, TLS_F_ANSWER, c, f.qid, 500) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && !w->f.broken && w->f.pool.used == 0);      /* (its late answer) */

  /* CLOSE: from UP and from DRAIN, with queries open, messages waiting and answers queued: these go out, 10 s in all */
  for (int drain = 0; drain < 2; drain++) {
    c = up(w, 0, 105 + (uint64_t)drain, 0);
    for (int i = 0; i < 20; i++) CHECK(ask(w, c, 12, 0));
    CHECK(tls_front_queries(&w->f) == 16);
    if (drain) tls_front_end(&w->f, c, false, 0);
    for (int i = 0; i < 16; i++) CHECK(hear(w, &f));
    CHECK(say(w, TLS_F_ANSWER, c, f.qid, 100) == 1 && say(w, TLS_F_CLOSE, c, 0, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 1000) == 2);
    CHECK(c->state == TLS_C_LAST && c->nopen == 0 && c->in.octets == 0 && c->out.octets == 102 && tls_front_queries(&w->f) == 0 && !tls_front_reads(c) && tls_front_received(&w->f, c, (const uint8_t *)"\0", 1, 0) && c->in.octets == 0);
    tls_front_end(&w->f, c, false, 1000);  /* (says nothing new) */
    CHECK(c->state == TLS_C_LAST && tls_front_tick(&w->f, 1000) == 11000);
    tls_front_sent(&w->f, c, 100, 10999);  /* progress does not make it longer */
    CHECK(tls_front_tick(&w->f, 10999) == 11000 && w->f.up == 1);
    if (drain) CHECK(tls_front_tick(&w->f, 11000) == -1);
    else tls_front_sent(&w->f, c, 2, 10999);
    ENDS(c, TLS_WHY_ASKED, !drain);
    CHECK(w->f.up == 0);
  }
  /* nothing queued: at once */
  while (tls_front_next(&w->f)) {}
  c = up(w, 0, 107, 0);
  CHECK(say(w, TLS_F_CLOSE, c, 0, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && tls_front_next(&w->f) == c && c->awaited);
  ENDS(c, TLS_WHY_ASKED, true);
  /* the Backend counts the time (awaited): when its CLOSE meets a connection that is over, which is named again; for one of another generation it says nothing; and when no READY has gone out */
  c = up(w, 0, 108, 0);
  tls_front_end(&w->f, c, true, 0);
  while (tls_front_next(&w->f)) {}
  CHECK(c->state == TLS_C_GONE && !c->awaited && say(w, TLS_F_ANSWER, c, 77, 100) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && !c->awaited && !tls_front_next(&w->f));
  CHECK(say(w, TLS_F_CLOSE, c, 0, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && c->awaited && c->why == TLS_WHY_CLIENT && tls_front_next(&w->f) == c && !tls_front_next(&w->f));
  ENDS(c, TLS_WHY_CLIENT, true);
  c = up(w, 0, 109, 0);
  c->say_ready = true;                     /* (it did not fit into the ring) */
  tls_front_end(&w->f, c, true, 0);
  CHECK(c->awaited);
  ENDS(c, TLS_WHY_CLIENT, true);
  c = up(w, 0, 110, 0);
  tls_front_end(&w->f, c, true, 0);
  c->gen--;                                /* (a CLOSE for the one that had the place before) */
  CHECK(say(w, TLS_F_CLOSE, c, 0, 0) == 1);
  c->gen++;
  CHECK(tls_front_answers(&w->f, 9, w->buf, 0) == 1 && !c->awaited);
  ENDS(c, TLS_WHY_CLIENT, true);
  world_free(w);
}

static void test_front_room(void) {
  printf("[karidns-tls: no room in the Q ring]\n");
  world_t *const w = world_new(4, 512);
  tls_conn_t *const a = up(w, 0, 1, 0), *const b = up(w, 1, 2, 0), *const c = up(w, 2, 3, 0);
  tls_frame_t f;
  /* in turn: one frame each */
  for (int i = 0; i < 3; i++) CHECK(ask(w, a, 100, 0) && ask(w, b, 100, 0));
  CHECK(ask(w, c, 100, 0) && tls_front_queries(&w->f) == 7);
  static const uint32_t order[7] = { 0, 1, 2, 0, 1, 0, 1 };
  for (int i = 0; i < 7; i++) CHECK(hear(w, &f) && f.slot == order[i]);
  CHECK(tls_front_wants(&w->f) == TLS_WANT_DATA && !tls_front_work(&w->f));
  /* the ring is full: the first in the row waits, and the frame of nobody else goes past it; CLOSED waits too, and the place with it */
  w->f.q.cap = w->b.q.cap = 256;
  ends_at(0, &w->f.q, &w->b.q);
  CHECK(ask(w, a, 100, 0) && ask(w, b, 100, 0) && tls_front_queries(&w->f) == 1);
  tls_front_fail(&w->f, c, TLS_WHY_LOST);
  tls_front_closed(&w->f, c);
  CHECK(tls_front_queries(&w->f) == 0 && w->f.blocked == 136 && c->state == TLS_C_GONE && tls_front_wants(&w->f) == (TLS_WANT_DATA | TLS_WANT_ROOM) && !tls_front_work(&w->f));
  CHECK(hear(w, &f) && f.slot == 0 && tls_front_work(&w->f) && tls_front_queries(&w->f) == 2 && hear(w, &f) && f.slot == 1 && hear(w, &f) && f.type == TLS_F_CLOSED && f.slot == 2 && c->state == TLS_C_FREE);
  CHECK(tls_front_wants(&w->f) == TLS_WANT_DATA && !tls_front_work(&w->f));
  /* one that waits in the row and is over meanwhile says only that */
  CHECK(ask(w, a, 100, 0) && ask(w, b, 100, 0) && tls_front_queries(&w->f) == 1);
  tls_front_fail(&w->f, b, TLS_WHY_LOST);
  CHECK(tls_front_queries(&w->f) == 0 && !w->f.send.head);
  tls_front_closed(&w->f, b);
  CHECK(tls_front_queries(&w->f) == 1 && b->state == TLS_C_FREE && hear(w, &f) && f.slot == 0 && hear(w, &f) && f.type == TLS_F_CLOSED);
  /* the first in the row needs more room than there is, and the next one less: whatever takes the first away, there is work */
  static const char *const what[] = { "it is over", "an answer closes its gate", "a CLOSE", "a new connection lowers the gate", "its ca-file has changed" };
  for (int k = 0; k < 5; k++) {
    world_t *const x = world_new(129, 512);
    tls_conn_t *const big = up(x, 0, 1, 0), *const small = up(x, 1, 2, 0);
    for (uint32_t i = 2; k == 3 && i < 128; i++) up(x, i, i + 1, 0);
    CHECK(ask(x, big, 12, 0) && ask(x, big, 12, 0) && tls_front_queries(&x->f) == 2 && hear(x, &f));
    const uint32_t q0 = f.qid;
    CHECK(hear(x, &f));
    if (k == 3) CHECK(say(x, TLS_F_ANSWER, big, q0, 65100) == 1 && tls_front_answers(&x->f, 9, x->buf, 0) == 1 && big->out.octets < 65536);
    x->f.q.cap = x->b.q.cap = 256;
    ends_at(0, &x->f.q, &x->b.q);
    CHECK(ask(x, small, 100, 0) && tls_front_queries(&x->f) == 1 && ask(x, big, 200, 0) && ask(x, small, 12, 0) && tls_front_queries(&x->f) == 0 && x->f.blocked == 232 && !tls_front_work(&x->f));
    if (k == 0) tls_front_fail(&x->f, big, TLS_WHY_LOST);
    if (k == 1) CHECK(say(x, TLS_F_ANSWER, big, q0, 65535) == 1 && tls_front_work(&x->f) && tls_front_answers(&x->f, 9, x->buf, 0) == 1);
    if (k == 2) CHECK(say(x, TLS_F_CLOSE, big, 0, 0) == 1 && tls_front_answers(&x->f, 9, x->buf, 0) == 1);
    if (k == 3) tls_front_ready(&x->f, opened(x, 128, 200, 0), 0x0304, 0, 1, 0);
    if (k == 4) tls_front_drain(&x->f, big);
    if (!tls_front_work(&x->f) || tls_front_queries(&x->f) < 1 || !hear(x, &f) || !hear(x, &f) || f.slot != 1 || f.len != 12) {
      printf("  (%s)\n", what[k]);
      CHECK(!"the next one goes");
    }
    world_free(x);
  }
  /* the Backend's position cannot be */
  CHECK(ask(w, a, 100, 0));
  atomic_store(&w->mem->q_head.v, 4);
  CHECK(tls_front_work(&w->f) && tls_front_queries(&w->f) == -1 && w->f.broken == TLS_BAD_POSITION);
  world_free(w);
}

static uint8_t g_some[4096];

/* c holds about 17 KB that its client does not read */
static void hold(world_t *w, tls_conn_t *c, int64_t now) {
  tls_frame_t f;
  CHECK(ask(w, c, 12, now) && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.type == TLS_F_QUERY && say(w, TLS_F_ANSWER, c, f.qid, 17000) == 1 && tls_front_answers(&w->f, 9, w->buf, now) == 1);
}

static void test_front_memory(void) {
  printf("[karidns-tls: the pool is empty]\n");
  /* 1000 connections, gates of 8 KB: those who hold 17 KB and read an octet a second go, the oldest first, and not the one that gets answers of 60 KB */
  world_t *w = world_new(1000, TLS_POOL_CHUNKS);
  tls_frame_t f;
  for (uint32_t i = 0; i < 1000; i++) up(w, i, i + 1, 0);
  int64_t now = 1;
  uint32_t last = 0;
  while (w->f.pool.used + 17 <= TLS_POOL_CHUNKS) {
    hold(w, &w->conn[++last], now);
    CHECK(w->conn[last].over_from == now);
    now += 10;
  }
  CHECK(last > 900 && last < 999 && atomic_load(&w->stats.memory_closes) == 0);
  while (tls_front_next(&w->f)) {}
  tls_conn_t *const good = &w->conn[0];
  uint32_t gone = 0, again = 1;
  uint64_t gen = 1000;
  for (int round = 0; round < 50; round++) {
    now += 1000;
    for (uint32_t i = 1; i <= last; i++) {
      if (w->conn[i].state == TLS_C_UP) tls_front_sent(&w->f, &w->conn[i], 1, now);
    }
    CHECK(ask(w, good, 12, now) && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.slot == 0);
    CHECK(say(w, TLS_F_ANSWER, good, f.qid, 60000) == 1 && tls_front_answers(&w->f, 9, w->buf, now) == 1);
    CHECK(good->state == TLS_C_UP && good->out.octets == 60002);
    for (tls_conn_t *o; (o = tls_front_next(&w->f)) != NULL;) {
      if (!tls_front_over(o)) continue;
      CHECK(o == &w->conn[++gone] && o->why == TLS_WHY_MEMORY && !o->clean);      /* the first who came over their gates */
      ENDS(o, TLS_WHY_MEMORY, false);
    }
    tls_front_sent(&w->f, good, 60002, now + 50);
    CHECK(good->over_from == -1);
    /* and they come again and fill the pool */
    for (; again <= gone && w->f.pool.used + 17 <= TLS_POOL_CHUNKS; again++) hold(w, up(w, again, ++gen, now + 60), now + 60);
    while (tls_front_next(&w->f)) {}
  }
  CHECK(gone > 10 && gone == atomic_load(&w->stats.memory_closes));
  world_free(w);

  /* the one that asks for memory can be the one that goes: in the middle of a message, and with an answer */
  w = world_new(2, 100);
  tls_conn_t *c = up(w, 0, 1, 0);
  bool more = tls_front_received(&w->f, c, (const uint8_t *)"\xff\xff", 2, 0);
  CHECK(more && ask(w, c, 60000, 0));      /* (one large message; the rest is behind it) */
  for (int i = 0; more && i < 30; i++) more = tls_front_received(&w->f, c, g_some, sizeof(g_some), i);
  CHECK(!more && c->state == TLS_C_GONE && w->f.pool.used == 0 && w->f.pool.fresh == 100 && !tls_front_received(&w->f, c, g_some, 1, 0));
  ENDS(c, TLS_WHY_MEMORY, false);
  c = up(w, 0, 2, 0);
  CHECK(ask(w, c, 12, 0) && ask(w, c, 12, 0) && tls_front_queries(&w->f) == 2 && hear(w, &f) && say(w, TLS_F_ANSWER, c, f.qid, 60000) == 1 && hear(w, &f) && say(w, TLS_F_ANSWER, c, f.qid, 60000) == 1);
  CHECK(tls_front_answers(&w->f, 9, w->buf, 0) == 2 && !w->f.broken && w->f.pool.used == 0);
  ENDS(c, TLS_WHY_MEMORY, false);
  /* nobody over his gate (it cannot be with the real sizes): the one with the most */
  tls_conn_t *const d = up(w, 1, 3, 0);
  c = up(w, 0, 4, 0);
  CHECK(tls_front_received(&w->f, c, (const uint8_t *)"\xff\xff", 2, 0) && tls_front_received(&w->f, d, (const uint8_t *)"\xff\xff", 2, 0));
  for (int i = 0; i < 11; i++) CHECK(tls_front_received(&w->f, c, g_some, sizeof(g_some), i));
  for (int i = 0; i < 14; i++) CHECK(tls_front_received(&w->f, d, g_some, sizeof(g_some), i) == (d->state == TLS_C_UP));
  CHECK(c->state == TLS_C_UP && d->state == TLS_C_GONE && atomic_load(&w->stats.memory_closes) == 3);
  world_free(w);
  w = world_new(1, 0);                     /* a pool of nothing */
  c = up(w, 0, 1, 0);
  CHECK(!tls_front_received(&w->f, c, g_some, 1, 0));
  ENDS(c, TLS_WHY_MEMORY, false);
  world_free(w);
}

static void test_front_hostile(void) {
  printf("[karidns-tls: what the Backend may not send]\n");
  enum { UP_1 = 0, SHAKING, WAITS, LAST, OVER, UNUSED };      /* UP with query q open; HANDSHAKE; READY not in the ring; LAST; GONE; a place never used */
  static const struct { const char *what; int st; uint16_t type, flags; uint32_t len, slot; int64_t gen; bool open; uint32_t aux; tls_broken_t why; } t[] = {
    { "an answer", UP_1, TLS_F_ANSWER, 0, 12, 0, 0, true, 0, TLS_OK },
    { "no answer", UP_1, TLS_F_NONE, 0, 0, 0, 0, true, 0, TLS_OK },
    { "a close", UP_1, TLS_F_CLOSE, 0, 0, 0, 0, false, 0, TLS_OK },
    { "type 0", UP_1, 0, 0, 0, 0, 0, true, 0, TLS_BAD_FRAME },
    { "READY", UP_1, TLS_F_READY, 0, 0, 0, 0, true, 0, TLS_BAD_FRAME },
    { "QUERY", UP_1, TLS_F_QUERY, 0, 12, 0, 0, true, 0, TLS_BAD_FRAME },
    { "CLOSED", UP_1, TLS_F_CLOSED, 0, 0, 0, 0, true, 0, TLS_BAD_FRAME },
    { "XFER", UP_1, TLS_F_XFER, 0, 0, 0, 0, true, 0x1f000001, TLS_OK },
    { "XFER in channel 32", UP_1, TLS_F_XFER, 0, 0, 0, 0, true, 0x20000001, TLS_BAD_FRAME },
    { "XFER of use 0", UP_1, TLS_F_XFER, 0, 0, 0, 0, true, 0x01000000, TLS_BAD_FRAME },
    { "XFER with a flag", UP_1, TLS_F_XFER, 1, 0, 0, 0, true, 1, TLS_BAD_FRAME },
    { "XFER with a payload", UP_1, TLS_F_XFER, 0, 12, 0, 0, true, 1, TLS_BAD_FRAME },
    { "XFER for no query", UP_1, TLS_F_XFER, 0, 0, 0, 0, false, 1, TLS_BAD_QUERY },
    { "XFER for a slot that is none", UP_1, TLS_F_XFER, 0, 0, 3, 0, true, 1, TLS_BAD_SLOT },
    { "XFER for a later generation", UP_1, TLS_F_XFER, 0, 0, 0, 1, true, 1, TLS_BAD_SLOT },
    { "XFER for an older generation", UP_1, TLS_F_XFER, 0, 0, 0, -1, true, 1, TLS_OK },
    { "XFER for one that is over", OVER, TLS_F_XFER, 0, 0, 0, 0, true, 1, TLS_OK },
    { "XFER in the handshake", SHAKING, TLS_F_XFER, 0, 0, 0, 0, false, 1, TLS_BAD_STATE },
    { "XFER after the close", LAST, TLS_F_XFER, 0, 0, 0, 0, true, 1, TLS_BAD_STATE },
    { "DATA", UP_1, TLS_F_DATA, 0, 12, 0, 0, true, 0, TLS_BAD_FRAME },
    { "type 9", UP_1, 9, 0, 0, 0, 0, true, 0, TLS_BAD_FRAME },
    { "a flag", UP_1, TLS_F_ANSWER, 1, 12, 0, 0, true, 0, TLS_BAD_FRAME },
    { "aux", UP_1, TLS_F_ANSWER, 0, 12, 0, 0, true, 1, TLS_BAD_FRAME },
    { "an answer of 11 octets", UP_1, TLS_F_ANSWER, 0, 11, 0, 0, true, 0, TLS_BAD_FRAME },
    { "NONE with a payload", UP_1, TLS_F_NONE, 0, 12, 0, 0, true, 0, TLS_BAD_FRAME },
    { "CLOSE with a payload", UP_1, TLS_F_CLOSE, 0, 12, 0, 0, false, 0, TLS_BAD_FRAME },
    { "CLOSE of a query", UP_1, TLS_F_CLOSE, 0, 0, 0, 0, true, 0, TLS_BAD_FRAME },
    { "a slot that is none", UP_1, TLS_F_ANSWER, 0, 12, 3, 0, true, 0, TLS_BAD_SLOT },
    { "the largest slot", UP_1, TLS_F_ANSWER, 0, 12, 0xffffffffu, 0, true, 0, TLS_BAD_SLOT },
    { "generation 0", UP_1, TLS_F_ANSWER, 0, 12, 0, -10, true, 0, TLS_BAD_SLOT },
    { "a later generation", UP_1, TLS_F_ANSWER, 0, 12, 0, 1, true, 0, TLS_BAD_SLOT },
    { "an older generation", UP_1, TLS_F_ANSWER, 0, 12, 0, -1, true, 0, TLS_OK },
    { "a generation of a place never used", UNUSED, TLS_F_ANSWER, 0, 12, 2, 0, true, 0, TLS_BAD_SLOT },
    { "an end of no query", UP_1, TLS_F_ANSWER, 0, 12, 0, 0, false, 0, TLS_BAD_QUERY },
    { "NONE for no query", UP_1, TLS_F_NONE, 0, 0, 0, 0, false, 0, TLS_BAD_QUERY },
    { "an answer in the handshake", SHAKING, TLS_F_ANSWER, 0, 12, 0, 0, false, 0, TLS_BAD_STATE },
    { "a close in the handshake", SHAKING, TLS_F_CLOSE, 0, 0, 0, 0, false, 0, TLS_BAD_STATE },
    { "a close before READY went out", WAITS, TLS_F_CLOSE, 0, 0, 0, 0, false, 0, TLS_BAD_STATE },
    { "an answer after the close", LAST, TLS_F_ANSWER, 0, 12, 0, 0, true, 0, TLS_BAD_STATE },
    { "a second close", LAST, TLS_F_CLOSE, 0, 0, 0, 0, false, 0, TLS_BAD_STATE },
    { "an answer for one that is over", OVER, TLS_F_ANSWER, 0, 12, 0, 0, true, 0, TLS_OK },
    { "a close for one that is over", OVER, TLS_F_CLOSE, 0, 0, 0, 0, false, 0, TLS_OK },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    world_t *const w = world_new(3, 64);
    tls_conn_t *const c = opened(w, 0, 10, 0);
    tls_frame_t f = { 0 };
    uint32_t q = 0;
    if (t[i].st != SHAKING) tls_front_ready(&w->f, c, 0x0304, 0, 1, 0);
    if (t[i].st != SHAKING && t[i].st != WAITS) {
      CHECK(ask(w, c, 12, 0) && ask(w, c, 12, 0) && tls_front_queries(&w->f) == 3 && hear(w, &f) && hear(w, &f) && hear(w, &f) && f.type == TLS_F_QUERY && f.qid != 0);
      q = f.qid;
    }
    if (t[i].st == LAST) CHECK(say(w, TLS_F_ANSWER, c, q - 1, 12) == 1 && say(w, TLS_F_CLOSE, c, 0, 0) == 1);
    CHECK(tls_front_answers(&w->f, 9, w->buf, 0) == (t[i].st == LAST ? 2 : 0));
    if (t[i].st == OVER) tls_front_fail(&w->f, c, TLS_WHY_LOST);
    f = (tls_frame_t){ .type = t[i].type, .flags = t[i].flags, .len = t[i].len, .slot = t[i].slot, .gen = (uint64_t)(10 + t[i].gen), .qid = t[i].open ? q : t[i].type == TLS_F_CLOSE ? 0 : q + 1, .aux = t[i].aux };
    const struct iovec v = { w->buf, t[i].len };
    CHECK(tls_ring_put(&w->b.a, &f, &v, 1) == 1);
    const int r = tls_front_answers(&w->f, 9, w->buf, 0);
    if (r != (t[i].why ? -1 : 1) || w->f.broken != t[i].why) printf("  (%s: %d, %s)\n", t[i].what, r, tls_broken_text(w->f.broken));
    CHECK(r == (t[i].why ? -1 : 1) && w->f.broken == t[i].why);
    world_free(w);
  }
  /* the same end twice; and the ring itself */
  world_t *w = world_new(1, 64);
  tls_conn_t *const c = up(w, 0, 1, 0);
  tls_frame_t f;
  CHECK(ask(w, c, 12, 0) && tls_front_queries(&w->f) == 1 && hear(w, &f) && say(w, TLS_F_ANSWER, c, f.qid, 12) == 1 && say(w, TLS_F_ANSWER, c, f.qid, 12) == 1);
  CHECK(tls_front_answers(&w->f, 1, w->buf, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == -1 && w->f.broken == TLS_BAD_QUERY);
  world_free(w);
  w = world_new(1, 64);
  atomic_store(&w->mem->a_tail.v, 8);
  CHECK(tls_front_answers(&w->f, 9, w->buf, 0) == -1 && w->f.broken == TLS_BAD_POSITION);
  world_free(w);
}

/* ---- the Backend ---- */

/* The test is karidns-tls */
static int tell(world_t *w, uint16_t type, uint32_t slot, uint64_t gen, uint32_t qid, uint32_t aux, uint32_t len) {
  static uint8_t zero[TLS_FRAME_MAX];
  tls_frame_t f = { .type = type, .len = len, .slot = slot, .gen = gen, .qid = qid, .aux = aux };
  const struct iovec v = { zero, len };
  return tls_ring_put(&w->f.q, &f, &v, 1);
}

static bool read_a(world_t *w, tls_frame_t *f) {
  tls_broken_t why;
  return tls_ring_get(&w->f.a, f, w->buf, &why) == 1;
}

static uint32_t back_up(world_t *w, uint64_t *gen) {
  tls_open_msg_t m;
  tls_back_got_t e;
  const int s = tls_back_open(&w->b, 1, &m);
  CHECK(s >= 0 && (uint32_t)s == m.slot && tell(w, TLS_F_READY, m.slot, m.gen, 7, 0x0304, 0) == 1 && tls_back_next(&w->b, &e, w->buf) == TLS_B_OTHER && w->slot[m.slot].state == TLS_S_UP);
  *gen = m.gen;
  return m.slot;
}

static tls_query_t back_query(world_t *w, uint32_t slot, uint64_t gen, uint32_t qid) {
  tls_back_got_t e = { 0 };
  CHECK(tell(w, TLS_F_QUERY, slot, gen, qid, 0, 12) == 1 && tls_back_next(&w->b, &e, w->buf) == TLS_B_QUERY && e.len == 12 && e.q.gen == gen && e.q.slot == slot && e.q.qid == qid && e.q.epoch == w->b.epoch);
  return e.q;
}

static void test_back_slots(void) {
  printf("[Backend: slots, ends of queries]\n");
  world_t *const w = world_new(3, 1);
  tls_back_t *const b = &w->b;
  tls_open_msg_t m, m2;
  tls_back_got_t e;
  tls_frame_t f;
  g_logged = 0;
  CHECK(tls_back_next(b, &e, w->buf) == TLS_B_NONE && b->empties == 1);
  CHECK(tls_back_open(b, 2, &m) == 0 && m.magic == TLS_OPEN_MAGIC && m.slot == 0 && m.listener == 2 && m.zero == 0 && m.gen == 1 && w->slot[0].listener == 2 && b->in_use == 1);
  CHECK(tls_back_open(b, 0, &m2) == 1 && m2.gen == 2 && tls_back_open(b, 0, &m2) == 2 && tls_back_open(b, 0, &m2) == -1 && b->in_use == 3);
  tls_back_unopen(b, 2);
  tls_back_unopen(b, 2);
  tls_back_unopen(b, 3);
  CHECK(atomic_load(&w->stats.channel_full) == 1 && b->in_use == 2 && tls_back_open(b, 0, &m2) == 2 && m2.gen == 4);      /* a number is never used again */
  /* READY: what it says stays in the slot */
  tls_frame_t r = { .type = TLS_F_READY, .flags = 3, .slot = 0, .gen = 1, .qid = 99, .aux = 0x0303 };
  CHECK(tls_ring_put(&w->f.q, &r, NULL, 0) == 1 && tls_back_next(b, &e, w->buf) == TLS_B_OTHER);
  CHECK(w->slot[0].state == TLS_S_UP && w->slot[0].flags == 3 && w->slot[0].version == 0x0303 && w->slot[0].set == 99);
  tls_back_unopen(b, 0);                   /* (only one that karidns-tls never heard of) */
  CHECK(w->slot[0].state == TLS_S_UP);
  /* queries: 16, each ended once, in any order */
  tls_query_t q[16];
  for (uint32_t i = 0; i < 16; i++) q[i] = back_query(w, 0, 1, 1000 + i);
  CHECK(w->slot[0].nopen == 16);
  static uint8_t want[TLS_FRAME_MAX + 1];
  fill(want, sizeof(want), 3);
  CHECK(tls_back_end(b, &q[5], want, 500) && read_a(w, &f) && f.type == TLS_F_ANSWER && f.qid == 1005 && f.len == 500 && f.gen == 1 && f.slot == 0 && f.aux == 0 && f.flags == 0 && memcmp(want, w->buf, 500) == 0 && w->slot[0].nopen == 15);
  CHECK(tls_back_end(b, &q[5], want, 500) && !read_a(w, &f) && atomic_load(&w->stats.late_answers) == 1 && w->slot[0].nopen == 15);      /* (twice) */
  CHECK(tls_back_end(b, &q[15], NULL, 0) && read_a(w, &f) && f.type == TLS_F_NONE && f.qid == 1015 && f.len == 0);
  CHECK(tls_back_end(b, &q[0], want, 11) && read_a(w, &f) && f.type == TLS_F_NONE && f.qid == 1000);
  CHECK(tls_back_end(b, &q[1], want, 12) && read_a(w, &f) && f.type == TLS_F_ANSWER && f.len == 12);
  CHECK(tls_back_end(b, &q[2], want, TLS_FRAME_MAX) && read_a(w, &f) && f.type == TLS_F_ANSWER && f.len == TLS_FRAME_MAX && memcmp(want, w->buf, TLS_FRAME_MAX) == 0);
  CHECK(tls_back_end(b, &q[3], want, TLS_FRAME_MAX + 1) && read_a(w, &f) && f.type == TLS_F_NONE);
  CHECK(w->slot[0].nopen == 10 && atomic_load(&w->stats.late_answers) == 1);
  /* each part of the number counts */
  for (int k = 0; k < 5; k++) {
    tls_query_t x = q[4];
    if (k == 0) x.gen++;
    if (k == 1) x.epoch++;
    if (k == 2) x.slot = 1;
    if (k == 3) x.slot = 3;
    if (k == 4) x.qid = 5;
    CHECK(tls_back_end(b, &x, want, 12) && !read_a(w, &f));
  }
  CHECK(atomic_load(&w->stats.late_answers) == 6 && w->slot[0].nopen == 10);
  /* CLOSED: the slot is free, its queries are dropped; the next one there has another generation */
  CHECK(tell(w, TLS_F_CLOSED, 0, 1, 0, TLS_WHY_IDLE, 0) == 1 && tls_back_next(b, &e, w->buf) == TLS_B_CLOSED && e.q.slot == 0 && e.q.gen == 1 && e.why == TLS_WHY_IDLE && w->slot[0].state == TLS_S_FREE);
  CHECK(tls_back_end(b, &q[4], want, 12) && !read_a(w, &f) && tls_back_open(b, 0, &m) == 0 && m.gen == 5 && tls_back_end(b, &q[4], want, 12) && !read_a(w, &f) && atomic_load(&w->stats.late_answers) == 8);
  /* CLOSED in OPEN */
  CHECK(tell(w, TLS_F_CLOSED, 0, 5, 0, TLS_WHY_N - 1, 0) == 1 && tls_back_next(b, &e, w->buf) == TLS_B_CLOSED && w->slot[0].state == TLS_S_FREE && b->in_use == 2);
  /* no link: nothing is opened, dropped answers are counted; the next link starts with free slots and later generations */
  tls_back_down(b);
  CHECK(b->in_use == 0 && tls_back_open(b, 0, &m) == -1 && tls_back_next(b, &e, w->buf) == TLS_B_NONE && tls_back_end(b, &q[4], want, 12) && tls_back_tick(b, 1000000) && !tls_back_work(b) && tls_back_wants(b) == TLS_WANT_DATA);
  tls_back_close(b, 0, 1);
  memset(w->mem, 0, sizeof(*w->mem));
  tls_ring_q_writer(&w->f.q, w->mem);
  tls_ring_a_reader(&w->f.a, w->mem);
  tls_back_link(b, w->mem, 2, 0);
  CHECK(tls_back_open(b, 0, &m) == 0 && m.gen == 6 && atomic_load(&w->stats.late_answers) == 9 && g_logged == 0);
  world_free(w);
}

static void test_back_room(void) {
  printf("[Backend: no room in the A ring]\n");
  world_t *const w = world_new(4, 1);
  tls_back_t *const b = &w->b;
  static uint8_t msg[TLS_FRAME_MAX];
  tls_back_got_t e;
  tls_frame_t f;
  CHECK(b->reserve == 32 + 65536 + 32);
  w->f.a.cap = b->a.cap = 1024;
  b->reserve = 32 + 504 + 32;              /* (answers of up to 500 octets) */
  uint64_t g[4];
  uint32_t s[4];
  tls_query_t q[4];
  for (int i = 0; i < 4; i++) {
    s[i] = back_up(w, &g[i]);
    q[i] = back_query(w, s[i], g[i], 1);
  }
  CHECK(tell(w, TLS_F_QUERY, s[0], g[0], 2, 0, 12) == 1);
  /* 456 octets in use leave exactly the reserve; one frame more, and no query is taken */
  CHECK(tls_back_end(b, &q[0], msg, 424) && tls_ring_room(&b->a) == 568 && tls_back_wants(b) == TLS_WANT_DATA && tls_back_work(b));
  CHECK(tls_back_end(b, &q[1], NULL, 0) && tls_back_next(b, &e, w->buf) == TLS_B_FULL && w->slot[s[0]].nopen == 0);
  CHECK(tls_back_wants(b) == TLS_WANT_ROOM && !tls_back_work(b));
  /* an answer without room waits, unchanged */
  CHECK(tls_back_end(b, &q[2], msg, 500) && tls_ring_room(&b->a) == 0 && !tls_back_end(b, &q[3], msg, 12) && !tls_back_end(b, &q[3], NULL, 0) && w->slot[s[3]].nopen == 1);
  /* a CLOSE without room is not lost: the slot is closing at once, and the frame goes before anything else */
  tls_back_close(b, s[3], g[3] + 1);
  tls_back_close(b, 4, g[3]);
  CHECK(w->slot[s[3]].state == TLS_S_UP);
  tls_back_close(b, s[3], g[3]);
  tls_back_close(b, s[3], g[3]);
  tls_back_close(b, s[1], g[1]);
  CHECK(w->slot[s[3]].state == TLS_S_CLOSING && w->slot[s[3]].close_wanted && w->slot[s[3]].nopen == 0 && b->nwanted == 2);
  CHECK(tls_back_end(b, &q[3], msg, 12) && atomic_load(&w->stats.late_answers) == 1);      /* (its queries are over) */
  CHECK(tls_back_wants(b) == TLS_WANT_ROOM && b->need == 32 && !tls_back_work(b) && tls_back_next(b, &e, w->buf) == TLS_B_FULL && b->nwanted == 2);
  /* its time runs only from the frame on */
  for (int i = 1; i <= 100; i++) {
    b->stuck = 0;
    CHECK(live_tick(w, i * 1000));
  }
  CHECK(read_a(w, &f) && f.type == TLS_F_ANSWER && f.len == 424 && tls_back_work(b));
  CHECK(tls_back_next(b, &e, w->buf) == TLS_B_FULL && b->nwanted == 0);      /* both frames are in, but no room for an answer yet */
  CHECK(w->slot[s[3]].from == b->tick && w->slot[s[3]].late == 0 && !w->slot[s[3]].close_wanted && tls_back_wants(b) == TLS_WANT_ROOM && !tls_back_work(b));
  CHECK(read_a(w, &f) && f.type == TLS_F_NONE && read_a(w, &f) && f.type == TLS_F_ANSWER && read_a(w, &f) && f.type == TLS_F_CLOSE && f.slot == s[1] && f.gen == g[1] && f.qid == 0 && f.len == 0 && f.aux == 0 && read_a(w, &f) && f.type == TLS_F_CLOSE && f.slot == s[3] && !read_a(w, &f));
  CHECK(tls_back_work(b) && tls_back_wants(b) == TLS_WANT_DATA && tls_back_work(b) && tls_back_next(b, &e, w->buf) == TLS_B_QUERY);
  /* queries that were on their way when it was closed are taken and forgotten; CLOSED frees the slot */
  CHECK(tell(w, TLS_F_QUERY, s[3], g[3], 5, 0, 12) == 1 && tls_back_next(b, &e, w->buf) == TLS_B_OTHER && w->slot[s[3]].nopen == 0);
  CHECK(tell(w, TLS_F_CLOSED, s[3], g[3], 0, TLS_WHY_ASKED, 0) == 1 && tls_back_next(b, &e, w->buf) == TLS_B_CLOSED && w->slot[s[3]].state == TLS_S_FREE);
  CHECK(!tls_back_work(b) && tls_back_wants(b) == TLS_WANT_DATA);
  world_free(w);
}

/* All idle, and nothing to take: whether karidns-tls lives is seen from its beat only */
static void test_back_still(void) {
  printf("[Backend: the sign of life]\n");
  world_t *const w = world_new(2, 1);
  uint64_t g;
  tls_frame_t f;
  int64_t now = 0;
  /* without a connection it may sleep for ever */
  for (int i = 0; i < 100; i++) CHECK(tls_back_tick(&w->b, now += 1000) && !w->b.wake);
  const uint32_t s = back_up(w, &g);
  /* it is rung once after 10 ticks, and that starts nothing again; a beat does, also the one of the last moment */
  for (int round = 0; round < 3; round++) {
    for (int i = 1; i <= 29; i++) CHECK(tls_back_tick(&w->b, now += 1000) && w->b.wake == (i == 10));
    if (round == 0) CHECK(tls_back_tick(&w->b, now + 999) && !w->b.wake);      /* (not a tick) */
    if (round == 1) (void)tls_front_tick(&w->f, now);
    else atomic_fetch_add(&w->mem->t_beat.v, UINT32_MAX);      /* (any other value: it goes round) */
    CHECK(tls_back_tick(&w->b, now += 1000) && w->b.still == 0);
  }
  /* the last connection ends: nobody waits for a sign any more */
  for (int i = 0; i < 29; i++) CHECK(tls_back_tick(&w->b, now += 1000));
  tls_back_close(&w->b, s, g);
  CHECK(read_a(w, &f) && tell(w, TLS_F_CLOSED, s, g, 0, TLS_WHY_ASKED, 0) == 1);
  tls_back_got_t e;
  CHECK(tls_back_next(&w->b, &e, w->buf) == TLS_B_CLOSED);
  for (int i = 0; i < 100; i++) CHECK(tls_back_tick(&w->b, now += 1000) && !w->b.wake);
  /* 30 ticks: broken; a new link has 30 of its own */
  (void)back_up(w, &g);
  for (int i = 0; i < 29; i++) CHECK(tls_back_tick(&w->b, now += 1000));
  tls_back_down(&w->b);
  memset(w->mem, 0, sizeof(*w->mem));
  tls_ring_q_writer(&w->f.q, w->mem);
  tls_back_link(&w->b, w->mem, 2, now);
  (void)back_up(w, &g);
  g_logged = 0;
  for (int i = 0; i < 29; i++) CHECK(tls_back_tick(&w->b, now += 1000));
  CHECK(!tls_back_tick(&w->b, now += 1000) && w->b.broken == TLS_BAD_STILL && g_logged == 1 && !w->b.wake);
  world_free(w);
}

static void test_back_time(void) {
  printf("[Backend: ticks]\n");
  tls_open_msg_t m;
  tls_back_got_t e;
  tls_frame_t f;
  uint64_t g;
  /* one tick a second at most, and one a call: ten minutes in which the Backend stood still are one */
  world_t *w = world_new(2, 1);
  CHECK(tls_back_tick(&w->b, 999) && w->b.tick == 0 && tls_back_tick(&w->b, 1000) && w->b.tick == 1 && tls_back_tick(&w->b, 1999) && w->b.tick == 1 && tls_back_tick(&w->b, 600000) && w->b.tick == 2);
  world_free(w);
  /* OPEN, CLOSING: 30 ticks, then the ring is read to its end, then 5 ticks more */
  for (int closing = 0; closing < 2; closing++) {
    g_logged = 0;
    w = world_new(2, 1);
    int64_t now = 0;
    if (closing) {
      const uint32_t s = back_up(w, &g);
      for (int i = 0; i < 100; i++) CHECK(live_tick(w, now += 1000));
      tls_back_close(&w->b, s, g);
      CHECK(read_a(w, &f) && f.type == TLS_F_CLOSE);
    } else {
      for (int i = 0; i < 100; i++) CHECK(live_tick(w, now += 1000));
      CHECK(tls_back_open(&w->b, 0, &m) == 0);
    }
    const uint32_t t0 = w->b.tick;
    CHECK(tls_back_next(&w->b, &e, w->buf) == TLS_B_NONE);
    for (int i = 0; i < 30; i++) CHECK(live_tick(w, now += 1000) && w->slot[0].late == 0);
    for (int i = 0; i < 100; i++) CHECK(live_tick(w, now += 1000) && w->slot[0].late == 1);      /* (the ring was not read since) */
    CHECK(tls_back_next(&w->b, &e, w->buf) == TLS_B_NONE);
    for (int i = 0; i < 5; i++) CHECK(live_tick(w, now += 1000) && w->slot[0].late == 2);
    CHECK(!live_tick(w, now += 1000) && w->b.broken == TLS_BAD_SILENT && w->b.tick == t0 + 136 && g_logged == 1 && atomic_load(&w->stats.link_broken) == 1);
    /* nothing moves on a broken link */
    CHECK(tls_back_next(&w->b, &e, w->buf) == TLS_B_BROKEN && !live_tick(w, now += 1000) && w->b.tick == t0 + 136 && tls_back_open(&w->b, 0, &m) == -1 && tls_back_work(&w->b) && tls_back_wants(&w->b) == TLS_WANT_DATA && g_logged == 1 && atomic_load(&w->stats.link_broken) == 1);
    tls_back_down(&w->b);
    CHECK(w->b.broken == TLS_OK && w->b.in_use == 0);
    world_free(w);
  }
  /* its CLOSED behind 200 other frames: found in time.  READY in the last ticks is in time as well */
  w = world_new(3, 1);
  const uint32_t s = back_up(w, &g);
  int64_t now = 0;
  CHECK(tls_back_open(&w->b, 0, &m) == 1);
  tls_back_close(&w->b, s, g);
  CHECK(read_a(w, &f));
  for (uint32_t i = 0; i < 200; i++) CHECK(tell(w, TLS_F_QUERY, s, g, i, 0, 12) == 1);
  CHECK(tell(w, TLS_F_CLOSED, 1, m.gen, 0, TLS_WHY_HANDSHAKE_TIME, 0) == 1 && tell(w, TLS_F_CLOSED, s, g, 0, TLS_WHY_ASKED, 0) == 1);
  int got = 0;
  for (int i = 0; i < 202; i++) {
    CHECK(live_tick(w, now += 1000));
    got += tls_back_next(&w->b, &e, w->buf) == TLS_B_CLOSED;
  }
  CHECK(got == 2 && w->b.in_use == 0 && !w->b.broken);
  CHECK(tls_back_open(&w->b, 0, &m) >= 0);
  for (int i = 0; i < 36; i++) CHECK(live_tick(w, now += 1000) && tls_back_next(&w->b, &e, w->buf) == TLS_B_NONE);
  CHECK(w->slot[m.slot].late == 2 && tell(w, TLS_F_READY, m.slot, m.gen, 0, 0x0304, 0) == 1 && tls_back_next(&w->b, &e, w->buf) == TLS_B_OTHER);
  /* UP has no limit; a CLOSE starts a time of its own; a query has 120 ticks, then its connection is closed and counted */
  for (int i = 0; i < 500; i++) CHECK(live_tick(w, now += 1000));
  const tls_query_t q1 = back_query(w, m.slot, m.gen, 1);
  CHECK(live_tick(w, now += 1000));
  back_query(w, m.slot, m.gen, 2);
  CHECK(tls_back_end(&w->b, &q1, NULL, 0) && read_a(w, &f) && f.type == TLS_F_NONE);      /* (the younger one takes the place of the older) */
  for (int i = 0; i < 120; i++) CHECK(live_tick(w, now += 1000) && w->slot[m.slot].state == TLS_S_UP);
  CHECK(live_tick(w, now += 1000) && w->slot[m.slot].state == TLS_S_CLOSING && atomic_load(&w->stats.unanswered) == 1 && read_a(w, &f) && f.type == TLS_F_CLOSE && !w->b.broken);
  CHECK(!tls_back_renew(&w->b, &q1));
  for (int i = 0; i < 30; i++) CHECK(live_tick(w, now += 1000) && w->slot[m.slot].late == 0);
  world_free(w);
  /* a query that has waited for its turn: its 120 ticks start when that comes, and nobody else's do; one that is not open has none */
  w = world_new(2, 1);
  now = 0;
  CHECK(tls_back_open(&w->b, 0, &m) >= 0 && tell(w, TLS_F_READY, m.slot, m.gen, 0, 0x0304, 0) == 1 && tls_back_next(&w->b, &e, w->buf) == TLS_B_OTHER);
  const tls_query_t old = back_query(w, m.slot, m.gen, 1);
  tls_query_t wrong = old;
  for (int i = 0; i < 100; i++) CHECK(live_tick(w, now += 1000));
  back_query(w, m.slot, m.gen, 2);
  wrong.qid = 3;
  CHECK(tls_back_renew(&w->b, &old) && !tls_back_renew(&w->b, &wrong));
  wrong = old;
  wrong.gen++;
  CHECK(!tls_back_renew(&w->b, &wrong));
  for (int i = 0; i < 120; i++) CHECK(live_tick(w, now += 1000) && w->slot[m.slot].state == TLS_S_UP);
  CHECK(live_tick(w, now += 1000) && w->slot[m.slot].state == TLS_S_CLOSING && atomic_load(&w->stats.unanswered) == 2);
  world_free(w);
  /* the answers are not taken: 30 ticks without a move of the head; one move starts them again; an empty ring never does */
  w = world_new(2, 1);
  const uint32_t v = back_up(w, &g);
  now = 0;
  for (int i = 0; i < 100; i++) CHECK(live_tick(w, now += 1000));
  for (uint32_t i = 0; i < 3; i++) {
    const tls_query_t q = back_query(w, v, g, i);
    CHECK(tls_back_end(&w->b, &q, NULL, 0));
  }
  for (int i = 0; i <= 29; i++) CHECK(live_tick(w, now += 1000));
  CHECK(read_a(w, &f));
  for (int i = 0; i <= 29; i++) CHECK(live_tick(w, now += 1000));
  CHECK(!live_tick(w, now += 1000) && w->b.broken == TLS_BAD_STUCK);
  world_free(w);
  /* a new link has 30 ticks of its own, also when its head stands where that of the last one stood */
  w = world_new(2, 1);
  now = 0;
  for (int link = 1; link <= 2; link++) {
    const uint32_t n = back_up(w, &g);
    const tls_query_t q = back_query(w, n, g, 1);
    CHECK(tls_back_end(&w->b, &q, NULL, 0));
    for (int i = 0; i <= 29; i++) CHECK(live_tick(w, now += 1000));
    if (link == 2) break;
    tls_back_down(&w->b);                  /* (for another reason, one tick before) */
    memset(w->mem, 0, sizeof(*w->mem));
    tls_ring_q_writer(&w->f.q, w->mem);
    tls_back_link(&w->b, w->mem, 2, now);
  }
  CHECK(!live_tick(w, now += 1000) && w->b.broken == TLS_BAD_STUCK);
  world_free(w);
}

static void test_back_hostile(void) {
  printf("[Backend: what karidns-tls may not send]\n");
  enum { OPENED = 0, IS_UP, CLOSES, FULL16 };
  static const struct { const char *what; int st; uint16_t type, flags; uint32_t len, slot; int64_t gen; uint32_t qid, aux; tls_back_event_t r; tls_broken_t why; } t[] = {
    { "READY", OPENED, TLS_F_READY, 3, 0, 0, 0, 5, 0x0304, TLS_B_OTHER, TLS_OK },
    { "READY with TLS 1.1", OPENED, TLS_F_READY, 0, 0, 0, 0, 5, 0x0302, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "READY with TLS 1.4", OPENED, TLS_F_READY, 0, 0, 0, 0, 5, 0x0305, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "READY with version 0x10304", OPENED, TLS_F_READY, 0, 0, 0, 0, 5, 0x10304, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "READY with an unknown flag", OPENED, TLS_F_READY, 4, 0, 0, 0, 5, 0x0304, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "READY with a payload", OPENED, TLS_F_READY, 0, 12, 0, 0, 5, 0x0304, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "a second READY", IS_UP, TLS_F_READY, 0, 0, 0, 0, 5, 0x0304, TLS_B_BROKEN, TLS_BAD_STATE },
    { "READY after a CLOSE", CLOSES, TLS_F_READY, 0, 0, 0, 0, 5, 0x0304, TLS_B_BROKEN, TLS_BAD_STATE },
    { "a query", IS_UP, TLS_F_QUERY, 0, 12, 0, 0, 5, 0, TLS_B_QUERY, TLS_OK },
    { "a query before READY", OPENED, TLS_F_QUERY, 0, 12, 0, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_STATE },
    { "a query after the CLOSE", CLOSES, TLS_F_QUERY, 0, 12, 0, 0, 5, 0, TLS_B_OTHER, TLS_OK },
    { "a query with a flag", IS_UP, TLS_F_QUERY, 1, 12, 0, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "a query with aux", IS_UP, TLS_F_QUERY, 0, 12, 0, 0, 5, 1, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "a number that is open", IS_UP, TLS_F_QUERY, 0, 12, 0, 0, 100, 0, TLS_B_BROKEN, TLS_BAD_QUERY },
    { "the 17th query", FULL16, TLS_F_QUERY, 0, 12, 0, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_QUERY },
    { "CLOSED", IS_UP, TLS_F_CLOSED, 0, 0, 0, 0, 0, 1, TLS_B_CLOSED, TLS_OK },
    { "CLOSED for reason 0", IS_UP, TLS_F_CLOSED, 0, 0, 0, 0, 0, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "CLOSED for a reason that is none", IS_UP, TLS_F_CLOSED, 0, 0, 0, 0, 0, TLS_WHY_N, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "CLOSED with a payload", IS_UP, TLS_F_CLOSED, 0, 12, 0, 0, 0, 1, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "CLOSED with a flag", IS_UP, TLS_F_CLOSED, 1, 0, 0, 0, 0, 1, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "CLOSED with a query", IS_UP, TLS_F_CLOSED, 0, 0, 0, 0, 5, 1, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "type 0", IS_UP, 0, 0, 0, 0, 0, 0, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "ANSWER", IS_UP, TLS_F_ANSWER, 0, 12, 0, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "NONE", IS_UP, TLS_F_NONE, 0, 0, 0, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "XFER", IS_UP, TLS_F_XFER, 0, 0, 0, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "CLOSE", IS_UP, TLS_F_CLOSE, 0, 0, 0, 0, 0, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "type 65535", IS_UP, 65535, 0, 0, 0, 0, 0, 0, TLS_B_BROKEN, TLS_BAD_FRAME },
    { "a slot that is none", IS_UP, TLS_F_QUERY, 0, 12, 2, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_SLOT },
    { "the largest slot", IS_UP, TLS_F_QUERY, 0, 12, 0xffffffffu, 0, 5, 0, TLS_B_BROKEN, TLS_BAD_SLOT },
    { "a slot that is free", IS_UP, TLS_F_CLOSED, 0, 0, 1, -1, 0, 1, TLS_B_BROKEN, TLS_BAD_SLOT },
    { "an older generation", IS_UP, TLS_F_QUERY, 0, 12, 0, -1, 5, 0, TLS_B_BROKEN, TLS_BAD_SLOT },
    { "a later generation", IS_UP, TLS_F_QUERY, 0, 12, 0, 1, 5, 0, TLS_B_BROKEN, TLS_BAD_SLOT },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    world_t *const w = world_new(2, 1);
    tls_open_msg_t m;
    tls_back_got_t e;
    uint64_t g = 1;
    g_logged = 0;
    if (t[i].st == OPENED) CHECK(tls_back_open(&w->b, 0, &m) == 0);
    else CHECK(back_up(w, &g) == 0);
    for (uint32_t k = 0; t[i].st != OPENED && k < (t[i].st == FULL16 ? 16u : 1u); k++) back_query(w, 0, g, 100 + k);
    if (t[i].st == CLOSES) tls_back_close(&w->b, 0, g);
    tls_frame_t f = { .type = t[i].type, .flags = t[i].flags, .len = t[i].len, .slot = t[i].slot, .gen = (uint64_t)((int64_t)g + t[i].gen), .qid = t[i].qid, .aux = t[i].aux };
    const struct iovec v = { w->buf, t[i].len };
    CHECK(tls_ring_put(&w->f.q, &f, &v, 1) == 1);
    const tls_back_event_t r = tls_back_next(&w->b, &e, w->buf);
    if (r != t[i].r || w->b.broken != t[i].why) printf("  (%s: %d, %s)\n", t[i].what, r, tls_broken_text(w->b.broken));
    CHECK(r == t[i].r && w->b.broken == t[i].why && g_logged == (t[i].why ? 1 : 0));
    world_free(w);
  }
  /* the positions, wherever they are looked at */
  for (int k = 0; k < 7; k++) {
    world_t *const w = world_new(2, 1);
    tls_back_got_t e;
    uint64_t g;
    const uint32_t s = back_up(w, &g);
    const tls_query_t q = back_query(w, s, g, 1);
    if (k == 5) {                          /* (a CLOSE that waits for room) */
      w->slot[s].state = TLS_S_CLOSING;
      w->slot[s].close_wanted = true;
      w->b.nwanted = 1;
    }
    atomic_store(k == 0 ? &w->mem->q_tail.v : &w->mem->a_head.v, k == 0 ? 3 : 8);
    if (k <= 1 || k == 5) CHECK(tls_back_next(&w->b, &e, w->buf) == TLS_B_BROKEN);
    if (k == 2) CHECK(tls_back_end(&w->b, &q, NULL, 0));
    if (k == 3) tls_back_close(&w->b, s, g);
    if (k == 4) CHECK(!tls_back_tick(&w->b, 1000));
    if (k == 6) CHECK(tls_back_wants(&w->b) == TLS_WANT_ROOM && tls_back_work(&w->b) && tls_back_next(&w->b, &e, w->buf) == TLS_B_BROKEN);
    CHECK(w->b.broken == TLS_BAD_POSITION);
    world_free(w);
  }
}

#include "tls_xfer_cases.h"
#include "tls_link_model.h"

int main(int argc, char **argv) {
  if (argc >= 3 && strcmp(argv[1], "model") == 0) {
    test_model(strtoul(argv[2], NULL, 10), argc > 3 ? strtoull(argv[3], NULL, 10) : 1);
  } else {
    test_ring_sizes();
    test_ring_full();
    test_ring_bad();
    test_front_open();
    test_front_messages();
    test_front_limits();
    test_front_gate();
    test_front_end();
    test_front_room();
    test_front_memory();
    test_front_hostile();
    test_back_slots();
    test_back_room();
    test_back_time();
    test_back_still();
    test_back_hostile();
    test_xfer();
    test_model(argc > 1 ? strtoul(argv[1], NULL, 10) : 400, 1);
  }
  printf("%ld checks, %ld failed\n", g_checks, g_failed);
  return g_failed ? 1 : 0;
}
