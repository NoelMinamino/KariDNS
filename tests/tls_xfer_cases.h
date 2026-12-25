/*
 * tls_xfer_cases.h - part of test_tls_link.c: the channels of the zone transfers over TLS (0.8 A3 PR 2), without a thread, a bell or a clock.
 *
 *   karidns-tls  (tls_conn.c) taking the messages, the gate, the turns, the end marks, giving back, against a Backend that keeps the rules and one that does not
 *   Backend      (dns_tls_xfer.c) handing out, what is owed and when, the limits of the thread, against a karidns-tls that keeps the rules and one that does not
 * Both sides against each other: tls_link_model.h.  The thread with its bell: test_tls_bell.c.
 */

/* ---- karidns-tls; the test is the Backend and its thread ---- */

typedef struct { tls_ring_t r; uint32_t ch, use; } xw_t;

static xw_t xw_begin(world_t *w, uint32_t ch, uint32_t use) {
  xw_t x = { .ch = ch, .use = use };
  tls_xmem_t *const m = &w->mem->x[ch];
  atomic_store(&m->tail.v, 0);
  atomic_store(&m->head.v, 0);
  atomic_store(&m->end.v, 0);
  atomic_store(&m->rel.v, 0);
  atomic_store(&m->moved.v, 0);
  tls_ring_x_writer(&x.r, m, w->f.x_cap);
  return x;
}

static int xw_data(xw_t *x, uint32_t len) {
  static uint8_t p[TLS_FRAME_MAX];
  fill(p, len, len + x->use);
  tls_frame_t f = { .type = TLS_F_DATA, .len = len, .slot = x->ch, .gen = x->use };
  const struct iovec v = { p, len };
  return tls_ring_put(&x->r, &f, &v, 1);
}

static void xw_end(world_t *w, const xw_t *x, uint32_t kind) { atomic_store(&w->mem->x[x->ch].end.v, tls_x_end(x->use, kind, x->r.pos)); }
static uint32_t rel_of(const world_t *w, uint32_t ch) { return atomic_load(&w->mem->x[ch].rel.v); }

/* The client asks, and the answer is a transfer */
static xw_t xfer(world_t *w, tls_conn_t *c, uint32_t ch, uint32_t use, int64_t now) {
  tls_frame_t f = { 0 };
  CHECK(ask(w, c, 12, now) && tls_front_queries(&w->f) == 1 && hear(w, &f) && f.type == TLS_F_QUERY);
  const xw_t x = xw_begin(w, ch, use);
  tls_frame_t a = { .type = TLS_F_XFER, .slot = c->slot, .gen = c->gen, .qid = f.qid, .aux = ch << 24 | use };
  CHECK(tls_ring_put(&w->b.a, &a, NULL, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, now) == 1 && c->nopen == 0 && w->f.x[ch].use == use);
  return x;
}

static void test_xfer_front(void) {
  printf("[karidns-tls: transfers]\n");
  world_t *w = world_new(3, 1024);
  tls_front_t *const f = &w->f;
  tls_conn_t *c = up(w, 0, 1, 0);
  xw_t x = xfer(w, c, 3, 7, 0);
  CHECK(c->nx == 1 && f->nx == 1 && !tls_front_work(f) && tls_front_transfers(f, w->buf, 0) == 0 && tls_front_rings(f) == 0);
  /* a message goes into `out` whole, with its length; the next one waits until it has gone */
  CHECK(xw_data(&x, 100) == 1 && xw_data(&x, 200) == 1 && tls_front_work(f) && tls_front_transfers(f, w->buf, 5) == 1);
  uint8_t got[400], want[400] = { 0, 100 };
  fill(want + 2, 100, 107);
  CHECK(c->out.octets == 102 && tls_front_gather(f, c, got, sizeof(got)) == 102 && memcmp(got, want, 102) == 0 && atomic_load(&w->mem->x[3].head.v) == tls_frame_size(100) && c->progress == 5);
  CHECK(tls_front_rings(f) == 1u << 3 && tls_front_rings(f) == 0 && !tls_front_work(f) && tls_front_transfers(f, w->buf, 5) == 0);
  while (tls_front_next(f)) {}
  tls_front_sent(f, c, 101, 6);
  CHECK(!tls_front_work(f) && c->x_left == 1);
  tls_front_sent(f, c, 1, 7);
  CHECK(tls_front_work(f) && tls_front_transfers(f, w->buf, 7) == 1 && c->out.octets == 202 && tls_front_next(f) == c && tls_front_rings(f) == 1u << 3);
  /* a single answer: given back as soon as it is taken, although it still waits for a client that does not read (H2) */
  xw_end(w, &x, TLS_X_ANSWER);
  CHECK(tls_front_work(f) && rel_of(w, 3) == 0 && tls_front_transfers(f, w->buf, 90000) == 1 && rel_of(w, 3) == 7 && tls_front_rings(f) == 1u << 3 && c->nx == 0 && f->nx == 0 && f->x[3].use == 0);
  CHECK(c->state == TLS_C_UP && c->out.octets == 202 && !tls_front_work(f));
  /* from then on the client has 30 s for the rest, however old its last progress is; before, no limit of karidns-tls held */
  CHECK(tls_front_tick(f, 90000) == 120000 && tls_front_tick(f, 119999) == 120000 && c->state == TLS_C_UP && tls_front_tick(f, 120000) == -1);
  ENDS(c, TLS_WHY_STALLED, false);

  /* with a transfer: no idle time, no 30 s; the end of the client's side waits for the end of the transfer */
  c = up(w, 0, 2, 0);
  x = xfer(w, c, 0, 1, 0);
  CHECK(tls_front_tick(f, 1000000) == -1 && xw_data(&x, 50) == 1 && tls_front_transfers(f, w->buf, 1000000) == 1 && tls_front_tick(f, 3000000) == -1 && c->state == TLS_C_UP);
  tls_front_end(f, c, false, 3000000);
  tls_front_sent(f, c, 52, 3000000);
  CHECK(c->state == TLS_C_DRAIN && xw_data(&x, 60) == 1 && tls_front_transfers(f, w->buf, 3000001) == 1);
  xw_end(w, &x, TLS_X_COMPLETE);
  CHECK(tls_front_transfers(f, w->buf, 3000002) == 1 && c->state == TLS_C_DRAIN);
  tls_front_sent(f, c, 62, 3000003);
  tls_front_on_way(f, c, 1, 3000004);
  CHECK(c->state == TLS_C_DRAIN && rel_of(w, 0) == 0 && tls_front_tick(f, 8999999) == 9059999);      /* (its thread has said its last word: test_xfer_last()) */
  tls_front_on_way(f, c, 0, 9000000);
  CHECK(rel_of(w, 0) == 1);
  ENDS(c, TLS_WHY_CLIENT, true);
  /* the same with nothing left to send when it is given back */
  c = up(w, 0, 3, 0);
  x = xfer(w, c, 0, 2, 0);
  tls_front_end(f, c, false, 0);
  xw_end(w, &x, TLS_X_COMPLETE);
  CHECK(tls_front_transfers(f, w->buf, 9) == 1 && c->state == TLS_C_DRAIN && tls_front_awaits(f, c));
  tls_front_on_way(f, c, 0, 9);
  CHECK(rel_of(w, 0) == 2);
  ENDS(c, TLS_WHY_CLIENT, true);
  /* idle: from the end of the transfer */
  c = up(w, 0, 4, 0);
  x = xfer(w, c, 0, 3, 0);
  xw_end(w, &x, TLS_X_COMPLETE);
  CHECK(tls_front_transfers(f, w->buf, 40000) == 1 && tls_front_tick(f, 50000) == 110000);
  tls_front_on_way(f, c, 0, 50000);
  CHECK(tls_front_tick(f, 50000) == 80000);
  tls_front_fail(f, c, TLS_WHY_LOST);
  ENDS(c, TLS_WHY_LOST, false);

  /* aborted: at once, whatever is left in the channel and for the client (M2), without a close_notify */
  c = up(w, 0, 5, 0);
  x = xfer(w, c, 31, TLS_X_USE_MAX, 0);
  CHECK(xw_data(&x, 100) == 1 && xw_data(&x, 100) == 1 && tls_front_transfers(f, w->buf, 0) == 1 && c->out.octets == 102);
  (void)tls_front_rings(f);
  xw_end(w, &x, TLS_X_ABORTED);
  CHECK(tls_front_work(f) && tls_front_transfers(f, w->buf, 0) == 1 && rel_of(w, 31) == (TLS_X_USE_MAX | TLS_X_CUT) && tls_front_rings(f) == 1u << 31 && f->pool.used == 0);
  ENDS(c, TLS_WHY_CUT, false);

  /* the client leaves: every channel of its connection comes back, and no other */
  c = up(w, 0, 6, 0);
  tls_conn_t *const d = up(w, 1, 7, 0);
  xfer(w, c, 1, 8, 0);
  x = xfer(w, d, 2, 9, 0);
  xfer(w, c, 4, 10, 0);
  CHECK(c->nx == 2 && d->nx == 1 && f->nx == 3);
  tls_front_fail(f, c, TLS_WHY_LOST);
  CHECK(rel_of(w, 1) == (8 | TLS_X_CUT) && rel_of(w, 2) == 0 && rel_of(w, 4) == (10 | TLS_X_CUT) && tls_front_rings(f) == (1u << 1 | 1u << 4) && f->nx == 1 && c->nx == 0 && d->nx == 1);
  ENDS(c, TLS_WHY_LOST, false);
  /* XFER that crosses the end of its connection (H1): given back unseen, whether the place still waits for its CLOSED, is free, or has the next connection */
  uint64_t gen = 8;
  for (uint32_t k = 0; k < 3; k++) {
    tls_frame_t h = { 0 };
    c = up(w, 0, gen++, 0);
    CHECK(ask(w, c, 12, 0) && tls_front_queries(f) == 1 && hear(w, &h));
    tls_front_fail(f, c, TLS_WHY_LOST);
    if (k >= 1) ENDS(c, TLS_WHY_LOST, false);
    if (k == 2) c = up(w, 0, gen++, 0);
    (void)xw_begin(w, 5, 20 + k);
    tls_frame_t a = { .type = TLS_F_XFER, .slot = 0, .gen = h.gen, .qid = h.qid, .aux = 5u << 24 | (20 + k) };
    CHECK(tls_ring_put(&w->b.a, &a, NULL, 0) == 1 && tls_front_answers(f, 9, w->buf, 0) == 1 && rel_of(w, 5) == ((20 + k) | TLS_X_CUT) && tls_front_rings(f) == 1u << 5 && c->nx == 0 && f->nx == 1);
    if (k == 0) ENDS(c, TLS_WHY_LOST, false);
  }
  CHECK(xw_data(&x, 70) == 1 && tls_front_transfers(f, w->buf, 0) == 1 && d->out.octets == 72);      /* (the other one goes on) */
  world_free(w);
}

static void test_xfer_end(void) {
  printf("[karidns-tls: the end of a transfer]\n");
  world_t *const w = world_new(1, 64);
  tls_front_t *const f = &w->f;
  tls_conn_t *c;
  xw_t x;
  /* complete: given back when the client's kernel has the last octet, whatever is behind it, and not before; a single number says that for two transfers */
  c = up(w, 0, 41, 0);
  x = xfer(w, c, 0, 4, 0);
  xw_t y = xfer(w, c, 1, 5, 0);
  tls_frame_t q = { 0 };
  CHECK(ask(w, c, 12, 0) && tls_front_queries(f) == 1 && hear(w, &q) && xw_data(&x, 98) == 1);
  xw_end(w, &x, TLS_X_COMPLETE);
  CHECK(tls_front_transfers(f, w->buf, 0) == 1 && tls_front_transfers(f, w->buf, 0) == 1 && c->nended == 1 && c->nx == 2 && !tls_front_awaits(f, c) && !tls_front_work(f) && tls_front_transfers(f, w->buf, 0) == 0);
  while (tls_front_next(f)) {}
  uint32_t moved[2] = { atomic_load(&w->mem->x[0].moved.v), atomic_load(&w->mem->x[1].moved.v) };
  tls_front_sent(f, c, 60, 0);             /* (a part of the message: the client takes something, and the threads hear of it) */
  CHECK(!tls_front_awaits(f, c) && atomic_load(&w->mem->x[0].moved.v) == moved[0] + 1 && atomic_load(&w->mem->x[1].moved.v) == moved[1] + 1);
  tls_front_sent(f, c, 40, 0);
  CHECK(tls_front_awaits(f, c) && say(w, TLS_F_ANSWER, c, q.qid, 48) == 1 && tls_front_answers(f, 9, w->buf, 0) == 1);
  tls_front_sent(f, c, 50, 0);
  CHECK(tls_front_awaits(f, c) && xw_data(&y, 28) == 1 && tls_front_transfers(f, w->buf, 0) == 1);
  xw_end(w, &y, TLS_X_COMPLETE);
  CHECK(tls_front_transfers(f, w->buf, 0) == 1 && c->nended == 2 && tls_front_awaits(f, c));
  tls_front_sent(f, c, 30, 0);
  (void)tls_front_rings(f);
  moved[0] = atomic_load(&w->mem->x[0].moved.v);
  tls_front_on_way(f, c, 1000, 1);         /* (more than there ever was) */
  CHECK(atomic_load(&w->mem->x[0].moved.v) == moved[0]);
  tls_front_on_way(f, c, 81, 1);
  CHECK(tls_front_awaits(f, c) && rel_of(w, 0) == 0 && tls_front_rings(f) == 0 && atomic_load(&w->mem->x[0].moved.v) == moved[0] + 1);
  tls_front_on_way(f, c, 81, 1);           /* (nothing new) */
  CHECK(atomic_load(&w->mem->x[0].moved.v) == moved[0] + 1);
  tls_front_on_way(f, c, 80, 1);
  CHECK(rel_of(w, 0) == 4 && rel_of(w, 1) == 0 && tls_front_rings(f) == 1 && tls_front_awaits(f, c) && c->nx == 1);
  tls_front_on_way(f, c, 0, 7);
  CHECK(rel_of(w, 1) == 5 && c->nx == 0 && c->nended == 0 && !tls_front_awaits(f, c) && tls_front_tick(f, 7) == 30007);
  /* ... and the client leaves before that: the thread hears that it did not get it.  So it does when a limit of the thread is over */
  for (int k = 0; k < 2; k++) {
    if (k) c = up(w, 0, 42, 0);
    x = xfer(w, c, 0, 6 + (uint32_t)k, 0);
    CHECK(xw_data(&x, 98) == 1 && tls_front_transfers(f, w->buf, 0) == 1);
    xw_end(w, &x, TLS_X_COMPLETE);
    tls_front_sent(f, c, 100, 0);
    tls_front_on_way(f, c, 1, 0);
    CHECK(tls_front_transfers(f, w->buf, 0) == 1 && rel_of(w, 0) == 0);
    if (k) xw_end(w, &x, TLS_X_ABORTED);
    if (k) CHECK(tls_front_work(f) && tls_front_transfers(f, w->buf, 0) == 1);
    else tls_front_fail(f, c, TLS_WHY_LOST);
    CHECK(rel_of(w, 0) == ((6 + (uint32_t)k) | TLS_X_CUT) && f->nx == 0);
    ENDS(c, k ? TLS_WHY_CUT : TLS_WHY_LOST, false);
  }
  world_free(w);
}

/* Who takes nothing keeps no channel that has no place in transfers-out (E1): 30 s, or 60 s when the kernel has everything for him */
static void test_xfer_last(void) {
  printf("[karidns-tls: the last word of a transfer, and a client that takes nothing]\n");
  for (int k = 0; k < 4; k++) {            /* 0: a single answer behind a message that is stuck, 1: a transfer that has said everything, 2: ... beside one that runs, 3: the kernel has all of it */
    world_t *const w = world_new(2, 64);
    tls_front_t *const f = &w->f;
    tls_conn_t *const c = up(w, 0, 1, 0), *const d = up(w, 1, 2, 0);
    xw_t x = xfer(w, c, 0, 1, 0), y = xfer(w, c, 1, 1, 0), z = xfer(w, d, 2, 1, 0);
    CHECK(xw_data(&x, 98) == 1 && xw_data(&y, 98) == 1 && xw_data(&z, 98) == 1 && tls_front_transfers(f, w->buf, 5) == 2 && c->x_left == 100);
    /* as long as all of them run nobody here counts, for however long */
    CHECK(tls_front_tick(f, 5000000) == -1 && c->last_from == -1);
    if (k == 2) CHECK(xw_data(&x, 98) == 1);
    else xw_end(w, &x, k ? TLS_X_COMPLETE : TLS_X_ANSWER);
    if (k == 2) xw_end(w, &y, TLS_X_COMPLETE);
    if (k == 3) {
      xw_end(w, &y, TLS_X_COMPLETE);
      tls_front_sent(f, c, 100, 5000000);
      CHECK(tls_front_transfers(f, w->buf, 5000000) == 2);
      tls_front_sent(f, c, 100, 5000000);
      while (tls_front_transfers(f, w->buf, 5000000) > 0) {}
      CHECK(c->out.octets == 0 && c->nended == 2 && c->nx == 2);
    }
    /* from the first look that finds the last word: the time before that was the thread's */
    const int64_t t = 5000100, ms = k == 3 ? 60000 : 30000;
    CHECK(tls_front_tick(f, t) == t + ms - (k == 3 ? 0 : 0) && c->last_from == t);
    CHECK(tls_front_tick(f, t + 9) == t + ms && c->last_from == t);
    /* what he takes counts: 500 octets make good a second (tls_proxy.c says how many) */
    CHECK(tls_front_tick(f, t + ms - 1) == t + ms && c->state == TLS_C_UP);
    c->progress = t;
    tls_front_taken(c, 20000, t + ms - 1);
    CHECK(tls_front_tick(f, t + ms) == t + 20000 + ms && c->state == TLS_C_UP);
    (void)tls_front_rings(f);
    CHECK(tls_front_tick(f, t + 20000 + ms) == -1 && rel_of(w, 0) == (1 | TLS_X_CUT) && rel_of(w, 1) == (1 | TLS_X_CUT) && rel_of(w, 2) == 0 && tls_front_rings(f) == 3 && f->nx == 1 && d->state == TLS_C_UP);
    ENDS(c, TLS_WHY_STALLED, false);
    /* the mark of the use before, and one that says "aborted", are no last word */
    atomic_store(&w->mem->x[2].end.v, tls_x_end(9, TLS_X_COMPLETE, 0));
    CHECK(tls_front_tick(f, 9000000) == -1);
    atomic_store(&w->mem->x[2].end.v, tls_x_end(1, TLS_X_ABORTED, 0));
    CHECK(tls_front_tick(f, 9000000) == -1 && d->last_from == -1);
    world_free(w);
  }
  /* the last word is said, everything is taken, and the next transfer of the connection runs: the time begins again with its last word */
  world_t *const w = world_new(1, 64);
  tls_front_t *const f = &w->f;
  tls_conn_t *const c = up(w, 0, 1, 0);
  xw_t x = xfer(w, c, 0, 1, 0);
  xw_end(w, &x, TLS_X_COMPLETE);
  CHECK(tls_front_tick(f, 1000) == 61000 && tls_front_transfers(f, w->buf, 1000) == 1);
  tls_front_on_way(f, c, 0, 1000);
  CHECK(rel_of(w, 0) == 1);
  x = xfer(w, c, 0, 2, 0);
  CHECK(tls_front_tick(f, 500000) == -1 && c->last_from == -1);
  xw_end(w, &x, TLS_X_COMPLETE);
  CHECK(tls_front_tick(f, 600000) == 660000 && tls_front_transfers(f, w->buf, 600000) == 1);
  tls_front_fail(f, c, TLS_WHY_LOST);
  ENDS(c, TLS_WHY_LOST, false);
  world_free(w);
}

static void test_xfer_close(void) {
  printf("[karidns-tls: transfers and a CLOSE]\n");
  /* a CLOSE gives transfers up; the message that is here goes out whole, and the end is one that the client does not take for an end in order */
  for (int k = 0; k < 4; k++) {            /* a message in `out` or none; a transfer or only a query */
    world_t *const w = world_new(1, 64);
    tls_front_t *const f = &w->f;
    tls_conn_t *const c = up(w, 0, 1, 0);
    tls_frame_t h = { 0 };
    xw_t x = { .ch = 0 };
    if (k & 2) x = xfer(w, c, 0, 1, 0);
    else CHECK(ask(w, c, 12, 0) && tls_front_queries(f) == 1 && hear(w, &h));
    if (k == 3) CHECK(xw_data(&x, 300) == 1 && xw_data(&x, 300) == 1 && tls_front_transfers(f, w->buf, 0) == 1);
    if (k == 1) CHECK(say(w, TLS_F_ANSWER, c, h.qid, 300) == 1 && tls_front_answers(f, 9, w->buf, 0) == 1);
    CHECK(say(w, TLS_F_CLOSE, c, 0, 0) == 1 && tls_front_answers(f, 9, w->buf, 0) == 1 && f->nx == 0 && c->nx == 0 && rel_of(w, 0) == (k & 2 ? 1u | TLS_X_CUT : 0u));
    if (k & 1) {
      CHECK(c->state == TLS_C_LAST && c->out.octets == 302 && !tls_front_work(f) && tls_front_transfers(f, w->buf, 0) == 0);
      tls_front_sent(f, c, 302, 0);
    }
    ENDS(c, TLS_WHY_ASKED, !(k & 2));
    world_free(w);
  }
  /* one whose last message is here: it goes out as well, but the thread was told that the transfer was cut, and the end says the same */
  world_t *const w = world_new(1, 64);
  tls_conn_t *const c = up(w, 0, 1, 0);
  xw_t x = xfer(w, c, 0, 1, 0);
  CHECK(xw_data(&x, 300) == 1 && tls_front_transfers(&w->f, w->buf, 0) == 1);
  xw_end(w, &x, TLS_X_COMPLETE);
  CHECK(tls_front_transfers(&w->f, w->buf, 0) == 1 && say(w, TLS_F_CLOSE, c, 0, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == 1 && c->state == TLS_C_LAST);
  CHECK(rel_of(w, 0) == (1 | TLS_X_CUT) && c->nended == 0);
  tls_front_sent(&w->f, c, 302, 0);
  ENDS(c, TLS_WHY_ASKED, false);
  world_free(w);
}

static void test_xfer_gate(void) {
  printf("[karidns-tls: transfers, the gate and the turns]\n");
  /* 200 connections, a gate of 41,943 octets: a message of 60,000 in `out` holds back neither the next query nor a second transfer (M1) */
  world_t *w = world_new(200, 1024);
  tls_front_t *const f = &w->f;
  tls_conn_t *c = NULL;
  tls_frame_t h = { 0 };
  for (uint32_t k = 0; k < 200; k++) c = up(w, k, k + 1, 0);
  xw_t x = xfer(w, c, 0, 1, 0);
  CHECK(xw_data(&x, 60000) == 1 && xw_data(&x, 60000) == 1 && tls_front_transfers(f, w->buf, 0) == 1 && c->out.octets == 60002 && c->over_from == -1);
  CHECK(ask(w, c, 12, 0) && tls_front_queries(f) == 1 && hear(w, &h) && h.type == TLS_F_QUERY);
  /* its answer goes behind the message and counts: 41,941 octets, one below the gate with the next query's answer still to come */
  CHECK(say(w, TLS_F_ANSWER, c, h.qid, 41939) == 1 && tls_front_answers(f, 9, w->buf, 0) == 1 && c->out.octets == 60002 + 41941 && ask(w, c, 12, 0) && tls_front_queries(f) == 1 && hear(w, &h));
  CHECK(say(w, TLS_F_ANSWER, c, h.qid, 12) == 1 && tls_front_answers(f, 9, w->buf, 0) == 1 && ask(w, c, 12, 0) && tls_front_queries(f) == 0 && c->over_from == 0);
  tls_front_sent(f, c, 60001, 1);
  CHECK(c->x_front == 0 && c->x_left == 1 && tls_front_queries(f) == 0 && !tls_front_work(f));
  tls_front_sent(f, c, 1, 1);
  /* the next message is taken when the last one has gone, not when `out` is empty: a client that goes on asking does not hold up its own transfer; what was there goes before it */
  CHECK(c->x_left == 0 && tls_front_work(f) && tls_front_transfers(f, w->buf, 1) == 1 && c->x_front == 41955 && c->x_left == 60002 && tls_front_queries(f) == 0);
  tls_front_sent(f, c, 13, 2);
  CHECK(c->x_front == 41942 && c->x_left == 60002 && tls_front_queries(f) == 1 && hear(w, &h));
  tls_front_sent(f, c, 41942 + 2, 3);
  CHECK(c->x_front == 0 && c->x_left == 60000);
  tls_front_sent(f, c, 60000, 4);
  CHECK(c->out.octets == 0 && c->x_left == 0);
  world_free(w);

  /* the pool runs dry while a message of a transfer is put into `out`: the one over its gate goes, not the one with the transfer, although it holds more */
  w = world_new(300, 100);
  for (uint32_t k = 0; k < 300; k++) c = up(w, k, k + 1, 0);
  tls_conn_t *const d = &w->conn[0];
  CHECK(tls_front_received(&w->f, d, (const uint8_t *)"\xff\xff", 2, 0));
  for (int i = 0; i < 15; i++) CHECK(tls_front_received(&w->f, d, g_some, sizeof(g_some), 5 + i));
  CHECK(w->f.pool.used > 40 && d->over_from > 0);
  xw_t y = xfer(w, c, 0, 1, 0);
  CHECK(xw_data(&y, 65000) == 1 && tls_front_transfers(&w->f, w->buf, 1000) == 1 && d->state == TLS_C_GONE && c->state == TLS_C_UP && c->out.octets == 65002 && c->over_from == -1);
  world_free(w);

  /* two transfers of one connection take turns, wherever the round begins, and a third client has its own */
  w = world_new(2, 1024);
  c = up(w, 0, 1, 0);
  tls_conn_t *const e = up(w, 1, 2, 0);
  xw_t a[3] = { xfer(w, c, 0, 1, 0), xfer(w, c, 1, 1, 0), xfer(w, e, 2, 1, 0) };
  uint32_t taken[3] = { 0 };
  for (int k = 0; k < 90; k++) {
    for (int j = 0; j < 3; j++) (void)xw_data(&a[j], 1000);
    CHECK(tls_front_transfers(&w->f, w->buf, k) == 2);
    const uint32_t r = tls_front_rings(&w->f);
    for (int j = 0; j < 3; j++) taken[j] += r >> j & 1;
    tls_front_sent(&w->f, c, c->out.octets, k);
    tls_front_sent(&w->f, e, e->out.octets, k);
  }
  CHECK(taken[0] == 45 && taken[1] == 45 && taken[2] == 90);
  /* one of them has nothing: the other one has every turn */
  while (tls_front_transfers(&w->f, w->buf, 90) > 0) {
    tls_front_sent(&w->f, c, c->out.octets, 90);
    tls_front_sent(&w->f, e, e->out.octets, 90);
  }
  (void)tls_front_rings(&w->f);
  for (int k = 0; k < 5; k++) {
    CHECK(xw_data(&a[1], 1000) == 1 && tls_front_transfers(&w->f, w->buf, 91) == 1 && tls_front_rings(&w->f) == 2);
    tls_front_sent(&w->f, c, c->out.octets, 91);
  }
  world_free(w);

  /* 32 clients with full messages: a turn takes what TLS_X_TURN allows, and nobody is left behind */
  w = world_new(32, 4096);
  static xw_t z[32];
  for (uint32_t i = 0; i < 32; i++) {
    z[i] = xfer(w, up(w, i, i + 1, 0), i, 1, 0);
    CHECK(xw_data(&z[i], 65000) == 1);
  }
  const int per = (int)((TLS_X_TURN + 65001) / 65002);      /* (the last of them begins below it) */
  int turns = 0, n;
  while ((n = tls_front_transfers(&w->f, w->buf, 0)) > 0 && turns < 40) {
    CHECK(n == per || turns == 31 / per);
    turns++;
  }
  CHECK(turns == 31 / per + 1 && tls_front_rings(&w->f) == 0xffffffffu && !tls_front_work(&w->f));
  /* all read as fast as they get it, and all channels are always full: each turn begins one channel further */
  uint32_t share[32] = { 0 };
  for (int k = 0; k < 64; k++) {
    for (uint32_t i = 0; i < 32; i++) {
      tls_front_sent(&w->f, &w->conn[i], w->conn[i].out.octets, k);
      while (xw_data(&z[i], 65000) == 1) {}
    }
    CHECK(tls_front_transfers(&w->f, w->buf, k) == per);
    const uint32_t r = tls_front_rings(&w->f);
    for (uint32_t i = 0; i < 32; i++) share[i] += r >> i & 1;
  }
  for (uint32_t i = 0; i < 32; i++) CHECK(share[i] == 2 * (uint32_t)per);
  world_free(w);
}

static world_t *g_gap_w;
static xw_t *g_gap_x;
static void gap_writes(void) {             /* the thread, between the two looks: its last message, and the mark */
  if (!g_gap_x) return;
  xw_t *const x = g_gap_x;
  g_gap_x = NULL;
  (void)xw_data(x, 40);
  xw_end(g_gap_w, x, TLS_X_COMPLETE);
}

static void test_xfer_hostile(void) {
  printf("[karidns-tls: channels against the rules]\n");
  /* the mark comes between the look at it and the look at the position: nothing is wrong with that (A1) */
  world_t *w = world_new(1, 64);
  tls_conn_t *c = up(w, 0, 1, 0);
  xw_t x = xfer(w, c, 0, 1, 0);
  g_gap_w = w;
  g_gap_x = &x;
  g_tls_test_x_gap = gap_writes;
  CHECK(tls_front_transfers(&w->f, w->buf, 0) == 1 && !w->f.broken && c->out.octets == 42 && tls_front_transfers(&w->f, w->buf, 0) == 1 && c->nended == 1);
  tls_front_sent(&w->f, c, 42, 0);
  tls_front_on_way(&w->f, c, 0, 0);
  CHECK(rel_of(w, 0) == 1);
  g_tls_test_x_gap = NULL;
  /* the next use of the channel begins at 0 again */
  x = xfer(w, c, 0, 2, 0);
  CHECK(xw_data(&x, 30) == 1 && tls_front_transfers(&w->f, w->buf, 0) == 1 && c->out.octets == 32);
  /* a channel that runs is named again */
  tls_frame_t h = { 0 }, a = { .type = TLS_F_XFER, .slot = 0, .gen = 1, .aux = 3 };
  CHECK(ask(w, c, 12, 0) && tls_front_queries(&w->f) == 1 && hear(w, &h));
  a.qid = h.qid;
  CHECK(tls_ring_put(&w->b.a, &a, NULL, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == -1 && w->f.broken == TLS_BAD_CHANNEL && tls_front_transfers(&w->f, w->buf, 0) == -1);
  world_free(w);

  static const struct { const char *what; uint16_t type, flags; uint32_t len, slot; uint64_t gen; uint32_t qid, aux; tls_broken_t why; } t[] = {
    { "a message", TLS_F_DATA, 0, 12, 2, 9, 0, 0, TLS_OK },
    { "ANSWER", TLS_F_ANSWER, 0, 12, 2, 9, 0, 0, TLS_BAD_FRAME },
    { "a flag", TLS_F_DATA, 1, 12, 2, 9, 0, 0, TLS_BAD_FRAME },
    { "11 octets", TLS_F_DATA, 0, 11, 2, 9, 0, 0, TLS_BAD_FRAME },
    { "another channel", TLS_F_DATA, 0, 12, 1, 9, 0, 0, TLS_BAD_FRAME },
    { "another use", TLS_F_DATA, 0, 12, 2, 8, 0, 0, TLS_BAD_FRAME },
    { "a query", TLS_F_DATA, 0, 12, 2, 9, 1, 0, TLS_BAD_FRAME },
    { "aux", TLS_F_DATA, 0, 12, 2, 9, 0, 1, TLS_BAD_FRAME },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    w = world_new(1, 64);
    x = xfer(w, up(w, 0, 1, 0), 2, 9, 0);
    tls_frame_t f = { .type = t[i].type, .flags = t[i].flags, .len = t[i].len, .slot = t[i].slot, .gen = t[i].gen, .qid = t[i].qid, .aux = t[i].aux };
    const struct iovec v = { w->buf, t[i].len };
    CHECK(tls_ring_put(&x.r, &f, &v, 1) == 1);
    const int r = tls_front_transfers(&w->f, w->buf, 0);
    if (r != (t[i].why ? -1 : 1) || w->f.broken != t[i].why) printf("  (%s: %d, %s)\n", t[i].what, r, tls_broken_text(w->f.broken));
    CHECK(r == (t[i].why ? -1 : 1) && w->f.broken == t[i].why);
    world_free(w);
  }
  /* fewer channels (a low limit of open files): the first that is not there has no memory of a thread and no bell */
  for (uint32_t ch = 2; ch < 4; ch++) {
    w = world_new(1, 64);
    w->f.nchan = 3;
    CHECK(ask(w, up(w, 0, 1, 0), 12, 0) && tls_front_queries(&w->f) == 1 && hear(w, &h));
    a = (tls_frame_t){ .type = TLS_F_XFER, .gen = 1, .qid = h.qid, .aux = ch << 24 | 1 };
    CHECK(tls_ring_put(&w->b.a, &a, NULL, 0) == 1 && tls_front_answers(&w->f, 9, w->buf, 0) == (ch < 3 ? 1 : -1) && w->f.broken == (ch < 3 ? TLS_OK : TLS_BAD_FRAME));
    world_free(w);
  }
  /* marks and positions.  The mark of another use says nothing about this one */
  static const struct { const char *what; uint64_t end; uint32_t tail; int r; tls_broken_t why; } p[] = {
    { "an old mark", (uint64_t)8 << 40 | (uint64_t)TLS_X_ABORTED << 32, 0, 0, TLS_OK },
    { "a mark that says it runs", (uint64_t)9 << 40 | 77, 0, 0, TLS_OK },
    { "an unknown mark", (uint64_t)9 << 40 | (uint64_t)4 << 32, 0, -1, TLS_BAD_CHANNEL },
    { "an answer before its end", (uint64_t)9 << 40 | (uint64_t)TLS_X_ANSWER << 32 | 48, 0, -1, TLS_BAD_CHANNEL },
    { "complete before its end", (uint64_t)9 << 40 | (uint64_t)TLS_X_COMPLETE << 32 | 48, 0, -1, TLS_BAD_CHANNEL },
    { "complete, and more behind it", (uint64_t)9 << 40 | (uint64_t)TLS_X_COMPLETE << 32, 48, -1, TLS_BAD_CHANNEL },
    { "a position beyond the ring", 0, TLS_X_CAP + 8, -1, TLS_BAD_POSITION },
    { "a position in a header", 0, 16, -1, TLS_BAD_POSITION },
    { "octets that are no frame", 0, 48, -1, TLS_BAD_FRAME },
  };
  for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++) {
    w = world_new(1, 64);
    xfer(w, up(w, 0, 1, 0), 2, 9, 0);
    atomic_store(&w->mem->x[2].tail.v, p[i].tail);
    atomic_store(&w->mem->x[2].end.v, p[i].end);
    CHECK(tls_front_work(&w->f) == (p[i].r != 0));
    const int r = tls_front_transfers(&w->f, w->buf, 0);
    if (r != p[i].r || w->f.broken != p[i].why) printf("  (%s: %d, %s)\n", p[i].what, r, tls_broken_text(w->f.broken));
    CHECK(r == p[i].r && w->f.broken == p[i].why);
    world_free(w);
  }
  /* complete, and then more all the same */
  for (int k = 0; k < 2; k++) {
    w = world_new(1, 64);
    x = xfer(w, up(w, 0, 1, 0), 2, 9, 0);
    xw_end(w, &x, TLS_X_COMPLETE);
    CHECK(tls_front_transfers(&w->f, w->buf, 0) == 1 && !tls_front_work(&w->f) && xw_data(&x, 30) == 1);
    if (k) xw_end(w, &x, TLS_X_COMPLETE);
    CHECK(tls_front_work(&w->f) && tls_front_transfers(&w->f, w->buf, 0) == -1 && w->f.broken == TLS_BAD_CHANNEL);
    world_free(w);
  }
}

/* ---- the Backend; the test is karidns-tls ---- */

static uint8_t g_x_msg[TLS_FRAME_MAX + 1];

static tls_xout_t *took(world_t *w, int want, uint32_t slot, uint64_t gen, int64_t idle_ms, int64_t until) {
  const int i = tls_xfers_free(&w->t);
  CHECK(i == want);
  tls_xout_t *const x = tls_xfers_take(&w->t, i, slot, gen);
  tls_x_limits(x, idle_ms, until, 0);
  tls_xfers_named(&w->t, i);
  return x;
}

static void give_back(world_t *w, const tls_xout_t *x) { atomic_store(&w->mem->x[x->channel].rel.v, x->use); }

static void test_xfer_back(void) {
  printf("[Backend: transfer channels]\n");
  world_t *w = world_new(2, 1);
  tls_xfers_t *const t = &w->t;
  /* handed out: the lowest that is free; the words are 0 */
  tls_xmem_t *const m = &w->mem->x[0];
  _Atomic uint32_t *const words[] = { &m->tail.v, &m->head.v, &m->wait.v, &m->rel.v, &m->moved.v };
  for (int k = 0; k < 5; k++) atomic_store(words[k], 77);
  atomic_store(&m->end.v, 77);
  tls_xout_t *a = took(w, 0, 0, 5, 0, 0);
  CHECK(a->use == 1 && atomic_load(&m->tail.v) == 0 && atomic_load(&m->head.v) == 0 && atomic_load(&m->wait.v) == 0 && atomic_load(&m->rel.v) == 0 && atomic_load(&m->moved.v) == 0 && atomic_load(&m->end.v) == 0);
  tls_xout_t *b = took(w, 1, 0, 5, 0, 0);
  /* free again: the thread has ended AND the use was given back, in any order */
  give_back(w, a);
  CHECK(tls_xfers_free(t) == 2);
  tls_x_gone(a);
  CHECK(tls_xfers_free(t) == 0);
  tls_x_gone(b);
  a = took(w, 0, 0, 5, 0, 0);
  CHECK(a->use == 2 && tls_xfers_free(t) == 2);
  give_back(w, b);
  CHECK(tls_xfers_free(t) == 1);
  /* the thread could not be started, or the connection had gone before XFER: karidns-tls never heard of the channel, so nothing is waited for but the thread */
  CHECK(tls_xfers_take(t, 1, 0, 5)->use == 2);
  tls_xfers_unnamed(t, 1, false);
  CHECK(tls_xfers_free(t) == 1 && tls_xfers_take(t, 1, 0, 5)->use == 3);
  tls_xfers_unnamed(t, 1, true);
  CHECK(tls_xfers_free(t) == 2 && atomic_load(&b->stop));
  tls_x_gone(b);
  CHECK(tls_xfers_free(t) == 1);
  /* 24 bits, never 0 */
  b->use = TLS_X_USE_MAX - 1;
  CHECK(tls_xfers_take(t, 1, 0, 5)->use == TLS_X_USE_MAX);
  tls_xfers_unnamed(t, 1, false);
  CHECK(tls_xfers_take(t, 1, 0, 5)->use == 1 && !atomic_load(&b->stop));
  tls_xfers_unnamed(t, 1, false);
  /* a server that has room for fewer (tls_channels_for()) */
  t->n = 1;
  CHECK(tls_xfers_free(t) == -1);
  t->n = 2;
  CHECK(tls_xfers_free(t) == 1);
  t->n = TLS_XFER_CHANNELS;
  /* all 32 */
  for (int i = 1; i < 32; i++) took(w, i, 1, 6, 0, 0);
  CHECK(tls_xfers_free(t) == -1);
  /* CLOSED: the threads of that connection are told, and no others */
  tls_xfers_closed(t, 0, 6);
  tls_xfers_closed(t, 1, 5);
  CHECK(!atomic_load(&a->stop) && !atomic_load(&b->stop));
  tls_xfers_closed(t, 0, 5);
  CHECK(atomic_load(&a->stop) && !atomic_load(&b->stop));
  /* the end of the link: all are told, and nothing is handed out without one, also not a channel that was given back and whose thread has ended; the next link has all channels whose threads are
   * gone, given back or not */
  give_back(w, a);
  tls_xfers_down(t);
  CHECK(atomic_load(&t->x[31].stop) && tls_xfers_free(t) == -1);
  tls_x_gone(a);
  CHECK(tls_xfers_free(t) == -1);
  tls_link_mem_t *const old = w->mem;
  w->mem = aligned_alloc(4096, sizeof(tls_link_mem_t));
  memset(w->mem, 0, sizeof(*w->mem));
  tls_xfers_link(t, w->mem, 2);
  CHECK(tls_xfers_free(t) == 0);
  /* what the old threads still say starts no time against the new karidns-tls (A2) */
  tls_x_mark(b, TLS_X_ABORTED);
  tls_x_gone(b);
  for (uint32_t k = 0; k < 200; k++) CHECK(tls_xfers_tick(t, k) == TLS_OK);
  CHECK(atomic_load(&w->mem->x[1].end.v) == 0 && atomic_load(&old->x[1].end.v) != 0);
  free(old);
  world_free(w);

  /* the frame, and the end of the query */
  w = world_new(2, 1);
  uint64_t g;
  tls_frame_t f;
  const uint32_t s = back_up(w, &g);
  tls_query_t q = back_query(w, s, g, 44);
  CHECK(tls_back_xfer(&w->b, &q, 31, 0xabcdef) == 1 && read_a(w, &f) && f.type == TLS_F_XFER && f.aux == 0x1fabcdefu && f.qid == 44 && f.slot == s && f.gen == g && f.len == 0 && f.flags == 0 && w->slot[s].nopen == 0);
  CHECK(tls_back_xfer(&w->b, &q, 31, 1) == 0 && !read_a(w, &f) && atomic_load(&w->stats.late_answers) == 1);
  q = back_query(w, s, g, 45);
  w->f.a.cap = w->b.a.cap = 1024;
  ends_at(0, &w->b.a, &w->f.a);
  for (int k = 0; k < 32; k++) CHECK(tls_ring_put(&w->b.a, &(tls_frame_t){ .type = TLS_F_NONE }, NULL, 0) == 1);
  CHECK(tls_back_xfer(&w->b, &q, 0, 1) == -1 && w->slot[s].nopen == 1);
  atomic_store(&w->mem->a_head.v, 4);
  g_logged = 0;
  CHECK(tls_back_xfer(&w->b, &q, 0, 1) == 0 && w->b.broken == TLS_BAD_POSITION && g_logged == 1);
  tls_back_break(&w->b, TLS_BAD_CHANNEL);  /* (the first reason stays) */
  CHECK(w->b.broken == TLS_BAD_POSITION && g_logged == 1);
  world_free(w);
  w = world_new(1, 1);
  tls_back_break(&w->b, TLS_BAD_CHANNEL);
  CHECK(w->b.broken == TLS_BAD_CHANNEL && g_logged == 2);
  tls_back_down(&w->b);
  tls_back_break(&w->b, TLS_BAD_CHANNEL);
  CHECK(!w->b.broken && g_logged == 2);
  world_free(w);
}

static void test_xfer_owed(void) {
  printf("[Backend: when a channel is owed]\n");
  enum { RUNS = 0, SENT_ALL, HAS_CLOSED, ABORTED, COMPLETE, COMPLETE_TAKEN, ANSWER, ANSWER_TAKEN, N };      /* (complete and taken: the client may not have it yet, and the thread waits) */
  for (int k = 0; k < N; k++) {
    world_t *const w = world_new(2, 1);
    tls_xfers_t *const t = &w->t;
    tls_xout_t *const x = took(w, 0, 0, 5, 0, 0);
    uint32_t tick = 0xfffffff0u;           /* (ticks go round) */
    CHECK(tls_x_put(x, g_x_msg, 100, 0) == 1);
    if (k == HAS_CLOSED) tls_xfers_closed(t, 0, 5);
    if (k == ABORTED) tls_x_mark(x, TLS_X_ABORTED);
    if (k == COMPLETE || k == COMPLETE_TAKEN) tls_x_mark(x, TLS_X_COMPLETE);
    if (k >= ANSWER) tls_x_mark(x, TLS_X_ANSWER);
    if (k == SENT_ALL || k == COMPLETE_TAKEN || k == ANSWER_TAKEN) atomic_store(&w->mem->x[0].head.v, tls_frame_size(100));
    if (k == ABORTED || k >= ANSWER) tls_x_gone(x);      /* (nobody but kd-tls waits) */
    const bool owed = k == HAS_CLOSED || k == ABORTED || k == ANSWER_TAKEN;
    for (int i = 0; i < 35; i++) CHECK(tls_xfers_tick(t, tick++) == TLS_OK && x->owed == owed);
    /* x_head goes somewhere else: no time is won by that */
    if (k == ANSWER_TAKEN) atomic_store(&w->mem->x[0].head.v, 0);
    CHECK(tls_xfers_tick(t, tick) == (owed ? TLS_BAD_SILENT : TLS_OK));
    /* given back in the last moment, whether the client has got it or not */
    give_back(w, x);
    if (k & 1) atomic_fetch_or(&w->mem->x[0].rel.v, TLS_X_CUT);
    CHECK(tls_xfers_tick(t, tick) == TLS_OK && x->released && tls_xfers_tick(t, tick + 100) == TLS_OK);
    world_free(w);
  }
  /* everything is taken only after a while: the time runs from then on */
  world_t *const w = world_new(2, 1);
  tls_xout_t *x = took(w, 0, 0, 5, 0, 0);
  CHECK(tls_x_put(x, g_x_msg, 100, 0) == 1);
  tls_x_mark(x, TLS_X_ANSWER);
  for (uint32_t i = 0; i < 1000; i++) CHECK(tls_xfers_tick(&w->t, i) == TLS_OK);
  atomic_store(&w->mem->x[0].head.v, tls_frame_size(100));
  for (uint32_t i = 1000; i < 1035; i++) CHECK(tls_xfers_tick(&w->t, i) == TLS_OK);
  CHECK(tls_xfers_tick(&w->t, 1035) == TLS_BAD_SILENT);
  /* the thread ran out of time and says aborted: from then on */
  give_back(w, x);
  x = took(w, 1, 0, 5, 0, 0);
  CHECK(tls_x_put(x, g_x_msg, 100, 0) == 1);
  tls_x_mark(x, TLS_X_COMPLETE);
  CHECK(tls_xfers_tick(&w->t, 2000) == TLS_OK && !x->owed);
  tls_x_mark(x, TLS_X_ABORTED);
  CHECK(tls_xfers_tick(&w->t, 2001) == TLS_OK && x->owed && tls_xfers_tick(&w->t, 2035) == TLS_OK && tls_xfers_tick(&w->t, 2036) == TLS_BAD_SILENT);
  /* a number that was never in use here is no release */
  atomic_store(&w->mem->x[1].rel.v, x->use + 1);
  CHECK(tls_xfers_tick(&w->t, 2002) == TLS_BAD_CHANNEL && !x->released);
  tls_x_gone(x);
  CHECK(tls_xfers_free(&w->t) == 2);
  /* what the thread has seen */
  atomic_store(&w->mem->x[1].rel.v, 0);
  atomic_store(&x->bad, TLS_BAD_POSITION);
  CHECK(tls_xfers_tick(&w->t, 2002) == TLS_BAD_POSITION);
  world_free(w);
}

static void test_xfer_thread(void) {
  printf("[Backend: the steps of the transfer thread]\n");
  world_t *const w = world_new(2, 1);
  w->t.cap = 1024;
  tls_xmem_t *const m = &w->mem->x[0];
  tls_xout_t *x = took(w, 0, 0, 5, 1000, 0);
  tls_ring_t rd;
  tls_ring_x_reader(&rd, m, 1024);
  tls_frame_t f;
  tls_broken_t why;
  fill(g_x_msg, sizeof(g_x_msg), 9);
  CHECK(tls_x_put(x, g_x_msg, 472, 0) == 1 && tls_ring_get(&rd, &f, w->buf, &why) == 1 && f.type == TLS_F_DATA && f.slot == 0 && f.gen == 1 && f.len == 472 && f.qid == 0 && f.aux == 0 && f.flags == 0 && memcmp(w->buf, g_x_msg, 472) == 0);
  CHECK(tls_x_put(x, g_x_msg, 472, 0) == 1 && tls_x_put(x, g_x_msg, 489, 100) == 0 && x->need == 528 && !tls_x_work(x) && tls_x_put(x, g_x_msg, 472, 100) == 1);
  /* the room alone, before a message that must not wait: nothing is written; the same answers otherwise */
  const uint32_t at = x->r.pos;
  CHECK(tls_x_space(x, 472, 150) == 0 && x->need == 504 && tls_ring_get(&rd, &f, w->buf, &why) == 1 && tls_x_space(x, 472, 150) == 1 && x->r.pos == at && atomic_load(&m->tail.v) == at);
  CHECK(tls_x_put(x, g_x_msg, 472, 100) == 1 && tls_x_space(x, 11, 0) == -1 && tls_x_space(x, TLS_FRAME_MAX + 1, 0) == -1);
  /* no room: it waits; the limit on that runs from the last move of the head, also when the look before the sleep was the first to see it */
  CHECK(tls_x_put(x, g_x_msg, 472, 200) == 0 && !tls_x_work(x) && tls_x_wait_ms(x, 200) == 900 && tls_x_put(x, g_x_msg, 472, 1099) == 0);
  CHECK(tls_ring_get(&rd, &f, w->buf, &why) == 1 && tls_x_work(x) && tls_x_put(x, g_x_msg, 900, 1099) == 0 && tls_x_wait_ms(x, 1099) == 1000 && tls_x_put(x, g_x_msg, 900, 2098) == 0);
  CHECK(tls_x_put(x, g_x_msg, 900, 2099) == -1 && strstr(x->why, "max-transfer-idle-out"));
  /* a thread that was busy with something else for long: that is not the client's time */
  CHECK(tls_x_put(x, g_x_msg, 472, 9000) == 1 && tls_x_put(x, g_x_msg, 472, 9500) == 0 && tls_x_wait_ms(x, 9500) == 500 && tls_x_wait_ms(x, 20000) == 0);
  /* the end of the whole time, whether there is room or not */
  x->until = 9900;
  CHECK(tls_x_wait_ms(x, 9500) == 400 && tls_x_put(x, g_x_msg, 472, 9899) == 0 && tls_x_put(x, g_x_msg, 472, 9900) == -1 && strstr(x->why, "max-transfer-time-out"));
  CHECK(tls_ring_get(&rd, &f, w->buf, &why) == 1 && tls_x_put(x, g_x_msg, 472, 9900) == -1);
  x->until = 0;
  CHECK(tls_x_put(x, g_x_msg, 472, 9900) == 1);
  /* no limits */
  x->idle_ms = 0;
  CHECK(tls_x_put(x, g_x_msg, 472, INT64_MAX / 2) == 0 && tls_x_wait_ms(x, 5) == -1);
  /* no messages */
  CHECK(tls_x_put(x, g_x_msg, 11, 0) == -1 && tls_x_put(x, g_x_msg, TLS_FRAME_MAX + 1, 0) == -1);
  /* told to stop: everywhere */
  tls_xfers_closed(&w->t, 0, 5);
  CHECK(tls_x_work(x) && tls_x_put(x, g_x_msg, 12, 0) == -1 && tls_x_released(x, 0) == -1);
  atomic_store(&x->stop, false);
  /* given back in the middle: the client has gone; at the end it is complete only when everything was taken (A4) */
  tls_x_mark(x, TLS_X_COMPLETE);
  CHECK(atomic_load(&m->end.v) == tls_x_end(1, TLS_X_COMPLETE, x->r.pos) && x->need == 0 && tls_x_released(x, 0) == 0 && !tls_x_work(x));
  give_back(w, x);
  CHECK(tls_x_work(x) && tls_x_released(x, 0) == -1 && strstr(x->why, "client") && tls_x_put(x, g_x_msg, 12, 0) == -1);
  while (tls_ring_get(&rd, &f, w->buf, &why) == 1) {}
  CHECK(rd.pos == x->r.pos && tls_x_released(x, 0) == 1);
  atomic_store(&m->rel.v, 1 | TLS_X_CUT);  /* ... and the client has it */
  CHECK(tls_x_work(x) && tls_x_released(x, 0) == -1 && strstr(x->why, "client"));
  /* the wait for the release has the same limits */
  tls_x_gone(x);
  x = took(w, 0, 0, 5, 1000, 0);
  tls_x_mark(x, TLS_X_COMPLETE);
  CHECK(tls_x_released(x, 999) == 0 && tls_x_released(x, 1000) == -1);
  /* a client that takes a message in small pieces, or the last octets from the kernel: x_head stands still, x_moved does not */
  x->moved_at = 0;
  atomic_fetch_add(&m->moved.v, 1);
  CHECK(tls_x_released(x, 5000) == 0 && tls_x_wait_ms(x, 5000) == 1000 && tls_x_released(x, 5999) == 0 && tls_x_released(x, 6000) == -1);
  atomic_fetch_add(&m->moved.v, 1);
  x->need = 8;
  CHECK(tls_x_put(x, g_x_msg, 900, 6500) == 1 && tls_x_put(x, g_x_msg, 900, 7000) == 0 && tls_x_put(x, g_x_msg, 900, 7499) == 0);
  atomic_fetch_add(&m->moved.v, 1);
  CHECK(tls_x_put(x, g_x_msg, 900, 7499) == 0 && tls_x_put(x, g_x_msg, 900, 8498) == 0 && tls_x_put(x, g_x_msg, 900, 8499) == -1);
  /* a position that cannot be: the thread ends, and kd-tls hears of it */
  for (int k = 0; k < 2; k++) {
    x = took(w, 1 + k, 0, 5, 0, 0);
    atomic_store(&w->mem->x[1 + k].head.v, 8);
    CHECK((k ? tls_x_released(x, 0) : tls_x_put(x, g_x_msg, 12, 0)) == -1 && atomic_load(&x->bad) == TLS_BAD_POSITION);
    x->need = 40;
    CHECK(tls_x_work(x) && tls_xfers_tick(&w->t, 1) == TLS_BAD_POSITION);
    atomic_store(&x->bad, k ? TLS_BAD_POSITION : TLS_OK);
  }
  /* ... of the link it was found on: the next use of the channel, on the next link, begins without it */
  tls_xfers_down(&w->t);
  for (int i = 0; i < 3; i++) tls_x_gone(&w->t.x[i]);
  memset(w->mem, 0, sizeof(*w->mem));
  tls_xfers_link(&w->t, w->mem, 2);
  for (int i = 0; i < 3; i++) x = took(w, i, 0, 6, 0, 0);
  CHECK(tls_xfers_tick(&w->t, 2) == TLS_OK && tls_x_put(x, g_x_msg, 12, 0) == 1);
  world_free(w);
}

static void test_xfer(void) {
  test_xfer_front();
  test_xfer_end();
  test_xfer_last();
  test_xfer_close();
  test_xfer_gate();
  test_xfer_hostile();
  test_xfer_back();
  test_xfer_owed();
  test_xfer_thread();
}
