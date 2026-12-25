/*
 * tls_link_model.h - part of test_tls_link.c: karidns-tls (tls_conn.c) and the Backend (dns_tls_conn.c) against each other over small rings, one random step at a time, with clients, a
 * channel, late answers and a clock of their own.  The loops m_front_turn() and m_back_turn() are those of the two programs; everything else is played.
 *
 * What is played: clients that send in pieces, end their side at once (TLS 1.3, TLS 1.2), when they have all answers, or never, reset, send a malformed message, read quickly, an octet at a
 * time or not at all, or do not finish the handshake; a channel of four datagrams; sockets that cannot be taken; answers at once, later, none, or forgotten; connections that the Backend closes by itself, also without room for the CLOSE; parties that stand still for up
 * to 350 s (ten times the longest limit); a karidns-tls that dies at any point, and a new link.
 *
 * Zone transfers: threads of the Backend that write 0 to 11 messages into a channel, sleep, give up in the middle, or run out of time; that begin before karidns-tls has read XFER, or whose
 * connection had gone before it was sent; that still run when the next link is there, on the memory of the old one; and more requests than channels.
 *
 * What must hold, in every run:
 *   - the link is never called broken, except that karidns-tls stood still for 30 s or more, and with a connection it is always called so then;
 *   - every message of a connection reaches the Backend once, whole and in order; every answer belongs to a query of its client that had none, and is whole;
 *   - a connection that ended in order (TLS_WHY_CLIENT, not TLS 1.2) has an end for every whole message; without anything out of the ordinary, every client gets that far or runs into the one
 *     limit that it asks for;
 *   - a party that sleeps and is not woken by its work() function finds nothing when it looks all the same;
 *   - the messages of a transfer reach the client once each, whole and in order, and behind one that is not complete no connection ends with a close_notify (but for a client of TLS 1.2 that
 *     closes by itself); a thread that sleeps is rung when there is what it waits for;
 *   - what lies in the pool is what the queues say; in the end nothing is left in a slot, a place, a queue, the pool or a ring, and every channel has come back.
 */
#define M_CONNS 5
#define M_MSGS 40
#define M_QMAX 300u
#define M_AMAX 900u
#define M_PARKED 256
#define M_CHAN 4
#define M_XMSGS 12

enum { M_END_ALL = 0, M_END_NOW, M_END_NOW12, M_END_RESET, M_END_NEVER, M_NO_HANDSHAKE, M_BAD_HANDSHAKE, M_NOT_TAKEN, M_ENDS };
enum { M_READS = 0, M_READS_SLOWLY, M_READS_NEVER };

typedef struct {
  bool used, front_has;                    /* karidns-tls has its socket */
  uint64_t gen;
  uint32_t id, slot;
  int end, reads;
  int bad;                                 /* the malformed message, -1: none */
  uint32_t nmsg, len[M_MSGS], first[M_MSGS], octets;      /* the stream: first[i] = where message i begins */
  uint32_t wrote, taken;                   /* by the client; by karidns-tls */
  bool cut;                                /* closed by the Backend, as by a timer */
  bool stale, drained;                     /* the ca-file of its listener has changed: in its handshake; later */
  uint32_t handed;                         /* ... and so many queries were in the ring by then */
  bool fin, fin_told, reset, edge;         /* edge: the socket has something new for karidns-tls */
  int64_t shake_at, read_at;
  uint32_t asked;                          /* queries the Backend has seen */
  uint8_t ended[M_MSGS];                   /* 1 answer sent, 2 none, 3 a transfer */
  uint8_t xn[M_MSGS], xgot[M_MSGS], xdone[M_MSGS];      /* of a transfer: its messages; those that the client has; 1 complete, 2 not, says the thread */
  bool xcut;                               /* a thread gave a transfer up by itself */
  uint8_t got[M_MSGS];
  uint32_t ngot;
  uint8_t sock[2048];                      /* from karidns-tls, not read yet */
  uint32_t in_sock;
  uint8_t rx[2 + M_AMAX];
  uint32_t nrx;
} m_client_t;

typedef struct { tls_query_t q; uint32_t id, idx, alen; int64_t due; bool used, none, ready, xfer; } m_parked_t;

typedef struct {                           /* a transfer thread */
  bool used, marked, sleeps, rung;
  bool single;                             /* one message, which is said to be an answer: no wait */
  tls_xout_t *x;
  uint32_t slot, id, idx, epoch;
  uint32_t n, next, breaks;                /* messages; the next one; gives up before this one */
  int64_t wake;
} m_thread_t;

typedef struct {
  uint64_t rng;
  int64_t now;
  world_t *w;
  m_client_t cl[M_CONNS];                  /* by slot */
  uint32_t ids;
  tls_open_msg_t chan[M_CHAN];
  int nchan;
  m_parked_t pk[M_PARKED];
  int64_t f_until, b_until;                /* stands still until then */
  int64_t f_wake, b_wake;                  /* the deadline of its sleep */
  bool f_sleeps, b_sleeps;
  int64_t f_ran;                           /* when it could run last */
  int64_t f_turn;                          /* its last turn: its last sign of life */
  bool f_rung;                             /* the Backend rang after some ticks without one */
  bool f_stood;                            /* for 30 s or more, on this link */
  bool odd;                                /* something happened that a client can feel */
  bool link;
  uint32_t epoch;
  int64_t link_at;
  bool lose, cuts, small_pool, closing, calm;
  bool xfers;
  int xmax;                                /* so many channels are used */
  uint32_t xcap, x_tick;
  m_thread_t th[TLS_XFER_CHANNELS];
  tls_link_mem_t *old[32];                 /* of links that are over, with threads that may still run */
  int nold;
  int per_turn;
  uint32_t qcap, acap;
  long steps;
  uint64_t seed;
} model_t;

static long g_x_done, g_x_cut, g_x_gone, g_x_late, g_x_none, g_x_old, g_x_slept, g_x_twice, g_x_msgs;
static long g_m_drained, g_m_still, g_m_conns, g_m_clean, g_m_restarts, g_m_pauses, g_m_late, g_m_lost, g_m_mem, g_m_unopened, g_m_blocked, g_m_full, g_m_cut, g_m_why[TLS_WHY_N];

static uint32_t m_rand(model_t *m, uint32_t n) {      /* 0 .. n - 1 */
  m->rng ^= m->rng << 13;
  m->rng ^= m->rng >> 7;
  m->rng ^= m->rng << 17;
  return (uint32_t)((m->rng >> 20) % n);
}

static bool m_must(model_t *m, bool ok, const char *what, int line) {
  g_checks++;
  if (ok) return true;
  if (g_failed++ < 12) printf("  [FAIL] model line %d, seed %llu, step %ld, time %lld ms: %s\n", line, (unsigned long long)m->seed, m->steps, (long long)m->now, what);
  return false;
}
#define MUST(cond) m_must(m, (cond), #cond, __LINE__)

/* Every octet of a message or an answer says whose it is */
static uint8_t m_octet(uint32_t id, uint32_t idx, uint32_t i, bool answer) {
  const uint32_t x = (id * 2654435761u) ^ (idx * 40503u + (answer ? 0x9e37u : 0u)) ^ (i * 2246822519u);
  return i == 0 ? (uint8_t)idx : (uint8_t)(x >> 13);
}

static void m_payload(uint8_t *p, uint32_t n, uint32_t id, uint32_t idx, bool answer) {
  for (uint32_t i = 0; i < n; i++) p[i] = m_octet(id, idx, i, answer);
}

static bool m_is(const uint8_t *p, uint32_t n, uint32_t id, uint32_t idx, bool answer) {
  for (uint32_t i = 0; i < n; i++) {
    if (p[i] != m_octet(id, idx, i, answer)) return false;
  }
  return true;
}

static uint8_t m_xoctet(uint32_t id, uint32_t idx, uint32_t seq, uint32_t i) { return i == 1 ? (uint8_t)seq : m_octet(id * 77 + seq, idx, i, true); }
static uint32_t m_xlen(uint32_t id, uint32_t idx, uint32_t seq) { return 12 + ((id * 2654435761u) ^ (idx * 40503u + seq * 9973u)) % (M_QMAX - 11); }

/* ---- the clients ---- */

static void m_client_new(model_t *m, m_client_t *c, const tls_open_msg_t *o) {
  memset(c, 0, sizeof(*c));
  c->used = true;
  c->gen = o->gen;
  c->slot = o->slot;
  c->id = ++m->ids;
  c->end = (int)m_rand(m, 3) ? (int)m_rand(m, 3) : (int)m_rand(m, M_ENDS);
  c->reads = m_rand(m, 4) ? M_READS : (int)m_rand(m, 3);
  c->nmsg = m_rand(m, 4) ? m_rand(m, 8) : m_rand(m, M_MSGS + 1);
  c->bad = c->nmsg && !m_rand(m, 8) ? (int)m_rand(m, c->nmsg) : -1;
  for (uint32_t i = 0; i < c->nmsg; i++) {
    c->len[i] = (int)i == c->bad ? m_rand(m, 12) : 12 + m_rand(m, m_rand(m, 3) ? 40 : M_QMAX - 11);
    c->first[i] = c->octets;
    c->octets += 2 + c->len[i];
  }
  c->shake_at = m->now + m_rand(m, m_rand(m, 5) ? 200 : 9000);
  g_m_conns++;
}

static bool m_whole(const m_client_t *c, uint32_t i) { return c->first[i] + 2 + c->len[i] <= c->taken; }

/* Something the client does by itself */
static void m_client_step(model_t *m, m_client_t *c) {
  if (!c->used || m->now < c->shake_at || c->end >= M_NO_HANDSHAKE) return;
  if (c->wrote < c->octets && m_rand(m, 3)) {
    const uint32_t left = c->octets - c->wrote, n = 1 + m_rand(m, m_rand(m, 2) ? left : (left < 20 ? left : 20));
    c->wrote += n;
    c->edge = true;
  }
  /* reads */
  const bool fast = c->reads == M_READS || m->closing;
  if (c->in_sock && (fast || (c->reads == M_READS_SLOWLY && m->now >= c->read_at))) {
    uint32_t n = fast ? 1 + m_rand(m, c->in_sock) : 1 + m_rand(m, 3) * 20;
    if (n > c->in_sock) n = c->in_sock;
    for (uint32_t i = 0; i < n; i++) {
      c->rx[c->nrx++] = c->sock[i];
      if (c->nrx < 3 || c->nrx < 2u + ((uint32_t)c->rx[0] << 8 | c->rx[1])) {
        if (!MUST(c->nrx < sizeof(c->rx))) c->nrx = 0;
        continue;
      }
      const uint32_t idx = c->rx[2];
      if (idx < c->asked && c->ended[idx] == 3) {
        const uint32_t seq = c->rx[3];
        bool ok = seq == c->xgot[idx] && seq < c->xn[idx] && c->nrx == 2 + m_xlen(c->id, idx, seq);
        for (uint32_t k = 0; ok && k < c->nrx - 2; k++) ok = c->rx[2 + k] == m_xoctet(c->id, idx, seq, k);
        MUST(ok);
        c->xgot[idx]++;
        g_x_msgs++;
      } else if (MUST(idx < c->asked && c->ended[idx] == 1 && !c->got[idx])) {
        MUST(m_is(c->rx + 2, c->nrx - 2, c->id, idx, true));
        c->got[idx] = 1;
        c->ngot++;
      }
      c->nrx = 0;
    }
    memmove(c->sock, c->sock + n, c->in_sock - n);
    c->in_sock -= n;
    c->read_at = m->now + m_rand(m, 20000);
    c->edge = true;
  }
  uint32_t nones = 0;
  for (uint32_t i = 0; i < c->nmsg; i++) nones += c->ended[i] == 2 || (c->ended[i] == 3 && c->xgot[i] == c->xn[i]);
  if (!c->fin && c->wrote == c->octets && (c->end == M_END_NOW || c->end == M_END_NOW12 || (c->end == M_END_ALL && c->ngot + nones == c->nmsg))) {
    c->fin = true;
    c->edge = true;
  }
  if (c->end == M_END_RESET && !c->reset && !m_rand(m, 60)) {
    c->reset = true;
    c->edge = true;
  }
}

/* karidns-tls has closed its socket: what is on the way still arrives */
static void m_client_over(model_t *m, m_client_t *c, const tls_conn_t *k) {
  const tls_why_t why = (tls_why_t)k->why;
  g_m_why[why]++;
  uint32_t whole = 0, ended = 0, sent = 0;
  const uint32_t there = c->nrx + c->in_sock;
  for (uint32_t i = 0; i < c->nmsg; i++) {
    whole += m_whole(c, i);
    ended += c->ended[i] != 0;
    sent += c->ended[i] == 1;
  }
  /* no close_notify behind a transfer that is not complete: a client cannot take a part for the whole */
  bool complete = true, all = c->ngot == sent;
  for (uint32_t i = 0; i < c->nmsg; i++) {
    if (c->ended[i] != 3) continue;
    bool said = c->xdone[i] == 1;
    for (int k = 0; k < (int)TLS_XFER_CHANNELS && !said; k++) said = m->th[k].used && m->th[k].marked && m->th[k].id == c->id && m->th[k].idx == i;
    complete = complete && said;
    all = all && c->xgot[i] == c->xn[i];
  }
  MUST(!k->clean || complete || c->end == M_END_NOW12);
  if (why == TLS_WHY_CUT) MUST(c->xcut);
  if (why == TLS_WHY_CLIENT && c->drained) {
    MUST(k->next_qid == c->handed && ended == c->handed && k->clean);
    MUST(all == (there == 0));
    g_m_drained++;
  } else if (why == TLS_WHY_CLIENT && c->end != M_END_NOW12) {
    /* in order: every message that was here has its end, and every answer has gone out (the last ones may still be on their way) */
    MUST(ended == whole && c->taken == c->octets && k->clean);
    if (all) MUST(there == 0);
    else MUST(there > 0);
    g_m_clean++;
  }
  if (why == TLS_WHY_IDLE) MUST(ended == whole && k->clean);
  if (why == TLS_WHY_MEMORY) MUST(m->small_pool);
  if (why == TLS_WHY_HANDSHAKE_TIME) MUST(c->end == M_NO_HANDSHAKE || m->odd);
  if (why == TLS_WHY_ASKED) MUST(c->bad >= 0 || m->lose || c->cut);
  if (!m->odd && !m->lose && !c->cut && !c->drained && !c->xcut && !m->small_pool && !m->closing && c->bad < 0 && c->reads == M_READS) {
    /* nothing out of the ordinary: each client gets where it wants */
    if (c->end <= M_END_NOW12) MUST(why == TLS_WHY_CLIENT);
    if (c->end == M_END_NEVER) MUST(why == TLS_WHY_IDLE && all);
    if (c->end == M_NO_HANDSHAKE) MUST(why == TLS_WHY_HANDSHAKE_TIME);
  }
  c->front_has = false;
}

/* ---- karidns-tls ---- */

static void m_serve(model_t *m, tls_conn_t *k) {
  tls_front_t *const f = &m->w->f;
  m_client_t *const c = &m->cl[k->slot];
  if (tls_front_over(k)) {
    if (MUST(c->front_has && c->gen == k->gen)) m_client_over(m, c, k);
    tls_front_closed(f, k);
    return;
  }
  if (!c->front_has || c->gen != k->gen || k->state == TLS_C_HANDSHAKE || k->state == TLS_C_FREE || k->state == TLS_C_GONE) return;
  if (c->reset) {
    tls_front_fail(f, k, TLS_WHY_LOST);
    return;
  }
  for (;;) {                               /* writes until the socket is full */
    const uint8_t *p;
    uint32_t n = (uint32_t)tls_front_out(f, k, &p);
    if (n > sizeof(c->sock) - c->in_sock) n = (uint32_t)sizeof(c->sock) - c->in_sock;
    if (n == 0) break;
    n = 1 + m_rand(m, n);
    memcpy(c->sock + c->in_sock, p, n);
    c->in_sock += n;
    tls_front_sent(f, k, n, m->now);
  }
  /* what the client has not read is in the kernel here; how much of it is not told more exactly than the sockets do */
  if (tls_front_awaits(f, k)) tls_front_on_way(f, k, c->in_sock ? c->in_sock + m_rand(m, 1 + c->in_sock / 8) : 0, m->now);
  while (tls_front_reads(k) && c->taken < c->wrote) {
    uint8_t in[400];
    uint32_t n = c->wrote - c->taken;
    n = 1 + m_rand(m, n < sizeof(in) ? n : (uint32_t)sizeof(in));
    uint32_t i = 0;
    while (c->first[i] + 2 + c->len[i] <= c->taken) i++;
    for (uint32_t j = 0; j < n; j++) {
      const uint32_t at = c->taken + j;
      if (at == c->first[i] + 2 + c->len[i]) i++;
      const uint32_t o = at - c->first[i];
      in[j] = o == 0 ? (uint8_t)(c->len[i] >> 8) : o == 1 ? (uint8_t)c->len[i] : m_octet(c->id, i, o - 2, false);
    }
    c->taken += n;
    if (!tls_front_received(f, k, in, n, m->now)) return;
  }
  if (c->fin && !c->fin_told && c->taken == c->wrote && (tls_front_reads(k) || m_rand(m, 2))) {      /* (also while messages wait) */
    c->fin_told = true;
    tls_front_end(f, k, c->end == M_END_NOW12, m->now);
  }
}

/* No more from this client */
static void m_drain(const model_t *m, m_client_t *c, tls_conn_t *k) {
  if (k->state == TLS_C_HANDSHAKE) c->stale = true;
  if (k->state != TLS_C_UP && k->state != TLS_C_DRAIN) return;
  if (!c->drained) c->handed = k->next_qid;
  c->drained = true;
  tls_front_drain(&m->w->f, k);
}

/* The threads that karidns-tls wants to be rung */
static void m_ring(model_t *m) {
  const uint32_t r = tls_front_rings(&m->w->f);
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) {
    if ((r >> i & 1) && m->th[i].used && m->th[i].epoch == m->epoch) m->th[i].rung = true;
  }
}

static void m_front_turn(model_t *m, bool asked) {
  tls_front_t *const f = &m->w->f;
  m->f_turn = m->now;
  m->f_rung = false;
  if (!asked) MUST(!tls_ring_any(&f->a));
  int n = tls_front_answers(f, m->per_turn, m->w->buf, m->now);
  if (!asked && f->send.head) {
    const uint32_t before = f->q.pos;
    n |= tls_front_queries(f);
    MUST(f->q.pos == before);              /* (no room, as tls_front_work() said) */
  }
  const int nx = tls_front_transfers(f, m->w->buf, m->now);
  MUST(asked || nx == 0);
  m_ring(m);
  if (!MUST(n >= 0 && nx >= 0 && !f->broken)) return;
  for (uint32_t i = 0; i < M_CONNS; i++) { /* events of the sockets */
    m_client_t *const c = &m->cl[i];
    tls_conn_t *const k = &m->w->conn[i];
    if (!c->front_has || k->gen != c->gen) continue;
    if (k->state == TLS_C_HANDSHAKE && c->end != M_NO_HANDSHAKE && m->now >= c->shake_at) {
      if (c->end == M_BAD_HANDSHAKE) tls_front_fail(f, k, TLS_WHY_HANDSHAKE);
      else tls_front_ready(f, k, c->id % 2 ? 0x0303 : 0x0304, (uint8_t)(c->id % 4), c->id * 7, m->now);
      if (c->stale) m_drain(m, c, k);
      c->edge = true;
    }
    if (c->edge && k->state != TLS_C_HANDSHAKE) {
      c->edge = false;
      m_serve(m, k);
    }
  }
  while (m->nchan > 0) {
    const tls_open_msg_t o = m->chan[0];
    memmove(m->chan, m->chan + 1, sizeof(m->chan[0]) * (size_t)--m->nchan);
    m_client_t *const c = &m->cl[o.slot];
    const bool ok = !(c->end == M_NOT_TAKEN);
    c->front_has = ok;
    if (!ok) g_m_why[TLS_WHY_NOT_TAKEN]++;
    MUST(tls_front_open(f, &o, ok, m->now) != NULL);
  }
  const int64_t next = tls_front_tick(f, m->now);
  for (int i = 0; i < 3; i++) {
    for (tls_conn_t *k; (k = tls_front_next(f)) != NULL;) m_serve(m, k);
    MUST(tls_front_queries(f) >= 0);
  }
  m_ring(m);
  if (f->blocked) g_m_blocked++;
  (void)tls_front_wants(f);
  m->f_sleeps = !f->serve.head;
  m->f_wake = next;
}

static void m_front_check(model_t *m) {
  tls_front_t *const f = &m->w->f;
  uint32_t used = 0, up_now = 0, nx = 0;
  bool ok = true;
  for (uint32_t i = 0; i < f->nconn; i++) {
    const tls_conn_t *const k = &m->w->conn[i];
    const tls_queue_t *const q[2] = { &k->in, &k->out };
    for (int j = 0; j < 2; j++) {
      uint32_t octets = 0, last = 0;
      for (uint32_t x = q[j]->head; x && used <= f->pool.n; x = f->pool.c[x - 1].next) {
        octets += (uint32_t)(f->pool.c[x - 1].to - f->pool.c[x - 1].from);
        used++;
        last = x;
      }
      ok = ok && octets == q[j]->octets && last == q[j]->tail;
    }
    up_now += k->state == TLS_C_UP || k->state == TLS_C_DRAIN || k->state == TLS_C_LAST;
    nx += k->nx;
    ok = ok && k->x_front + k->x_left <= k->out.octets && (k->x_left || !k->x_front) && (k->nx == 0 || k->state == TLS_C_UP || k->state == TLS_C_DRAIN);
    ok = ok && k->nopen <= TLS_OPEN_MAX && (k->state != TLS_C_FREE || (k->in.octets == 0 && k->out.octets == 0 && k->nopen == 0));
  }
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) nx -= f->x[i].use != 0;
  MUST(ok && nx == 0 && used == f->pool.used && up_now == f->up && f->pool.fresh <= f->pool.n);
}

/* ---- the transfer threads ---- */

static void m_thread_over(model_t *m, m_thread_t *h, bool complete, bool own) {
  m_client_t *const c = &m->cl[h->slot];
  if (c->used && c->id == h->id) {
    c->xdone[h->idx] = complete ? 1 : 2;
    c->xcut |= own;
  }
  if (complete && !h->single && c->used && c->id == h->id) MUST(c->xgot[h->idx] == c->xn[h->idx]);      /* the client has it, not only the kernel here */
  if (complete) g_x_done++;
  else if (own) g_x_cut++;
  else g_x_gone++;
  g_x_old += h->epoch != m->w->t.epoch;
  tls_x_gone(h->x);
  h->used = false;
}

/* One step of tls_x_send() or tls_x_finish() */
static void m_thread_step(model_t *m, m_thread_t *h) {
  tls_xout_t *const x = h->x;
  if (h->sleeps) {
    const bool woken = h->rung || atomic_load(&x->stop);
    MUST(woken || !tls_x_work(x));         /* (else it would sleep until the net catches it) */
    if (!woken && m->now < h->wake) return;
    h->sleeps = false;
  }
  int r;
  if (h->marked) {
    r = tls_x_released(x, m->now);
    if (r > 0) {
      m_thread_over(m, h, true, false);
      return;
    }
  } else if (h->next == h->breaks) {       /* (the zone cannot be read any further) */
    tls_x_mark(x, TLS_X_ABORTED);
    m_thread_over(m, h, false, true);
    return;
  } else if (h->next == h->n && h->single) {
    tls_x_mark(x, TLS_X_ANSWER);
    m_thread_over(m, h, true, false);
    return;
  } else if (h->next == h->n) {
    tls_x_mark(x, TLS_X_COMPLETE);
    h->marked = true;
    return;
  } else {
    uint8_t p[M_QMAX + 1];
    const uint32_t len = m_xlen(h->id, h->idx, h->next);
    for (uint32_t i = 0; i < len; i++) p[i] = m_xoctet(h->id, h->idx, h->next, i);
    r = tls_x_put(x, p, len, m->now);
    if (r > 0) h->next++;
  }
  if (r == 0) {
    const int64_t ms = tls_x_wait_ms(x, m->now);
    h->rung = false;
    h->wake = m->now + (ms < 0 || ms > TLS_NET_MS ? TLS_NET_MS : ms);
    h->sleeps = !tls_x_work(x);
    g_x_slept += h->sleeps;
  } else if (r < 0) {
    tls_x_mark(x, TLS_X_ABORTED);
    m_thread_over(m, h, false, strstr(x->why, "max-transfer") != NULL);
  }
}

/* The answer to q is a transfer.  false: no channel is free */
static bool m_xfer(model_t *m, const tls_query_t *q, uint32_t id, uint32_t idx) {
  world_t *const w = m->w;
  const int i = tls_xfers_free(&w->t);
  if (i < 0 || i >= m->xmax) {
    g_x_none++;
    return false;
  }
  m_thread_t *const h = &m->th[i];
  if (!MUST(!h->used)) return false;
  const int64_t idle = m->calm || m_rand(m, 2) ? 0 : 2000 + m_rand(m, 60000), until = m->calm || m_rand(m, 3) ? 0 : m->now + 1000 + m_rand(m, 60000);
  *h = (m_thread_t){ .used = true, .slot = q->slot, .id = id, .idx = idx, .epoch = w->t.epoch, .n = m_rand(m, M_XMSGS), .breaks = M_XMSGS };
  h->x = tls_xfers_take(&w->t, i, q->slot, q->gen);
  tls_x_limits(h->x, idle, until, m->now);
  if (!m->calm && !m_rand(m, 6)) h->breaks = m_rand(m, h->n + 1);
  else if (h->n == 1) h->single = m_rand(m, 2);
  const uint32_t n = h->n;
  m_client_t *const c = &m->cl[q->slot];
  for (uint32_t k = 0; k < (uint32_t)TLS_XFER_CHANNELS; k++) g_x_twice += (int)k != i && m->th[k].used && m->th[k].id == id;
  const bool here = c->used && c->id == id;
  if (here) c->xdone[idx] = 0;
  for (int k = (int)m_rand(m, 4); k > 0 && h->used; k--) m_thread_step(m, h);      /* it may be ahead of XFER */
  const int r = tls_back_xfer(&w->b, q, (uint32_t)i, h->x->use);
  if (r > 0) {
    tls_xfers_named(&w->t, i);
    if (MUST(here && !c->ended[idx])) {
      c->ended[idx] = 3;
      c->xn[idx] = (uint8_t)n;
    }
  } else {
    MUST(r == 0);
    tls_xfers_unnamed(&w->t, i, true);
    g_x_late++;
  }
  return true;
}

/* ---- the Backend ---- */

static void m_end(model_t *m, m_parked_t *p) {
  uint8_t a[M_AMAX];
  tls_back_t *const b = &m->w->b;
  if (p->xfer) {
    p->ready = !tls_back_room(b);
    if (p->ready) return;
    p->used = !m_xfer(m, &p->q, p->id, p->idx);
    if (!p->used) return;
    p->xfer = false;                       /* (SERVFAIL, an ordinary answer) */
  }
  m_payload(a, p->alen, p->id, p->idx, true);
  const uint64_t late = atomic_load(&m->w->stats.late_answers);
  if (!tls_back_end(b, &p->q, p->none ? NULL : a, p->alen)) {
    p->ready = true;                       /* (no room: R5) */
    return;
  }
  m_client_t *const c = &m->cl[p->q.slot];
  if (atomic_load(&m->w->stats.late_answers) != late) g_m_late++;
  else if (MUST(c->id == p->id && !c->ended[p->idx])) c->ended[p->idx] = p->none ? 2 : 1;
  p->used = false;
}

static void m_query(model_t *m, const tls_back_got_t *e) {
  m_client_t *const c = &m->cl[e->q.slot];
  const tls_slot_t *const s = &m->w->slot[e->q.slot];
  MUST(c->used && c->gen == e->q.gen && s->set == c->id * 7 && s->flags == c->id % 4 && s->version == (c->id % 2 ? 0x0303 : 0x0304));
  const uint32_t idx = c->asked++;
  if (!MUST(idx < c->nmsg && e->len == c->len[idx] && m_is(m->w->buf, e->len, c->id, idx, false))) return;
  if ((int)idx == c->bad) {
    tls_back_close(&m->w->b, e->q.slot, e->q.gen);
    return;
  }
  for (int i = 0; i < M_PARKED; i++) {
    m_parked_t *const p = &m->pk[i];
    if (p->used) continue;
    *p = (m_parked_t){ .q = e->q, .id = c->id, .idx = idx, .alen = 12 + m_rand(m, m_rand(m, 3) ? 100 : M_AMAX - 11), .none = !m_rand(m, 12), .used = true };
    p->due = m->now + (m_rand(m, 4) ? 0 : m_rand(m, 8000));
    p->xfer = m->xfers && !m_rand(m, 4);
    if (m->lose && !m_rand(m, 30)) {
      p->used = false;                     /* forgotten: a defect of the Backend */
      g_m_lost++;
    } else if (p->due == m->now) {
      m_end(m, p);
      MUST(!p->used);                      /* there was room when the query was taken */
    }
    return;
  }
  MUST(!"a place for a parked query");
}

static void m_restart(model_t *m) {
  world_t *const w = m->w;
  g_m_restarts++;
  tls_back_down(&w->b);
  tls_xfers_down(&w->t);
  m->link = false;
  m->link_at = m->now + m_rand(m, 5000);
  m->nchan = 0;
  for (int i = 0; i < M_CONNS; i++) m->cl[i].used = m->cl[i].front_has = false;
}

static void m_link(model_t *m) {
  world_t *const w = m->w;
  bool run = false;
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) run |= m->th[i].used;
  if (run && m->nold < 32) {               /* threads of the last link still write there */
    m->old[m->nold++] = w->mem;
    w->mem = aligned_alloc(4096, sizeof(tls_link_mem_t));
    memset(w->mem, 0, sizeof(*w->mem));
  } else {
    MUST(!run);
  }
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) memset(&w->mem->x[i], 0, 4096 + m->xcap);
  memset(w->mem, 0, offsetof(tls_link_mem_t, q) + m->qcap);
  memset(w->mem->a, 0, m->acap);
  memset(w->conn, 0, sizeof(tls_conn_t) * M_CONNS);
  const uint32_t chunks = w->f.pool.n;
  tls_front_init(&w->f, w->mem, w->conn, M_CONNS, 4, w->chunk, chunks, 30000, &w->stats);
  tls_back_link(&w->b, w->mem, ++m->epoch, m->now);
  tls_xfers_link(&w->t, w->mem, m->epoch);
  w->t.cap = w->f.x_cap = m->xcap;
  w->f.q.cap = w->b.q.cap = m->qcap;
  w->f.a.cap = w->b.a.cap = m->acap;
  m->link = true;
  m->f_stood = false;
  m->f_ran = m->f_turn = m->now;
  m->f_sleeps = m->b_sleeps = m->f_rung = false;
  m->f_until = m->now;
}

static void m_back_turn(model_t *m, bool asked) {
  tls_back_t *const b = &m->w->b;
  if (!m->link) {
    if (m->now >= m->link_at) m_link(m);
    return;
  }
  bool good = tls_back_tick(b, m->now);
  m->f_rung |= b->wake;
  if (good && b->tick != m->x_tick) {
    m->x_tick = b->tick;
    const tls_broken_t bad = tls_xfers_tick(&m->w->t, b->tick);
    if (bad != TLS_OK) tls_back_break(b, bad);
    good = bad == TLS_OK;
  }
  tls_back_got_t e;
  tls_back_event_t r = TLS_B_NONE;
  for (int n = 0; good && n < m->per_turn; n++) {
    r = tls_back_next(b, &e, m->w->buf);
    if (!asked && n == 0) MUST(r == TLS_B_NONE || r == TLS_B_FULL);
    if (r == TLS_B_QUERY) m_query(m, &e);
    if (r == TLS_B_CLOSED) {
      m_client_t *const c = &m->cl[e.q.slot];
      MUST(c->used && c->gen == e.q.gen && !c->front_has);
      c->used = false;
      tls_xfers_closed(&m->w->t, e.q.slot, e.q.gen);
      for (int i = 0; i < M_PARKED; i++) { /* parked ones are cancelled, those with a thread come late */
        if (m->pk[i].used && m->pk[i].q.slot == e.q.slot && m->pk[i].q.epoch == b->epoch && m_rand(m, 2)) m->pk[i].used = false;
      }
    }
    if (r == TLS_B_FULL) g_m_full++;
    if (r <= TLS_B_FULL) break;
  }
  if (b->broken) {
    if (b->broken == TLS_BAD_STILL) MUST(m->now - m->f_turn >= 1000 * TLS_STILL_TICKS && b->in_use > 0);
    else MUST(m->f_stood && (b->broken == TLS_BAD_SILENT || b->broken == TLS_BAD_STUCK));
    g_m_still += b->broken == TLS_BAD_STILL;
    m_restart(m);
    return;
  }
  for (int i = 0; i < M_PARKED; i++) {
    if (m->pk[i].used && m->pk[i].due <= m->now) m_end(m, &m->pk[i]);
  }
  /* a timer closes one, most of all when there is no room for it */
  const uint32_t t = m_rand(m, M_CONNS);
  if (m->cuts && m->w->slot[t].state == TLS_S_UP && !m_rand(m, tls_ring_room(&b->a) < TLS_FRAME_HDR ? 3 : 200)) {
    m->cl[t].cut = true;
    tls_back_close(b, t, m->w->slot[t].gen);
    g_m_cut += b->nwanted > 0;
  }
  /* accept */
  tls_open_msg_t o;
  if (!m->closing && m_rand(m, 3) == 0 && tls_back_open(b, m_rand(m, 4), &o) >= 0) {
    if (m->nchan == M_CHAN || !m_rand(m, 25)) {
      tls_back_unopen(b, o.slot);
      g_m_unopened++;
    } else {
      m_client_new(m, &m->cl[o.slot], &o);
      m->chan[m->nchan++] = o;
    }
  }
  (void)tls_back_wants(b);
  m->b_sleeps = r == TLS_B_NONE || r == TLS_B_FULL;
  m->b_wake = b->in_use ? m->now + 1000 : -1;
}

/* ---- the scheduler ---- */

static bool m_front_ready(const model_t *m) {      /* an event that is not the bell */
  if (!m->f_sleeps || m->nchan || m->f_rung || (m->f_wake >= 0 && m->now >= m->f_wake)) return true;
  for (int i = 0; i < M_CONNS; i++) {
    const m_client_t *const c = &m->cl[i];
    if (c->front_has && m->now - m->f_turn >= TLS_NET_MS) return true;
    if (c->front_has && (c->edge || (m->w->conn[i].state == TLS_C_HANDSHAKE && m->now >= c->shake_at && c->end != M_NO_HANDSHAKE))) return true;
  }
  return false;
}

static bool m_back_ready(const model_t *m) {
  if (!m->b_sleeps || !m->link || !m->closing || (m->b_wake >= 0 && m->now >= m->b_wake)) return true;
  for (int i = 0; i < M_PARKED; i++) {
    if (m->pk[i].used && !m->pk[i].ready && m->pk[i].due <= m->now) return true;
  }
  return false;
}

static void m_step(model_t *m) {
  world_t *const w = m->w;
  m->steps++;
  const bool still = m->now < m->f_until || m->now < m->b_until;
  m->now += still ? m_rand(m, 900) : m_rand(m, m_rand(m, 40) ? 40 : 900);
  for (int i = 0; i < M_CONNS; i++) m_client_step(m, &m->cl[i]);
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) {
    for (int k = (int)m_rand(m, 3); k > 0 && m->th[i].used; k--) m_thread_step(m, &m->th[i]);
  }
  const bool back_first = m_rand(m, 2);
  if (m->now - m->f_ran >= 1000 * TLS_STUCK_TICKS) m->f_stood = true;
  for (int k = 0; k < 2; k++) {
    if ((k == 0) == back_first) {
      if (m->now < m->b_until) continue;
      const bool work = m->link && tls_back_work(&w->b);
      if (work || m_back_ready(m) || !m_rand(m, 8)) m_back_turn(m, work || !m->b_sleeps);
    } else if (m->link && m->now >= m->f_until) {
      const bool work = tls_front_work(&w->f);
      m->f_ran = m->now;
      if (work || m_front_ready(m) || !m_rand(m, 8)) m_front_turn(m, work || !m->f_sleeps);
      m_front_check(m);
    }
  }
}

static void m_run(uint64_t seed) {
  model_t *const m = calloc(1, sizeof(*m));
  m->seed = seed;
  m->rng = seed * 0x9e3779b97f4a7c15u + 0x1234567u;
  for (int i = 0; i < 8; i++) (void)m_rand(m, 2);
  const bool calm = m_rand(m, 3) == 0;     /* no pause, no restart, no lost query, memory enough, no transfer that is given up */
  m->calm = calm;
  m->xfers = m_rand(m, 4) != 0;
  m->xmax = m_rand(m, 2) ? 1 + (int)m_rand(m, 4) : (int)TLS_XFER_CHANNELS;
  m->xcap = m_rand(m, 2) ? 512 : 2048;
  m->small_pool = !calm && m_rand(m, 2);
  m->lose = !calm && !m_rand(m, 4);
  m->cuts = !calm && m_rand(m, 2);
  m->per_turn = 1 + (int)m_rand(m, 12);
  m->qcap = m_rand(m, 2) ? 1024 : 2048;
  m->acap = m_rand(m, 2) ? 1024 : 4096;
  m->w = world_new(M_CONNS, m->small_pool ? 3 + m_rand(m, 12) : 1024);
  m->w->b.reserve = 2 * TLS_FRAME_HDR + ((M_AMAX + 7) & ~7u);
  m_link(m);
  const long fails = g_failed;
  const long steps = 300 + (long)m_rand(m, 2500);
  while (m->steps < steps && g_failed == fails) {
    if (!calm && !m_rand(m, 400)) {        /* one party stands still */
      const int64_t ms = m_rand(m, m_rand(m, 2) ? 350000 : 25000);
      g_m_pauses++;
      m->odd = true;
      if (m_rand(m, 2)) {
        m->b_until = m->now + ms;
      } else if (m->f_stood || m->now > m->f_until + 60000) {      /* (the time of a connection adds two of them up: 25 s, a moment, and 25 s again can be too much for an honest one) */
        m->f_until = m->now + ms;
      }
    }
    if (!calm && m->link && !m_rand(m, 1500)) {      /* karidns-tls dies; the Backend hears of it later, and until then works with what is there */
      m->f_until = INT64_MAX / 2;
      for (int i = (int)m_rand(m, 6); i > 0; i--) {
        m->now += m_rand(m, 300);
        if (m->now >= m->b_until) m_back_turn(m, true);
      }
      if (m->link) m_restart(m);
    }
    if (!calm && m->link && m->now >= m->f_until && !m_rand(m, 200)) {      /* a reload has changed the ca-file of a listener */
      const uint32_t l = m_rand(m, 4);
      for (int i = 0; i < M_CONNS; i++)
        if (m->cl[i].front_has && m->w->conn[i].gen == m->cl[i].gen && m->w->conn[i].listener == l) m_drain(m, &m->cl[i], &m->w->conn[i]);
      m->f_sleeps = false;                 /* (it was awake for it) */
    }
    m_step(m);
  }
  /* no new clients; those that are there become quick; everything ends */
  m->closing = true;
  const int64_t limit = m->now + 1000000;
  bool left = true;
  while (left && m->now < limit && g_failed == fails) {
    m_step(m);
    left = m->nchan > 0 || !m->link || m->w->b.in_use || m->w->f.pool.used || m->w->f.up || m->w->b.nwanted || m->now < m->b_until || tls_ring_any(&m->w->f.a) || tls_ring_any(&m->w->b.q);
    for (int i = 0; i < M_PARKED; i++) left |= m->pk[i].used;
    for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) left |= m->th[i].used || (m->w->t.x[i].named && !m->w->t.x[i].released && m->w->t.x[i].epoch == m->w->t.epoch);
    for (int i = 0; i < M_CONNS; i++) left |= m->w->conn[i].state != TLS_C_FREE;
  }
  if (g_failed == fails) {
    MUST(!left);
    for (int i = 0; i < M_CONNS; i++) MUST(!m->cl[i].used);
    MUST(m->lose || atomic_load(&m->w->stats.unanswered) == 0);
    g_m_mem += (long)atomic_load(&m->w->stats.memory_closes);
  }
  for (int i = 0; i < m->nold; i++) free(m->old[i]);
  world_free(m->w);
  free(m);
}

static void test_model(unsigned long runs, uint64_t seed) {
  printf("[model: %lu runs from seed %llu]\n", runs, (unsigned long long)seed);
  for (unsigned long i = 0; i < runs && g_failed < 3; i++) m_run(seed + i);
  printf("  %ld connections (%ld ended in order), %ld restarts, %ld pauses, %ld late answers, %ld lost queries, %ld closed for memory, %ld not opened; the Q ring full %ld times, the A ring %ld, a CLOSE without room %ld\n", g_m_conns, g_m_clean,
         g_m_restarts, g_m_pauses, g_m_late, g_m_lost, g_m_mem, g_m_unopened, g_m_blocked, g_m_full, g_m_cut);
  printf("  transfers: %ld complete, %ld given up, %ld whose client or link had gone (%ld ended after their link), %ld gone before XFER, %ld without a channel, %ld beside another one of the client; %ld messages read, %ld sleeps\n",
         g_x_done, g_x_cut, g_x_gone, g_x_old, g_x_late, g_x_none, g_x_twice, g_x_msgs, g_x_slept);
  printf("  another ca-file: %ld; given up for want of a sign of life: %ld\n  ends:", g_m_drained, g_m_still);
  for (int i = 1; i < TLS_WHY_N; i++) printf(" %d: %ld", i, g_m_why[i]);
  printf("\n");
  /* the model has to come to all these places, or it shows nothing */
  if (runs >= 300) CHECK(g_m_drained && g_m_still && g_m_clean && g_m_restarts && g_m_pauses && g_m_late && g_m_lost && g_m_mem && g_m_unopened && g_m_blocked && g_m_full && g_m_cut && g_m_why[TLS_WHY_IDLE] && g_m_why[TLS_WHY_ASKED] &&
                         g_m_why[TLS_WHY_HANDSHAKE] && g_m_why[TLS_WHY_HANDSHAKE_TIME] && g_m_why[TLS_WHY_LOST] && g_m_why[TLS_WHY_STALLED] && g_m_why[TLS_WHY_MEMORY] && g_m_why[TLS_WHY_NOT_TAKEN] && g_m_why[TLS_WHY_CUT] &&
                         g_x_done && g_x_cut && g_x_gone && g_x_old && g_x_late && g_x_none && g_x_twice && g_x_msgs && g_x_slept);
}
