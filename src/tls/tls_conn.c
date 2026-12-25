/* tls_conn.c - see tls_conn.h.  No allocation, no system call, no clock */
#include "tls_conn.h"

#include <string.h>

/* ---- the pool and its queues ---- */

static uint32_t chunk_take(tls_pool_t *p) {      /* index + 1; 0: none left */
  uint32_t i;
  if (p->free) {                           /* (used ones first: their pages are there already) */
    i = p->free;
    p->free = p->c[i - 1].next;
  } else if (p->fresh < p->n) {
    i = ++p->fresh;
  } else {
    return 0;
  }
  p->used++;
  p->c[i - 1].next = 0;
  p->c[i - 1].from = p->c[i - 1].to = 0;
  return i;
}

static void chunk_give(tls_pool_t *p, uint32_t i) {
  p->c[i - 1].next = p->free;
  p->free = i;
  p->used--;
}

static void queue_drop(tls_pool_t *p, tls_queue_t *q) {
  while (q->head) {
    const uint32_t next = p->c[q->head - 1].next;
    chunk_give(p, q->head);
    q->head = next;
  }
  q->tail = 0;
  q->octets = 0;
}

/* As much of the n octets as there is room for without another chunk */
static uint32_t queue_fill(tls_pool_t *p, tls_queue_t *q, const uint8_t *b, size_t n) {
  if (!q->tail) return 0;
  tls_chunk_t *const c = &p->c[q->tail - 1];
  const uint32_t room = (uint32_t)sizeof(c->data) - c->to, k = n < room ? (uint32_t)n : room;
  memcpy(c->data + c->to, b, k);
  c->to = (uint16_t)(c->to + k);
  q->octets += k;
  return k;
}

static void queue_grow(tls_pool_t *p, tls_queue_t *q, uint32_t i) {
  if (q->tail) p->c[q->tail - 1].next = i;
  else q->head = i;
  q->tail = i;
}

/* The first n octets go: n <= q->octets */
static void queue_eat(tls_pool_t *p, tls_queue_t *q, size_t n) {
  q->octets -= (uint32_t)n;
  while (n > 0) {
    tls_chunk_t *const c = &p->c[q->head - 1];
    const size_t have = (size_t)(c->to - c->from), k = n < have ? n : have;
    c->from = (uint16_t)(c->from + k);
    n -= k;
    if (c->from < c->to) break;
    const uint32_t next = c->next;
    chunk_give(p, q->head);
    q->head = next;
    if (!next) q->tail = 0;
  }
}

/* The octets [skip, skip + n) as pieces, at most max of them; returns how many pieces */
static int queue_pieces(const tls_pool_t *p, const tls_queue_t *q, size_t skip, size_t n, struct iovec *iov, int max) {
  int k = 0;
  for (uint32_t i = q->head; i && n > 0 && k < max; i = p->c[i - 1].next) {
    const tls_chunk_t *const c = &p->c[i - 1];
    size_t have = (size_t)(c->to - c->from);
    if (skip >= have) {
      skip -= have;
      continue;
    }
    have -= skip;
    iov[k].iov_base = (void *)(uintptr_t)(c->data + c->from + skip);
    iov[k].iov_len = have < n ? have : n;
    n -= iov[k++].iov_len;
    skip = 0;
  }
  return k;
}
/* a message lies in so many chunks at most: it can begin at the last octet of one */
#define PIECES (TLS_FRAME_MAX / (TLS_CHUNK - 8) + 3)

/* ---- the lists ---- */

#define LIST_ADD(l, c, flag, link) do { \
    if (!(c)->flag) { \
      (c)->flag = true; \
      (c)->link = NULL; \
      if ((l)->tail) (l)->tail->link = (c); else (l)->head = (c); \
      (l)->tail = (c); \
    } \
  } while (0)
#define LIST_POP(l, c, flag, link) do { \
    (l)->head = (c)->link; \
    if (!(l)->head) (l)->tail = NULL; \
    (c)->flag = false; \
  } while (0)

static void serve(tls_front_t *f, tls_conn_t *c) { LIST_ADD(&f->serve, c, in_serve, next_serve); }

void tls_front_again(tls_front_t *f, tls_conn_t *c) { serve(f, c); }

tls_conn_t *tls_front_next(tls_front_t *f) {
  for (tls_conn_t *c; (c = f->serve.head) != NULL;) {
    LIST_POP(&f->serve, c, in_serve, next_serve);
    if (c->state != TLS_C_FREE) return c;
  }
  return NULL;
}

/* ---- connections ---- */

/* How much may wait for one client before its next query is sent: with many connections less, so that all of them together stay within half of the pool */
static uint32_t gate(const tls_front_t *f) {
  const uint32_t g = TLS_GATES / (f->up ? f->up : 1);
  return g > TLS_GATE_MAX ? TLS_GATE_MAX : g < TLS_GATE_MIN ? TLS_GATE_MIN : g;
}

/* What waits for the client besides the message of a transfer, which has a limit of its own (one for each connection).  Would that count, no query would be sent beside a transfer: with many
 * connections a gate is less than such a message.  (While the message is being put into `out` there is less of it than x_left says) */
static uint32_t own_octets(const tls_conn_t *c) {
  const uint32_t behind = c->out.octets - c->x_front;
  return c->out.octets - (c->x_left < behind ? c->x_left : behind);
}

static bool has_query(const tls_front_t *f, const tls_conn_t *c) {
  return (c->state == TLS_C_UP || c->state == TLS_C_DRAIN) && tls_front_whole(c) && c->nopen < TLS_OPEN_MAX && own_octets(c) < gate(f);
}

static bool has_frame(const tls_front_t *f, const tls_conn_t *c) { return c->state == TLS_C_GONE ? c->sock_closed : c->say_ready || has_query(f, c); }

static void send_later(tls_front_t *f, tls_conn_t *c) {
  if (has_frame(f, c)) LIST_ADD(&f->send, c, in_send, next_send);
}

/* ---- transfer channels ---- */

/* The use of a channel is given back, once for each XFER.  Release: the head as we left it is seen by whoever sees this.  The Backend may begin the next use at once */
static void x_release(tls_front_t *f, uint32_t i, uint32_t use, bool cut) {
  atomic_store_explicit(&f->xmem[i].rel.v, use | (cut ? TLS_X_CUT : 0), memory_order_release);
  f->x_rings |= 1u << i;
}

static void x_over(tls_front_t *f, uint32_t i, bool cut) {
  tls_xin_t *const x = &f->x[i];
  x_release(f, i, x->use, cut);
  f->nx--;
  f->conn[x->slot].nx--;
  f->conn[x->slot].nended -= x->ended;
  *x = (tls_xin_t){ .use = 0 };
}

/* The client has taken something: its transfers have that much more time (max-transfer-idle-out) */
static void x_moved(tls_front_t *f, const tls_conn_t *c) {
  for (uint32_t i = 0; c->nx > 0 && i < TLS_XFER_CHANNELS; i++) {
    if (f->x[i].use && f->x[i].slot == c->slot) atomic_fetch_add_explicit(&f->xmem[i].moved.v, 1, memory_order_relaxed);
  }
}

static void x_all_over(tls_front_t *f, const tls_conn_t *c) {
  for (uint32_t i = 0; c->nx > 0 && i < TLS_XFER_CHANNELS; i++) {
    if (f->x[i].use && f->x[i].slot == c->slot) x_over(f, i, true);
  }
}

/* The connection is over: its octets go at once, its place when CLOSED is in the ring */
static void over(tls_front_t *f, tls_conn_t *c, tls_why_t why, bool clean) {
  x_all_over(f, c);                        /* (before CLOSED: behind it nothing of this connection comes any more) */
  if (c->state == TLS_C_UP || c->state == TLS_C_DRAIN || c->state == TLS_C_LAST) f->up--;
  c->awaited = c->state == TLS_C_HANDSHAKE || c->state == TLS_C_LAST || c->say_ready;
  c->state = TLS_C_GONE;
  c->why = (uint8_t)why;
  c->clean = clean;
  c->say_ready = false;
  c->nopen = 0;
  c->in_need = 0;
  c->x_front = c->x_left = 0;
  queue_drop(&f->pool, &c->in);
  queue_drop(&f->pool, &c->out);
  f->blocked = 0;                          /* (it may have been the first in the row, and the next one needs less room) */
  serve(f, c);
}

/* After every change of what lies here for c */
static void look_at_gate(const tls_front_t *f, tls_conn_t *c, int64_t now) {
  if (c->in.octets + own_octets(c) <= gate(f)) c->over_from = -1;
  else if (c->over_from < 0) c->over_from = now;
}

/* The pool is empty.  All gates together are half of it, and the messages of all transfers an eighth, so somebody is over his gate; the one who has been for the longest time goes.  Not the one with the most: that can be a client in the
 * middle of its one large answer, which is under its gate again after some round trips.  Those who fill the pool on purpose never are, because that means reading what they hold */
static void evict(tls_front_t *f, int64_t now) {
  tls_conn_t *v = NULL;
  for (uint32_t i = 0; i < f->nconn; i++) {
    tls_conn_t *const c = &f->conn[i];
    if (c->in.octets + c->out.octets == 0) continue;
    look_at_gate(f, c, now);
    /* (nobody over his gate cannot be; then the one with the most) */
    if (!v || (c->over_from >= 0 && (v->over_from < 0 || c->over_from < v->over_from)) || (c->over_from < 0 && v->over_from < 0 && c->in.octets + c->out.octets > v->in.octets + v->out.octets)) v = c;
  }
  if (!v) return;
  atomic_fetch_add_explicit(&f->stats->memory_closes, 1, memory_order_relaxed);
  over(f, v, TLS_WHY_MEMORY, false);
}

/* n octets behind q of c.  false: c is over, it was the one that had to go */
static bool append(tls_front_t *f, tls_conn_t *c, tls_queue_t *q, const uint8_t *b, size_t n, int64_t now) {
  for (;;) {
    const uint32_t k = queue_fill(&f->pool, q, b, n);
    b += k;
    n -= k;
    if (n == 0) return true;
    uint32_t i = chunk_take(&f->pool);
    if (!i) {
      look_at_gate(f, c, now);
      evict(f, now);
      if (c->state == TLS_C_GONE) return false;
      i = chunk_take(&f->pool);
      if (!i) {                            /* (nobody holds a chunk and there is none: a pool of no chunks) */
        over(f, c, TLS_WHY_MEMORY, false);
        return false;
      }
    }
    queue_grow(&f->pool, q, i);
  }
}

/* The message at the front of `in`: its length is the first two octets (RFC 7858 3.3, RFC 1035 4.2.2) */
static void next_message(const tls_front_t *f, tls_conn_t *c) {
  struct iovec v[2];
  c->in_need = 0;
  if (c->in.octets < 2) return;
  const int k = queue_pieces(&f->pool, &c->in, 0, 2, v, 2);
  const uint8_t *const a = v[0].iov_base, *const b = v[0].iov_len == 2 ? a + 1 : v[k - 1].iov_base;
  c->in_need = 2u + ((uint32_t)*a << 8 | *b);
}

static void drain_done(tls_front_t *f, tls_conn_t *c) {
  if (c->state == TLS_C_DRAIN && !tls_front_whole(c) && c->nopen == 0 && c->nx == 0 && c->out.octets == 0) over(f, c, TLS_WHY_CLIENT, true);
}

void tls_front_init(tls_front_t *f, tls_link_mem_t *mem, tls_conn_t *conn, uint32_t nconn, uint32_t nlisten, tls_chunk_t *chunk, uint32_t nchunk, uint32_t idle_ms, tls_shm_t *stats) {
  memset(f, 0, sizeof(*f));
  tls_ring_q_writer(&f->q, mem);
  tls_ring_a_reader(&f->a, mem);
  f->conn = conn;
  f->nconn = nconn;
  f->nlisten = nlisten;
  f->pool.c = chunk;
  f->pool.n = nchunk;
  f->beat = &mem->t_beat.v;
  f->xmem = mem->x;
  f->x_cap = TLS_X_CAP;
  f->nchan = TLS_XFER_CHANNELS;
  f->idle_ms = f->initial_ms = idle_ms;
  f->handshake_ms = TLS_HANDSHAKE_MS;
  f->stats = stats;
}

tls_conn_t *tls_front_open(tls_front_t *f, const tls_open_msg_t *m, bool taken, int64_t now) {
  if (f->broken) return NULL;
  /* the Backend counts its connections up, whatever the slot, and opens a slot again only when it has read our CLOSED for it */
  if (m->magic != TLS_OPEN_MAGIC || m->zero != 0) f->broken = TLS_BAD_FRAME;
  else if (m->slot >= f->nconn || m->listener >= f->nlisten || m->gen <= f->last_gen) f->broken = TLS_BAD_SLOT;
  else if (f->conn[m->slot].state != TLS_C_FREE) f->broken = TLS_BAD_STATE;
  if (f->broken) return NULL;
  tls_conn_t *const c = &f->conn[m->slot];
  memset(c, 0, offsetof(tls_conn_t, in_send));
  c->slot = m->slot;
  c->listener = m->listener;
  c->gen = f->last_gen = m->gen;
  c->over_from = c->last_from = -1;
  c->state = TLS_C_HANDSHAKE;
  c->deadline = now + (f->handshake_ms < TLS_HANDSHAKE_MS ? f->handshake_ms : TLS_HANDSHAKE_MS);
  if (!taken) {
    over(f, c, TLS_WHY_NOT_TAKEN, false);
    tls_front_closed(f, c);
  }
  return c;
}

void tls_front_ready(tls_front_t *f, tls_conn_t *c, uint16_t version, uint8_t flags, uint32_t set, int64_t now) {
  if (c->state != TLS_C_HANDSHAKE) return;
  c->state = TLS_C_UP;
  f->up++;
  f->blocked = 0;                          /* (every gate is lower now: as in over()) */
  c->version_minor = (uint8_t)version;
  c->flags = flags;
  c->set = set;
  c->idle_from = now;
  c->say_ready = true;
  send_later(f, c);
}

bool tls_front_received(tls_front_t *f, tls_conn_t *c, const uint8_t *p, size_t n, int64_t now) {
  if (c->state != TLS_C_UP) return c->state != TLS_C_GONE;
  const bool whole = tls_front_whole(c);
  if (!append(f, c, &c->in, p, n, now)) return false;
  look_at_gate(f, c, now);
  if (!c->in_need) next_message(f, c);
  if (!whole && tls_front_whole(c)) {      /* (a part of a message does not count: RFC 7766 6.2.3) */
    c->idle_from = now;
    c->spoke = true;
  }
  send_later(f, c);
  return true;
}

void tls_front_end(tls_front_t *f, tls_conn_t *c, bool discard, int64_t now) {
  (void)now;
  if (c->state == TLS_C_HANDSHAKE) {
    over(f, c, TLS_WHY_LOST, false);
  } else if (c->state == TLS_C_UP) {
    if (discard) {
      over(f, c, TLS_WHY_CLIENT, true);
      return;
    }
    c->state = TLS_C_DRAIN;
    drain_done(f, c);
  }
}

static int64_t later(int64_t from, int64_t ms, int64_t now) { return ms < now - from ? from + ms : now; }

void tls_front_taken(tls_conn_t *c, int64_t ms, int64_t now) {
  c->idle_from = later(c->idle_from, ms, now);
  c->progress = later(c->progress, ms, now);
}

void tls_front_drain(tls_front_t *f, tls_conn_t *c) {
  if (c->state != TLS_C_UP && c->state != TLS_C_DRAIN) return;
  c->state = TLS_C_DRAIN;
  f->blocked = 0;                          /* (it may have been the first in the row) */
  c->in_need = 0;
  queue_drop(&f->pool, &c->in);
  drain_done(f, c);
}

void tls_front_fail(tls_front_t *f, tls_conn_t *c, tls_why_t why) {
  if (c->state != TLS_C_FREE && c->state != TLS_C_GONE) over(f, c, why, false);
}

void tls_front_closed(tls_front_t *f, tls_conn_t *c) {
  if (c->state != TLS_C_GONE) return;
  c->sock_closed = true;
  send_later(f, c);
}

size_t tls_front_out(const tls_front_t *f, const tls_conn_t *c, const uint8_t **p) {
  if (!c->out.head) return 0;
  const tls_chunk_t *const k = &f->pool.c[c->out.head - 1];
  *p = k->data + k->from;
  return (size_t)(k->to - k->from);
}

size_t tls_front_gather(const tls_front_t *f, const tls_conn_t *c, uint8_t *buf, size_t cap) {
  size_t n = 0;
  for (uint32_t i = c->out.head; i && n < cap; i = f->pool.c[i - 1].next) {
    const tls_chunk_t *const k = &f->pool.c[i - 1];
    const size_t have = (size_t)(k->to - k->from), take = have < cap - n ? have : cap - n;
    memcpy(buf + n, k->data + k->from, take);
    n += take;
  }
  return n;
}

void tls_front_sent(tls_front_t *f, tls_conn_t *c, size_t n, int64_t now) {
  if (n == 0 || n > c->out.octets) return;
  queue_eat(&f->pool, &c->out, n);
  const uint32_t before = n < c->x_front ? (uint32_t)n : c->x_front, of_x = (uint32_t)n - before;
  c->x_front -= before;
  c->x_left -= of_x < c->x_left ? of_x : c->x_left;      /* (0: the next one may come, tls_front_work()) */
  if (c->x_left == 0) c->x_front = 0;
  c->went += n;
  c->progress = now;
  x_moved(f, c);
  look_at_gate(f, c, now);
  if (c->out.octets == 0) {
    c->idle_from = now;
    if (c->state == TLS_C_LAST) {
      over(f, c, TLS_WHY_ASKED, !c->x_cut);
      return;
    }
    drain_done(f, c);
  }
  send_later(f, c);
}

/* ---- the link ---- */

static int broken(tls_front_t *f, tls_broken_t why) {
  f->broken = why;
  return -1;
}

int tls_front_answers(tls_front_t *f, int max, uint8_t *buf, int64_t now) {
  int n = 0;
  if (f->broken) return -1;
  for (; n < max; n++) {
    tls_frame_t h;
    tls_broken_t why = TLS_OK;
    const int r = tls_ring_get(&f->a, &h, buf, &why);
    if (r < 0) return broken(f, why);
    if (r == 0) break;
    f->blocked = 0;                        /* (it may close the gate of the first in the row, or end it) */
    /* what the header must be, whatever the connection is */
    const bool xfer = h.type == TLS_F_XFER;
    const uint32_t ch = h.aux >> 24, use = h.aux & TLS_X_USE_MAX;
    if (h.type != TLS_F_ANSWER && h.type != TLS_F_NONE && h.type != TLS_F_CLOSE && !xfer) return broken(f, TLS_BAD_FRAME);
    if (h.flags != 0 || (xfer ? ch >= f->nchan || use == 0 : h.aux != 0) || (h.type == TLS_F_ANSWER ? h.len < 12 : h.len != 0) || (h.type == TLS_F_CLOSE && h.qid != 0)) return broken(f, TLS_BAD_FRAME);
    if (h.slot >= f->nconn) return broken(f, TLS_BAD_SLOT);
    if (xfer && f->x[ch].use) return broken(f, TLS_BAD_CHANNEL);      /* (a channel is used again only after we gave it back) */
    tls_conn_t *const c = &f->conn[h.slot];
    if (h.gen == 0 || h.gen > c->gen) return broken(f, TLS_BAD_SLOT);      /* (an older one is the answer to a connection that has ended meanwhile) */
    if (h.gen == c->gen && c->state == TLS_C_GONE && h.type == TLS_F_CLOSE) {
      c->awaited = true;                   /* (it had not heard of the end when it asked for it) */
      serve(f, c);
    }
    if (h.gen < c->gen || c->state == TLS_C_GONE || c->state == TLS_C_FREE) {
      if (xfer) x_release(f, ch, use, true);     /* (it crossed our CLOSED, or will: the thread is told, and the channel comes back) */
      continue;
    }
    if (c->state == TLS_C_HANDSHAKE || c->state == TLS_C_LAST || c->say_ready) return broken(f, TLS_BAD_STATE);      /* before our READY, behind its CLOSE */
    if (h.type == TLS_F_CLOSE) {
      c->x_cut = c->nx > 0;                /* transfers are given up, but the message of one that lies in `out` goes out whole */
      x_all_over(f, c);
      c->nopen = 0;
      c->state = TLS_C_LAST;
      c->deadline = now + TLS_LAST_MS;
      c->in_need = 0;
      queue_drop(&f->pool, &c->in);
      if (c->out.octets == 0) over(f, c, TLS_WHY_ASKED, !c->x_cut);
      continue;
    }
    uint8_t k = 0;
    while (k < c->nopen && c->open_qid[k] != h.qid) k++;
    if (k == c->nopen) return broken(f, TLS_BAD_QUERY);
    c->open_qid[k] = c->open_qid[--c->nopen];
    if (h.type == TLS_F_ANSWER) {
      const uint8_t l[2] = { (uint8_t)(h.len >> 8), (uint8_t)h.len };
      if (c->out.octets == 0) c->progress = now;
      if (!append(f, c, &c->out, l, 2, now) || !append(f, c, &c->out, buf, h.len, now)) continue;
      look_at_gate(f, c, now);
    } else if (xfer) {
      tls_xin_t *const x = &f->x[ch];
      x->use = use;
      x->slot = c->slot;
      tls_ring_x_reader(&x->r, &f->xmem[ch], f->x_cap);
      f->nx++;
      c->nx++;
    } else {
      c->idle_from = now;
      drain_done(f, c);
    }
    serve(f, c);
    send_later(f, c);
  }
  return n;
}

#ifdef KARIDNS_UNIT_TEST
void (*g_tls_test_x_gap)(void);
#define X_GAP() do { if (g_tls_test_x_gap) g_tls_test_x_gap(); } while (0)
#else
#define X_GAP() do { } while (0)
#endif

typedef enum { X_BAD = -1, X_NOTHING = 0, X_DATA, X_CUT, X_ENDED, X_ANSWERED } x_state_t;

/* What there is in a channel that runs */
static x_state_t x_look(const tls_front_t *f, uint32_t i) {
  const tls_xin_t *const x = &f->x[i];
  /* The end mark first (acquire), and only then the position: the thread writes them the other way round (release), so a mark that is here has the last position before it.  Looked at in the other
   * order the position can be one from before the last message, and an honest Backend would be called broken */
  const uint64_t end = atomic_load_explicit(&f->xmem[i].end.v, memory_order_acquire);
  X_GAP();
  const uint32_t tail = atomic_load_explicit(x->r.theirs, memory_order_acquire);
  const uint32_t kind = end >> 40 == x->use ? (uint32_t)(end >> 32) & 0xff : (uint32_t)TLS_X_RUNS;
  const bool all = kind == TLS_X_COMPLETE || kind == TLS_X_ANSWER;
  if (kind > TLS_X_ANSWER || (all && tail != (uint32_t)end)) return X_BAD;
  if (kind == TLS_X_ABORTED) return X_CUT;
  if (tail != x->r.pos) return x->ended ? X_BAD : X_DATA;
  return !all || x->ended ? X_NOTHING : kind == TLS_X_COMPLETE ? X_ENDED : X_ANSWERED;
}

/* Of the channels of c that have a message, is it the turn of i? */
static bool x_turn(const tls_front_t *f, const tls_conn_t *c, uint32_t i) {
  uint32_t k = i;
  for (uint32_t n = 1; c->nx > 1 && n <= TLS_XFER_CHANNELS; n++) {
    k = (c->x_last + n) % TLS_XFER_CHANNELS;
    if (f->x[k].use && f->x[k].slot == c->slot && tls_ring_any(&f->x[k].r)) break;
  }
  return k == i;
}

/* A transfer that is over, and the client has it; or its single message lies in `out`, as any other answer (the 30 s of a client that does not read count from here on) */
static void x_answered(tls_front_t *f, tls_conn_t *c, uint32_t i, int64_t now) {
  x_over(f, i, false);
  c->progress = now;
  if (c->out.octets == 0) c->idle_from = now;
  drain_done(f, c);
}

void tls_front_on_way(tls_front_t *f, tls_conn_t *c, uint64_t octets, int64_t now) {
  const uint64_t there = octets < c->went ? c->went - octets : 0;
  if (there > c->taken) {
    c->taken = there;
    x_moved(f, c);
  }
  for (uint32_t i = 0; c->nended > 0 && i < TLS_XFER_CHANNELS; i++) {
    const tls_xin_t *const x = &f->x[i];
    if (x->ended && x->slot == c->slot && x->end <= c->taken) x_answered(f, c, i, now);
  }
}

bool tls_front_awaits(const tls_front_t *f, const tls_conn_t *c) {
  for (uint32_t i = 0; c->nended > 0 && i < TLS_XFER_CHANNELS; i++) {
    const tls_xin_t *const x = &f->x[i];
    if (x->ended && x->slot == c->slot && x->end <= c->went) return true;
  }
  return false;
}

int tls_front_transfers(tls_front_t *f, uint8_t *buf, int64_t now) {
  int n = 0;
  uint32_t taken = 0;
  if (f->broken) return -1;
  const uint32_t first = f->x_first++;
  for (uint32_t k = 0; f->nx > 0 && k < TLS_XFER_CHANNELS; k++) {
    const uint32_t i = (first + k) % TLS_XFER_CHANNELS;
    tls_xin_t *const x = &f->x[i];
    if (!x->use) continue;
    tls_conn_t *const c = &f->conn[x->slot];
    const x_state_t what = x_look(f, i);
    if (what == X_BAD) return broken(f, TLS_BAD_CHANNEL);
    /* an end is acted on at once, whatever still waits for the client: the Backend counts on it */
    if (what == X_CUT) {                   /* RFC 5936 2.3: the client considers the session terminated only when it sees that */
      over(f, c, TLS_WHY_CUT, false);
      n++;
    } else if (what == X_ENDED) {
      x->ended = true;
      c->nended++;
      serve(f, c);                         /* (the caller finds out when the client has it) */
      n++;
    } else if (what == X_ANSWERED) {
      x_answered(f, c, i, now);
      n++;
    } else if (what == X_DATA && c->x_left == 0 && taken < TLS_X_TURN && x_turn(f, c, i)) {
      tls_frame_t h;
      tls_broken_t why = TLS_BAD_CHANNEL;
      if (tls_ring_get(&x->r, &h, buf, &why) != 1) return broken(f, why);
      if (h.type != TLS_F_DATA || h.flags != 0 || h.len < 12 || h.slot != i || h.gen != x->use || h.qid != 0 || h.aux != 0) return broken(f, TLS_BAD_FRAME);
      f->x_rings |= 1u << i;
      c->x_last = (uint8_t)i;
      taken += 2 + h.len;
      n++;
      const uint8_t l[2] = { (uint8_t)(h.len >> 8), (uint8_t)h.len };
      if (c->out.octets == 0) c->progress = now;
      c->x_front = c->out.octets;
      c->x_left = 2 + h.len;
      if (!append(f, c, &c->out, l, 2, now) || !append(f, c, &c->out, buf, h.len, now)) continue;
      x->end = c->went + c->out.octets;
      look_at_gate(f, c, now);
      serve(f, c);
    }
  }
  return n;
}

/* Is there something for tls_front_transfers()? */
static bool x_work(const tls_front_t *f) {
  for (uint32_t i = 0; f->nx > 0 && i < TLS_XFER_CHANNELS; i++) {
    if (!f->x[i].use) continue;
    const x_state_t what = x_look(f, i);
    if (what != X_NOTHING && (what != X_DATA || f->conn[f->x[i].slot].x_left == 0)) return true;
  }
  return false;
}

uint32_t tls_front_rings(tls_front_t *f) {
  const uint32_t r = f->x_rings;
  f->x_rings = 0;
  return r;
}

int tls_front_queries(tls_front_t *f) {
  int n = 0;
  if (f->broken) return -1;
  f->blocked = 0;
  for (tls_conn_t *c; (c = f->send.head) != NULL;) {
    if (!has_frame(f, c)) {
      LIST_POP(&f->send, c, in_send, next_send);
      continue;
    }
    struct iovec v[PIECES];
    int k = 0;
    tls_frame_t h = { .slot = c->slot, .gen = c->gen };
    if (c->state == TLS_C_GONE) {
      h.type = TLS_F_CLOSED;
      h.aux = c->why;
    } else if (c->say_ready) {
      h.type = TLS_F_READY;
      h.aux = 0x0300u | c->version_minor;
      h.flags = c->flags;
      h.qid = c->set;
    } else {
      h.type = TLS_F_QUERY;
      h.len = c->in_need - 2;
      h.qid = c->next_qid;
      k = queue_pieces(&f->pool, &c->in, 2, h.len, v, PIECES);
    }
    const int r = tls_ring_put(&f->q, &h, v, k);
    if (r < 0) return broken(f, TLS_BAD_POSITION);
    if (r == 0) {                          /* it stays the first: nobody with a small frame goes past it */
      f->blocked = tls_frame_size(h.len);
      break;
    }
    n++;
    LIST_POP(&f->send, c, in_send, next_send);
    if (h.type == TLS_F_CLOSED) {
      c->state = TLS_C_FREE;
      continue;
    }
    if (h.type == TLS_F_READY) {
      c->say_ready = false;
    } else {
      c->open_qid[c->nopen++] = c->next_qid++;
      queue_eat(&f->pool, &c->in, c->in_need);
      next_message(f, c);
      serve(f, c);                         /* (it may read again) */
    }
    send_later(f, c);
  }
  return n;
}

bool tls_front_work(void *arg) {
  tls_front_t *const f = arg;
  if (f->broken || tls_ring_any(&f->a) || x_work(f)) return true;
  if (!f->send.head) return false;
  const int64_t room = tls_ring_room(&f->q);
  return room < 0 || room >= (int64_t)f->blocked;
}

uint32_t tls_front_wants(const tls_front_t *f) { return TLS_WANT_DATA | (f->send.head ? TLS_WANT_ROOM : 0u); }

/* ---- deadlines ---- */

/* Is there a channel of c whose thread has written everything?  (Its mark is looked at here only for the time limit; what it says is judged when the channel is at its end) */
static bool x_said_all(const tls_front_t *f, const tls_conn_t *c) {
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) {
    if (!f->x[i].use || f->x[i].slot != c->slot) continue;
    const uint64_t end = atomic_load_explicit(&f->xmem[i].end.v, memory_order_relaxed);
    const uint32_t kind = (uint32_t)(end >> 32) & 0xff;
    if (end >> 40 == f->x[i].use && (kind == TLS_X_COMPLETE || kind == TLS_X_ANSWER)) return true;
  }
  return false;
}

int64_t tls_front_tick(tls_front_t *f, int64_t now) {
  int64_t next = -1;
  atomic_fetch_add_explicit(f->beat, 1, memory_order_relaxed);
  for (uint32_t i = 0; i < f->nconn; i++) {
    tls_conn_t *const c = &f->conn[i];
    int64_t end;
    tls_why_t why;
    bool clean = false;
    if (c->state == TLS_C_HANDSHAKE) {
      end = c->deadline;
      why = TLS_WHY_HANDSHAKE_TIME;
    } else if (c->state == TLS_C_LAST) {
      end = c->deadline;
      why = TLS_WHY_ASKED;
    } else if (c->state != TLS_C_UP && c->state != TLS_C_DRAIN) {
      continue;
    } else if (c->nx > 0) {
      look_at_gate(f, c, now);
      if (!x_said_all(f, c)) {             /* (the threads of the transfers have the limits: max-transfer-idle-out, max-transfer-time-out) */
        c->last_from = -1;
        continue;
      }
      if (c->last_from < 0) c->last_from = now;
      end = (c->progress > c->last_from ? c->progress : c->last_from) + (c->out.octets > 0 ? TLS_STALL_MS : TLS_X_LAST_MS);
      why = TLS_WHY_STALLED;
    } else if (c->out.octets > 0) {
      look_at_gate(f, c, now);
      end = c->progress + TLS_STALL_MS;
      why = TLS_WHY_STALLED;
    } else if (c->nopen == 0 && !tls_front_whole(c)) {      /* RFC 7766 3: idle when all queries have their responses */
      end = c->idle_from + (c->spoke ? f->idle_ms : f->initial_ms);
      why = TLS_WHY_IDLE;
      clean = true;
    } else {
      continue;                            /* (the Backend ends a query that gets no end) */
    }
    if (now >= end) {
      c->x_cut = false;                    /* (LAST: not everything went out) */
      over(f, c, why, clean);
    } else if (next < 0 || end < next) {
      next = end;
    }
  }
  return next;
}
