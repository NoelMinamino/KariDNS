/* dns_tls_conn.c - see dns_tls_conn.h */
#include "dns_tls_conn.h"

#include <string.h>
#include <syslog.h>
#include "dns_log.h"

/* karidns-tls ends both by itself; the rest is for one that got no CPU for a while */
_Static_assert(TLS_END_TICKS * TLS_TICK_MS >= TLS_HANDSHAKE_MS + TLS_LEAVE_MS + 10000 && TLS_END_TICKS * TLS_TICK_MS >= TLS_LAST_MS + TLS_LEAVE_MS + 10000, "the limits of both sides fit");

static void count(_Atomic uint64_t *c, uint32_t n) { atomic_fetch_add_explicit(c, n, memory_order_relaxed); }

/* (once for a link: whoever comes here has seen that b->broken was not set, and nothing is read from it or written to it afterwards) */
static tls_back_event_t broken(tls_back_t *b, tls_broken_t why) {
  b->broken = why;
  count(&b->stats->link_broken, 1);
  syslog(LOG_ERR, "[TLS] (tls.link.broken) karidns-tls broke the rules of its link to the server: %s; it is stopped and started again", tls_broken_text(why));
  return TLS_B_BROKEN;
}

/* ---- slots ---- */

static void slots_reset(tls_back_t *b) {
  b->free = 0;
  for (uint32_t i = b->nslot; i > 0; i--) {
    b->slot[i - 1] = (tls_slot_t){ .state = TLS_S_FREE, .next_free = b->free };
    b->free = i;
  }
  b->in_use = b->nwanted = 0;
}

/* (never with close_wanted: a CLOSED is read only after every CLOSE is in the ring) */
static void slot_free(tls_back_t *b, uint32_t i) {
  b->slot[i] = (tls_slot_t){ .state = TLS_S_FREE, .next_free = b->free };
  b->free = i + 1;
  b->in_use--;
}

void tls_back_init(tls_back_t *b, tls_slot_t *slot, uint32_t nslot, tls_shm_t *stats) {
  *b = (tls_back_t){ .slot = slot, .nslot = nslot, .stats = stats, .reserve = tls_frame_size(TLS_FRAME_MAX) + TLS_FRAME_HDR };
  slots_reset(b);
}

void tls_back_link(tls_back_t *b, tls_link_mem_t *mem, uint32_t epoch, int64_t now) {
  slots_reset(b);
  tls_ring_q_reader(&b->q, mem);
  tls_ring_a_writer(&b->a, mem);
  b->epoch = epoch;
  b->tick_at = now;
  b->stuck = 0;
  b->stuck_at = 1;
  b->beat = &mem->t_beat.v;
  b->still = b->beat_seen = 0;
  b->wake = false;
  b->broken = TLS_OK;
}

void tls_back_down(tls_back_t *b) {
  slots_reset(b);
  b->epoch = 0;
  b->broken = TLS_OK;
}

int tls_back_open(tls_back_t *b, uint32_t listener, tls_open_msg_t *m) {
  if (!b->epoch || b->broken || !b->free) return -1;
  const uint32_t i = b->free - 1;
  tls_slot_t *const s = &b->slot[i];
  b->free = s->next_free;
  b->in_use++;
  *s = (tls_slot_t){ .state = TLS_S_OPEN, .listener = listener, .gen = ++b->gen, .from = b->tick };
  *m = (tls_open_msg_t){ .magic = TLS_OPEN_MAGIC, .slot = i, .listener = listener, .gen = s->gen };
  return (int)i;
}

void tls_back_unopen(tls_back_t *b, uint32_t slot) {
  if (slot >= b->nslot || b->slot[slot].state != TLS_S_OPEN) return;
  slot_free(b, slot);
  count(&b->stats->channel_full, 1);
}

/* ---- to karidns-tls ---- */

/* The CLOSE of a slot in CLOSING; its time runs from here */
static int put_close(tls_back_t *b, uint32_t i) {
  tls_slot_t *const s = &b->slot[i];
  tls_frame_t f = { .type = TLS_F_CLOSE, .slot = i, .gen = s->gen };
  const int r = tls_ring_put(&b->a, &f, NULL, 0);
  if (r > 0) s->from = b->tick;
  return r;
}

void tls_back_close(tls_back_t *b, uint32_t slot, uint64_t gen) {
  if (!b->epoch || b->broken || slot >= b->nslot) return;
  tls_slot_t *const s = &b->slot[slot];
  if (s->state != TLS_S_UP || s->gen != gen) return;
  s->state = TLS_S_CLOSING;
  s->nopen = 0;
  const int r = put_close(b, slot);
  if (r < 0) {
    broken(b, TLS_BAD_POSITION);
  } else if (r == 0) {                     /* it is not lost: written before the next query is taken */
    s->close_wanted = true;
    b->nwanted++;
  }
}

/* The ones that found no room.  1: none is left, 0: no room, -1: the peer's position cannot be */
static int flush_closes(tls_back_t *b) {
  for (uint32_t i = 0; b->nwanted > 0 && i < b->nslot; i++) {
    if (!b->slot[i].close_wanted) continue;
    const int r = put_close(b, i);
    if (r <= 0) return r;
    b->slot[i].close_wanted = false;
    b->nwanted--;
  }
  return 1;
}

bool tls_back_room(tls_back_t *b) {
  if (!b->epoch || b->broken) return true;
  const int c = flush_closes(b);
  const int64_t room = tls_ring_room(&b->a);
  if (c < 0 || room < 0) broken(b, TLS_BAD_POSITION);
  return b->broken || (c > 0 && room >= (int64_t)b->reserve);
}

/* The slot in which q is open, as its query *k; NULL: its connection has ended, or gets no answers any more */
static tls_slot_t *open_query(tls_back_t *b, const tls_query_t *q, uint8_t *k) {
  tls_slot_t *s = NULL;
  if (b->epoch && !b->broken && q->epoch == b->epoch && q->slot < b->nslot) {
    s = &b->slot[q->slot];
    if (s->state != TLS_S_UP || s->gen != q->gen) s = NULL;
  }
  *k = 0;
  while (s && *k < s->nopen && s->qid[*k] != q->qid) ++*k;
  return s && *k < s->nopen ? s : NULL;
}

bool tls_back_renew(tls_back_t *b, const tls_query_t *q) {
  uint8_t k;
  tls_slot_t *const s = open_query(b, q, &k);
  if (s) s->since[k] = b->tick;
  return s != NULL;
}

/* The frame that ends q goes out: f with its type, its length and aux.  1: it did; 0: the connection is gone (or the link broken): dropped; -1: no room */
static int end_with(tls_back_t *b, const tls_query_t *q, tls_frame_t *f, const struct iovec *v) {
  uint8_t k;
  tls_slot_t *const s = open_query(b, q, &k);
  if (!s) {
    count(&b->stats->late_answers, 1);
    return 0;
  }
  f->slot = q->slot;
  f->gen = q->gen;
  f->qid = q->qid;
  const int r = tls_ring_put(&b->a, f, v, f->len ? 1 : 0);
  if (r < 0) {
    broken(b, TLS_BAD_POSITION);
    return 0;
  }
  if (r == 0) return -1;
  s->nopen--;
  s->qid[k] = s->qid[s->nopen];
  s->since[k] = s->since[s->nopen];
  return 1;
}

bool tls_back_end(tls_back_t *b, const tls_query_t *q, const uint8_t *msg, size_t len) {
  const bool none = !msg || len < 12 || len > TLS_FRAME_MAX;
  const struct iovec v = { .iov_base = (void *)(uintptr_t)msg, .iov_len = none ? 0 : len };
  tls_frame_t f = { .type = none ? TLS_F_NONE : TLS_F_ANSWER, .len = (uint32_t)v.iov_len };
  return end_with(b, q, &f, &v) >= 0;
}

int tls_back_xfer(tls_back_t *b, const tls_query_t *q, uint32_t channel, uint32_t use) {
  tls_frame_t f = { .type = TLS_F_XFER, .aux = channel << 24 | use };
  return end_with(b, q, &f, NULL);
}

void tls_back_break(tls_back_t *b, tls_broken_t why) {
  if (b->epoch && !b->broken) (void)broken(b, why);
}

/* ---- from karidns-tls ---- */

/* The rules are what an honest karidns-tls keeps at every moment, reloads and lack of memory included.  buf is only given on here: the DNS parser is its first reader */
static tls_back_event_t take(tls_back_t *b, const tls_frame_t *f, tls_back_got_t *e) {
  if (f->type != TLS_F_READY && f->type != TLS_F_QUERY && f->type != TLS_F_CLOSED) return broken(b, TLS_BAD_FRAME);
  if (f->slot >= b->nslot) return broken(b, TLS_BAD_SLOT);
  tls_slot_t *const s = &b->slot[f->slot];
  /* CLOSED is the last frame of a generation, and its slot is given away only after it: nothing old can come */
  if (s->state == TLS_S_FREE || f->gen != s->gen) return broken(b, TLS_BAD_SLOT);
  *e = (tls_back_got_t){ .q = { .gen = f->gen, .epoch = b->epoch, .slot = f->slot, .qid = f->qid }, .len = f->len };

  if (f->type == TLS_F_READY) {
    if (f->len != 0 || (f->flags & ~(TLS_READY_ALPN_DOT | TLS_READY_CLIENT_CERT)) != 0 || (f->aux != 0x0303 && f->aux != 0x0304)) return broken(b, TLS_BAD_FRAME);
    if (s->state != TLS_S_OPEN) return broken(b, TLS_BAD_STATE);
    s->state = TLS_S_UP;
    s->late = 0;
    s->flags = (uint8_t)f->flags;
    s->version = (uint16_t)f->aux;
    s->set = f->qid;
    return TLS_B_OTHER;
  }
  if (f->type == TLS_F_CLOSED) {
    if (f->len != 0 || f->flags != 0 || f->qid != 0 || f->aux < 1 || f->aux >= TLS_WHY_N) return broken(b, TLS_BAD_FRAME);
    e->why = (uint8_t)f->aux;
    slot_free(b, f->slot);
    return TLS_B_CLOSED;
  }
  if (f->flags != 0 || f->aux != 0) return broken(b, TLS_BAD_FRAME);
  if (s->state == TLS_S_OPEN) return broken(b, TLS_BAD_STATE);
  if (s->state == TLS_S_CLOSING) return TLS_B_OTHER;       /* sent before it read the CLOSE, which is the end of this one too */
  if (s->nopen >= TLS_OPEN_MAX) return broken(b, TLS_BAD_QUERY);
  for (uint8_t k = 0; k < s->nopen; k++) {
    if (s->qid[k] == f->qid) return broken(b, TLS_BAD_QUERY);
  }
  s->qid[s->nopen] = f->qid;
  s->since[s->nopen++] = b->tick;
  return TLS_B_QUERY;
}

tls_back_event_t tls_back_next(tls_back_t *b, tls_back_got_t *e, uint8_t *buf) {
  if (!b->epoch) return TLS_B_NONE;
  if (!tls_back_room(b)) return TLS_B_FULL;      /* (true for a broken link) */
  if (b->broken) return TLS_B_BROKEN;
  tls_frame_t f;
  tls_broken_t why = TLS_OK;
  const int r = tls_ring_get(&b->q, &f, buf, &why);
  if (r < 0) return broken(b, why);
  if (r == 0) {
    b->empties++;
    return TLS_B_NONE;
  }
  return take(b, &f, e);
}

/* ---- time ---- */

/* OPEN, or CLOSING with its CLOSE in the ring: karidns-tls has to end it by itself.  A CLOSED can lie behind other frames after a pause of the Backend, so the ring is read to its end before
 * the last ticks begin.  false: that was not enough */
static bool end_in_time(tls_back_t *b, tls_slot_t *s) {
  if (s->late == 0 && b->tick - s->from > TLS_END_TICKS) {
    s->late = 1;
    s->mark = b->empties;
  } else if (s->late == 1 && b->empties != s->mark) {
    s->late = 2;
    s->from = b->tick;
  }
  return s->late < 2 || b->tick - s->from < TLS_GRACE_TICKS;
}

/* With a connection karidns-tls wakes up once a second at least and counts its beat.  One that has stopped may have nothing to take and no connection that is late (all of them idle): this is how it
 * is seen.  A flood keeps an honest one from sleeping but not from this, so whether it sleeps says nothing */
static bool alive(tls_back_t *b) {
  const uint32_t beat = atomic_load_explicit(b->beat, memory_order_relaxed);
  b->still = b->in_use == 0 || beat != b->beat_seen ? 0 : b->still + 1;
  b->beat_seen = beat;
  b->wake = b->still == TLS_BEAT_TICKS;
  return b->still < TLS_STILL_TICKS;
}

bool tls_back_tick(tls_back_t *b, int64_t now) {
  b->wake = false;
  if (b->broken) return false;
  if (!b->epoch || now - b->tick_at < TLS_TICK_MS) return true;
  b->tick_at = now;
  b->tick++;

  const int64_t room = tls_ring_room(&b->a);
  if (room < 0) {
    broken(b, TLS_BAD_POSITION);
    return false;
  }
  const uint32_t head = room == (int64_t)b->a.cap ? 1u : b->a.pos - (b->a.cap - (uint32_t)room);
  b->stuck = head != 1 && head == b->stuck_at ? b->stuck + 1 : 0;
  b->stuck_at = head;
  if (b->stuck >= TLS_STUCK_TICKS) {
    broken(b, TLS_BAD_STUCK);
    return false;
  }

  if (!alive(b)) {
    broken(b, TLS_BAD_STILL);
    return false;
  }
  if (b->in_use == 0) return true;
  for (uint32_t i = 0; i < b->nslot && !b->broken; i++) {
    tls_slot_t *const s = &b->slot[i];
    if (s->state == TLS_S_UP) {
      uint32_t lost = 0;
      for (uint8_t k = 0; k < s->nopen; k++) lost += b->tick - s->since[k] > TLS_QUERY_TICKS;
      if (lost == 0) continue;
      count(&b->stats->unanswered, lost);
      tls_back_close(b, i, s->gen);
    } else if (s->state != TLS_S_FREE && !s->close_wanted && !end_in_time(b, s)) {
      broken(b, TLS_BAD_SILENT);
    }
  }
  return !b->broken;
}

/* ---- sleep ---- */

uint32_t tls_back_wants(tls_back_t *b) {
  b->need = 0;
  if (!b->epoch || b->broken) return TLS_WANT_DATA;
  const int64_t room = tls_ring_room(&b->a);
  if (b->nwanted > 0) b->need = TLS_FRAME_HDR;
  else if (room < (int64_t)b->reserve) b->need = b->reserve;
  return b->need ? TLS_WANT_ROOM : TLS_WANT_DATA;      /* (without room no query is taken: a bell for one would only wake it up) */
}

bool tls_back_work(void *arg) {
  tls_back_t *const b = arg;
  if (!b->epoch) return false;
  if (b->broken) return true;
  if (b->need == 0) return tls_ring_any(&b->q);
  const int64_t room = tls_ring_room(&b->a);
  return room < 0 || room >= (int64_t)b->need;
}
