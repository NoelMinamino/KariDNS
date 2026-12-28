/* tls_peer.c - see tls_peer.h */
#include "tls_peer.h"

#include <string.h>

void tls_pf_init(tls_pfront_t *f, tls_peer_mem_t *mem, uint32_t n) {
  memset(f, 0, sizeof(*f));
  f->n = n;
  for (uint32_t i = 0; i < n; i++) f->p[i].m = &mem->place[i];
}

static int broken(tls_pfront_t *f, tls_broken_t why) {
  if (f->broken == TLS_OK) f->broken = why;
  return -1;
}

int tls_pf_open(tls_pfront_t *f, const tls_dial_msg_t *m) {
  if (m->magic != TLS_DIAL_MAGIC || m->place >= f->n || m->use == 0 || m->use > TLS_X_USE_MAX) return broken(f, TLS_BAD_FRAME);
  tls_pplace_t *const p = &f->p[m->place];
  /* acquire: with the release of the Backend, all other words of the place are 0 */
  if (p->use != 0 || atomic_load_explicit(&p->m->use.v, memory_order_acquire) != m->use) return broken(f, TLS_BAD_CHANNEL);
  p->use = m->use;
  p->up = p->asked = p->ended = false;
  p->need = 0;
  tls_ring_p_writer(&p->out, p->m);
  tls_ring_r_reader(&p->in, p->m);
  p->in.max = TLS_R_MAX;
  f->used++;
  return (int)m->place;
}

static int put(tls_pfront_t *f, uint32_t i, uint16_t type, const void *msg, uint32_t len) {
  tls_pplace_t *const p = &f->p[i];
  tls_frame_t h = { .type = type, .len = len, .slot = i, .gen = p->use };
  const struct iovec v = { .iov_base = (void *)(uintptr_t)msg, .iov_len = len };
  const int r = tls_ring_put(&p->out, &h, &v, 1);
  if (r < 0) return broken(f, TLS_BAD_POSITION);
  p->need = r == 0 ? tls_frame_size(len) : 0;
  if (r > 0) f->rings |= 1ull << i;
  return r;
}

int tls_pf_up(tls_pfront_t *f, uint32_t i, const tls_up_msg_t *up) {
  f->p[i].up = true;
  return put(f, i, TLS_F_UP, up, sizeof(*up));
}

int tls_pf_data(tls_pfront_t *f, uint32_t i, const uint8_t *msg, uint32_t len) { return put(f, i, TLS_F_DATA, msg, len); }

void tls_pf_moved(tls_pfront_t *f, uint32_t i) {
  _Atomic uint32_t *const w = &f->p[i].m->moved.v;
  atomic_store_explicit(w, atomic_load_explicit(w, memory_order_relaxed) + 1, memory_order_relaxed);      /* (nobody is rung: the Backend looks when its limit is over) */
}

int tls_pf_request(tls_pfront_t *f, uint32_t i, uint8_t *buf) {
  tls_pplace_t *const p = &f->p[i];
  tls_frame_t h;
  tls_broken_t bad = TLS_OK;
  const int r = tls_ring_get(&p->in, &h, buf, &bad);
  if (r < 0) return broken(f, bad);
  if (r == 0) return 0;
  /* one request for each connection, and not before the Backend knows whom it asks */
  if (h.type != TLS_F_DATA || h.slot != i || h.gen != p->use || h.len < 12) return broken(f, TLS_BAD_FRAME);
  if (!p->up || p->asked) return broken(f, TLS_BAD_STATE);
  p->asked = true;
  return (int)h.len;
}

void tls_pf_end(tls_pfront_t *f, uint32_t i, tls_end_why_t why, uint64_t note) {
  tls_pplace_t *const p = &f->p[i];
  if (p->ended) return;
  p->ended = true;
  p->need = 0;
  atomic_store_explicit(&p->m->note.v, note, memory_order_relaxed);
  /* release: the last position and the note are there before the mark */
  atomic_store_explicit(&p->m->end.v, tls_x_end(p->use, (uint32_t)why, p->out.pos), memory_order_release);
  f->rings |= 1ull << i;
}

int tls_pf_left(tls_pfront_t *f, uint32_t i) {
  const uint32_t bye = atomic_load_explicit(&f->p[i].m->bye.v, memory_order_relaxed);
  if (bye == 0) return 0;
  return bye == f->p[i].use ? 1 : broken(f, TLS_BAD_CHANNEL);
}

void tls_pf_close(tls_pfront_t *f, uint32_t i) {
  tls_pplace_t *const p = &f->p[i];
  /* release: everything that we did with the place comes before the next use of it */
  atomic_store_explicit(&p->m->rel.v, p->use, memory_order_release);
  p->use = p->need = 0;
  f->rings &= ~(1ull << i);                /* (nobody waits there any more) */
  f->used--;
}

bool tls_pf_lost(const tls_pfront_t *f, uint32_t i) {
  const tls_pmem_t *const m = f->p[i].m;
  /* acquire: the socket was sent before this was written, so it can be received now if it ever can */
  const uint32_t bye = atomic_load_explicit(&m->bye.v, memory_order_acquire);
  return f->p[i].use == 0 && bye != 0 && bye != atomic_load_explicit(&m->rel.v, memory_order_relaxed);
}

void tls_pf_give_lost(tls_pfront_t *f, uint32_t i) {
  tls_pmem_t *const m = f->p[i].m;
  atomic_store_explicit(&m->rel.v, atomic_load_explicit(&m->bye.v, memory_order_relaxed), memory_order_release);
}

uint64_t tls_pf_rings(tls_pfront_t *f) {
  const uint64_t r = f->rings;
  f->rings = 0;
  return r;
}

uint32_t tls_pf_wants(const tls_pfront_t *f) {
  for (uint32_t i = 0; i < f->n; i++)
    if (f->p[i].need) return TLS_WANT_DATA | TLS_WANT_ROOM;
  return TLS_WANT_DATA;
}

bool tls_pf_work(void *arg) {
  tls_pfront_t *const f = arg;
  for (uint32_t i = 0; i < f->n && (f->used || f->open); i++) {
    tls_pplace_t *const p = &f->p[i];
    if (p->use == 0) {
      if (f->open && tls_pf_lost(f, i)) return true;      /* (its thread left after we looked, and rang while we did not say yet that we sleep) */
      continue;
    }
    if (atomic_load_explicit(&p->m->bye.v, memory_order_relaxed) != 0 || tls_ring_any(&p->in)) return true;
    if (p->need) {
      const int64_t room = tls_ring_room(&p->out);
      if (room < 0 || room >= (int64_t)p->need) return true;
    }
  }
  return false;
}
