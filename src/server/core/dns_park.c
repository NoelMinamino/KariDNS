/*
 * dns_park.c - parked queries and fetch requests (see dns_park.h).
 *
 * Everything on the query path is a bounded operation on preallocated memory: no malloc, no lock.  park_init() (worker start) is the only
 * allocation.  The tables are owned by one worker thread; the rings have one producer (or a few that take turns) and one consumer, with release / acquire on
 * the indexes.
 */
#include "dns_park.h"
#include "dns_spin.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "dns_db_stream.h"

#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>
#endif

/* names are canonical (lower case, absolute) for the zone; a view name is compared as it is spelled in the configuration */
static bool key_fits(const char *view, const char *zone, size_t *vl, size_t *zl) {
  *vl = view ? strlen(view) : 0;
  *zl = zone ? strlen(zone) : 0;
  return *vl > 0 && *vl <= PARK_VIEW_MAX && *zl > 0 && *zl <= PARK_ZONE_MAX;
}

/* totals of all workers for park_stats_get(): bumped on the failure paths only (a full table, a deadline) */
static _Atomic uint64_t g_park_full, g_park_timeout;

static uint64_t name_key(const char *view, const char *zone) {
  uint64_t h = 1469598103934665603ULL;
  for (const char *p = view; *p; p++) h = (h ^ (uint8_t)*p) * 1099511628211ULL;
  h = (h ^ 0xFF) * 1099511628211ULL;
  for (const char *p = zone; *p; p++) h = (h ^ (uint8_t)(*p >= 'A' && *p <= 'Z' ? *p | 0x20 : *p)) * 1099511628211ULL;      /* (only A-Z fold: '_' and DEL, '@' and '`' are other names) */
  return h | 1;                                          /* (never 0, the free slot of the claims) */
}

uint64_t park_name_key(const char *view, const char *zone) { return name_key(view, zone); }

/* ------------------------------------------------------------------ the table */
/* The links of an entry are index + 1 (0: none), so that zeroed memory is an empty list.  An entry is in at most one list of each kind:
 *   the hash chain (bucket[key & bmask]) and the wheel slot: while it WAITs;
 *   the done list: while it is READY or TIMEOUT;
 *   the pending list: while it WAITs and its request has not been made. */
#define ENT(t, ref) (&(t)->e[(ref) - 1u])
#define REF(t, e) ((uint32_t)((e) - (t)->e) + 1u)

static size_t blk_need_max(void) { return (((size_t)PARK_ZONE_MAX + PARK_VIEW_MAX + 2 + 7) & ~(size_t)7) + sizeof(udp_ipc_t) + PARK_UDP_MAX; }

bool park_init(park_table_t *t, uint32_t cap) {
  memset(t, 0, sizeof(*t));
  t->att_w = -1;
  if (cap == 0 || cap > (1u << 20)) return false;
  uint32_t nbig = cap / 8 < 16 ? (cap < 16 ? cap : 16) : cap / 8;
  uint32_t nb = 16;
  while (nb < cap * 2) nb <<= 1;
  t->e = calloc(cap, sizeof(*t->e));                     /* zero pages are not memory until an entry is used */
  t->free_idx = malloc((size_t)cap * sizeof(*t->free_idx));
  t->bucket = calloc(nb, sizeof(*t->bucket));
  t->wheel = calloc(PARK_WHEEL, sizeof(*t->wheel));
  t->wbits = calloc(PARK_WHEEL / 64, sizeof(*t->wbits));
  t->bsize[0] = PARK_BLK_SMALL;
  t->bsize[1] = (uint32_t)blk_need_max();
  t->blk[0] = calloc(cap, t->bsize[0]);
  t->blk[1] = calloc(nbig, t->bsize[1]);
  t->bfree[0] = malloc((size_t)cap * sizeof(uint32_t));
  t->bfree[1] = malloc((size_t)nbig * sizeof(uint32_t));
  if (!t->e || !t->free_idx || !t->bucket || !t->wheel || !t->wbits || !t->blk[0] || !t->blk[1] || !t->bfree[0] || !t->bfree[1]) {
    park_free(t);
    return false;
  }
  t->cap = cap;
  t->bmask = nb - 1;
  for (uint32_t i = 0; i < cap; i++) {                   /* entry 0 is taken first */
    t->free_idx[i] = cap - 1 - i;
    t->bfree[0][i] = cap - 1 - i;
  }
  for (uint32_t i = 0; i < nbig; i++) t->bfree[1][i] = nbig - 1 - i;
  t->nfree = cap;
  t->bnfree[0] = cap;
  t->bnfree[1] = nbig;
  t->next_gen = 1;
  return true;
}

/* the bytes the table reserved (calloc: a page that no entry used is not memory yet); what a full table of usual requests touches is about half of it */
size_t park_bytes(const park_table_t *t) {
  if (!t->e) return 0;
  uint32_t nbig = t->cap / 8 < 16 ? (t->cap < 16 ? t->cap : 16) : t->cap / 8;
  return (size_t)t->cap * (sizeof(*t->e) + sizeof(*t->free_idx) + t->bsize[0] + sizeof(uint32_t)) + (size_t)(t->bmask + 1) * sizeof(*t->bucket) + (size_t)PARK_WHEEL * sizeof(*t->wheel) +
         (size_t)(PARK_WHEEL / 64) * sizeof(*t->wbits) + (size_t)nbig * (t->bsize[1] + sizeof(uint32_t));
}

void park_free(park_table_t *t) {
  free(t->e);
  free(t->free_idx);
  free(t->bucket);
  free(t->wheel);
  free(t->wbits);
  free(t->blk[0]);
  free(t->blk[1]);
  free(t->bfree[0]);
  free(t->bfree[1]);
  memset(t, 0, sizeof(*t));
}

static void hash_add(park_table_t *t, park_entry_t *e) {
  uint32_t *b = &t->bucket[e->key & t->bmask];
  e->hnext = *b;
  *b = REF(t, e);
}

static void hash_remove(park_table_t *t, park_entry_t *e) {
  uint32_t *p = &t->bucket[e->key & t->bmask];
  const uint32_t me = REF(t, e);
  while (*p && *p != me) p = &ENT(t, *p)->hnext;
  if (*p == me) *p = e->hnext;
  e->hnext = 0;
}

static void wheel_add(park_table_t *t, park_entry_t *e) {
  int64_t d = e->deadline_ms < t->wcur_ms ? t->wcur_ms : e->deadline_ms;       /* (a deadline that is past is looked at with the next tick) */
  uint32_t s = (uint32_t)((uint64_t)d & (PARK_WHEEL - 1));
  const uint32_t me = REF(t, e);
  e->wslot = (uint16_t)s;
  e->wprev = 0;
  e->wnext = t->wheel[s];
  if (e->wnext) ENT(t, e->wnext)->wprev = me;
  t->wheel[s] = me;
  t->wbits[s >> 6] |= 1ull << (s & 63);
}

static void wheel_remove(park_table_t *t, park_entry_t *e) {
  const uint32_t s = e->wslot;
  if (e->wprev) ENT(t, e->wprev)->wnext = e->wnext;
  else t->wheel[s] = e->wnext;
  if (e->wnext) ENT(t, e->wnext)->wprev = e->wprev;
  if (t->wheel[s] == 0) t->wbits[s >> 6] &= ~(1ull << (s & 63));
  e->wprev = e->wnext = 0;
}

static void done_add(park_table_t *t, park_entry_t *e) {
  const uint32_t me = REF(t, e);
  e->dnext = 0;
  e->dprev = t->dtail;
  if (t->dtail) ENT(t, t->dtail)->dnext = me;
  else t->dhead = me;
  t->dtail = me;
}

static void done_remove(park_table_t *t, park_entry_t *e) {
  if (e->dprev) ENT(t, e->dprev)->dnext = e->dnext;
  else t->dhead = e->dnext;
  if (e->dnext) ENT(t, e->dnext)->dprev = e->dprev;
  else t->dtail = e->dprev;
  e->dprev = e->dnext = 0;
}

static void unsent_add(park_table_t *t, park_entry_t *e) {
  const uint32_t me = REF(t, e);
  e->unext = 0;
  e->uprev = t->utail;
  if (t->utail) ENT(t, t->utail)->unext = me;
  else t->uhead = me;
  t->utail = me;
  e->ulinked = 1;
  t->nunsent++;
}

static void unsent_remove(park_table_t *t, park_entry_t *e) {
  if (!e->ulinked) return;
  if (e->uprev) ENT(t, e->uprev)->unext = e->unext;
  else t->uhead = e->unext;
  if (e->unext) ENT(t, e->unext)->uprev = e->uprev;
  else t->utail = e->uprev;
  e->uprev = e->unext = 0;
  e->ulinked = 0;
  t->nunsent--;
}

/* a WAIT entry leaves the indexes that only waiting entries are in (the hash, the wheel, the pending list); its state is the caller's */
static void wait_leave(park_table_t *t, park_entry_t *e) {
  hash_remove(t, e);
  wheel_remove(t, e);
  unsent_remove(t, e);
}

/* the mark of a lookup goes (the answer, the failure, the release of the entry) */
static void lookup_unmark(park_table_t *t, park_entry_t *e) {
  if (!e->lookup) return;
  e->lookup = 0;
  t->nlook--;
}

static void done_enter(park_table_t *t, park_entry_t *e, park_state_t st) {
  e->state = (uint8_t)st;
  t->nwait--;
  t->nready++;
  done_add(t, e);
}

static park_entry_t *park_take(park_table_t *t, int64_t now_ms, uint32_t timeout_ms, const char *view, const char *zone, park_kind_t kind, size_t req_len,
                               int32_t *idx_out) {
  size_t vl, zl;
  if (!t->e || !key_fits(view, zone, &vl, &zl)) return NULL;
  const size_t names = (zl + vl + 2 + 7) & ~(size_t)7;
  const size_t need = kind == PARK_UDP ? names + sizeof(udp_ipc_t) + req_len : zl + vl + 2;
  const int cls = need <= PARK_BLK_SMALL ? 0 : 1;
  if (t->nfree == 0 || t->bnfree[cls] == 0) {
    t->n_full++;
    atomic_fetch_add_explicit(&g_park_full, 1, memory_order_relaxed);
    return NULL;
  }
  uint32_t idx = t->free_idx[--t->nfree];
  uint32_t bi = t->bfree[cls][--t->bnfree[cls]];
  park_entry_t *e = &t->e[idx];
  uint32_t gen = t->next_gen++;
  if (t->next_gen == 0) t->next_gen = 1;                 /* 0 is never a generation */
  memset(e, 0, sizeof(*e));
  e->state = PARK_WAIT;
  e->kind = (uint8_t)kind;
  e->zlen = (uint8_t)zl;
  e->vlen = (uint8_t)vl;
  e->gen = gen;
  e->blk = ((uint32_t)cls << 31) | bi;
  e->limit_ms = now_ms + PARK_ANSWER_BUDGET_MS;           /* (0.7 #402: answered within 1 s or not at all, dns_park.h) */
  e->deadline_ms = now_ms + (int64_t)(timeout_ms < PARK_ANSWER_BUDGET_MS ? timeout_ms : PARK_ANSWER_BUDGET_MS);
  e->key = name_key(view, zone);
  e->pl = t->blk[cls] + (size_t)bi * t->bsize[cls];
  memcpy(e->pl, zone, zl + 1);
  memcpy(e->pl + zl + 1, view, vl + 1);
  if (t->nwait == 0) t->wcur_ms = now_ms;                /* (nothing is in the wheel: it starts at this tick) */
  hash_add(t, e);
  wheel_add(t, e);
  t->nwait++;
  t->n_parked++;
  *idx_out = (int32_t)idx;
  return e;
}

int32_t park_udp(park_table_t *t, int64_t now_ms, uint32_t timeout_ms, const char *view, const char *zone, int fd, const udp_ipc_t *ipc,
                 const uint8_t *payload, size_t len) {
  if (len > PARK_UDP_MAX) {
    t->n_toobig++;
    return -1;
  }
  int32_t idx;
  park_entry_t *e = park_take(t, now_ms, timeout_ms, view, zone, PARK_UDP, len, &idx);
  if (!e) return -1;
  t->nudp++;
  e->udp_len = (uint16_t)len;
  e->fd = fd;
  uint8_t *ip = (uint8_t *)(uintptr_t)park_entry_ipc(e);
  memcpy(ip, ipc, sizeof(*ipc));
  memcpy(ip + sizeof(*ipc), payload, len);
  return idx;
}

int32_t park_msg(park_table_t *t, int64_t now_ms, uint32_t timeout_ms, const char *view, const char *zone, park_kind_t kind, uint32_t ctx_idx,
                 uint32_t ctx_gen) {
  int32_t idx;
  park_entry_t *e = park_take(t, now_ms, timeout_ms, view, zone, kind, 0, &idx);
  if (!e) return -1;
  e->ctx_idx = ctx_idx;
  e->ctx_gen = ctx_gen;
  return idx;
}

bool park_has_wait(const park_table_t *t, const char *view, const char *zone) {
  size_t vl, zl;
  if (!t->e || t->nwait == 0 || !key_fits(view, zone, &vl, &zl)) return false;
  const uint64_t key = name_key(view, zone);
  for (uint32_t r = t->bucket[key & t->bmask]; r; r = ENT(t, r)->hnext)
    if (ENT(t, r)->key == key) return true;
  return false;
}

park_entry_t *park_get(park_table_t *t, int32_t idx, uint32_t gen) {
  if (!t->e || idx < 0 || (uint32_t)idx >= t->cap) return NULL;
  park_entry_t *e = &t->e[idx];
  return e->state != PARK_FREE && e->gen == gen ? e : NULL;
}

uint32_t park_wake_key(park_table_t *t, uint64_t key) {
  if (!t->e || t->nwait == 0) return 0;
  uint32_t n = 0;
  uint32_t *p = &t->bucket[key & t->bmask];
  while (*p) {
    park_entry_t *e = ENT(t, *p);
    if (e->key != key) {
      p = &e->hnext;
      continue;
    }
    *p = e->hnext;                                       /* (off the chain here: the others of the wait_leave() are not in the way) */
    e->hnext = 0;
    wheel_remove(t, e);
    unsent_remove(t, e);
    lookup_unmark(t, e);                                 /* (the answer of a lookup, or any other wake by the name) */
    done_enter(t, e, PARK_READY);
    t->n_woken++;
    n++;
  }
  return n;
}

uint32_t park_wake(park_table_t *t, const char *view, const char *zone) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return 0;
  return park_wake_key(t, name_key(view, zone));
}

uint32_t park_fail_key(park_table_t *t, uint64_t key) {
  if (!t->e || t->nwait == 0) return 0;
  uint32_t n = 0;
  uint32_t *p = &t->bucket[key & t->bmask];
  while (*p) {
    park_entry_t *e = ENT(t, *p);
    if (e->key != key) {
      p = &e->hnext;
      continue;
    }
    *p = e->hnext;
    e->hnext = 0;
    wheel_remove(t, e);
    unsent_remove(t, e);
    e->end = PARK_END_FAIL;                              /* (the mark of a lookup stays: the worker answers a failed lookup "not ready"; the release clears it) */
    done_enter(t, e, PARK_TIMEOUT);
    t->n_failed++;
    n++;
  }
  return n;
}

uint32_t park_drop_key(park_table_t *t, uint64_t key) {
  if (!t->e || t->nwait == 0) return 0;
  uint32_t n = 0;
  uint32_t *p = &t->bucket[key & t->bmask];
  while (*p) {
    park_entry_t *e = ENT(t, *p);
    if (e->key != key) {
      p = &e->hnext;
      continue;
    }
    *p = e->hnext;
    e->hnext = 0;
    wheel_remove(t, e);
    unsent_remove(t, e);
    e->end = PARK_END_DROP;
    done_enter(t, e, PARK_TIMEOUT);
    n++;
  }
  return n;
}

uint32_t park_fail(park_table_t *t, const char *view, const char *zone) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return 0;
  return park_fail_key(t, name_key(view, zone));
}

uint32_t park_retry_key(park_table_t *t, uint64_t key, int64_t new_deadline_ms) {
  if (!t->e || t->nwait == 0) return 0;
  uint32_t n = 0;
  for (uint32_t r = t->bucket[key & t->bmask]; r; r = ENT(t, r)->hnext) {
    park_entry_t *e = ENT(t, r);
    if (e->key != key) continue;
    const int64_t d = new_deadline_ms < e->limit_ms ? new_deadline_ms : e->limit_ms;   /* (0.7 #402: never past the entry's answer budget) */
    if (d > e->deadline_ms) {
      wheel_remove(t, e);
      e->deadline_ms = d;
      wheel_add(t, e);
    }
    e->attach = 0;                                       /* (it waits for a fetch now: its time is not an attach's) */
    e->azid = 0;
    n++;
  }
  return n;
}

void park_limit(park_table_t *t, int32_t idx, int64_t limit_ms) {
  if (!t->e || idx < 0 || (uint32_t)idx >= t->cap) return;
  park_entry_t *e = &t->e[idx];
  if (e->state != PARK_WAIT || limit_ms >= e->limit_ms) return;
  e->limit_ms = limit_ms;
  if (e->deadline_ms > limit_ms) {
    wheel_remove(t, e);
    e->deadline_ms = limit_ms;
    wheel_add(t, e);
  }
}

uint32_t park_retry(park_table_t *t, const char *view, const char *zone, int64_t new_deadline_ms) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return 0;
  return park_retry_key(t, name_key(view, zone), new_deadline_ms);
}

/* the entry waits for the attach of the stored zone (sview, zid): a store thread that cannot name the zone says so by the id (park_ask_fetch_zid()) */
void park_entry_attach_zid(park_entry_t *e, uint16_t sview, uint32_t zid) {
  e->preq = ((uint64_t)sview << 32) | zid;
  e->azid = 1;
}

/* 0.7 store: the queries of this worker that wait for the zone stay parked with a new deadline and wait for a fetch, which the worker asks for itself from its own ring (park_fetch_request(): 128 places,
 * not the few slots that a store thread shares).  A ring that is full leaves the request pending: park_ask_again() makes it when there is room, and the park-timeout is the only end of the wait.  Returns how many. */
uint32_t park_ask_fetch_key(park_table_t *t, int widx, uint64_t key, int64_t new_deadline_ms) {
  const uint32_t n = park_retry_key(t, key, new_deadline_ms);
  if (n == 0) return 0;
  park_entry_t *first = NULL;
  for (uint32_t r = t->bucket[key & t->bmask]; r && !first; r = ENT(t, r)->hnext)
    if (ENT(t, r)->key == key) first = ENT(t, r);
  if (first && !park_fetch_request(widx, park_entry_view(first), park_entry_zone(first), KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL)) park_pending_set(t, first, PARK_PEND_FETCH, 0, KDB_FETCH_PRIO_QUERY);
  return n;
}

/* ... for the queries that wait for the attach of the zone id `zidkey` (store view << 32 | zone id), whatever zone they were parked for: the deleted zone, the cell that cannot be read, the id that another
 * view has now (a store thread has no name to wake by).  The table is looked through (a few thousand entries at most, and only when an attach fails this way). */
uint32_t park_ask_fetch_zid(park_table_t *t, int widx, uint64_t zidkey, int64_t new_deadline_ms) {
  if (!t->e || t->nwait == 0) return 0;
  uint32_t n = 0, seen = 0;
  for (uint32_t i = 0; i < t->cap && seen < t->nwait; i++) {
    park_entry_t *e = &t->e[i];
    if (e->state != PARK_WAIT) continue;
    seen++;
    if (e->azid && e->preq == zidkey) n += park_ask_fetch_key(t, widx, e->key, new_deadline_ms);
  }
  return n;
}

void park_mark_attach(park_table_t *t, int32_t idx, int64_t now_ns) {
  if (!t->e || idx < 0 || (uint32_t)idx >= t->cap || t->e[idx].state != PARK_WAIT) return;
  t->e[idx].attach = 1;
  t->e[idx].t_park_ns = now_ns;
}

void park_mark_lookup(park_table_t *t, int32_t idx) {
  if (!t->e || idx < 0 || (uint32_t)idx >= t->cap || t->e[idx].state != PARK_WAIT || t->e[idx].lookup) return;
  t->e[idx].lookup = 1;
  t->nlook++;
}

uint32_t park_wake_all(park_table_t *t) {
  if (!t->e || t->nwait == 0) return 0;
  uint32_t n = 0;
  for (uint32_t b = 0; b <= t->bmask && t->nwait > 0; b++) {
    while (t->bucket[b]) {
      park_entry_t *e = ENT(t, t->bucket[b]);
      t->bucket[b] = e->hnext;
      e->hnext = 0;
      wheel_remove(t, e);
      unsent_remove(t, e);
      done_enter(t, e, PARK_READY);
      t->n_woken++;
      n++;
    }
  }
  return n;
}

static void wheel_slot_expire(park_table_t *t, uint32_t s, int64_t now_ms, uint32_t *n) {
  uint32_t r = t->wheel[s];
  while (r) {
    park_entry_t *e = ENT(t, r);
    const uint32_t next = e->wnext;
    if (e->deadline_ms <= now_ms) {
      wait_leave(t, e);
      e->end = PARK_END_TIME;
      done_enter(t, e, PARK_TIMEOUT);
      (*n)++;
    }
    r = next;
  }
}

uint32_t park_expire(park_table_t *t, int64_t now_ms) {
  if (!t->e) return 0;
  if (t->nwait == 0) {
    if (now_ms + 1 > t->wcur_ms) t->wcur_ms = now_ms + 1;
    return 0;
  }
  uint32_t n = 0;
  int64_t steps = now_ms - t->wcur_ms + 1;
  if (steps > PARK_WHEEL) steps = PARK_WHEEL;            /* (a longer gap: every slot once) */
  for (int64_t i = 0; i < steps; i++) wheel_slot_expire(t, (uint32_t)((uint64_t)(t->wcur_ms + i) & (PARK_WHEEL - 1)), now_ms, &n);
  if (now_ms + 1 > t->wcur_ms) t->wcur_ms = now_ms + 1;
  t->n_timeout += n;
  if (n) atomic_fetch_add_explicit(&g_park_timeout, n, memory_order_relaxed);
  return n;
}

park_entry_t *park_next_done(park_table_t *t) {
  if (!t->e || t->dhead == 0) return NULL;
  return ENT(t, t->dhead);
}

static bool cold_pass(park_table_t *t, const park_entry_t *e, park_entry_t *o, int64_t now_ms);
static void cold_leave(park_table_t *t, park_entry_t *e, int64_t now_ms);
static uint32_t cold_cap_of(int w);

/* A pending request that is dropped with its entry (a cancelled connection, an answer sent) is taken over by another query of the same worker that waits for the zone: that one
 * is what the zone's other waiters rely on.  With no other, the marks that the request held are given up.  (0.7, flake 137 review: a cold name's request is read from the slot of the entry that
 * makes it, so it passes with the slot of the other written with that one's own name: cold_pass(); before, the other's slot could hold an older entry's name, a lookup's none) */
static void pend_abandon(park_table_t *t, park_entry_t *e) {
  const uint32_t ccap = (e->pend == PARK_PEND_COLD) ? cold_cap_of(t->att_w) : 0;
  park_entry_t *other = NULL;
  for (uint32_t r = t->bucket[e->key & t->bmask]; r; r = ENT(t, r)->hnext) {
    park_entry_t *o = ENT(t, r);
    if (o == e || o->key != e->key) continue;
    if (o->pend == e->pend || (e->pend == PARK_PEND_COLD && o->cold_req)) return;   /* another waiter already owns this pending / active request */
    if (o->pend != PARK_PEND_NONE) continue;                                         /* L6: skip waiters carrying an unrelated pending kind */
    if (e->pend == PARK_PEND_COLD && (uint32_t)(o - t->e) >= ccap) continue;
    if (!other || (e->pend == PARK_PEND_COLD && o->limit_ms > other->limit_ms)) other = o;
    if (e->pend != PARK_PEND_COLD) break;
  }
  if (other) {
    if (e->pend == PARK_PEND_COLD) (void)cold_pass(t, e, other, -1);
    else park_pending_set(t, other, (park_pend_t)e->pend, e->preq, e->prio);
    return;
  }
  if (e->pend == PARK_PEND_FETCH && (e->prio & PARK_PRIO_CLAIMED)) park_claim_release(park_entry_view(e), park_entry_zone(e));
  else if (e->pend == PARK_PEND_ATTACH_ZID) (void)park_att_leave((uint16_t)(e->preq >> 32), (uint32_t)e->preq, (int)e->prio);       /* (prio: the worker that waits) */
}

static void cold_table_make(int w, uint32_t cap);
void park_set_worker(park_table_t *t, int w) {
  t->att_w = w >= 0 && w < PARK_MAX_WORKERS ? w : -1;
  cold_table_make(t->att_w, t->cap);               /* (0.7: the worker's table of cold names, once per worker index) */
}

/* 0.7: the entry that waited for the attach of a stored zone (azid) goes without the zone (its time is up, its connection went, or it was answered after the zone came: the claim is gone then and the
 * leave finds nothing).  Another query of this table that waits for the same zone takes its part (the zone's claim still has this worker's bit and is woken for it); with none, the worker leaves the claim, and
 * a claim that nobody is left in goes: the request in the ring is then dropped unread by the store thread that comes to it (park_attach_next()).  A pending request has its own rule (pend_abandon()). */
static void att_wait_end(park_table_t *t, park_entry_t *e) {
  for (uint32_t r = t->bucket[e->key & t->bmask]; r; r = ENT(t, r)->hnext) {
    park_entry_t *o = ENT(t, r);
    if (o == e || o->key != e->key) continue;
    if (!o->azid) {
      o->azid = 1;
      o->preq = e->preq;
    }
    return;
  }
  if (t->att_w >= 0) (void)park_att_leave((uint16_t)(e->preq >> 32), (uint32_t)e->preq, t->att_w);
}

void park_release_at(park_table_t *t, park_entry_t *e, int64_t now_ms) {
  if (!t->e || e < t->e || e >= t->e + t->cap || e->state == PARK_FREE) return;
  if (e->cold_req) {
    cold_leave(t, e, now_ms);
    e->cold_req = 0;
  }
  if (e->pend) pend_abandon(t, e);
  else if (e->azid) att_wait_end(t, e);
  lookup_unmark(t, e);
  if (e->state == PARK_WAIT) {
    wait_leave(t, e);
    t->nwait--;
  } else {
    done_remove(t, e);
    t->nready--;
  }
  if (e->kind == PARK_UDP && t->nudp > 0) t->nudp--;
  const uint32_t cls = e->blk >> 31, bi = e->blk & 0x7FFFFFFFu;
  t->bfree[cls][t->bnfree[cls]++] = bi;
  e->state = PARK_FREE;
  e->pend = PARK_PEND_NONE;
  t->free_idx[t->nfree++] = (uint32_t)(e - t->e);
}

void park_release(park_table_t *t, park_entry_t *e) { park_release_at(t, e, -1); }

bool park_cancel_msg(park_table_t *t, int32_t idx, uint32_t gen) {
  park_entry_t *e = park_get(t, idx, gen);
  if (!e || e->kind == PARK_UDP) return false;
  park_release(t, e);
  t->n_cancelled++;
  return true;
}

int64_t park_next_deadline_ms(const park_table_t *t, int64_t now_ms) {
  if (!t->e || t->nwait == 0) return -1;
  const uint32_t s0 = (uint32_t)((uint64_t)t->wcur_ms & (PARK_WHEEL - 1));
  const uint32_t nw = PARK_WHEEL / 64;
  for (uint32_t k = 0; k <= nw; k++) {                   /* from the slot of the current tick round the wheel to the first slot that holds an entry */
    const uint32_t wi = ((s0 >> 6) + k) % nw;
    uint64_t w = t->wbits[wi];
    if (k == 0) w &= ~0ull << (s0 & 63);
    else if (k == nw) w &= (s0 & 63) ? ~(~0ull << (s0 & 63)) : 0;
    if (!w) continue;
    const uint32_t s = wi * 64 + (uint32_t)__builtin_ctzll(w);
    const int64_t dist = (int64_t)((s - s0) & (PARK_WHEEL - 1));
    const int64_t d = t->wcur_ms + dist - now_ms;
    return d < 0 ? 0 : d;
  }
  return 0;
}

void park_pending_set(park_table_t *t, park_entry_t *e, park_pend_t kind, uint64_t preq, uint8_t prio) {
  if (!t->e || e->state != PARK_WAIT) return;
  e->pend = (uint8_t)kind;
  e->preq = preq;
  e->prio = prio;
  if (!e->ulinked) unsent_add(t, e);
}

park_entry_t *park_pending_head(park_table_t *t) {
  if (!t->e || t->uhead == 0) return NULL;
  return ENT(t, t->uhead);
}

void park_pending_done(park_table_t *t, park_entry_t *e) {
  unsent_remove(t, e);
  e->pend = PARK_PEND_NONE;
}

/* ------------------------------------------------------------------ rings */
static bool key_set(park_key_t *k, uint64_t key, bool failed, bool retry, bool fetch, uint8_t ask) {
  k->key = key;
  k->ask = ask;
  k->failed = failed;
  k->retry = retry;
  k->fetch = fetch;
  return true;
}

/* (0.7 store S2: the ingest thread and the store threads both produce keys, so the producers take turns: a spin lock held for the copy of one key; a waiter backs off to naps,
 * dns_spin.h, flake row 103) */
bool park_wake_push_ask(park_wake_ring_t *r, uint64_t key, bool failed, bool retry, bool fetch, uint8_t ask) {
  spin_lock(&r->plock);
  uint32_t head = atomic_load_explicit(&r->head, memory_order_relaxed);
  uint32_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);
  bool ok = true;
  if (head - tail >= PARK_WAKE_RING) {
    atomic_store_explicit(&r->overflow, true, memory_order_release);
    atomic_fetch_add_explicit(&r->dropped, 1, memory_order_relaxed);
    ok = false;
  } else {
    (void)key_set(&r->k[head % PARK_WAKE_RING], key, failed, retry, fetch, ask);
    atomic_store_explicit(&r->head, head + 1, memory_order_release);
  }
  spin_unlock(&r->plock);
  return ok;
}

bool park_wake_push_key(park_wake_ring_t *r, uint64_t key, bool failed, bool retry, bool fetch) { return park_wake_push_ask(r, key, failed, retry, fetch, 0); }

bool park_wake_push_ex(park_wake_ring_t *r, const char *view, const char *zone, bool failed, bool retry) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) {                 /* (no key to send: the consumer looks at everything) */
    atomic_store_explicit(&r->overflow, true, memory_order_release);
    atomic_fetch_add_explicit(&r->dropped, 1, memory_order_relaxed);
    return false;
  }
  return park_wake_push_key(r, name_key(view, zone), failed, retry, false);
}

bool park_wake_push(park_wake_ring_t *r, const char *view, const char *zone, bool failed) {
  return park_wake_push_ex(r, view, zone, failed, false);
}

bool park_wake_pop(park_wake_ring_t *r, park_key_t *out) {
  uint32_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);
  uint32_t head = atomic_load_explicit(&r->head, memory_order_acquire);
  if (tail == head) return false;
  *out = r->k[tail % PARK_WAKE_RING];
  atomic_store_explicit(&r->tail, tail + 1, memory_order_release);
  return true;
}

bool park_wake_pending(const park_wake_ring_t *r) {
  return atomic_load_explicit(&r->head, memory_order_acquire) != atomic_load_explicit(&r->tail, memory_order_relaxed) ||
         atomic_load_explicit(&r->overflow, memory_order_relaxed);
}

bool park_wake_take_overflow(park_wake_ring_t *r) {
  return atomic_exchange_explicit(&r->overflow, false, memory_order_acq_rel);
}

bool park_fetch_push(park_fetch_ring_t *r, const char *view, const char *zone, uint8_t prio, uint8_t mode) {
  size_t vl, zl;
  uint32_t head = atomic_load_explicit(&r->head, memory_order_relaxed);
  uint32_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);
  if (!key_fits(view, zone, &vl, &zl) || head - tail >= PARK_FETCH_RING) {
    atomic_fetch_add_explicit(&r->dropped, 1, memory_order_relaxed);
    return false;
  }
  park_fetch_req_t *q = &r->q[head % PARK_FETCH_RING];
  q->prio = prio;
  q->mode = mode;
  q->vlen = (uint8_t)vl;
  q->zlen = (uint8_t)zl;
  memcpy(q->view, view, vl + 1);
  memcpy(q->zone, zone, zl + 1);
  atomic_store_explicit(&r->head, head + 1, memory_order_release);
  return true;
}

bool park_fetch_pop(park_fetch_ring_t *r, park_fetch_req_t *out) {
  uint32_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);
  uint32_t head = atomic_load_explicit(&r->head, memory_order_acquire);
  if (tail == head) return false;
  *out = r->q[tail % PARK_FETCH_RING];
  atomic_store_explicit(&r->tail, tail + 1, memory_order_release);
  return true;
}

/* ------------------------------------------------------------------ the workers' rings */
static park_wake_ring_t g_wake[PARK_MAX_WORKERS];
static park_fetch_ring_t g_fetch[PARK_MAX_WORKERS];
static _Atomic int g_wkq[PARK_MAX_WORKERS];              /* the worker's kqueue, -1 = no notification */
static _Atomic bool g_wreg[PARK_MAX_WORKERS];
static _Atomic int g_ingest_kq = -1;
static _Atomic uint32_t g_fetch_rr;
static _Atomic int g_wmax;                               /* the highest worker whose ring was used, plus one: the ingest thread looks at these rings only (park_fetch_pending) */
static _Atomic bool g_ingest_asleep;                     /* the ingest thread is about to wait for events, or waits (see "the sleep protocol") */
static _Atomic uint64_t g_wtrig[(PARK_MAX_WORKERS + 63) / 64];   /* the workers that were given a key and are not triggered yet (park_wake_flush) */
/* The requests of threads that are not workers (the transfer threads): a few slots that any number of threads may fill.  A slot is free (0), being
 * filled by the thread that took it with a compare-and-swap (1) or ready for the ingest thread (2); the ingest thread empties ready slots.  No lock. */
#define PARK_XFR_SLOTS 16
static park_fetch_req_t g_xfr_q[PARK_XFR_SLOTS];
static _Atomic uint8_t g_xfr_st[PARK_XFR_SLOTS];

static void wmax_raise(int w) {
  int cur = atomic_load_explicit(&g_wmax, memory_order_relaxed);
  while (cur < w + 1 && !atomic_compare_exchange_weak_explicit(&g_wmax, &cur, w + 1, memory_order_relaxed, memory_order_relaxed)) {}
}

void park_register_worker(int w, int kq) {
  if (w < 0 || w >= PARK_MAX_WORKERS) return;
  wmax_raise(w);
  atomic_store_explicit(&g_wkq[w], kq, memory_order_relaxed);
  atomic_store_explicit(&g_wreg[w], true, memory_order_release);
}

void park_unregister_worker(int w) {
  if (w < 0 || w >= PARK_MAX_WORKERS) return;
  atomic_store_explicit(&g_wreg[w], false, memory_order_release);
}

park_wake_ring_t *park_wake_ring(int w) { return (w >= 0 && w < PARK_MAX_WORKERS) ? &g_wake[w] : NULL; }
park_fetch_ring_t *park_fetch_ring(int w) {
  if (w < 0 || w >= PARK_MAX_WORKERS) return NULL;
  wmax_raise(w);                                         /* (whoever gets the ring may push into it: the ingest thread has to look there) */
  return &g_fetch[w];
}

#ifdef __FreeBSD__
static void trigger(int kq, unsigned ident) {
  if (kq < 0) return;
  struct kevent t;
  EV_SET(&t, ident, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  (void)kevent(kq, &t, 1, NULL, 0, NULL);
}
#else
static void trigger(int kq, unsigned ident) { (void)kq; (void)ident; }
#endif

/* The key goes into the ring now; the kqueue of the worker is triggered by park_wake_flush(), once however many keys came (the ring is what the worker reads: a
 * key is there before its trigger is). */
static void wake_key_one(int w, uint64_t key, bool failed, bool retry, bool fetch, uint8_t ask) {
  if (w < 0 || w >= PARK_MAX_WORKERS || !atomic_load_explicit(&g_wreg[w], memory_order_acquire)) return;
  (void)park_wake_push_ask(&g_wake[w], key, failed, retry, fetch, ask);     /* (a full ring: the overflow flag wakes everything) */
  atomic_fetch_or_explicit(&g_wtrig[w / 64], 1ull << (w % 64), memory_order_release);
}

void park_wake_queue_one(int w, const char *view, const char *zone, bool failed) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  wake_key_one(w, name_key(view, zone), failed, false, false, 0);
}

void park_wake_queue_all(const char *view, const char *zone, bool failed) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  const uint64_t key = name_key(view, zone);
  for (int w = 0; w < PARK_MAX_WORKERS; w++) wake_key_one(w, key, failed, false, false, 0);
}

void park_wake_queue_drop_all(const char *view, const char *zone) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  const uint64_t key = name_key(view, zone);
  for (int w = 0; w < PARK_MAX_WORKERS; w++) wake_key_one(w, key, false, false, false, PARK_ASK_DROP);
}

void park_wake_queue_drop_one(int w, const char *view, const char *zone) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  wake_key_one(w, name_key(view, zone), false, false, false, PARK_ASK_DROP);
}

/* the workers of the set: workers 0..30 by their bit, bit 31 every worker from 31 up (a set that park_att_take() returns has the bits 15..31 all set for a worker of 15 and up) */
static void wake_set(uint32_t workers, uint64_t key, bool failed, bool retry, bool fetch, uint8_t ask) {
  if (workers == PARK_ATT_ALL) {
    for (int w = 0; w < PARK_MAX_WORKERS; w++) wake_key_one(w, key, failed, retry, fetch, ask);
    return;
  }
  for (uint32_t m = workers & 0x7FFFFFFFu; m; m &= m - 1) wake_key_one(__builtin_ctz(m), key, failed, retry, fetch, ask);
  if (workers & 0x80000000u) {
    const int wm = atomic_load_explicit(&g_wmax, memory_order_relaxed);
    for (int w = 31; w < wm; w++) wake_key_one(w, key, failed, retry, fetch, ask);
  }
}

void park_wake_queue_mask(const char *view, const char *zone, uint32_t workers, bool failed) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  wake_set(workers, name_key(view, zone), failed, false, false, 0);
}

void park_wake_queue_retry(const char *view, const char *zone, uint32_t workers, bool fetch) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  wake_set(workers, name_key(view, zone), false, true, fetch, 0);
}

/* 0.7 store: the queries that wait for the zone ask for its fetch themselves (park_ask_fetch_key()): the fetch request of a store thread found every shared slot taken */
void park_wake_queue_ask(const char *view, const char *zone, uint32_t workers) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  wake_set(workers, name_key(view, zone), false, true, true, 1);
}

/* 0.7 store: the attach of the zone id could not be done and no name is known for it (park_ask_fetch_zid()) */
void park_wake_queue_zid(uint16_t sview, uint32_t zid, uint32_t workers) { wake_set(workers, ((uint64_t)sview << 32) | zid, false, true, true, 2); }

void park_wake_flush(void) {
  for (int i = 0; i < (int)(sizeof(g_wtrig) / sizeof(g_wtrig[0])); i++) {
    uint64_t m = atomic_exchange_explicit(&g_wtrig[i], 0, memory_order_acq_rel);
    while (m) {
      int w = i * 64 + __builtin_ctzll(m);
      m &= m - 1;
      trigger(atomic_load_explicit(&g_wkq[w], memory_order_relaxed), PARK_WAKE_IDENT);
    }
  }
}

void park_wake_broadcast(const char *view, const char *zone, bool failed) {
  park_wake_queue_all(view, zone, failed);
  park_wake_flush();
}

/* ------------------------------------------------------------------ ATTACH requests (0.7 store; the idea is in dns_park.h) */
/* One request is one word: bit 63 says that the slot holds a request (0: free or taken), bit 62 that it was made with the zone's claim (park_attach_claimed()), bits 48..61 the time it was made
 * (CLOCK_MONOTONIC ms / 4, modulo 2^14), bits 32..47 the view's id (with PARK_ATT_ADOPT), bits 0..31 the zone's id.  The ring has one producer (its worker) and any number of consumers (the store
 * threads).  A consumer takes a request by a compare-and-swap of its slot to 0, the oldest or the newest one (PARK_ATT_BEHIND_MS in dns_park.h), and moves the tail past the slots that are 0 with a
 * compare-and-swap of the tail.  The producer writes the slot at the head only while the head is less than a ring ahead of the tail: the tail has gone past that slot's last request, which was taken
 * then (the tail passes a slot only when it is 0, and only the producer makes a slot non-zero).  A consumer that read a slot before the tail went past it, and the slot was written again since, takes
 * the new request with its swap or fails: the word it swaps is the request itself (view, zone, time), so whatever it takes is a request that waits, and taken once. */
#define ATT_V_LIVE (1ull << 63)
#define ATT_V_CLAIMED (1ull << 62)
#define ATT_V_TSHIFT 48
#define ATT_V_TMASK 0x3FFFull
#define ATT_SCAN_MAX 1024u              /* the slots a newest-first take looks through at the most (a ring whose newest slots were all taken gives its oldest request) */
typedef struct {
  _Atomic uint64_t q[PARK_ATTACH_RING];
  _Atomic uint32_t head, tail;
  _Atomic int64_t in_time_ms;           /* when a store thread last took a request of the ring within PARK_ATT_BEHIND_MS of its making, + 1 (0: never) */
} att_ring_t;
static att_ring_t g_attach[PARK_MAX_WORKERS];
static _Atomic int g_attach_kq = -1;
static _Atomic int g_attach_asleep;                      /* the store threads that are about to wait for events, or wait */
static _Atomic uint32_t g_attach_rr;
static _Atomic uint32_t g_attach_turn;                   /* the takes from the rings: one in PARK_ATT_FIFO_EVERY takes the oldest request */
static _Atomic int g_attach_wmax;                        /* the highest worker that asked, plus one */
static _Atomic uint64_t g_att_shed, g_att_newest;
static _Atomic uint64_t g_cold_dead;                     /* 0.7 (flake 137): cold requests cancelled unwalked in park_release() or dropped by a store thread past PARK_COLD_DEAD_MS */
static _Atomic uint64_t g_cold_rejoin;                   /* 0.7 (flake 137): cold requests handed over to a remaining waiter in park_release() */

static int64_t att_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* the age at now_ms of the 14-bit 4 ms stamp ts (modulo 65.5 s).  A stamp up to 4096 ms ahead of now_ms (a worker pushed after a store thread or ingest thread read att_now_ms(), or a brief
 * preemption across a 4 ms tick boundary) is age 0, never wrapped to ~65.5 s (which made att_cold_dead() drop brand-new requests in calm phases).  Ages up to 61.4 s still read right. */
#define ATT_FUTURE_TICKS 1024u
static uint64_t att_stamp(int64_t now_ms) { return ((uint64_t)now_ms >> 2) & ATT_V_TMASK; }
static uint64_t att_stamp_age_ms(uint64_t ts, int64_t now_ms) {
  const uint64_t ticks = (att_stamp(now_ms) - ts) & ATT_V_TMASK;
  return ticks >= (ATT_V_TMASK + 1u) - ATT_FUTURE_TICKS ? 0 : ticks << 2;
}
static uint64_t att_age_ms(uint64_t v, int64_t now_ms) { return att_stamp_age_ms((v >> ATT_V_TSHIFT) & ATT_V_TMASK, now_ms); }
/* the store threads are behind on this ring: its oldest live request waits longer than the one budget (PARK_ATT_BEHIND_MS) */
static bool att_behind(uint64_t v, int64_t now_ms) { return att_age_ms(v, now_ms) > PARK_ATT_BEHIND_MS; }
static bool att_is_cold_sv(uint16_t sv) { return (sv & (PARK_ATT_COLD | PARK_ATT_ADOPT)) == PARK_ATT_COLD; }
static bool att_is_cold(uint64_t v) { return att_is_cold_sv((uint16_t)(v >> 32)); }
/* 0.7 (flake 137): a cold request older than PARK_ANSWER_BUDGET_MS has lost the query that made it (defense in depth when a worker was starved before park_release() cancelled the slot). */
static bool att_cold_lost(uint64_t v, int64_t now_ms) { return att_is_cold(v) && att_age_ms(v, now_ms) > PARK_ANSWER_BUDGET_MS; }
/* ... and past PARK_COLD_DEAD_MS (1 s) a store thread drops it unwalked as a safety net for a starved worker. */
static bool att_cold_dead(uint64_t v, int64_t now_ms) { return att_is_cold(v) && att_age_ms(v, now_ms) > PARK_COLD_DEAD_MS; }
/* (PARK_ATT_FIFO_EVERY is not a second threshold but a fairness ratio: while behind, one take in eight is still the oldest request, so that a request whose queries keep waiting (a busy zone's, on
 * the attach path, which has no admission) is never left behind for good; tests/test_park.c test_attach_shed_order() checks it: the oldest comes out once in PARK_ATT_FIFO_EVERY takes) */

void park_attach_set_notify(int kq) { atomic_store_explicit(&g_attach_kq, kq, memory_order_relaxed); }

static void trigger_attach(void) {
  atomic_thread_fence(memory_order_seq_cst);
  if (atomic_load_explicit(&g_attach_asleep, memory_order_relaxed) > 0) trigger(atomic_load_explicit(&g_attach_kq, memory_order_relaxed), PARK_ATTACH_IDENT);
}

/* the tail goes past all consecutive slots at its end that are taken or cancelled (0) in one compare-and-swap; returns the settled tail and the head it saw */
static uint32_t att_ring_settle(att_ring_t *r, uint32_t *head) {
  uint32_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);
  for (;;) {
    *head = atomic_load_explicit(&r->head, memory_order_acquire);
    uint32_t p = tail;
    while (p != *head && atomic_load_explicit(&r->q[p % PARK_ATTACH_RING], memory_order_acquire) == 0) p++;
    if (p == tail) return tail;
    if (atomic_compare_exchange_weak_explicit(&r->tail, &tail, p, memory_order_acq_rel, memory_order_acquire)) return p;
  }
}

/* the ring has room for one more request (its producer asks: *head is its head); a ring that looks full has the slots at its tail that were taken passed first (a take of the newest request leaves its slot
 * behind the tail until the older ones are gone) */
static bool head_room(att_ring_t *r, uint32_t *head) {
  *head = atomic_load_explicit(&r->head, memory_order_relaxed);
  if (*head - atomic_load_explicit(&r->tail, memory_order_acquire) < PARK_ATTACH_RING) return true;
  uint32_t h;
  return *head - att_ring_settle(r, &h) < PARK_ATTACH_RING;
}

bool park_attach_room(int w) {
  if (w < 0 || w >= PARK_MAX_WORKERS) return false;
  att_ring_t *r = &g_attach[w];
  uint32_t head;
  return head_room(r, &head);
}

/* 0.7 plan A C8: the attach requests that a query waits for, queued and not taken yet: every request of a worker's ring (a parked query, claimed or not, a cold name, an adopt) and the any-slots of
 * priority 0 and 1 (a thread that cannot name the zone's id); not the engine's background attaches (priority 2, any-slots only).  One increment before the release store that publishes a request, one
 * decrement right after the compare-and-swap that takes it (or cancels it in cold_leave() for a cold name), so a take/cancel always follows its increment.  Non-cold requests that lost their waiters
 * stay counted until a store thread takes them (dns_park.h).  Signed: a bug shows as a value below 0, not a wrap. */
static _Atomic int64_t g_att_fg;
static _Atomic int64_t g_att_cold_fg;                    /* 0.7 (flake 137): live PARK_ATT_COLD requests in worker rings (subset of g_att_fg) */
static _Atomic uint64_t g_att_bg_requests, g_att_fg_drift;
static void att_fg_inc(bool cold) {
  atomic_fetch_add_explicit(&g_att_fg, 1, memory_order_relaxed);
  if (cold) atomic_fetch_add_explicit(&g_att_cold_fg, 1, memory_order_relaxed);
}
static void att_fg_dec(bool cold) {
  const int64_t was = atomic_fetch_sub_explicit(&g_att_fg, 1, memory_order_relaxed);
#ifdef KARIDNS_UNIT_TEST
  assert(was >= 1);
#else
  (void)was;
#endif
  if (cold) {
    const int64_t cwas = atomic_fetch_sub_explicit(&g_att_cold_fg, 1, memory_order_relaxed);
#ifdef KARIDNS_UNIT_TEST
    assert(cwas >= 1);
#else
    (void)cwas;
#endif
  }
}

/* 0.7 (flake 137): 2-class store-thread service-time estimator for depth-bounded admission (att_depth_behind()).
 * Class 0: non-cold foreground attaches/adopts; class 1: cold walks.  Keeping them separate prevents fast warm attaches (50 us) from hiding slow cold walks (2 ms) or vice versa.
 * Warm-up (first 16 samples): running average with 50 ms cap; steady state: alpha = 1/16 EWMA with upward spikes clamped to max(old * 4, 20 ms) so one scheduling stall cannot collapse the limit,
 * while downward updates are unclamped for fast recovery when cache warms. */
#define ATT_SVC_MIN_SAMPLES 4u
#define ATT_SVC_WARMUP 16u
#define ATT_SVC_TTL_MS 30000
#define ATT_SVC_INIT_CAP_US 50000u
#define ATT_SVC_FLOOR_CAP_US 20000u
#define ATT_SVC_MAX_US 1000000u
typedef struct {
  _Atomic uint32_t us;
  _Atomic uint32_t n;
  _Atomic int64_t ms;
} att_svc_t;
static _Atomic uint32_t g_att_threads;
static att_svc_t g_att_svc[2];

void park_attach_set_threads(uint32_t n) {
  atomic_store_explicit(&g_att_threads, n, memory_order_relaxed);
  if (n == 0) {
    for (int i = 0; i < 2; i++) {
      atomic_store_explicit(&g_att_svc[i].us, 0, memory_order_relaxed);
      atomic_store_explicit(&g_att_svc[i].n, 0, memory_order_relaxed);
      atomic_store_explicit(&g_att_svc[i].ms, 0, memory_order_relaxed);
    }
  }
}

void park_attach_note_work_at(bool cold, uint32_t jobs, int64_t dt_ns, int64_t now_ms) {
  if (jobs == 0) return;
  uint64_t us = dt_ns <= 0 ? 1 : (uint64_t)(dt_ns / 1000ll) / jobs;
  if (us == 0) us = 1;
  if (us > ATT_SVC_MAX_US) us = ATT_SVC_MAX_US;
  att_svc_t *s = &g_att_svc[cold ? 1 : 0];
  const int64_t prev_ms = atomic_load_explicit(&s->ms, memory_order_relaxed);
  const bool expired = prev_ms == 0 || now_ms - (prev_ms - 1) > ATT_SVC_TTL_MS || (prev_ms - 1) - now_ms > ATT_SVC_TTL_MS;
  uint32_t n = expired ? 0 : atomic_load_explicit(&s->n, memory_order_relaxed);
  uint32_t old = expired ? 0 : atomic_load_explicit(&s->us, memory_order_relaxed);
  uint32_t nw;
  if (n < ATT_SVC_WARMUP) {
    if (us > ATT_SVC_INIT_CAP_US) us = ATT_SVC_INIT_CAP_US;
    nw = n == 0 ? (uint32_t)us : (uint32_t)(((uint64_t)old * n + us) / (n + 1));
    n++;
    atomic_store_explicit(&s->n, n, memory_order_relaxed);
  } else {
    uint64_t cap = (uint64_t)old * 4u;
    if (cap < ATT_SVC_FLOOR_CAP_US) cap = ATT_SVC_FLOOR_CAP_US;
    if (us > cap) us = cap;
    nw = (uint32_t)(((uint64_t)old * 15u + us + 8u) / 16u);
    if (nw == 0) nw = 1;
  }
  atomic_store_explicit(&s->us, nw, memory_order_relaxed);
  if (prev_ms != now_ms + 1) atomic_store_explicit(&s->ms, now_ms + 1, memory_order_relaxed);
}

void park_attach_note_work(bool cold, uint32_t jobs, int64_t dt_ns) { park_attach_note_work_at(cold, jobs, dt_ns, att_now_ms()); }

static uint32_t att_svc_read(const att_svc_t *s, int64_t now_ms) {
  if (atomic_load_explicit(&s->n, memory_order_relaxed) < ATT_SVC_MIN_SAMPLES) return 0;
  const int64_t at = atomic_load_explicit(&s->ms, memory_order_relaxed);
  if (at == 0 || now_ms - (at - 1) > ATT_SVC_TTL_MS || (at - 1) - now_ms > ATT_SVC_TTL_MS) return 0;
  return atomic_load_explicit(&s->us, memory_order_relaxed);
}

static bool att_depth_behind(int64_t now_ms) {
  const uint32_t thr = atomic_load_explicit(&g_att_threads, memory_order_relaxed);
  if (thr == 0) return false;
  const int64_t fg = atomic_load_explicit(&g_att_fg, memory_order_relaxed);
  if (fg <= (int64_t)thr) return false;                  /* (at most one per store thread: no queue wait, and never deadlocks admission) */
  int64_t cold_fg = atomic_load_explicit(&g_att_cold_fg, memory_order_relaxed);
  if (cold_fg < 0) cold_fg = 0;
  if (cold_fg > fg) cold_fg = fg;
  const uint64_t other_fg = (uint64_t)(fg - cold_fg);
  const uint32_t cold_us = att_svc_read(&g_att_svc[1], now_ms);
  const uint32_t other_us = att_svc_read(&g_att_svc[0], now_ms);
  const uint64_t work_us = (uint64_t)cold_fg * cold_us + other_fg * other_us;
  return work_us > (uint64_t)thr * (uint64_t)PARK_ATT_BEHIND_MS * 1000ull;
}

bool park_attach_adopt(int w, uint16_t sview, uint32_t zid) { return park_attach_zid(w, (uint16_t)(sview | PARK_ATT_ADOPT), zid); }

static bool att_push_at(int w, uint16_t sview, uint32_t zid, bool claimed, int64_t now_ms, uint32_t *pos_out) {
  if (w < 0 || w >= PARK_MAX_WORKERS) return false;
  att_ring_t *r = &g_attach[w];
  int cur = atomic_load_explicit(&g_attach_wmax, memory_order_relaxed);
  while (cur < w + 1 && !atomic_compare_exchange_weak_explicit(&g_attach_wmax, &cur, w + 1, memory_order_relaxed, memory_order_relaxed)) {}
  uint32_t head;
  if (!head_room(r, &head)) return false;                                 /* (full: the query stays parked and the worker asks again) */
  const uint64_t v = ATT_V_LIVE | (claimed ? ATT_V_CLAIMED : 0) | (att_stamp(now_ms) << ATT_V_TSHIFT) | ((uint64_t)sview << 32) | zid;
  att_fg_inc(att_is_cold_sv(sview));                                      /* (C8: before the store that publishes it) */
  atomic_store_explicit(&r->q[head % PARK_ATTACH_RING], v, memory_order_release);
  atomic_store_explicit(&r->head, head + 1, memory_order_release);
  if (pos_out) *pos_out = head;
  trigger_attach();
  return true;
}

bool park_attach_zid_at(int w, uint16_t sview, uint32_t zid, bool claimed, int64_t now_ms) { return att_push_at(w, sview, zid, claimed, now_ms, NULL); }

bool park_attach_zid(int w, uint16_t sview, uint32_t zid) { return park_attach_zid_at(w, sview, zid, false, att_now_ms()); }
/* (a worker from 15 up shares the bit of its claim with the others of its group, which leave it without clearing it and drop a claim of only that bit with no request in a ring: whether one of them
 * still waits cannot be told, so its request is made as one without a claim and never dropped) */
bool park_attach_claimed(int w, uint16_t sview, uint32_t zid) { return park_attach_zid_at(w, sview, zid, w < 15, att_now_ms()); }

/* 0.7 store S3: attach requests of threads that are not parked-query workers (the engine's background attach for a CNAME or glue that leads into a stored zone, a DoT / DoH thread),
 * and of a worker that cannot name the zone's id (the cell was being written): a few slots, as the transfer threads' fetch slots, taken by compare-and-swap */
#define PARK_ATTACH_ANY_SLOTS 16
static park_fetch_req_t g_att_q[PARK_ATTACH_ANY_SLOTS];
static _Atomic uint8_t g_att_st[PARK_ATTACH_ANY_SLOTS];

static bool attach_request_any(const char *view, const char *zone, uint8_t prio) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return false;
  for (int i = 0; i < PARK_ATTACH_ANY_SLOTS; i++) {
    uint8_t free_st = 0;
    if (!atomic_compare_exchange_strong_explicit(&g_att_st[i], &free_st, 1, memory_order_acquire, memory_order_relaxed)) continue;
    park_fetch_req_t *q = &g_att_q[i];
    memset(q, 0, sizeof(*q));
    q->vlen = (uint8_t)vl;
    q->zlen = (uint8_t)zl;
    memcpy(q->view, view, vl + 1);
    memcpy(q->zone, zone, zl + 1);
    q->prio = prio;
    if (prio < KDB_FETCH_PRIO_BACKGROUND) att_fg_inc(false);             /* (C8: a query waits for it; before the store that publishes it) */
    else atomic_fetch_add_explicit(&g_att_bg_requests, 1, memory_order_relaxed);
    atomic_store_explicit(&g_att_st[i], 2, memory_order_release);
    trigger_attach();
    return true;
  }
  return false;
}

/* 0.7: the workers' tables of cold names (dns_park.h park_cold_ask()).  A slot: the counter (odd while the worker writes it), w[0] = view length | name length << 8 | the view's id in the store
 * << 16, w[1..8] the view (64 bytes with its NUL), w[9..40] the name (256 bytes).  One table per worker index, made by park_set_worker() for the table's capacity and kept for the life of the
 * process (a store thread may read a slot at any time); a later table that is larger hands off only the entries the kept one has (the others read the tables as before). */
#define COLD_W_VIEW 1
#define COLD_W_NAME (COLD_W_VIEW + (PARK_VIEW_MAX + 1) / 8)
#define COLD_WORDS (COLD_W_NAME + (PARK_ZONE_MAX + 1) / 8)
_Static_assert((PARK_VIEW_MAX + 1) % 8 == 0 && (PARK_ZONE_MAX + 1) % 8 == 0, "cold slot words");
#define COLD_IDX_BITS 20u
#define COLD_GEN_MASK 0xFFFu
typedef struct {
  _Atomic uint64_t seq;
  _Atomic uint64_t w[COLD_WORDS];
} cold_slot_t;
static _Atomic(cold_slot_t *) g_cold[PARK_MAX_WORKERS];
static _Atomic uint32_t g_cold_cap[PARK_MAX_WORKERS];
static _Atomic uint64_t g_cold_asked, g_cold_stale;

static void cold_table_make(int w, uint32_t cap) {
  if (w < 0 || w >= PARK_MAX_WORKERS || cap == 0 || cap > (1u << COLD_IDX_BITS)) return;
  if (atomic_load_explicit(&g_cold[w], memory_order_acquire)) return;               /* (made by an earlier table of this worker: kept) */
  cold_slot_t *s = calloc(cap, sizeof(*s));                                          /* (at the worker's start; pages that no hand-off wrote are not memory) */
  if (!s) return;
  atomic_store_explicit(&g_cold_cap[w], cap, memory_order_relaxed);
  atomic_store_explicit(&g_cold[w], s, memory_order_release);
}

static void cold_words_put(_Atomic uint64_t *dst, const char *src, size_t n_with_nul, size_t words) {
  for (size_t i = 0; i < words; i++) {
    uint64_t v = 0;
    if (i * 8 < n_with_nul) memcpy(&v, src + i * 8, n_with_nul - i * 8 < 8 ? n_with_nul - i * 8 : 8);
    atomic_store_explicit(&dst[i], v, memory_order_relaxed);
  }
}
static void cold_words_get(const _Atomic uint64_t *src, char *dst, size_t words) {
  for (size_t i = 0; i < words; i++) {
    const uint64_t v = atomic_load_explicit(&src[i], memory_order_relaxed);
    memcpy(dst + i * 8, &v, 8);
  }
}

bool park_cold_fits(const park_table_t *t, int sid, const char *view, const char *name) {
  size_t vl, zl;
  const int w = t->att_w;
  return w >= 0 && w < PARK_MAX_WORKERS && sid >= 0 && sid < PARK_COLD_SID_MAX && atomic_load_explicit(&g_cold[w], memory_order_acquire) != NULL &&
         key_fits(view, name, &vl, &zl);   /* (re-audit L-3: the limits of park_cold_ask(), so that a query it would not hand off is not parked to wait out park-timeout) */
}

static uint64_t cold_word(int32_t idx, uint64_t seq, uint16_t sid) {
  const uint32_t ref = (uint32_t)idx | (uint32_t)(((seq >> 1) & COLD_GEN_MASK) << COLD_IDX_BITS);
  return ((uint64_t)(uint16_t)(PARK_ATT_COLD | sid) << 32) | ref;
}

static bool cold_slot_put(const park_table_t *t, int32_t idx, int sid, const char *view, const char *name) {
  size_t vl, zl;
  const int w = t->att_w;
  cold_slot_t *tab = w >= 0 && w < PARK_MAX_WORKERS ? atomic_load_explicit(&g_cold[w], memory_order_acquire) : NULL;
  if (!tab || idx < 0 || (uint32_t)idx >= atomic_load_explicit(&g_cold_cap[w], memory_order_relaxed) || sid < 0 || sid >= PARK_COLD_SID_MAX || !key_fits(view, name, &vl, &zl)) return false;
  cold_slot_t *s = &tab[idx];
  const uint64_t seq = atomic_load_explicit(&s->seq, memory_order_relaxed);
  atomic_store_explicit(&s->seq, seq + 1, memory_order_relaxed);                   /* odd: being written */
  atomic_thread_fence(memory_order_release);
  atomic_store_explicit(&s->w[0], (uint64_t)vl | ((uint64_t)zl << 8) | ((uint64_t)(uint16_t)sid << 16), memory_order_relaxed);
  cold_words_put(&s->w[COLD_W_VIEW], view, vl + 1, COLD_W_NAME - COLD_W_VIEW);
  cold_words_put(&s->w[COLD_W_NAME], name, zl + 1, COLD_WORDS - COLD_W_NAME);
  atomic_store_explicit(&s->seq, seq + 2, memory_order_release);                   /* even: complete */
  return true;
}

bool park_cold_push_at(park_table_t *t, int32_t idx, int64_t now_ms) {
  const int w = t->att_w;
  cold_slot_t *tab = w >= 0 && w < PARK_MAX_WORKERS ? atomic_load_explicit(&g_cold[w], memory_order_acquire) : NULL;
  if (!tab || idx < 0 || (uint32_t)idx >= atomic_load_explicit(&g_cold_cap[w], memory_order_relaxed)) return true;      /* (nothing to ask: the query waits for its deadline) */
  const cold_slot_t *s = &tab[idx];
  const uint64_t seq = atomic_load_explicit(&s->seq, memory_order_relaxed);         /* (this worker wrote it) */
  const uint16_t sid = (uint16_t)(atomic_load_explicit(&s->w[0], memory_order_relaxed) >> 16);
  const uint64_t v = cold_word(idx, seq, sid);
  uint32_t pos = 0;
  if (!att_push_at(w, (uint16_t)(v >> 32), (uint32_t)v, false, now_ms, &pos)) return false;
  if (t->e && (uint32_t)idx < t->cap) {
    park_entry_t *e = &t->e[idx];
    e->cold_req = 1;
    e->cold_pos = pos;
    e->cold_t = (uint16_t)att_stamp(now_ms);
  }
  return true;
}

bool park_cold_push(park_table_t *t, int32_t idx) { return park_cold_push_at(t, idx, att_now_ms()); }

int park_cold_ask_at(park_table_t *t, int32_t idx, int sid, const char *view, const char *name, bool ask, int64_t now_ms) {
  if (!cold_slot_put(t, idx, sid, view, name)) return 1;                            /* (no hand-off: the query waits for its deadline; park_cold_fits() said so before) */
  if (ask) atomic_fetch_add_explicit(&g_cold_asked, 1, memory_order_relaxed);
  return !ask || park_cold_push_at(t, idx, now_ms) ? 1 : 0;                         /* (a joined entry writes its slot only; a request passing to it later writes its own name, cold_pass()) */
}

int park_cold_ask(park_table_t *t, int32_t idx, int sid, const char *view, const char *name, bool ask) { return park_cold_ask_at(t, idx, sid, view, name, ask, att_now_ms()); }

/* 0.7 (flake 137 review): pass the cold request of entry e to o, a query waiting for the same key (pend_abandon() or cold_leave()).  Writes o's own view and name into o's cold slot first so a
 * store thread always walks o's name (not an older entry's or a lookup's empty slot), then pushes or leaves it pending if the ring is full. */
static uint32_t cold_cap_of(int w) {
  return (w >= 0 && w < PARK_MAX_WORKERS) ? atomic_load_explicit(&g_cold_cap[w], memory_order_relaxed) : 0;
}

static bool cold_pass(park_table_t *t, const park_entry_t *e, park_entry_t *o, int64_t now_ms) {
  const int w = t->att_w;
  const cold_slot_t *tab = w >= 0 && w < PARK_MAX_WORKERS ? atomic_load_explicit(&g_cold[w], memory_order_acquire) : NULL;
  const uint32_t ei = (uint32_t)(e - t->e);
  if (!tab || ei >= atomic_load_explicit(&g_cold_cap[w], memory_order_relaxed) || atomic_load_explicit(&tab[ei].seq, memory_order_relaxed) == 0) return false;
  const int sid = (int)(uint16_t)(atomic_load_explicit(&tab[ei].w[0], memory_order_relaxed) >> 16);
  const int32_t oi = (int32_t)(o - t->e);
  if (!cold_slot_put(t, oi, sid, park_entry_view(o), park_entry_zone(o))) return false;
  if (!(now_ms >= 0 ? park_cold_push_at(t, oi, now_ms) : park_cold_push(t, oi))) park_pending_set(t, o, PARK_PEND_COLD, 0, 0);
  return true;
}

/* 0.7 (flake 137): entry e (which made a cold request) is leaving (park_release_at()).  If its slot in the worker's attach ring still holds e's live request, take it back with a single CAS
 * (a store thread that took it first wins):
 *   - if another query still waits for the same key (none already carrying its own cold request), hand the request over to the waiter with the latest limit (cold_pass(), g_cold_rejoin);
 *   - if nobody waits (or no waiter fits the worker's cold table), drop the slot unwalked (g_cold_dead), so dead cold requests are removed immediately on timeout/cancel and never linger at the ring's tail or inflate g_att_fg.
 * Fast path (answered queries, TCP cancel with no same-key joiner): slot is already 0 and no same-key waiter exists -> no CAS, no clock_gettime().  now_ms < 0 reads att_now_ms() lazily only if needed. */
static void cold_leave(park_table_t *t, park_entry_t *e, int64_t now_ms) {
  const int w = t->att_w;
  const cold_slot_t *tab = w >= 0 && w < PARK_MAX_WORKERS ? atomic_load_explicit(&g_cold[w], memory_order_acquire) : NULL;
  const uint32_t ccap = tab ? atomic_load_explicit(&g_cold_cap[w], memory_order_relaxed) : 0;
  const uint32_t ei = (uint32_t)(e - t->e);
  if (!tab || ei >= ccap) return;
  const uint64_t seq = atomic_load_explicit(&tab[ei].seq, memory_order_relaxed);
  const uint16_t sid = (uint16_t)(atomic_load_explicit(&tab[ei].w[0], memory_order_relaxed) >> 16);
  const uint64_t want = cold_word((int32_t)ei, seq, sid);
  _Atomic uint64_t *s = &g_attach[w].q[e->cold_pos % PARK_ATTACH_RING];
  uint64_t x = atomic_load_explicit(s, memory_order_acquire);
  bool back = false;
  while (!back && (x & ATT_V_LIVE) && (x & ((1ull << ATT_V_TSHIFT) - 1u)) == want) {
    if (atomic_compare_exchange_weak_explicit(s, &x, 0, memory_order_acq_rel, memory_order_acquire)) {
      att_fg_dec(true);
      back = true;
    }
  }
  const uint32_t bhead = t->bucket[e->key & t->bmask];
  park_entry_t *to = NULL;
  for (uint32_t r = bhead; r; r = ENT(t, r)->hnext) {
    park_entry_t *o = ENT(t, r);
    if (o == e || o->key != e->key) continue;
    if (o->cold_req || o->pend == PARK_PEND_COLD) {
      to = NULL;
      break;
    }
    if (o->pend == PARK_PEND_NONE && (uint32_t)(o - t->e) < ccap && (!to || o->limit_ms > to->limit_ms)) to = o;
  }
  if (!back) {
    if (!to) return;
    if (now_ms < 0) now_ms = att_now_ms();
    if (att_stamp_age_ms(e->cold_t, now_ms) <= PARK_COLD_DEAD_MS) return;
  }
  if (to && cold_pass(t, e, to, now_ms)) {
    atomic_fetch_add_explicit(&g_cold_rejoin, 1, memory_order_relaxed);
  } else if (back) {
    atomic_fetch_add_explicit(&g_cold_dead, 1, memory_order_relaxed);
  }
}

/* the name of the cold request v of worker w (a store thread); false: torn or out of range (dropped, counted) */
static bool cold_read(int w, uint64_t v, park_attach_req_t *out) {
  const cold_slot_t *tab = atomic_load_explicit(&g_cold[w], memory_order_acquire);
  const uint32_t ref = (uint32_t)v, idx = ref & ((1u << COLD_IDX_BITS) - 1u);
  if (!tab || idx >= atomic_load_explicit(&g_cold_cap[w], memory_order_relaxed)) return false;
  const cold_slot_t *s = &tab[idx];
  const uint64_t s1 = atomic_load_explicit(&s->seq, memory_order_acquire);
  if ((s1 & 1u) || s1 == 0 || ((s1 >> 1) & COLD_GEN_MASK) != (ref >> COLD_IDX_BITS)) return false;    /* (being written, never written, or written again since: that request has a word of its own) */
  const uint64_t w0 = atomic_load_explicit(&s->w[0], memory_order_relaxed);
  cold_words_get(&s->w[COLD_W_VIEW], out->view, COLD_W_NAME - COLD_W_VIEW);
  cold_words_get(&s->w[COLD_W_NAME], out->zone, COLD_WORDS - COLD_W_NAME);
  atomic_thread_fence(memory_order_acquire);
  if (atomic_load_explicit(&s->seq, memory_order_relaxed) != s1) return false;
  const size_t vl = (size_t)(w0 & 0xFF), zl = (size_t)((w0 >> 8) & 0xFF);
  if (vl > PARK_VIEW_MAX || zl > PARK_ZONE_MAX) return false;
  out->view[vl] = 0;
  out->zone[zl] = 0;
  out->sview = (uint16_t)(w0 >> 16);
  return true;
}

static _Atomic uint64_t g_cold_shed_admit;
void park_cold_counts(uint64_t *asked, uint64_t *stale, uint64_t *shed_admit) {
  *asked = atomic_load_explicit(&g_cold_asked, memory_order_relaxed);
  *stale = atomic_load_explicit(&g_cold_stale, memory_order_relaxed);
  *shed_admit = atomic_load_explicit(&g_cold_shed_admit, memory_order_relaxed);
}

static bool att_nobody_waits(uint64_t v);

static void att_took(att_ring_t *r, uint64_t v, int64_t now_ms) {
  if (att_age_ms(v, now_ms) > PARK_ATT_BEHIND_MS) return;
  if (atomic_load_explicit(&r->in_time_ms, memory_order_relaxed) != now_ms + 1) atomic_store_explicit(&r->in_time_ms, now_ms + 1, memory_order_relaxed);
}
static bool att_in_time(att_ring_t *r, int64_t now_ms) {
  const int64_t y = atomic_load_explicit(&r->in_time_ms, memory_order_relaxed);
  const int64_t d = now_ms - (y - 1);
  return y != 0 && d <= PARK_ATT_BEHIND_MS && d >= -PARK_ATT_BEHIND_MS;
}

/* 0.7 (flake 137): the store threads are behind on ring r if EITHER:
 *   1. predicted wait of queued foreground work across the store-thread pool exceeds PARK_ATT_BEHIND_MS (att_depth_behind(): catches bursts younger than 300 ms behind a starved router), OR
 *   2. the oldest live request at the settled tail (skipping holes, dead claimed attaches, and lost cold requests while store threads keep up) waited more than PARK_ATT_BEHIND_MS.
 * Shared by park_cold_admit_at() and park_fg_attach_at(). */
#define ATT_DEAD_SCAN 64u
static bool att_ring_behind(att_ring_t *r, int64_t now_ms, uint32_t *queued) {
  uint32_t head;
  const uint32_t tail = att_ring_settle(r, &head);
  if (queued) *queued = head - tail;
  if (att_depth_behind(now_ms)) return true;
  bool lost = false;
  for (uint32_t p = tail, k = 0; p != head && k < ATT_DEAD_SCAN; p++, k++) {
    const uint64_t o = atomic_load_explicit(&r->q[p % PARK_ATTACH_RING], memory_order_acquire);
    if (!(o & ATT_V_LIVE)) continue;
    if (att_nobody_waits(o)) continue;
    if (!att_cold_lost(o, now_ms)) return att_behind(o, now_ms);
    if (!lost && !att_in_time(r, now_ms)) return true;
    lost = true;
  }
  return head - tail > ATT_DEAD_SCAN;
}

bool park_cold_admit_at(const park_table_t *t, int64_t now_ms) {
  const int w = t->att_w;
  if (w < 0 || w >= PARK_MAX_WORKERS) return true;
  if (!att_ring_behind(&g_attach[w], now_ms, NULL)) return true;
  atomic_fetch_add_explicit(&g_cold_shed_admit, 1, memory_order_relaxed);
  return false;
}
bool park_cold_admit(const park_table_t *t) { return park_cold_admit_at(t, att_now_ms()); }
uint64_t park_cold_dead_count(void) { return atomic_load_explicit(&g_cold_dead, memory_order_relaxed); }
uint64_t park_cold_rejoin_count(void) { return atomic_load_explicit(&g_cold_rejoin, memory_order_relaxed); }

/* 0.7 (plan A, the foreground pressure of the fill): the attach requests that a query waits for (*att: g_att_fg, C8; background ones are not counted, nor the slots that a newest-first take left behind a
 * tail) and whether the store threads are behind on some ring (*behind: att_ring_behind(), the same test as the cold admission).  Lock-free: the loads of the readers that exist, and the tail settle
 * any consumer may make. */
static uint32_t att_fg_now(void) {
  const int64_t n = atomic_load_explicit(&g_att_fg, memory_order_relaxed);
  return n <= 0 ? 0 : (n > UINT32_MAX ? UINT32_MAX : (uint32_t)n);
}
void park_fg_attach_at(uint32_t *att, bool *behind, int64_t now_ms) {
  bool b = false;
  const int wm = atomic_load_explicit(&g_attach_wmax, memory_order_relaxed);
  for (int w = 0; w < wm && !b; w++)
    if (att_ring_behind(&g_attach[w], now_ms, NULL)) b = true;
  *att = att_fg_now();
  *behind = b;
}
bool park_fg_waiting(void) { return att_fg_now() > 0; }
/* C8, stats only (no reset: a reset would hide the bug): a store thread about to sleep with nothing pending reads the counter; a value above 0 there is normal for a moment (a producer counts before it
 * publishes), so only one seen at two such sleeps PARK_FG_DRIFT_MS apart, with nothing pending between them ... counts as a drift.  true: the first drift seen (the caller logs it, once). */
#define PARK_FG_DRIFT_MS 10000
static _Atomic int64_t g_att_fg_seen_ms;                 /* when a sleep with nothing pending first saw the counter above 0 (0: not seen, or 0 at a later sleep) */
bool park_fg_drift_check(int64_t now_ms) {
  if (att_fg_now() == 0) {
    atomic_store_explicit(&g_att_fg_seen_ms, 0, memory_order_relaxed);
    return false;
  }
  int64_t seen = atomic_load_explicit(&g_att_fg_seen_ms, memory_order_relaxed);
  if (seen == 0) {
    (void)atomic_compare_exchange_strong_explicit(&g_att_fg_seen_ms, &seen, now_ms > 0 ? now_ms : 1, memory_order_relaxed, memory_order_relaxed);
    return false;
  }
  if (now_ms - seen < PARK_FG_DRIFT_MS || !atomic_compare_exchange_strong_explicit(&g_att_fg_seen_ms, &seen, now_ms > 0 ? now_ms : 1, memory_order_relaxed, memory_order_relaxed)) return false;
  return atomic_fetch_add_explicit(&g_att_fg_drift, 1, memory_order_relaxed) == 0;
}
void park_fg_counts(uint64_t *waiting, uint64_t *bg_requests, uint64_t *drift) {
  *waiting = att_fg_now();
  *bg_requests = atomic_load_explicit(&g_att_bg_requests, memory_order_relaxed);
  *drift = atomic_load_explicit(&g_att_fg_drift, memory_order_relaxed);
}
#ifdef KARIDNS_UNIT_TEST
/* tests (single-threaded): the counter as it should be, counted from the rings and the any-slots: the live words between each tail and head, the ready any-slots of priority 0 and 1; and the counter */
int64_t park_test_fg_recount(void) {
  int64_t n = 0;
  for (int k = 0; k < PARK_ATTACH_ANY_SLOTS; k++)
    if (atomic_load_explicit(&g_att_st[k], memory_order_acquire) == 2 && g_att_q[k].prio < KDB_FETCH_PRIO_BACKGROUND) n++;
  const int wm = atomic_load_explicit(&g_attach_wmax, memory_order_relaxed);
  for (int w = 0; w < wm; w++) {
    const uint32_t head = atomic_load_explicit(&g_attach[w].head, memory_order_acquire), tail = atomic_load_explicit(&g_attach[w].tail, memory_order_acquire);
    for (uint32_t p = tail; p != head; p++)
      if (atomic_load_explicit(&g_attach[w].q[p % PARK_ATTACH_RING], memory_order_acquire) & ATT_V_LIVE) n++;
  }
  return n;
}
int64_t park_test_fg_count(void) { return atomic_load_explicit(&g_att_fg, memory_order_relaxed); }
int64_t park_test_cold_fg_count(void) { return atomic_load_explicit(&g_att_cold_fg, memory_order_relaxed); }
int64_t park_test_cold_fg_recount(void) {
  int64_t n = 0;
  const int wm = atomic_load_explicit(&g_attach_wmax, memory_order_relaxed);
  for (int w = 0; w < wm; w++) {
    const uint32_t head = atomic_load_explicit(&g_attach[w].head, memory_order_acquire), tail = atomic_load_explicit(&g_attach[w].tail, memory_order_acquire);
    for (uint32_t p = tail; p != head; p++) {
      const uint64_t v = atomic_load_explicit(&g_attach[w].q[p % PARK_ATTACH_RING], memory_order_acquire);
      if ((v & ATT_V_LIVE) && att_is_cold(v)) n++;
    }
  }
  return n;
}
void park_test_turn_newest(void) { atomic_store_explicit(&g_attach_turn, 1, memory_order_relaxed); }
#endif
void park_fg_attach(uint32_t *att, bool *behind) { park_fg_attach_at(att, behind, att_now_ms()); }

bool park_attach_request_any(const char *view, const char *zone) { return attach_request_any(view, zone, 0); }
bool park_attach_request_bg(const char *view, const char *zone) { return attach_request_any(view, zone, 2); }

bool park_attach_pending(void) {
  for (int k = 0; k < PARK_ATTACH_ANY_SLOTS; k++)
    if (atomic_load_explicit(&g_att_st[k], memory_order_acquire) == 2) return true;
  int wm = atomic_load_explicit(&g_attach_wmax, memory_order_relaxed);
  for (int w = 0; w < wm; w++)
    if (atomic_load_explicit(&g_attach[w].head, memory_order_acquire) != atomic_load_explicit(&g_attach[w].tail, memory_order_relaxed)) return true;
  return false;
}

bool park_attach_sleep_prepare(void) {
  atomic_fetch_add_explicit(&g_attach_asleep, 1, memory_order_relaxed);
  atomic_thread_fence(memory_order_seq_cst);
  if (!park_attach_pending()) return false;
  atomic_fetch_sub_explicit(&g_attach_asleep, 1, memory_order_relaxed);
  return true;
}

void park_attach_sleep_done(void) { atomic_fetch_sub_explicit(&g_attach_asleep, 1, memory_order_relaxed); }

/* the request in the slot of position p is taken (*v); false: the slot is empty, or another store thread took it */
static bool att_slot_take(att_ring_t *r, uint32_t p, uint64_t *v) {
  _Atomic uint64_t *s = &r->q[p % PARK_ATTACH_RING];
  uint64_t x = atomic_load_explicit(s, memory_order_acquire);
  while (x & ATT_V_LIVE) {
    if (atomic_compare_exchange_weak_explicit(s, &x, 0, memory_order_acq_rel, memory_order_acquire)) {
      *v = x;
      att_fg_dec(att_is_cold(x));                                         /* (C8: every ring request is counted; served, dropped as nobody waits, newest first or oldest) */
      return true;
    }
  }
  return false;
}

/* nobody waits for the request v: it was made with the zone's claim and the claim is gone (dns_park.h park_attach_claimed()).  (0.7: a cold name's walk has no claim; dead cold requests are
 * cancelled in park_release() -> cold_leave() and, if a worker was starved past PARK_COLD_DEAD_MS, dropped by att_cold_dead() in att_ring_take()) */
static bool att_nobody_waits(uint64_t v) {
  const uint16_t sv = (uint16_t)(v >> 32);
  uint32_t set;
  bool req;
  return (v & ATT_V_CLAIMED) && !(sv & PARK_ATT_ADOPT) && !park_att_peek(sv, (uint32_t)v, &set, &req);
}

/* One request of the ring r, by the order of dns_park.h (PARK_ATT_BEHIND_MS); oldest: this take is the one in PARK_ATT_FIFO_EVERY that takes the oldest.  A request that nobody waits for is dropped
 * on the way, without a read of the store (counted): the oldest one whenever it is looked at, any other when it is taken.  false: the ring has none. */
static bool att_ring_take(att_ring_t *r, int64_t now_ms, bool oldest, uint64_t *out) {
  for (;;) {
    uint32_t head;
    const uint32_t tail = att_ring_settle(r, &head);
    if (tail == head) return false;
    const uint64_t o = atomic_load_explicit(&r->q[tail % PARK_ATTACH_RING], memory_order_acquire);
    if (!(o & ATT_V_LIVE)) continue;                     /* (taken meanwhile) */
    uint64_t v = 0;
    bool newest = false;
    if (oldest || !att_behind(o, now_ms) || att_nobody_waits(o) || att_cold_dead(o, now_ms)) {
      if (!att_slot_take(r, tail, &v)) continue;
    } else {                                             /* the store threads are behind: the newest request, looked for in the last ATT_SCAN_MAX slots (taken ones are skipped), else the oldest */
      const uint32_t stop = head - tail > ATT_SCAN_MAX ? head - ATT_SCAN_MAX : tail;
      for (uint32_t p = head; p != stop && !newest; p--) newest = att_slot_take(r, p - 1, &v);
      if (!newest && !att_slot_take(r, tail, &v)) continue;
    }
    if (att_nobody_waits(v)) {
      atomic_fetch_add_explicit(&g_att_shed, 1, memory_order_relaxed);
      continue;
    }
    if (att_cold_dead(v, now_ms)) {                      /* (flake 137 safety net: worker starved past PARK_COLD_DEAD_MS before park_release() cancelled the slot) */
      atomic_fetch_add_explicit(&g_cold_dead, 1, memory_order_relaxed);
      continue;
    }
    if (newest) atomic_fetch_add_explicit(&g_att_newest, 1, memory_order_relaxed);
    att_took(r, v, now_ms);
    *out = v;
    return true;
  }
}

bool park_attach_next_at(park_attach_req_t *out, int64_t now_ms) {
  bool got = false;
  for (int k = 0; k < PARK_ATTACH_ANY_SLOTS && !got; k++) {
    uint8_t ready = 2;
    if (atomic_load_explicit(&g_att_st[k], memory_order_relaxed) != 2 || !atomic_compare_exchange_strong_explicit(&g_att_st[k], &ready, 3, memory_order_acquire, memory_order_relaxed)) continue;
    const park_fetch_req_t *q = &g_att_q[k];
    if (q->prio < KDB_FETCH_PRIO_BACKGROUND) att_fg_dec(false);        /* (C8: the slot is this thread's after the 2 -> 3 compare-and-swap) */
    out->by_name = true;
    out->cold = false;
    out->adopt = false;
    out->prio = q->prio;
    out->worker = -1;
    out->sview = 0;
    out->zid = 0;
    memcpy(out->view, q->view, (size_t)q->vlen + 1);
    memcpy(out->zone, q->zone, (size_t)q->zlen + 1);
    atomic_store_explicit(&g_att_st[k], 0, memory_order_release);
    got = true;
  }
  int wm = atomic_load_explicit(&g_attach_wmax, memory_order_relaxed);
  uint32_t start = got || wm == 0 ? 0 : atomic_fetch_add_explicit(&g_attach_rr, 1, memory_order_relaxed);
  const bool oldest = !got && wm > 0 && atomic_fetch_add_explicit(&g_attach_turn, 1, memory_order_relaxed) % PARK_ATT_FIFO_EVERY == 0;
  for (int i = 0; i < wm && !got; i++) {
    int w = (int)((start + (uint32_t)i) % (uint32_t)wm);
    uint64_t v;
    if (att_ring_take(&g_attach[w], now_ms, oldest, &v)) {
      const uint16_t sv = (uint16_t)(v >> 32);
      out->by_name = false;
      out->prio = 0;
      out->worker = (int16_t)w;
      out->cold = (sv & (PARK_ATT_COLD | PARK_ATT_ADOPT)) == PARK_ATT_COLD;
      out->adopt = (sv & PARK_ATT_ADOPT) != 0;
      out->sview = (uint16_t)(sv & ~(PARK_ATT_ADOPT | PARK_ATT_COLD));
      out->zid = (uint32_t)v;
      if (out->cold && !cold_read(w, v, out)) {              /* (0.7: a cold name whose slot was written again, or torn: dropped, counted; this ring is looked at again) */
        atomic_fetch_add_explicit(&g_cold_stale, 1, memory_order_relaxed);
        out->cold = false;
        i--;
        continue;
      }
      got = true;
    }
  }
  if (got && park_attach_pending()) trigger_attach();    /* (another store thread may be asleep while more wait) */
  return got;
}

bool park_attach_next(park_attach_req_t *out) { return park_attach_next_at(out, att_now_ms()); }

void park_attach_counts(uint64_t *shed, uint64_t *newest_first, uint64_t *queued) {
  *shed = atomic_load_explicit(&g_att_shed, memory_order_relaxed);
  *newest_first = atomic_load_explicit(&g_att_newest, memory_order_relaxed);
  uint64_t n = 0;
  const int wm = atomic_load_explicit(&g_attach_wmax, memory_order_relaxed);
  for (int w = 0; w < wm; w++) n += (uint32_t)(atomic_load_explicit(&g_attach[w].head, memory_order_acquire) - atomic_load_explicit(&g_attach[w].tail, memory_order_acquire));
  *queued = n;
}

/* ---- the attach claims: one request for a stored zone across the workers (see dns_park.h) ----
 * A slot is one word: the zone (view id and zone id, which are the exact name of the claim: no hash is compared, so a claim is never taken for another zone's), the set of the workers
 * that wait for it (bits 0..14 one worker each, bit 15 every worker from 15 up) and a bit that says that the request is in a ring.  Everything is a compare-and-swap on that one
 * word, so a worker that joins and the store thread that takes the claim cannot miss each other: a join that came before the take is in the set it returns, one that came after finds no
 * claim and makes the request itself.  A claim is made for the few thousand zones that wait at one time; 131072 slots (1 MB of address space) keep the table sparse. */
#define ACL_SLOTS 131072u
#define ACL_WIN 8u
#define ACL_SET 0xFFFFu
#define ACL_REQ 0x10000ull
#define ACL_ID(sv, zid) (((uint64_t)(zid) << 32) | ((uint64_t)((sv) & 0xFFu) << 24) | (1ull << 23))      /* (bit 23 is set in every id: an id is never 0, the free slot) */
#define ACL_IDMASK 0xFFFFFFFFFF800000ull
static _Atomic uint64_t g_aclaim[ACL_SLOTS];             /* 0: free */
/* The name key (park_name_key()) of the zone that the worker which made a claim waits for, in the slot of the same index (0: none / not known).  The zone id of a record can be given to another zone
 * after the claim was made (the zone was deleted and a new one took the id); a store thread that takes the claim and finds that the record has another name than the claimant waited for knows that the
 * claim's waiters are for a zone that is gone (B1).  Written by the worker that made the claim right after the claim's compare-and-swap, read by the thread that takes it: a take that is faster than the
 * write reads 0 or the tag of an earlier claim of the slot, and a wrong tag costs an extra look at the waiters (a mismatch), never a missed one except for the 0 case, which is the old behaviour. */
static _Atomic uint64_t g_atag[ACL_SLOTS];

static size_t acl_slot(uint64_t id, unsigned j) {
  uint64_t x = id * 0x9E3779B97F4A7C15ull;
  return (size_t)(((x >> 40) + j) & (ACL_SLOTS - 1u));
}

static uint64_t acl_bit(int w) { return 1ull << (w < 15 ? (w < 0 ? 0 : w) : 15); }
static uint32_t acl_to_set(uint64_t v) {                 /* the set of a slot as a set of workers: workers 0..14, and every worker from 15 up (the bits 15..31 of a 32 bit set) */
  uint32_t s = (uint32_t)(v & 0x7FFFu);
  if (v & 0x8000u) s |= 0xFFFF8000u;
  return s;
}

int park_att_claim_tag(uint16_t sview, uint32_t zid, int w, uint64_t tag) {
  const uint64_t id = ACL_ID(sview, zid), bit = acl_bit(w);
  for (;;) {
    int free_j = -1;
    for (unsigned j = 0; j < ACL_WIN; j++) {
      _Atomic uint64_t *s = &g_aclaim[acl_slot(id, j)];
      uint64_t v = atomic_load_explicit(s, memory_order_acquire);
      if (v == 0) {
        if (free_j < 0) free_j = (int)j;
        continue;
      }
      if ((v & ACL_IDMASK) != id) continue;
      while ((v & ACL_IDMASK) == id) {                   /* the zone's claim: this worker joins */
        if (v & bit) return (v & ACL_REQ) ? 0 : 2;       /* (it was in the set already: its first query asked) */
        if (atomic_compare_exchange_weak_explicit(s, &v, v | bit, memory_order_acq_rel, memory_order_acquire)) return (v & ACL_REQ) ? 0 : 2;
      }
      free_j = -2;                                       /* (the claim was taken while we looked: start again) */
      break;
    }
    if (free_j == -2) continue;
    if (free_j < 0) return -1;                           /* no room for a mark: the caller asks without one */
    _Atomic uint64_t *s = &g_aclaim[acl_slot(id, (unsigned)free_j)];
    uint64_t z = 0;
    if (atomic_compare_exchange_strong_explicit(s, &z, id | bit, memory_order_acq_rel, memory_order_acquire)) {
      atomic_store_explicit(&g_atag[acl_slot(id, (unsigned)free_j)], tag, memory_order_release);
      return 1;
    }
    /* the slot was taken between the look and the swap: look again (it may be this zone's claim) */
  }
}

int park_att_claim(uint16_t sview, uint32_t zid, int w) { return park_att_claim_tag(sview, zid, w, 0); }

/* the request of the claim is in a ring: a worker that joins now does not have to make one */
void park_att_requested(uint16_t sview, uint32_t zid) {
  const uint64_t id = ACL_ID(sview, zid);
  for (unsigned j = 0; j < ACL_WIN; j++) {
    _Atomic uint64_t *s = &g_aclaim[acl_slot(id, j)];
    uint64_t v = atomic_load_explicit(s, memory_order_acquire);
    while (v != 0 && (v & ACL_IDMASK) == id) {
      if (atomic_compare_exchange_weak_explicit(s, &v, v | ACL_REQ, memory_order_acq_rel, memory_order_acquire)) return;
    }
  }
}

uint32_t park_att_take_tag(uint16_t sview, uint32_t zid, uint64_t *tag) {
  const uint64_t id = ACL_ID(sview, zid);
  for (unsigned j = 0; j < ACL_WIN; j++) {
    _Atomic uint64_t *s = &g_aclaim[acl_slot(id, j)];
    uint64_t v = atomic_load_explicit(s, memory_order_acquire);
    while (v != 0 && (v & ACL_IDMASK) == id) {
      const uint64_t t = atomic_load_explicit(&g_atag[acl_slot(id, j)], memory_order_acquire);        /* (before the slot is free: another claim of the slot would overwrite it) */
      if (atomic_compare_exchange_weak_explicit(s, &v, 0, memory_order_acq_rel, memory_order_acquire)) {
        *tag = t;
        return acl_to_set(v);
      }
    }
  }
  *tag = 0;
  return PARK_ATT_ALL;                                   /* no claim (a request without one, or a duplicate that came after the first was done): whoever waits is woken */
}

/* A read of the claim of a zone for a diagnostic (karictl store zone): is one held, which workers wait, is its request in a ring.  Changes nothing. */
bool park_att_peek(uint16_t sview, uint32_t zid, uint32_t *set, bool *req) {
  const uint64_t id = ACL_ID(sview, zid);
  for (unsigned j = 0; j < ACL_WIN; j++) {
    const uint64_t v = atomic_load_explicit(&g_aclaim[acl_slot(id, j)], memory_order_acquire);
    if (v != 0 && (v & ACL_IDMASK) == id) {
      *set = acl_to_set(v);
      *req = (v & ACL_REQ) != 0;
      return true;
    }
  }
  *set = 0;
  *req = false;
  return false;
}

uint32_t park_att_take(uint16_t sview, uint32_t zid) {
  uint64_t tag;
  return park_att_take_tag(sview, zid, &tag);
}

/* the worker no longer waits for the zone (its last query for it was answered or dropped without the zone): its bit goes, and the claim with it when nobody is left.
 * The bit 15 is shared by every worker from 15 up: a worker of that group that leaves cannot tell whether another one of the group still waits, so it does not clear the bit (the
 * take then wakes the whole group, a worker that does not wait finds nothing to wake: a spurious wake costs nothing).  A claim that has only that bit, and no request in a ring (nobody
 * of the group that is still there made one, or the worker that did has left), goes: each worker of the group that joined it without a request has asked for itself. */
bool park_att_leave(uint16_t sview, uint32_t zid, int w) {
  const uint64_t id = ACL_ID(sview, zid), bit = acl_bit(w);
  for (unsigned j = 0; j < ACL_WIN; j++) {
    _Atomic uint64_t *s = &g_aclaim[acl_slot(id, j)];
    uint64_t v = atomic_load_explicit(s, memory_order_acquire);
    while (v != 0 && (v & ACL_IDMASK) == id) {
      if (w < 15 && !(v & bit)) return true;          /* (0.7: not in the set: nothing changes; a claim of others that has no request in a ring yet is theirs) */
      uint64_t nv = w >= 15 ? v : v & ~bit;
      if (!(nv & ACL_SET)) nv = 0;
      else if (!(nv & ACL_REQ) && !(nv & 0x7FFFu)) nv = 0;
      if (atomic_compare_exchange_weak_explicit(s, &v, nv, memory_order_acq_rel, memory_order_acquire)) return true;
    }
  }
  return false;
}

/* ------------------------------------------------------------------ places and tokens (B2 W5, 0.7 P-B; the idea is in dns_park.h) */
static _Atomic int32_t g_places;
static _Atomic int32_t g_places_lim = INT32_MAX;         /* until the ingest thread sets fetch-concurrency */

void park_places_set_limit(uint32_t limit) { atomic_store_explicit(&g_places_lim, limit > (uint32_t)INT32_MAX ? INT32_MAX : (int32_t)limit, memory_order_relaxed); }

uint32_t park_places_used(void) {
  int32_t v = atomic_load_explicit(&g_places, memory_order_relaxed);
  return v < 0 ? 0 : (uint32_t)v;
}

bool park_place_avail(void) { return atomic_load_explicit(&g_places, memory_order_relaxed) < atomic_load_explicit(&g_places_lim, memory_order_relaxed); }

/* a compare-and-swap loop, not an add that is undone: the count never goes above the limit, not even for a moment (a taker that sees it full leaves at once) */
bool park_place_take(void) {
  int32_t lim = atomic_load_explicit(&g_places_lim, memory_order_relaxed);
  int32_t c = atomic_load_explicit(&g_places, memory_order_relaxed);
  while (c < lim) {
    if (atomic_compare_exchange_weak_explicit(&g_places, &c, c + 1, memory_order_acq_rel, memory_order_relaxed)) return true;
  }
  return false;
}

void park_place_give(void) {
  int32_t c = atomic_load_explicit(&g_places, memory_order_relaxed);
  while (c > 0) {                                        /* (a place given back twice must not make room for one more fetch) */
    if (atomic_compare_exchange_weak_explicit(&g_places, &c, c - 1, memory_order_acq_rel, memory_order_relaxed)) return;
  }
}

/* The fetch-rate bucket: one 64-bit word, the tokens in thousandths in the low half and the time (ms, the low 32 bits of CLOCK_MONOTONIC) of the last change in the
 * high half.  The fill is computed from the time that has passed when a thread reads the word (rate thousandths a millisecond, at most one second of the rate);
 * a take writes the word with a compare-and-swap, a take that finds too few tokens writes nothing (a flood against an empty bucket is reads only).  0 is a bucket
 * that was never used: full.  With no rate (0, fetch-rate unlimited) the word is never touched: a take is one relaxed load. */
#define PARK_RATE_MAX 4000000u                           /* (rate x 1000 must fit 32 bits) */
#define PARK_RATE_BEHIND_MS 0x100000u                    /* (about 17 minutes) how far behind the stamp a caller's clock may be and still count as "no time has passed" */
static _Atomic uint32_t g_rate;
static _Atomic uint64_t g_rate_st;

void park_rate_set(uint32_t per_s) { atomic_store_explicit(&g_rate, per_s > PARK_RATE_MAX ? PARK_RATE_MAX : per_s, memory_order_relaxed); }
void park_rate_reset(void) { atomic_store_explicit(&g_rate_st, 0, memory_order_relaxed); }

static uint32_t rate_level(uint64_t st, uint32_t rate, int64_t now_ms, uint32_t *stamp) {
  uint32_t cap = rate * 1000u, now32 = (uint32_t)now_ms;
  if (now32 == 0) now32 = 1;
  if (st == 0) {
    *stamp = now32;
    return cap;
  }
  uint32_t tok = (uint32_t)st, old = (uint32_t)(st >> 32), d = now32 - old;
  /* A caller whose clock reading is behind the stamp (another thread read the clock later and wrote it; a thread that was preempted between its clock read and here)
   * has had nothing pass: d = 0, and the stamp stays where it is.  Behind by anything up to PARK_RATE_BEHIND_MS counts (it was 256 ms: a thread that lost the CPU for more
   * than that made d wrap to ~2^32, the bucket refilled to full and the stamp moved back).  Further behind is a stamp that is old (a bucket idle for weeks, the 32 bits
   * of the clock having wrapped since): that is forward, a full bucket. */
  if ((uint32_t)(old - now32) < PARK_RATE_BEHIND_MS) d = 0;
  *stamp = d ? now32 : old;
  uint64_t t = (uint64_t)tok + (uint64_t)d * rate;
  return t > cap ? cap : (uint32_t)t;
}

static uint32_t rate_need(uint32_t rate, bool half) { return half && rate * 500u > 1000u ? rate * 500u : 1000u; }

bool park_rate_take(int64_t now_ms, bool half) {
  uint32_t rate = atomic_load_explicit(&g_rate, memory_order_relaxed);
  if (!rate) return true;
  uint32_t need = rate_need(rate, half);
  uint64_t st = atomic_load_explicit(&g_rate_st, memory_order_relaxed);
  for (;;) {
    uint32_t stamp, lvl = rate_level(st, rate, now_ms, &stamp);
    if (lvl < need) return false;
    uint64_t ns = ((uint64_t)stamp << 32) | (lvl - 1000u);
    if (atomic_compare_exchange_weak_explicit(&g_rate_st, &st, ns, memory_order_acq_rel, memory_order_relaxed)) return true;
  }
}

bool park_rate_check(int64_t now_ms, bool half) {
  uint32_t rate = atomic_load_explicit(&g_rate, memory_order_relaxed);
  if (!rate) return true;
  uint32_t stamp;
  return rate_level(atomic_load_explicit(&g_rate_st, memory_order_relaxed), rate, now_ms, &stamp) >= rate_need(rate, half);
}

uint32_t park_rate_level(int64_t now_ms) {
  uint32_t rate = atomic_load_explicit(&g_rate, memory_order_relaxed), stamp;
  return rate ? rate_level(atomic_load_explicit(&g_rate_st, memory_order_relaxed), rate, now_ms, &stamp) : 0;
}

void park_rate_give(void) {
  uint32_t rate = atomic_load_explicit(&g_rate, memory_order_relaxed);
  uint64_t st = atomic_load_explicit(&g_rate_st, memory_order_relaxed);
  if (!rate) return;
  for (;;) {
    if (st == 0) return;                                 /* never used: full */
    uint64_t cap = (uint64_t)rate * 1000u, t = (uint64_t)(uint32_t)st + 1000u;
    if (t > cap) t = cap;
    if (t <= (uint32_t)st) return;
    uint64_t ns = (st & 0xFFFFFFFF00000000ull) | t;
    if (atomic_compare_exchange_weak_explicit(&g_rate_st, &st, ns, memory_order_acq_rel, memory_order_relaxed)) return;
  }
}

/* ---- the claims: one request for a zone that is out of memory, the others wait for its answer (B2 M1, 0.7 P-B) ----
 * The zone is not LOADING until the ingest thread has popped a request (and, with the wait queue, until it has a place and a token for it), so every worker that looks at the
 * zone meanwhile sees it ABSENT.  The mark says "a request with a claim for this zone is on its way or waits in the ingest thread's queue": the first worker sets it, the others
 * park and ask without a claim (the ingest thread drops the request while the mark is up, and the one fetch wakes them all, or fails them all), and the ingest thread clears
 * the mark when the request became a fetch, was dropped (park-timeout) or refused (the queue was full, the view is gone, the zone is in memory or not there), or the worker
 * that set it when the request could not be made.  Every mark was set with a claim that is on its way to exactly one of those, so none stays.
 * The marks are a table of hashes of (view, zone), a few slots apart from where the hash points.  A request that waits in the queue keeps its mark, so there can be as many
 * marks as the queue is long (ING_WQ_MAX, 8192) plus the fetches in flight: 32768 slots keep the table at most a third full.  A collision between two zones, or a window
 * with no free slot, costs the gate (a worker that is told the zone is claimed asks without a claim, which the ingest thread still handles as before), never an answer.  Two marks for one zone (two workers that raced, or a slot that was freed between their two looks) are both cleared by the one
 * clear: a duplicate claim that the ingest thread drops. */
#define PARK_CLAIM_SLOTS 32768u                          /* (a power of two; 256 KB) */
#define PARK_CLAIM_WIN 8u
static _Atomic uint64_t g_claim[PARK_CLAIM_SLOTS];       /* 0: free */

uint64_t park_claim_key(const char *view, const char *zone) { return name_key(view, zone); }

/* a lookup's claim lives in a space of its own (the salt is the one park_bg_attach() uses for its table) */
uint64_t park_lookup_claim_key(const char *view, const char *name) { return (name_key(view, name) ^ 0x9E3779B97F4A7C15ull) | 1; }

static _Atomic uint64_t g_claim_w[PARK_CLAIM_SLOTS][PARK_MAX_WORKERS / 64];        /* the workers that asked for the claim in the slot (512 KB, untouched until a claim is marked) */

static size_t claim_slot(uint64_t key, unsigned j) { return (size_t)(((key >> 8) + j) & (PARK_CLAIM_SLOTS - 1u)); }

bool park_claim_held(uint64_t key) {
  for (unsigned j = 0; j < PARK_CLAIM_WIN; j++)
    if (atomic_load_explicit(&g_claim[claim_slot(key, j)], memory_order_acquire) == key) return true;
  return false;
}

bool park_claim_mark(uint64_t key) {
  for (unsigned j = 0; j < PARK_CLAIM_WIN; j++) {
    _Atomic uint64_t *s = &g_claim[claim_slot(key, j)];
    uint64_t v = atomic_load_explicit(s, memory_order_acquire);
    if (v == key) return false;
    if (v == 0 && atomic_compare_exchange_strong_explicit(s, &v, key, memory_order_acq_rel, memory_order_acquire)) return true;
    if (v == key) return false;                          /* (another worker took the slot between the load and the swap, for this very zone) */
  }
  return true;                                           /* no free slot in reach: the claim stands, without a mark */
}

void park_claim_clear(uint64_t key) {
  for (unsigned j = 0; j < PARK_CLAIM_WIN; j++) {
    const size_t si = claim_slot(key, j);
    _Atomic uint64_t *s = &g_claim[si];
    if (atomic_load_explicit(s, memory_order_acquire) == key)           /* (only the owner of a slot clears it: the set of workers goes with the claim; a worker that notes itself later leaves a bit that costs one more wake) */
      for (unsigned k = 0; k < PARK_MAX_WORKERS / 64; k++) atomic_store_explicit(&g_claim_w[si][k], 0, memory_order_relaxed);
    uint64_t v = key;
    (void)atomic_compare_exchange_strong_explicit(s, &v, 0, memory_order_acq_rel, memory_order_relaxed);
  }
}

void park_claim_release(const char *view, const char *zone) { park_claim_clear(name_key(view, zone)); }

void park_claim_note_worker(uint64_t key, int w) {
  if (key == 0 || w < 0 || w >= PARK_MAX_WORKERS) return;
  for (unsigned j = 0; j < PARK_CLAIM_WIN; j++) {
    const size_t si = claim_slot(key, j);
    if (atomic_load_explicit(&g_claim[si], memory_order_acquire) == key) {
      atomic_fetch_or_explicit(&g_claim_w[si][w / 64], 1ull << (w % 64), memory_order_relaxed);
      return;
    }
  }
}

/* the end of the request a claim stands for is told to the workers that asked for it, to every worker when nothing is known (see park_lookup_claim_key() in dns_park.h).  The key of the entries is the name's: name_key(). */
void park_wake_queue_claim(const char *view, const char *zone, uint64_t ckey, bool failed, uint8_t ask) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return;
  const uint64_t key = name_key(view, zone);
  uint64_t m[PARK_MAX_WORKERS / 64] = {0};
  bool known = false;
  for (unsigned j = 0; ckey && j < PARK_CLAIM_WIN && !known; j++) {
    const size_t si = claim_slot(ckey, j);
    if (atomic_load_explicit(&g_claim[si], memory_order_acquire) != ckey) continue;
    for (unsigned k = 0; k < PARK_MAX_WORKERS / 64; k++) {
      m[k] = atomic_load_explicit(&g_claim_w[si][k], memory_order_relaxed);
      if (m[k]) known = true;
    }
    break;
  }
  if (!known) {
    for (int w = 0; w < PARK_MAX_WORKERS; w++) wake_key_one(w, key, failed, false, false, ask);
    return;
  }
  for (unsigned k = 0; k < PARK_MAX_WORKERS / 64; k++)
    for (uint64_t b = m[k]; b; b &= b - 1) wake_key_one((int)(k * 64 + (unsigned)__builtin_ctzll(b)), key, failed, false, false, ask);
}

void park_stats_get(park_stats_t *out) {
  out->full = atomic_load_explicit(&g_park_full, memory_order_relaxed);
  out->timeout = atomic_load_explicit(&g_park_timeout, memory_order_relaxed);
  out->ring_dropped = 0;
  for (int w = 0; w < PARK_MAX_WORKERS; w++) {
    out->ring_dropped += atomic_load_explicit(&g_fetch[w].dropped, memory_order_relaxed);
  }
}

void park_fetch_set_notify(int kq) { atomic_store_explicit(&g_ingest_kq, kq, memory_order_relaxed); }

/* The sleep protocol.  The ingest thread waits for events in kevent() with a timeout; a worker that has pushed a request must wake it, but a trigger is a system
 * call (27% of the workers' time at 200k queries a second) and the thread is awake most of the time while there is work.  So a worker triggers only when the thread
 * may be asleep, which the thread says with g_ingest_asleep:
 *     worker:  push the request (the ring's head, release);  fence(seq_cst);  if (g_ingest_asleep) trigger.
 *     ingest:  g_ingest_asleep = true;  fence(seq_cst);  if (a request is pending) { g_ingest_asleep = false; do not wait }  else wait;  g_ingest_asleep = false.
 * With the two fences either the worker sees the flag (and triggers: the event is there when the thread waits, or wakes it) or the thread sees the request (and does
 * not wait): the case in which the worker sees no flag and the thread sees no request cannot happen, so no request is left in a ring while the thread sleeps.
 * A worker that sees the flag while the thread is already awake makes one trigger too many, which costs the thread one pass.  The thread looks for requests after
 * every wait, not only when the event is the trigger (the requests that came while it was awake had no trigger). */
static void trigger_ingest(void) {
  atomic_thread_fence(memory_order_seq_cst);
  if (atomic_load_explicit(&g_ingest_asleep, memory_order_relaxed)) trigger(atomic_load_explicit(&g_ingest_kq, memory_order_relaxed), PARK_FETCH_IDENT);
}

bool park_fetch_pending(void) {
  int wm = atomic_load_explicit(&g_wmax, memory_order_relaxed);
  for (int w = 0; w < wm; w++)
    if (atomic_load_explicit(&g_fetch[w].head, memory_order_acquire) != atomic_load_explicit(&g_fetch[w].tail, memory_order_relaxed)) return true;
  for (int k = 0; k < PARK_XFR_SLOTS; k++)
    if (atomic_load_explicit(&g_xfr_st[k], memory_order_acquire) == 2) return true;
  return false;
}

bool park_fetch_sleep_prepare(void) {
  atomic_store_explicit(&g_ingest_asleep, true, memory_order_relaxed);
  atomic_thread_fence(memory_order_seq_cst);
  if (!park_fetch_pending()) return false;
  atomic_store_explicit(&g_ingest_asleep, false, memory_order_relaxed);
  return true;
}

void park_fetch_sleep_done(void) { atomic_store_explicit(&g_ingest_asleep, false, memory_order_relaxed); }

bool park_fetch_request(int w, const char *view, const char *zone, uint8_t prio, uint8_t mode) {
  if (w < 0 || w >= PARK_MAX_WORKERS) return false;
  wmax_raise(w);
  if (!park_fetch_push(&g_fetch[w], view, zone, prio, mode)) return false;
  trigger_ingest();
  return true;
}

/* (the slots are declared above, with the sleep protocol that looks at them) */
bool park_fetch_request_any(const char *view, const char *zone, uint8_t prio, uint8_t mode) {
  size_t vl, zl;
  if (!key_fits(view, zone, &vl, &zl)) return false;
  for (int i = 0; i < PARK_XFR_SLOTS; i++) {
    uint8_t free_st = 0;
    if (!atomic_compare_exchange_strong_explicit(&g_xfr_st[i], &free_st, 1, memory_order_acquire, memory_order_relaxed)) continue;
    park_fetch_req_t *q = &g_xfr_q[i];
    q->prio = prio;
    q->mode = mode;
    q->vlen = (uint8_t)vl;
    q->zlen = (uint8_t)zl;
    memcpy(q->view, view, vl + 1);
    memcpy(q->zone, zone, zl + 1);
    atomic_store_explicit(&g_xfr_st[i], 2, memory_order_release);
    trigger_ingest();
    return true;
  }
  return false;
}

/* The requests the query path makes in the background (a CNAME or the glue of an NS host leads into a zone that is not in memory): one request for a zone in
 * PARK_BG_MS, remembered in a small table of hashes (a collision lets a request through; a request that could not be queued is not remembered), through the slots above.
 * The ingest thread still decides: no request while the fetch of the zone is on its way, none above the memory limit, the rate of fetches with the half of the
 * bucket kept for the queries (dns_db_ingest.c). */
#define PARK_BG_SLOTS 4096
#define PARK_BG_MS 5000
static _Atomic uint64_t g_bg_key[PARK_BG_SLOTS];
static _Atomic int64_t g_bg_at[PARK_BG_SLOTS];

void park_bg_fetch(const char *view, const char *zone) {
  uint64_t h = name_key(view, zone);
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  int64_t now = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  size_t i = (size_t)(h % PARK_BG_SLOTS);
  if (atomic_load_explicit(&g_bg_key[i], memory_order_relaxed) == h && now - atomic_load_explicit(&g_bg_at[i], memory_order_relaxed) < PARK_BG_MS) return;
  /* the slot is stamped after the request is queued: a request that found no free slot of the transfer threads is not remembered as made (the next query for the
   * zone makes it again), and a different zone that hashed to the same slot is asked for, not held back */
  if (!park_fetch_request_any(view, zone, KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_FULL)) return;
  atomic_store_explicit(&g_bg_at[i], now, memory_order_relaxed);
  atomic_store_explicit(&g_bg_key[i], h, memory_order_relaxed);
}

/* 0.8: a query for a refused zone was answered (SERVFAIL): the zone is read again behind it, as what refused it may be over (a record that ends, a database row whose view changed) and nothing else would read it.  At most
 * once in PARK_REFUSED_MS for a zone.  A slot is of the zone that took it, for that time, so that never more than PARK_BG_SLOTS zones are read in it, whatever is asked; of two zones that share one, the one that was asked for meanwhile goes first */
#define PARK_REFUSED_MS 60000
#define PARK_REFUSED_AGAIN_MS 1000
static _Atomic int64_t g_ref_at[PARK_BG_SLOTS];            /* 0: free, else when it is */
static _Atomic uint64_t g_ref_key[PARK_BG_SLOTS], g_ref_next[PARK_BG_SLOTS];      /* the zone that took it, and another one that was asked for since (0: none) */
#ifdef KARIDNS_UNIT_TEST
_Atomic int64_t park_test_refused_ms;
size_t park_test_refused_slot(const char *view, const char *zone) { return (size_t)(name_key(view, zone) % PARK_BG_SLOTS); }
#endif
void park_refused_fetch(const char *view, const char *zone) {
  int64_t every = PARK_REFUSED_MS;
#ifdef KARIDNS_UNIT_TEST
  if (atomic_load_explicit(&park_test_refused_ms, memory_order_relaxed)) every = atomic_load_explicit(&park_test_refused_ms, memory_order_relaxed);
#endif
  const uint64_t h = name_key(view, zone);
  const size_t i = (size_t)(h % PARK_BG_SLOTS);
  const int64_t now = dns_mono_ms();
  int64_t was = atomic_load_explicit(&g_ref_at[i], memory_order_relaxed);
  const uint64_t next = atomic_load_explicit(&g_ref_next[i], memory_order_relaxed);
  if (atomic_load_explicit(&g_ref_key[i], memory_order_relaxed) == h) {
    if (now < was || (next != 0 && now < was + every)) return;      /* (the other one has as long again to be asked for) */
  } else if (now < was) {
    if (next != h) atomic_store_explicit(&g_ref_next[i], h, memory_order_relaxed);
    return;
  }
  if (!atomic_compare_exchange_strong_explicit(&g_ref_at[i], &was, now + every, memory_order_relaxed, memory_order_relaxed)) return;
  atomic_store_explicit(&g_ref_key[i], h, memory_order_relaxed);      /* (before the request, whose hand-over is a release: the ingest thread can be at park_refused_again() at once) */
  atomic_store_explicit(&g_ref_next[i], 0, memory_order_relaxed);
  if (!park_fetch_request_any(view, zone, KDB_FETCH_PRIO_BACKGROUND | PARK_PRIO_REFUSED, KDB_FETCH_FULL)) atomic_store_explicit(&g_ref_at[i], was, memory_order_relaxed);      /* (no place: the next query asks) */
}
void park_refused_again(const char *view, const char *zone) {
  const uint64_t h = name_key(view, zone);
  const size_t i = (size_t)(h % PARK_BG_SLOTS);
  if (atomic_load_explicit(&g_ref_key[i], memory_order_relaxed) == h) atomic_store_explicit(&g_ref_at[i], dns_mono_ms() + PARK_REFUSED_AGAIN_MS, memory_order_relaxed);
}

/* the same one-per-PARK_BG_MS rule for the background attach of a stored zone */
void park_bg_attach(const char *view, const char *zone) {
  uint64_t h = name_key(view, zone) ^ 0x9E3779B97F4A7C15ull;
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  int64_t now = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  size_t i = (size_t)(h % PARK_BG_SLOTS);
  if (atomic_load_explicit(&g_bg_key[i], memory_order_relaxed) == h && now - atomic_load_explicit(&g_bg_at[i], memory_order_relaxed) < PARK_BG_MS) return;
  if (!park_attach_request_bg(view, zone)) return;
  atomic_store_explicit(&g_bg_at[i], now, memory_order_relaxed);
  atomic_store_explicit(&g_bg_key[i], h, memory_order_relaxed);
}

bool park_fetch_next(park_fetch_req_t *out) {
  /* the workers' rings and the slots of the transfer threads take turns: the slots are one more source in the round robin, so that workers whose rings are always
   * full do not starve a transfer (which would run into its time-out) */
  uint32_t start = atomic_fetch_add_explicit(&g_fetch_rr, 1, memory_order_relaxed);
  int wm = atomic_load_explicit(&g_wmax, memory_order_relaxed);          /* (only the rings that were ever used: 128 rings are 128 cache lines when the answer is "none") */
  for (int i = 0; i <= wm; i++) {
    int w = (int)((start + (uint32_t)i) % (uint32_t)(wm + 1));
    if (w == wm) {
      for (int k = 0; k < PARK_XFR_SLOTS; k++) {
        if (atomic_load_explicit(&g_xfr_st[k], memory_order_acquire) != 2) continue;
        *out = g_xfr_q[k];
        atomic_store_explicit(&g_xfr_st[k], 0, memory_order_release);
        out->claimed = false;
        out->refused = (out->prio & PARK_PRIO_REFUSED) != 0;
        out->prio &= (uint8_t)~PARK_PRIO_REFUSED;
        out->worker = -1;
        return true;
      }
    } else if (park_fetch_pop(&g_fetch[w], out)) {
      out->claimed = (out->prio & PARK_PRIO_CLAIMED) != 0;
      out->prio &= (uint8_t)~PARK_PRIO_CLAIMED;
      out->refused = false;
      out->worker = (int16_t)w;
      return true;
    }
  }
  return false;
}

/* ------------------------------------------------------------------ the by-name lookups (0.7, dns_park.h) */
static _Atomic uint64_t g_lookup_take_fail;
static _Atomic uint64_t g_park_cnt[PARK_CNT_N];
void park_cnt_note(int what) {
  if (what >= 0 && what < PARK_CNT_N) atomic_fetch_add_explicit(&g_park_cnt[what], 1, memory_order_relaxed);
}
uint64_t park_cnt_get(int what) { return what >= 0 && what < PARK_CNT_N ? atomic_load_explicit(&g_park_cnt[what], memory_order_relaxed) : 0; }

/* the entries that wait for a lookup may take three quarters of the table: the rest is for the queries that wait for a zone (a flood of names that no zone has fills no more than that) */
bool park_lookup_room(const park_table_t *t) { return t->e && t->nlook < t->cap - t->cap / 4; }
void park_lookup_note_take_fail(void) { atomic_fetch_add_explicit(&g_lookup_take_fail, 1, memory_order_relaxed); }
uint64_t park_lookup_take_fails(void) { return atomic_load_explicit(&g_lookup_take_fail, memory_order_relaxed); }

/* ---- the shed names (0.7, dns_park.h) ----
 * One word per slot: the high 32 bits of the lookup claim key of the name, the low 32 bits of the time (ms) it was remembered; 0 is a free slot.  The ingest thread is the only writer; a worker that reads a
 * word sees a slot as it was before or after a write (one atomic word), and a name that is not told held, or is held a moment too long, costs one more ask or one more drop, never a wrong answer.  A name is
 * looked for in PARK_SHED_WIN slots from where its key points.  The key's high half is a hash of the name, 32 bits of it: two names that share it and a window are told held for each other, which drops one
 * query for the time of the entry, at a chance of about 2^-29 per query, and no more than the shed drops it already.  The table is 2 MB of address space; its pages are touched as names are remembered.
 * An entry is live while its age is under the ttl and its stamp is not older than the millisecond of the last release (g_shed_floor).  The time compare is modulo 2^32 and a stamp a few ms ahead of the reader's
 * clock (another thread's reading) is age 0.  A release keeps the names stamped with its own millisecond: the stamp cannot tell a name remembered just before the release from one remembered just after it in
 * the same millisecond, and the one after it must be held (its lookup was shed after the catch-up); the writer does not release in a millisecond it remembered a name in (shed_release_check()).
 * Why it is kept (measured 2026-11-29): at 4k, 20k and 100k qps the clients saw no difference with and without it, but under a 100k qps flood of distinct names it saves about 30 % of the server CPU:
 * 5.1-5.6 s instead of 7.6-8.5 s for 1M queries, and the ingest thread shed 200k lookups instead of 643k (without the table every query of a shed name asks again and is shed again). */
#define PARK_SHED_SLOTS 262144u                          /* (a power of two) */
#define PARK_SHED_WIN 8u
static _Atomic uint64_t g_shed[PARK_SHED_SLOTS];
static size_t shed_slot(uint64_t key, unsigned j) { return (size_t)(((key >> 8) + j) & (PARK_SHED_SLOTS - 1u)); }      /* (the whole table: not claim_slot(), whose mask is PARK_CLAIM_SLOTS) */
static _Atomic int64_t g_shed_floor;                     /* the names stamped before this millisecond are released */
static _Atomic uint32_t g_shed_ttl;                      /* ms, 0: nothing is remembered */
static _Atomic uint64_t g_shed_n, g_shed_rel, g_shed_since;

void park_shed_set_ttl(uint32_t ms) { atomic_store_explicit(&g_shed_ttl, ms, memory_order_relaxed); }

/* the age (ms) of the entry w at now, or -1 when the entry is not live */
static int64_t shed_age(uint64_t w, int64_t now, uint32_t ttl, int64_t floor) {
  int32_t d = (int32_t)((uint32_t)now - (uint32_t)w);
  if (d < -1000 || d >= (int64_t)ttl) return -1;         /* (more than a second ahead: a stamp of another age, not the future) */
  if (d < 0) d = 0;
  if (now - d < floor) return -1;                        /* released */
  return d;
}

bool park_shed_held(uint64_t key, int64_t now_ms) {
  const uint32_t ttl = atomic_load_explicit(&g_shed_ttl, memory_order_relaxed);
  if (ttl == 0) return false;
  const int64_t floor = atomic_load_explicit(&g_shed_floor, memory_order_relaxed);
  const uint64_t tag = key >> 32;
  for (unsigned j = 0; j < PARK_SHED_WIN; j++) {
    const uint64_t w = atomic_load_explicit(&g_shed[shed_slot(key, j)], memory_order_relaxed);
    if (w != 0 && (w >> 32) == tag) return shed_age(w, now_ms, ttl, floor) >= 0;
  }
  return false;
}

void park_shed_remember(uint64_t key, int64_t now_ms) {
  const uint32_t ttl = atomic_load_explicit(&g_shed_ttl, memory_order_relaxed);
  if (ttl == 0) return;
  const int64_t floor = atomic_load_explicit(&g_shed_floor, memory_order_relaxed);
  const uint64_t tag = key >> 32;
  size_t pick = 0, oldest = 0;
  bool have_pick = false;
  int64_t oldest_age = -1;
  for (unsigned j = 0; j < PARK_SHED_WIN; j++) {
    const size_t si = shed_slot(key, j);
    const uint64_t w = atomic_load_explicit(&g_shed[si], memory_order_relaxed);
    if (w != 0 && (w >> 32) == tag) {                    /* the name is there: its time is renewed */
      pick = si;
      have_pick = true;
      break;
    }
    const int64_t age = w == 0 ? -1 : shed_age(w, now_ms, ttl, floor);
    if (age < 0) {                                       /* free, over, or released: it can take the name (the first one does) */
      if (!have_pick) {
        pick = si;
        have_pick = true;
      }
    } else if (age > oldest_age) {
      oldest_age = age;
      oldest = si;
    }
  }
  if (!have_pick) pick = oldest;                         /* (every slot of the window is live: the oldest name makes room) */
  atomic_store_explicit(&g_shed[pick], (tag << 32) | (uint32_t)now_ms, memory_order_relaxed);
  atomic_fetch_add_explicit(&g_shed_n, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&g_shed_since, 1, memory_order_relaxed);
}

void park_shed_release(int64_t now_ms) {
  atomic_store_explicit(&g_shed_floor, now_ms, memory_order_relaxed);
  if (atomic_exchange_explicit(&g_shed_since, 0, memory_order_relaxed) != 0) atomic_fetch_add_explicit(&g_shed_rel, 1, memory_order_relaxed);
}

uint64_t park_shed_remembered(void) { return atomic_load_explicit(&g_shed_n, memory_order_relaxed); }
uint64_t park_shed_releases(void) { return atomic_load_explicit(&g_shed_rel, memory_order_relaxed); }
